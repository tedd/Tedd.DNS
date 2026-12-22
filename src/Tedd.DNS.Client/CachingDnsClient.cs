using System.Buffers;
using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics.X86;

namespace Tedd.DNS.Client;

/// <summary>
/// Options for <see cref="CachingDnsClient"/>. The client reads the values at each lookup, so a change to an instance in
/// use applies at once.
/// </summary>
public sealed class DnsCacheOptions
{
    /// <summary>The maximum number of cached responses. The default is 100 000.</summary>
    public int MaxEntries { get; set; } = 100_000;

    /// <summary>The longest time a response stays cached, in seconds. The default is one day.</summary>
    public uint MaxTtl { get; set; } = 86_400;

    /// <summary>The shortest time a positive response stays cached, in seconds. The default is 0: honour the record TTL.</summary>
    public uint MinTtl { get; set; }

    /// <summary>The longest time a negative response (NXDOMAIN or no data) stays cached, in seconds. The default is one hour.</summary>
    public uint MaxNegativeTtl { get; set; } = 3_600;

    /// <summary>The cache time for a negative response that has no SOA record, in seconds. The default is 30.</summary>
    public uint DefaultNegativeTtl { get; set; } = 30;

    /// <summary>
    /// The grace period after expiry, in seconds (RFC 8767 "serve stale"). An expired response stays in the cache this
    /// long. A query for it goes to the upstream servers first; the stale response is the answer only if no upstream
    /// server answers or the answer is "server failure". The default is 0: remove a response when it expires.
    /// </summary>
    public long StaleSeconds { get; set; }

    /// <summary>
    /// Serve from the grace cache (quick reply for expired responses), in seconds. A response that expired less than this
    /// long ago is the answer at once, and a refresh from the upstream servers starts in the background. The default is 0: off.
    /// An expired response stays in the cache for the longer of <see cref="StaleSeconds"/> and this value.
    /// </summary>
    public long QuickReplyStaleSeconds { get; set; }

    /// <summary>
    /// Refresh ahead of time, in seconds. A response that is not expired but was stored longer ago than this is the
    /// answer, and a refresh from the upstream servers starts in the background. The default is 0: off.
    /// </summary>
    public long RefreshAgeSeconds { get; set; }

    /// <summary>
    /// Keep often used domains fresh: the number of most used responses that <see cref="CachingDnsClient.RefreshPopular"/>
    /// refreshes in the background shortly before they expire, without a request. The default is 0: off.
    /// </summary>
    public int KeepFreshCount { get; set; }

    /// <summary>The TTL of the records in a stale answer, in seconds. The default is 30 (RFC 8767).</summary>
    public uint StaleTtl { get; set; } = 30;

    /// <summary>The interval of the removal of responses past their grace period, in seconds. The default is 60.</summary>
    public long CleanupSeconds { get; set; } = 60;
}

/// <summary>A delegate that receives one changed cache entry as zero-copy spans from <see cref="CachingDnsClient.TakeChanges{TState}"/>.</summary>
public delegate void DnsCachedChangeAction<in TState>(TState state, ReadOnlySpan<byte> key, ReadOnlySpan<byte> response, long storedAt, long expiresAt);

/// <summary>A delegate that receives one removed cache key as a zero-copy span from <see cref="CachingDnsClient.Remove{TState}"/>.</summary>
public delegate void DnsRemovedKeyAction<in TState>(TState state, ReadOnlySpan<byte> key);

/// <summary>A cached response with wall clock times, for the transfer of a cache to a store or to another server.</summary>
/// <param name="Key">The cache key: lower-case question name in wire format, type, class, and one octet of flags.</param>
/// <param name="Response">The response as received.</param>
/// <param name="StoredAt">The time the response was received, in Unix milliseconds.</param>
/// <param name="ExpiresAt">The time the response expires, in Unix milliseconds.</param>
public readonly record struct DnsCachedResponse(byte[] Key, byte[] Response, long StoredAt, long ExpiresAt);

/// <summary>
/// A response cache in front of another client. The key is the question name, type, class, and the DO and CD bits.
/// A hit copies the stored response to the caller's buffer, sets the caller's identifier, and lowers every TTL by
/// the age of the entry. A lookup that starts no refresh allocates nothing.
/// </summary>
/// <remarks>
/// <para>
/// Entries are kept in sharded open-addressed hash tables (8-byte buckets) backed by <see cref="ChunkedByteStore"/>
/// (inline 24-byte unmanaged entry metadata, keys, responses, and TTL offsets) sharing pooled
/// <see cref="ByteChunkPool"/> arrays. Millions of cached responses occupy only a small constant number of managed
/// arrays with zero per-entry heap objects or GC references.
/// </para>
/// <para>
/// With <see cref="DnsCacheOptions.StaleSeconds"/>, an expired response can be the answer when the upstream servers fail.
/// With <see cref="DnsCacheOptions.QuickReplyStaleSeconds"/> and <see cref="DnsCacheOptions.RefreshAgeSeconds"/>, a
/// cached response is the answer at once while a background query to the upstream servers refreshes it for the next
/// request. One refresh per entry runs at a time; the refresh does not use the caller's cancellation token.
/// </para>
/// </remarks>
public sealed class CachingDnsClient : IDnsClient
{
    private const int EntryMetaSize = 24;                  // Unsafe.SizeOf<EntryMeta>()
    private const int BlobHeaderSize = EntryMetaSize + 4;  // 24-byte EntryMeta + ushort keyLength + ushort responseLength
    private const uint UsesMask = 0x1FFF_FFFFu;            // Low 29 bits: saturating use count (up to 536M)
    private const uint SavedCountedBit = 0x2000_0000u;     // Bit 29: whether metrics.CountSaved was already recorded
    private const int OriginShift = 30;                    // Bits 30..31: CacheRefreshReason (0..3)

    /// <summary>
    /// Compact 24-byte unmanaged entry metadata stored inline at the start of each <see cref="ChunkedByteStore"/> blob
    /// (zero GC references). All accesses are serialized by the owning <see cref="Shard.Lock"/>.
    /// </summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct EntryMeta
    {
        public long StoredAt;
        public int TtlMs;                // ExpiresAt = StoredAt + (long)TtlMs
        public int NextRefreshOffsetMs;  // int.MaxValue = refresh in flight; else NextRefreshAt = StoredAt + NextRefreshOffsetMs
        public int ReplacedOffsetMs;     // ReplacedExpiresAt = StoredAt + (long)ReplacedOffsetMs
        public uint UsesAndFlags;        // [31..30]: Origin, [29]: SavedCounted, [28..0]: Uses

        public readonly long ExpiresAt => StoredAt + (long)TtlMs;
        public readonly long ReplacedExpiresAt => StoredAt + (long)ReplacedOffsetMs;
        public readonly long NextRefreshAt => NextRefreshOffsetMs == int.MaxValue ? long.MaxValue : StoredAt + (long)NextRefreshOffsetMs;
        public readonly uint Uses => UsesAndFlags & UsesMask;
        public readonly CacheRefreshReason Origin => (CacheRefreshReason)(UsesAndFlags >> OriginShift);
        public readonly bool SavedCounted => (UsesAndFlags & SavedCountedBit) != 0;

        public void SetSavedCounted() => UsesAndFlags |= SavedCountedBit;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public void AddUses(uint delta)
        {
            uint uses = UsesAndFlags & UsesMask;
            uint next = uses + delta;
            if (next > UsesMask) next = UsesMask;
            UsesAndFlags = (UsesAndFlags & ~UsesMask) | next;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Bucket
    {
        public uint Hash; // 0 means empty.
        public int Slot;  // Direct slot index into Shard.Blobs (live while in Buckets).
    }

    /// <summary>One lock-striped partition of the cache. Uses <see cref="Lock"/> and an unsynchronized chunk store.</summary>
    private sealed class Shard
    {
        public readonly Lock Lock = new();
        public readonly ChunkedByteStore Blobs;
        public Bucket[] Buckets = [];
        public int Count;
        public List<ChunkHandle>? Changes;

        public Shard(ByteChunkPool blobPool)
        {
            Blobs = new ChunkedByteStore(blobPool, synchronized: false);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public int FindBucket(uint hash, ReadOnlySpan<byte> key)
        {
            Bucket[] buckets = Buckets;
            int len = buckets.Length;
            if (len == 0) return -1;
            int mask = len - 1;
            int idx = (int)hash & mask;
            while (true)
            {
                uint bh = buckets[idx].Hash;
                if (bh == 0) return -1;
                if (bh == hash)
                {
                    ReadOnlySpan<byte> blob = Blobs.GetSpanBySlot(buckets[idx].Slot);
                    int keyLen = ReadBlobKeyLength(blob);
                    if (keyLen == key.Length && blob.Slice(BlobHeaderSize, keyLen).SequenceEqual(key))
                        return idx;
                }
                idx = (idx + 1) & mask;
            }
        }

        public void InsertBucket(uint hash, int slot)
        {
            if (Buckets.Length == 0 || (Count + 1) * 10 >= Buckets.Length * 7)
                GrowBuckets();
            int mask = Buckets.Length - 1;
            int idx = (int)hash & mask;
            while (Buckets[idx].Hash != 0) idx = (idx + 1) & mask;
            Buckets[idx] = new Bucket { Hash = hash, Slot = slot };
            Count++;
        }

        /// <summary>Removes the bucket at <paramref name="index"/> using Knuth Algorithm R backward-shift (no tombstones).</summary>
        public void RemoveBucketAt(int index)
        {
            Bucket[] buckets = Buckets;
            int mask = buckets.Length - 1;
            int hole = index;
            int scan = (hole + 1) & mask;
            while (buckets[scan].Hash != 0)
            {
                int home = (int)buckets[scan].Hash & mask;
                if (((hole - home) & mask) < ((scan - home) & mask))
                {
                    buckets[hole] = buckets[scan];
                    hole = scan;
                }
                scan = (scan + 1) & mask;
            }
            buckets[hole] = default;
            Count--;
        }

        public void RemoveEntryAt(int bucketIndex)
        {
            int slot = Buckets[bucketIndex].Slot;
            RemoveBucketAt(bucketIndex);
            Blobs.RemoveBySlot(slot);
        }

        public void ClearAndRelease()
        {
            Buckets = [];
            Count = 0;
            Blobs.Clear();
            Blobs.TrimExcess();
            if (Changes is not null)
            {
                Changes.Clear();
                Changes.TrimExcess();
            }
        }

        /// <summary>
        /// Makes the hash table smaller after many removals: the smallest table that is at most half full, so that the
        /// next inserts do not make it grow at once. A table never becomes smaller in another way.
        /// </summary>
        /// <returns>True if the table changed.</returns>
        public bool ShrinkBuckets()
        {
            if (Buckets.Length == 0) return false;
            if (Count == 0)
            {
                Buckets = [];
                return true;
            }
            // The table grows at 70 % (InsertBucket): half of that is the load after a shrink.
            int capacity = 16;
            while ((long)Count * 20 >= (long)capacity * 7) capacity *= 2;
            if (capacity >= Buckets.Length) return false;
            var next = new Bucket[capacity];
            int mask = capacity - 1;
            for (int i = 0; i < Buckets.Length; i++)
            {
                uint h = Buckets[i].Hash;
                if (h == 0) continue;
                int idx = (int)h & mask;
                while (next[idx].Hash != 0) idx = (idx + 1) & mask;
                next[idx] = Buckets[i];
            }
            Buckets = next;
            return true;
        }

        public void CompactIfNeeded()
        {
            long blobAlloc = Blobs.AllocatedBytes;
            if (blobAlloc > 0 && Blobs.DeadBytes * 4 >= blobAlloc)
                Blobs.Compact(0.25);
        }

        private void GrowBuckets()
        {
            int newCap = Buckets.Length == 0 ? 16 : Buckets.Length * 2;
            var next = new Bucket[newCap];
            int mask = newCap - 1;
            for (int i = 0; i < Buckets.Length; i++)
            {
                uint h = Buckets[i].Hash;
                if (h == 0) continue;
                int idx = (int)h & mask;
                while (next[idx].Hash != 0) idx = (idx + 1) & mask;
                next[idx] = Buckets[i];
            }
            Buckets = next;
        }
    }

    /// <summary>The upstream path of the cache: a miss query without the stale fallback.</summary>
    private sealed class UpstreamClient(CachingDnsClient cache) : IDnsClient
    {
        public ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
            => cache.QueryUpstreamAsync(query, responseBuffer, cancellationToken);

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class NoOpClient : IDnsClient
    {
        public static readonly NoOpClient Instance = new();
        public ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
            => throw new NotSupportedException("Partitioned cache has no single upstream client.");
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private enum LookupMode
    {
        /// <summary>A normal lookup: fresh entries, and stale entries inside the quick reply window.</summary>
        Normal,
        /// <summary>The upstream servers failed: also stale entries inside the grace period.</summary>
        Stale,
    }

    internal const int MaxKeyLength = DnsName.MaxWireLength + 5;
    private const int PartitionPrefixLength = 4;
    /// <summary>The wait after a failed background refresh before the next one for the same entry, in milliseconds.</summary>
    private const long RefreshRetryMilliseconds = 30_000;

    private static readonly ulong s_hashSeed = (ulong)Random.Shared.NextInt64();

    private readonly IDnsClient _inner;
    private readonly bool _ownsInner;
    private readonly DnsCacheOptions _options;
    private readonly TimeProvider _time;
    private readonly long _timestampFrequency;
    private readonly bool _useSystemClock;
    private readonly int _keyPrefixLength;
    private readonly ByteChunkPool _blobPool;
    private readonly Shard[] _shards;
    private readonly int _shardMask;
    private readonly CancellationTokenSource _lifetime = new();
    private volatile bool _trackChanges;
    private long _misses, _staleHits, _refreshes, _refreshFailures;
    /// <summary>Hits, with one counter for each processor: each hit counts, and a shared counter would move one cache line between all cores.</summary>
    private readonly StripedCounter _hits = new();
    private long _nextCleanupAt;
    private int _evicting, _activeRefreshes;
    private int _entryCount;

    /// <param name="inner">The client that answers cache misses.</param>
    /// <param name="options">Cache limits, or null for the defaults.</param>
    /// <param name="ownsInner">Dispose <paramref name="inner"/> together with this client.</param>
    public CachingDnsClient(IDnsClient inner, DnsCacheOptions? options = null, bool ownsInner = true)
        : this(inner, options, ownsInner, null, keyPrefixLength: 0)
    {
    }

    /// <param name="inner">The client that answers cache misses.</param>
    /// <param name="options">Cache limits, or null for the defaults.</param>
    /// <param name="ownsInner">Dispose <paramref name="inner"/> together with this client.</param>
    /// <param name="timeProvider">The clock, or null for the system clock. For tests.</param>
    public CachingDnsClient(IDnsClient inner, DnsCacheOptions? options, bool ownsInner, TimeProvider? timeProvider)
        : this(inner, options, ownsInner, timeProvider, keyPrefixLength: 0)
    {
    }

    private CachingDnsClient(IDnsClient inner, DnsCacheOptions? options, bool ownsInner, TimeProvider? timeProvider, int keyPrefixLength)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        _options = options ?? new DnsCacheOptions();
        _ownsInner = ownsInner;
        _time = timeProvider ?? TimeProvider.System;
        _timestampFrequency = _time.TimestampFrequency;
        _useSystemClock = timeProvider is null || ReferenceEquals(timeProvider, TimeProvider.System);
        _keyPrefixLength = keyPrefixLength;

        int maxEntries = Math.Max(1, _options.MaxEntries);
        int shardCount = maxEntries <= 1024 ? 1 : Math.Clamp((int)BitOperations.RoundUpToPowerOf2((uint)(Environment.ProcessorCount * 2)), 4, 64);
        long estBlobPerShard = Math.Max(1, (long)maxEntries * 192 / shardCount);
        int blobChunkSize = (int)Math.Clamp(BitOperations.RoundUpToPowerOf2((uint)Math.Min(estBlobPerShard / 4, 8 * 1024 * 1024)), 64 * 1024, 8 * 1024 * 1024);

        _blobPool = new ByteChunkPool(blobChunkSize, maxPooled: 4);
        _shards = new Shard[shardCount];
        for (int i = 0; i < shardCount; i++) _shards[i] = new Shard(_blobPool);
        _shardMask = shardCount - 1;
        Upstream = new UpstreamClient(this);
    }

    /// <summary>Creates a standalone partitioned cache (4-byte partition prefix per key) for shared step caching.</summary>
    internal static CachingDnsClient CreatePartitioned(DnsCacheOptions options, TimeProvider? timeProvider)
        => new(NoOpClient.Instance, options, ownsInner: false, timeProvider, keyPrefixLength: PartitionPrefixLength);

    /// <summary>Lookups (<see cref="QueryAsync"/> or <see cref="TryGetCached"/>) that the cache answered without a wait: fresh, aged, or quick reply.</summary>
    public long Hits => _hits.Read();
    /// <summary>Queries that went to the inner client, through <see cref="QueryAsync"/> or <see cref="Upstream"/>.</summary>
    public long Misses => Interlocked.Read(ref _misses);
    /// <summary>Stale answers within the grace period after an upstream failure, from every lookup method.</summary>
    public long StaleHits => Interlocked.Read(ref _staleHits);
    /// <summary>Background refreshes that completed with a response.</summary>
    public long Refreshes => Interlocked.Read(ref _refreshes);
    /// <summary>Background refreshes that failed; the cached entry stays.</summary>
    public long RefreshFailures => Interlocked.Read(ref _refreshFailures);
    /// <summary>Background refreshes in progress.</summary>
    public int ActiveRefreshes => Volatile.Read(ref _activeRefreshes);
    public int Count => Volatile.Read(ref _entryCount);

    /// <summary>The options. A change applies to the next lookup.</summary>
    public DnsCacheOptions Options => _options;

    /// <summary>
    /// The traffic metrics that this cache adds to (lookups and their time, stores, removals), or null. Several caches can
    /// share one. Set it before the cache is in use.
    /// </summary>
    public DnsTrafficMetrics? Metrics { get; set; }

    /// <summary>
    /// The upstream path of this cache: a query through it does not read the cache, stores the response, and has no
    /// stale fallback. A caller that calls <see cref="TryGetCached"/> first and <see cref="TryGetStale"/> after a failure
    /// uses it to know which answer came from where. The client belongs to this cache; do not dispose it.
    /// </summary>
    public IDnsClient Upstream { get; }

    /// <summary>
    /// True: the cache records the responses it stores from the inner client, for <see cref="TakeChanges"/>. Responses that
    /// <see cref="Import(DnsCachedResponse)"/> adds are not recorded. The default is false.
    /// </summary>
    public bool TrackChanges
    {
        get => _trackChanges;
        set
        {
            _trackChanges = value;
            if (!value)
            {
                foreach (Shard shard in _shards)
                {
                    lock (shard.Lock)
                    {
                        if (shard.Changes is not null)
                        {
                            shard.Changes.Clear();
                            shard.Changes.TrimExcess();
                        }
                    }
                }
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int ClampOffsetMs(long deltaMs) => (int)Math.Clamp(deltaMs, int.MinValue + 1, int.MaxValue - 1);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int ClampTtlMs(long deltaMs) => (int)Math.Clamp(deltaMs, int.MinValue + 1, int.MaxValue);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint HashKey(ReadOnlySpan<byte> key)
    {
        ulong h;
        if (Sse42.X64.IsSupported)
        {
            int len = key.Length;
            h = s_hashSeed ^ ((ulong)(uint)len * 0x9E3779B97F4A7C15UL);
            ref byte r = ref MemoryMarshal.GetReference(key);
            nuint i = 0;
            nuint n = (nuint)len;
            while (i + 8 <= n)
            {
                h = Sse42.X64.Crc32(h, Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref r, i)));
                i += 8;
            }
            if (i + 4 <= n)
            {
                h = Sse42.Crc32((uint)h, Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref r, i))) | (h & 0xFFFF_FFFF_0000_0000UL);
                i += 4;
            }
            while (i < n)
            {
                h = Sse42.Crc32((uint)h, Unsafe.Add(ref r, i)) | (h & 0xFFFF_FFFF_0000_0000UL);
                i++;
            }
            h ^= h >> 33;
            h *= 0xFF51AFD7ED558CCDUL;
            h ^= h >> 33;
        }
        else
        {
            var hc = new HashCode();
            hc.AddBytes(key);
            h = (uint)hc.ToHashCode();
        }
        uint result = (uint)h;
        return result == 0 ? 1u : result;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private int ShardIndex(uint hash) => (int)(hash >> 24) & _shardMask;

    /// <summary>
    /// Moves the responses stored since the last call to <paramref name="output"/>, one for each key, and forgets them.
    /// A response that was removed or replaced since it was stored is left out.
    /// </summary>
    /// <returns>The number of added responses.</returns>
    public int TakeChanges(ICollection<DnsCachedResponse> output)
    {
        ArgumentNullException.ThrowIfNull(output);
        return TakeChanges(output, static (target, key, resp, storedAt, expiresAt) =>
            target.Add(new DnsCachedResponse(key.ToArray(), resp.ToArray(), storedAt, expiresAt)));
    }

    /// <summary>
    /// Delivers the responses stored since the last call as zero-copy spans to <paramref name="consumer"/> and forgets them.
    /// A response that was removed or replaced since it was stored is left out.
    /// </summary>
    /// <returns>The number of delivered responses.</returns>
    public int TakeChanges<TState>(TState state, DnsCachedChangeAction<TState> consumer)
    {
        ArgumentNullException.ThrowIfNull(consumer);
        if (!_trackChanges) return 0;
        long now = Now, unixNow = _time.GetUtcNow().ToUnixTimeMilliseconds();
        int added = 0;
        foreach (Shard shard in _shards)
        {
            lock (shard.Lock)
            {
                List<ChunkHandle>? changes = shard.Changes;
                if (changes is null || changes.Count == 0) continue;
                for (int i = 0; i < changes.Count; i++)
                {
                    if (!shard.Blobs.TryGetSpan(changes[i], out ReadOnlySpan<byte> blob)) continue; // Removed or replaced since it was recorded.
                    ref readonly EntryMeta meta = ref ReadMetaRef(blob);
                    ReadBlobParts(blob, out ReadOnlySpan<byte> key, out ReadOnlySpan<byte> resp);
                    consumer(state, key, resp, unixNow - (now - meta.StoredAt), unixNow - (now - meta.ExpiresAt));
                    added++;
                }
                changes.Clear();
                changes.TrimExcess();
            }
        }
        return added;
    }

    /// <summary>
    /// Adds a response from a store or from another server. The response is not added if it is past its grace period,
    /// or if the cache has a response for the key that was stored at the same time or later.
    /// </summary>
    /// <returns>True if the response was added.</returns>
    public bool Import(DnsCachedResponse response)
        => response.Key is not null && response.Response is not null
            && Import(response.Key, response.Response, response.StoredAt, response.ExpiresAt);

    /// <summary>
    /// Adds a response from zero-copy spans without allocating per-entry arrays. The response is not added if it is past
    /// its grace period, or if the cache has a response for the key that was stored at the same time or later.
    /// </summary>
    /// <returns>True if the response was added.</returns>
    public bool Import(ReadOnlySpan<byte> key, ReadOnlySpan<byte> response, long storedAtUnixMs, long expiresAtUnixMs)
    {
        if (key.Length is < 6 or > MaxKeyLength || response.Length > ushort.MaxValue || !DnsHeader.TryRead(response, out _)) return false;
        if (expiresAtUnixMs <= storedAtUnixMs) return false;
        long now = Now, unixNow = _time.GetUtcNow().ToUnixTimeMilliseconds();
        // The clocks of two servers can differ: a time in the future is now.
        long storedAt = now - Math.Max(0, unixNow - storedAtUnixMs);
        long expiresAt = now + Math.Clamp(expiresAtUnixMs - unixNow, -(long.MaxValue / 4), (long)_options.MaxTtl * 1000);
        if (now >= expiresAt && IsPastRetention(expiresAt, now, RetentionMilliseconds)) return false;

        uint hash = HashKey(key);
        Shard shard = _shards[ShardIndex(hash)];
        lock (shard.Lock)
        {
            int idx = shard.FindBucket(hash, key);
            if (idx >= 0 && ReadMetaRef(shard.Blobs.GetSpanBySlot(shard.Buckets[idx].Slot)).StoredAt >= storedAt)
                return false;
        }

        if (Volatile.Read(ref _entryCount) >= _options.MaxEntries) Evict();
        PutEntry(hash, key, response, storedAt, expiresAt, CacheRefreshReason.None, 0, carryUses: false, recordChange: false);
        return true;
    }

    /// <summary>Adds or replaces an entry in its shard and keeps <see cref="_entryCount"/> exact.</summary>
    /// <returns>True if the key was new.</returns>
    [SkipLocalsInit]
    private bool PutEntry(
        uint hash,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> response,
        long storedAt,
        long expiresAt,
        CacheRefreshReason origin,
        long replacedExpiresAt,
        bool carryUses,
        bool recordChange)
    {
        Span<ushort> stackOffsets = stackalloc ushort[32];
        List<ushort>? heapOffsets = null;
        int ttlCount = ExtractTtlOffsets(response, stackOffsets, ref heapOffsets);
        ReadOnlySpan<ushort> ttls = heapOffsets is not null ? CollectionsMarshal.AsSpan(heapOffsets) : stackOffsets[..ttlCount];

        int blobSize = BlobHeaderSize + key.Length + response.Length + ttls.Length * 2;
        int ttlMs = ClampTtlMs(expiresAt - storedAt);
        int replacedOffsetMs = origin != CacheRefreshReason.None ? ClampOffsetMs(replacedExpiresAt - storedAt) : 0;
        uint originFlags = (uint)origin << OriginShift;

        Shard shard = _shards[ShardIndex(hash)];
        lock (shard.Lock)
        {
            int existingIdx = shard.FindBucket(hash, key);
            uint uses = 0;
            if (existingIdx >= 0 && carryUses)
                uses = ReadMetaRef(shard.Blobs.GetSpanBySlot(shard.Buckets[existingIdx].Slot)).Uses / 2;

            var meta = new EntryMeta
            {
                StoredAt = storedAt,
                TtlMs = ttlMs,
                NextRefreshOffsetMs = 0,
                ReplacedOffsetMs = replacedOffsetMs,
                UsesAndFlags = originFlags | uses,
            };
            ChunkHandle newHandle = WriteBlob(shard.Blobs, blobSize, in meta, key, response, ttls);
            bool isNew;
            if (existingIdx >= 0)
            {
                int oldSlot = shard.Buckets[existingIdx].Slot;
                shard.Buckets[existingIdx].Slot = newHandle.SlotIndex;
                shard.Blobs.RemoveBySlot(oldSlot);
                isNew = false;
            }
            else
            {
                shard.InsertBucket(hash, newHandle.SlotIndex);
                Interlocked.Increment(ref _entryCount);
                isNew = true;
            }
            if (recordChange && _trackChanges) (shard.Changes ??= []).Add(newHandle);
            return isNew;
        }
    }

    private readonly ref struct BlobParts(in EntryMeta meta, ReadOnlySpan<byte> key, ReadOnlySpan<byte> response, ReadOnlySpan<ushort> ttls)
    {
        public readonly EntryMeta Meta = meta;
        public readonly ReadOnlySpan<byte> Key = key;
        public readonly ReadOnlySpan<byte> Response = response;
        public readonly ReadOnlySpan<ushort> Ttls = ttls;
    }

    private static ChunkHandle WriteBlob(
        ChunkedByteStore store,
        int blobSize,
        in EntryMeta meta,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> response,
        ReadOnlySpan<ushort> ttls)
    {
        return store.Add(blobSize, new BlobParts(in meta, key, response, ttls), static (dst, state) =>
        {
            ref byte r = ref MemoryMarshal.GetReference(dst);
            Unsafe.WriteUnaligned(ref r, state.Meta);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref r, EntryMetaSize), (ushort)state.Key.Length);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref r, EntryMetaSize + 2), (ushort)state.Response.Length);
            state.Key.CopyTo(dst[BlobHeaderSize..]);
            state.Response.CopyTo(dst[(BlobHeaderSize + state.Key.Length)..]);
            if (!state.Ttls.IsEmpty)
            {
                int off = BlobHeaderSize + state.Key.Length + state.Response.Length;
                MemoryMarshal.AsBytes(state.Ttls).CopyTo(dst[off..]);
            }
        });
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ref readonly EntryMeta ReadMetaRef(ReadOnlySpan<byte> blob)
        => ref Unsafe.As<byte, EntryMeta>(ref MemoryMarshal.GetReference(blob));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ref EntryMeta ReadMutableMetaRef(Span<byte> blob)
        => ref Unsafe.As<byte, EntryMeta>(ref MemoryMarshal.GetReference(blob));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int ReadBlobKeyLength(ReadOnlySpan<byte> blob)
        => Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref MemoryMarshal.GetReference(blob), EntryMetaSize));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ReadBlobParts(ReadOnlySpan<byte> blob, out ReadOnlySpan<byte> key, out ReadOnlySpan<byte> response)
    {
        ref byte r = ref MemoryMarshal.GetReference(blob);
        int keyLen = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref r, EntryMetaSize));
        int respLen = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref r, EntryMetaSize + 2));
        key = blob.Slice(BlobHeaderSize, keyLen);
        response = blob.Slice(BlobHeaderSize + keyLen, respLen);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ReadOnlySpan<ushort> ReadBlobTtls(ReadOnlySpan<byte> blob, int keyLen, int respLen)
    {
        int off = BlobHeaderSize + keyLen + respLen;
        return off >= blob.Length ? default : MemoryMarshal.Cast<byte, ushort>(blob[off..]);
    }

    /// <summary>Removes all entries and releases large bucket/slot tables.</summary>
    public void Clear()
    {
        foreach (Shard shard in _shards)
        {
            lock (shard.Lock)
            {
                int removed = shard.Count;
                if (removed == 0 && shard.Buckets.Length == 0) continue;
                shard.ClearAndRelease();
                if (removed > 0) Interlocked.Add(ref _entryCount, -removed);
            }
        }
    }

    /// <summary>Removes all entries belonging to <paramref name="partition"/> in a partitioned cache.</summary>
    internal int RemovePartition(uint partition)
    {
        if (_keyPrefixLength != PartitionPrefixLength) return 0;
        int totalRemoved = 0;
        foreach (Shard shard in _shards)
        {
            lock (shard.Lock)
            {
                int removed = 0;
                int i = 0;
                while (i < shard.Buckets.Length)
                {
                    if (shard.Buckets[i].Hash == 0) { i++; continue; }
                    ReadOnlySpan<byte> blob = shard.Blobs.GetSpanBySlot(shard.Buckets[i].Slot);
                    int keyLen = ReadBlobKeyLength(blob);
                    if (keyLen >= PartitionPrefixLength && Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref MemoryMarshal.GetReference(blob), BlobHeaderSize)) == partition)
                    {
                        shard.RemoveEntryAt(i);
                        removed++;
                        continue;
                    }
                    i++;
                }
                if (removed > 0)
                {
                    Interlocked.Add(ref _entryCount, -removed);
                    totalRemoved += removed;
                    shard.CompactIfNeeded();
                }
            }
        }
        return totalRemoved;
    }

    /// <summary>Removes the entries of one name for all types.</summary>
    [SkipLocalsInit]
    public void Remove(DnsName name)
    {
        Span<byte> lower = stackalloc byte[DnsName.MaxWireLength];
        DnsNameWire.ToLower(name.Wire, lower);
        lower = lower[..name.WireLength];
        int prefix = _keyPrefixLength;
        foreach (Shard shard in _shards)
        {
            lock (shard.Lock)
            {
                int removed = 0;
                int i = 0;
                while (i < shard.Buckets.Length)
                {
                    if (shard.Buckets[i].Hash == 0) { i++; continue; }
                    ReadOnlySpan<byte> blob = shard.Blobs.GetSpanBySlot(shard.Buckets[i].Slot);
                    int keyLen = ReadBlobKeyLength(blob);
                    int nameLen = keyLen - prefix - 5;
                    if (nameLen >= 0 && blob.Slice(BlobHeaderSize + prefix, nameLen).SequenceEqual(lower))
                    {
                        shard.RemoveEntryAt(i);
                        removed++;
                        continue;
                    }
                    i++;
                }
                if (removed > 0)
                {
                    Interlocked.Add(ref _entryCount, -removed);
                    shard.CompactIfNeeded();
                }
            }
        }
    }

    /// <summary>Removes the entries of the names that match the pattern, for all types.</summary>
    /// <returns>The number of removed entries.</returns>
    public int Remove(DnsNamePattern pattern) => Remove(pattern, null);

    /// <summary>Removes the entries of the names that match the pattern, for all types.</summary>
    /// <param name="removedKeys">Receives the keys of the removed entries, or null.</param>
    /// <returns>The number of removed entries.</returns>
    public int Remove(DnsNamePattern pattern, ICollection<byte[]>? removedKeys)
    {
        if (removedKeys is null) return Remove<object?>(pattern, null, null);
        return Remove(pattern, removedKeys, static (target, key) => target.Add(key.ToArray()));
    }

    /// <summary>
    /// Removes the entries of the names that match the pattern, for all types, delivering each removed key as a
    /// zero-copy span to <paramref name="onRemoved"/>.
    /// </summary>
    /// <returns>The number of removed entries.</returns>
    [SkipLocalsInit]
    public int Remove<TState>(DnsNamePattern pattern, TState state, DnsRemovedKeyAction<TState>? onRemoved)
    {
        ArgumentNullException.ThrowIfNull(pattern);
        int totalRemoved = 0;
        if (pattern.MatchesAll)
        {
            foreach (Shard shard in _shards)
            {
                lock (shard.Lock)
                {
                    int removed = shard.Count;
                    if (removed == 0 && shard.Buckets.Length == 0) continue;
                    if (onRemoved is not null && removed > 0)
                    {
                        for (int i = 0; i < shard.Buckets.Length; i++)
                        {
                            if (shard.Buckets[i].Hash == 0) continue;
                            ReadOnlySpan<byte> blob = shard.Blobs.GetSpanBySlot(shard.Buckets[i].Slot);
                            int keyLen = ReadBlobKeyLength(blob);
                            onRemoved(state, blob.Slice(BlobHeaderSize, keyLen));
                        }
                    }
                    shard.ClearAndRelease();
                    if (removed > 0)
                    {
                        Interlocked.Add(ref _entryCount, -removed);
                        totalRemoved += removed;
                    }
                }
            }
            return totalRemoved;
        }

        int prefix = _keyPrefixLength;
        Span<char> text = stackalloc char[DnsNameWire.MaxPresentationLength];
        foreach (Shard shard in _shards)
        {
            lock (shard.Lock)
            {
                int removed = 0;
                int i = 0;
                while (i < shard.Buckets.Length)
                {
                    if (shard.Buckets[i].Hash == 0) { i++; continue; }
                    ReadOnlySpan<byte> blob = shard.Blobs.GetSpanBySlot(shard.Buckets[i].Slot);
                    int keyLen = ReadBlobKeyLength(blob);
                    int nameLen = keyLen - prefix - 5;
                    if (nameLen >= 0
                        && DnsNameWire.TryFormat(blob.Slice(BlobHeaderSize + prefix, nameLen), text, out int written, false)
                        && pattern.IsMatch(text[..written]))
                    {
                        onRemoved?.Invoke(state, blob.Slice(BlobHeaderSize, keyLen));
                        shard.RemoveEntryAt(i);
                        removed++;
                        continue;
                    }
                    i++;
                }
                if (removed > 0)
                {
                    Interlocked.Add(ref _entryCount, -removed);
                    totalRemoved += removed;
                    shard.CompactIfNeeded();
                }
            }
        }
        return totalRemoved;
    }

    /// <summary>The time in milliseconds of a monotonic clock.</summary>
    private long Now
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => _useSystemClock ? Environment.TickCount64 : GetCustomNowMs();
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private long GetCustomNowMs()
    {
        long timestamp = _time.GetTimestamp();
        long frequency = _timestampFrequency;
        if (frequency == 10_000_000L) return timestamp / 10_000L;
        return timestamp / frequency * 1000 + timestamp % frequency * 1000 / frequency;
    }

    /// <summary>Seconds to milliseconds, with negative values as 0 and no overflow.</summary>
    private static long ToMilliseconds(long seconds) => seconds <= 0 ? 0 : seconds >= long.MaxValue / 1000 ? long.MaxValue / 2 : seconds * 1000;

    /// <summary>How long an expired entry stays, in milliseconds: the longer of the grace period and the quick reply window.</summary>
    public long RetentionMilliseconds => Math.Max(ToMilliseconds(_options.StaleSeconds), ToMilliseconds(_options.QuickReplyStaleSeconds));

    private static bool IsPastRetention(long expiresAt, long now, long retention) => now - expiresAt >= retention;

    /// <summary>
    /// Builds the cache key of a query: lower-case question name, type, class, and one octet with the EDNS, DO, and CD bits.
    /// Returns false for a message that must not be cached: not a standard query or not exactly one question.
    /// </summary>
    internal static bool TryBuildKey(ReadOnlySpan<byte> query, Span<byte> key, out int keyLength)
    {
        keyLength = 0;
        int qLen = query.Length;
        if (qLen < DnsHeader.Size + 5) return false;

        ref byte qRef = ref MemoryMarshal.GetReference(query);
        // QR == 0 (bit 7 of byte 2) and OpCode == 0 (bits 6..3 of byte 2) => (query[2] & 0xF8) == 0.
        if ((Unsafe.Add(ref qRef, 2) & 0xF8) != 0) return false;
        // QuestionCount == 1 (big-endian at offset 4).
        if (Unsafe.Add(ref qRef, 4) != 0 || Unsafe.Add(ref qRef, 5) != 1) return false;

        ref byte kRef = ref MemoryMarshal.GetReference(key);
        int pos = DnsHeader.Size;
        int nameLength = 0;
        int maxName = Math.Min(key.Length - 5, DnsName.MaxWireLength);
        while (true)
        {
            if (pos >= qLen) return false;
            byte labelLen = Unsafe.Add(ref qRef, pos);
            if (labelLen == 0)
            {
                if (nameLength >= maxName) return false;
                Unsafe.Add(ref kRef, nameLength) = 0;
                nameLength++;
                pos++;
                break;
            }
            // The first question cannot contain a valid backward compression pointer; reject pointers or reserved bits.
            if (labelLen > DnsName.MaxLabelLength) return false;
            int nextPos = pos + 1 + labelLen;
            int nextName = nameLength + 1 + labelLen;
            if (nextPos >= qLen || nextName >= maxName) return false;
            Unsafe.Add(ref kRef, nameLength) = labelLen;
            for (int i = 1; i <= labelLen; i++)
            {
                byte b = Unsafe.Add(ref qRef, pos + i);
                if ((uint)(b - 'A') <= ('Z' - 'A')) b = (byte)(b | 0x20);
                Unsafe.Add(ref kRef, nameLength + i) = b;
            }
            pos = nextPos;
            nameLength = nextName;
        }
        if (pos + 4 > qLen) return false;

        // Copy QTYPE + QCLASS (4 bytes) directly in one unaligned 32-bit move.
        Unsafe.WriteUnaligned(ref Unsafe.Add(ref kRef, nameLength), Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref qRef, pos)));
        pos += 4;

        byte flags = (byte)((Unsafe.Add(ref qRef, 3) & 0x10) != 0 ? 1 : 0); // CD bit is bit 4 of byte 3.
        uint anNs = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref qRef, 6));
        ushort additionalCount = BinaryPrimitives.ReadUInt16BigEndian(query.Slice(10, 2));
        if (additionalCount != 0)
        {
            // Fast path: standard EDNS(0) query with 0 answers, 0 authorities, 1 additional OPT record at root name.
            if (anNs == 0 && additionalCount == 1 && pos + 11 <= qLen
                && Unsafe.Add(ref qRef, pos) == 0
                && Unsafe.Add(ref qRef, pos + 1) == 0
                && Unsafe.Add(ref qRef, pos + 2) == (byte)DnsRecordType.OPT)
            {
                int rdLen = (Unsafe.Add(ref qRef, pos + 9) << 8) | Unsafe.Add(ref qRef, pos + 10);
                if (pos + 11 + rdLen <= qLen)
                {
                    flags |= 4;
                    if ((Unsafe.Add(ref qRef, pos + 7) & 0x80) != 0) flags |= 2;
                }
            }
            else if (DnsHeader.TryRead(query, out DnsHeader header)
                && DnsMessageInfo.TryGetEdnsFromPosition(query, pos, in header, out DnsEdnsView edns))
            {
                // A query without EDNS(0) must not receive a cached response that has an OPT record.
                flags |= 4;
                if (edns.DnssecOk) flags |= 2;
            }
        }
        Unsafe.Add(ref kRef, nameLength + 4) = flags;
        keyLength = nameLength + 5;
        return true;
    }

    /// <summary>
    /// Looks up a response without waiting for the inner client: a fresh response, or (with quick reply) a stale or aged
    /// response, for which a background refresh starts.
    /// </summary>
    /// <returns>The response length, or 0 for a miss.</returns>
    [SkipLocalsInit]
    public int TryGetCached(ReadOnlySpan<byte> query, Span<byte> responseBuffer)
    {
        Span<byte> key = stackalloc byte[MaxKeyLength];
        DnsTrafficMetrics? metrics = Metrics;
        if (metrics is null) return TryBuildKey(query, key, out int keyLength) ? Lookup(key[..keyLength], query, responseBuffer, LookupMode.Normal, allowRefresh: true) : 0;
        long start = DnsTrafficMetrics.SampleLookup() ? System.Diagnostics.Stopwatch.GetTimestamp() : 0;
        int length = TryBuildKey(query, key, out int measuredKeyLength) ? Lookup(key[..measuredKeyLength], query, responseBuffer, LookupMode.Normal, allowRefresh: true) : 0;
        if (start != 0) metrics.RecordLookupTime(start);
        metrics.CountLookup(length > 0);
        return length;
    }

    /// <summary>
    /// Looks up a response for use after the upstream servers failed: also an expired response within the grace period
    /// (<see cref="DnsCacheOptions.StaleSeconds"/>). Its records get the TTL <see cref="DnsCacheOptions.StaleTtl"/>.
    /// </summary>
    /// <returns>The response length, or 0 if the cache has no response.</returns>
    [SkipLocalsInit]
    public int TryGetStale(ReadOnlySpan<byte> query, Span<byte> responseBuffer)
    {
        Span<byte> key = stackalloc byte[MaxKeyLength];
        return TryBuildKey(query, key, out int keyLength) ? Lookup(key[..keyLength], query, responseBuffer, LookupMode.Stale, allowRefresh: false) : 0;
    }

    [SkipLocalsInit]
    internal int TryGetCachedPartitioned(uint partition, ReadOnlySpan<byte> query, Span<byte> responseBuffer)
    {
        Span<byte> key = stackalloc byte[PartitionPrefixLength + MaxKeyLength];
        if (!TryBuildKey(query, key[PartitionPrefixLength..], out int keyLength)) return 0;
        Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(key), partition);
        return Lookup(key[..(PartitionPrefixLength + keyLength)], query, responseBuffer, LookupMode.Normal, allowRefresh: false);
    }

    [SkipLocalsInit]
    internal int TryGetStalePartitioned(uint partition, ReadOnlySpan<byte> query, Span<byte> responseBuffer)
    {
        Span<byte> key = stackalloc byte[PartitionPrefixLength + MaxKeyLength];
        if (!TryBuildKey(query, key[PartitionPrefixLength..], out int keyLength)) return 0;
        Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(key), partition);
        return Lookup(key[..(PartitionPrefixLength + keyLength)], query, responseBuffer, LookupMode.Stale, allowRefresh: false);
    }

    [SkipLocalsInit]
    internal void StorePartitioned(uint partition, ReadOnlySpan<byte> query, ReadOnlySpan<byte> response)
    {
        if (response.Length > ushort.MaxValue || !DnsHeader.TryRead(response, out DnsHeader header) || header.IsTruncated) return;
        DnsResponseCode code = DnsMessageInfo.GetResponseCode(response);
        if (code is not (DnsResponseCode.NoError or DnsResponseCode.NameError)) return;
        Span<byte> key = stackalloc byte[PartitionPrefixLength + MaxKeyLength];
        if (!TryBuildKey(query, key[PartitionPrefixLength..], out int keyLength)) return;
        Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(key), partition);

        bool negative = code == DnsResponseCode.NameError || header.AnswerCount == 0;
        uint ttl = DnsMessageInfo.GetMinimumTtl(response, _options.MaxTtl);
        if (negative) ttl = header.AuthorityCount == 0 ? _options.DefaultNegativeTtl : Math.Min(ttl, _options.MaxNegativeTtl);
        else ttl = Math.Max(ttl, _options.MinTtl);
        if (ttl == 0) return;

        long now = Now;
        if (Volatile.Read(ref _entryCount) >= _options.MaxEntries) Evict();
        else Cleanup(now);

        ReadOnlySpan<byte> keySpan = key[..(PartitionPrefixLength + keyLength)];
        uint hash = HashKey(keySpan);
        PutEntry(hash, keySpan, response, now, now + ttl * 1000L, CacheRefreshReason.None, 0, carryUses: true, recordChange: false);
    }

    private int Lookup(ReadOnlySpan<byte> key, ReadOnlySpan<byte> query, Span<byte> responseBuffer, LookupMode mode, bool allowRefresh)
    {
        uint hash = HashKey(key);
        int shardIdx = ShardIndex(hash);
        Shard shard = _shards[shardIdx];
        bool startRefresh = false;
        ChunkHandle refreshHandle = default;
        long refreshOldExpiresAt = 0;
        CacheRefreshReason refreshReason = CacheRefreshReason.None;
        int responseLength = 0;
        bool isStaleAnswer = false;
        bool expiredRemoved = false;

        lock (shard.Lock)
        {
            int idx = shard.FindBucket(hash, key);
            if (idx < 0) return 0;

            int slot = shard.Buckets[idx].Slot;
            Span<byte> blob = shard.Blobs.GetMutableSpanBySlot(slot);
            ref EntryMeta entry = ref ReadMutableMetaRef(blob);
            long now = Now;
            long expiresAt = entry.ExpiresAt;
            bool refresh = false;
            uint? staleTtl = null;
            if (now >= expiresAt)
            {
                long expiredFor = now - expiresAt;
                if (IsPastRetention(expiresAt, now, RetentionMilliseconds))
                {
                    shard.RemoveEntryAt(idx);
                    Interlocked.Decrement(ref _entryCount);
                    expiredRemoved = true;
                    goto ExitLock;
                }
                // After an upstream failure, a stale answer starts no refresh: the upstream servers just failed.
                if (mode == LookupMode.Normal && expiredFor < ToMilliseconds(_options.QuickReplyStaleSeconds)) refresh = allowRefresh;
                else if (mode != LookupMode.Stale || expiredFor >= ToMilliseconds(_options.StaleSeconds)) return 0;
                staleTtl = _options.StaleTtl;
            }
            else if (allowRefresh)
            {
                long refreshAge = ToMilliseconds(_options.RefreshAgeSeconds);
                refresh = refreshAge > 0 && now - entry.StoredAt >= refreshAge;
            }

            ReadBlobParts(blob, out ReadOnlySpan<byte> storedKey, out ReadOnlySpan<byte> storedResp);
            if (storedResp.Length > responseBuffer.Length) return 0;
            Unsafe.CopyBlockUnaligned(ref MemoryMarshal.GetReference(responseBuffer), ref MemoryMarshal.GetReference(storedResp), (uint)storedResp.Length);
            Span<byte> response = responseBuffer[..storedResp.Length];

            // Restore the identifier and the RD bit of this query.
            ref byte rRef = ref MemoryMarshal.GetReference(response);
            ref byte qRef = ref MemoryMarshal.GetReference(query);
            Unsafe.WriteUnaligned(ref rRef, Unsafe.ReadUnaligned<ushort>(ref qRef));
            Unsafe.Add(ref rRef, 2) = (byte)((Unsafe.Add(ref rRef, 2) & 0xFE) | (Unsafe.Add(ref qRef, 2) & 0x01));

            ReadOnlySpan<ushort> ttls = ReadBlobTtls(blob, storedKey.Length, storedResp.Length);
            if (staleTtl is uint ttl)
            {
                CapTtls(response, ttls, ttl);
            }
            else
            {
                long elapsedMs = now - entry.StoredAt;
                uint ageSeconds = elapsedMs <= 0 ? 0u : (uint)Math.Min(uint.MaxValue, (ulong)elapsedMs / 1000UL);
                AgeTtls(response, ttls, ageSeconds);
            }

            if (mode == LookupMode.Normal)
            {
                _hits.Increment();
                entry.AddUses(1);
                if (Metrics is { } metrics)
                {
                    if (staleTtl is not null) metrics.CountSaved(CacheRefreshReason.Grace);
                    else if (entry.Origin != CacheRefreshReason.None && now >= entry.ReplacedExpiresAt && !entry.SavedCounted)
                    {
                        entry.SetSavedCounted();
                        metrics.CountSaved(entry.Origin);
                    }
                }
            }

            if (refresh && now >= entry.NextRefreshAt && !_lifetime.IsCancellationRequested)
            {
                entry.NextRefreshOffsetMs = int.MaxValue;
                startRefresh = true;
                refreshHandle = shard.Blobs.GetHandleBySlot(slot);
                refreshOldExpiresAt = expiresAt;
                refreshReason = staleTtl is null ? CacheRefreshReason.Ahead : CacheRefreshReason.Grace;
            }
            else if (staleTtl is not null)
            {
                isStaleAnswer = true;
            }
            responseLength = storedResp.Length;
        ExitLock:;
        }

        if (expiredRemoved)
        {
            Metrics?.CountExpired();
            return 0;
        }

        if (startRefresh) LaunchRefresh(shardIdx, refreshHandle, refreshOldExpiresAt, query, refreshReason);
        else if (isStaleAnswer)
        {
            Interlocked.Increment(ref _staleHits);
            Metrics?.CountStaleAnswer();
        }
        return responseLength;
    }

    private static int ExtractTtlOffsets(ReadOnlySpan<byte> response, Span<ushort> stackOffsets, ref List<ushort>? heapOffsets)
    {
        if (!DnsMessageReader.TryCreate(response, out DnsMessageReader reader)) return 0;
        int total = reader.Header.AnswerCount + reader.Header.AuthorityCount + reader.Header.AdditionalCount;
        if (total == 0) return 0;
        if (total > stackOffsets.Length) heapOffsets = new List<ushort>(total);
        int count = 0;
        while (reader.TryReadRecord(out DnsRecordView record))
        {
            if (record.Type == DnsRecordType.OPT) continue;
            ushort off = (ushort)(record.DataOffset - 6);
            if (heapOffsets is not null) heapOffsets.Add(off);
            else stackOffsets[count++] = off;
        }
        return heapOffsets is not null ? heapOffsets.Count : count;
    }

    /// <summary>Lowers the TTL of every record by the age of the cache entry.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void AgeTtls(Span<byte> response, ReadOnlySpan<ushort> ttlOffsets, uint ageSeconds)
    {
        if (ageSeconds == 0 || ttlOffsets.IsEmpty) return;
        ref byte rRef = ref MemoryMarshal.GetReference(response);
        uint maxOffset = (uint)response.Length - 4u;
        for (int i = 0; i < ttlOffsets.Length; i++)
        {
            uint offset = ttlOffsets[i];
            if (offset > maxOffset) continue;
            ref byte slot = ref Unsafe.Add(ref rRef, (nuint)offset);
            uint raw = Unsafe.ReadUnaligned<uint>(ref slot);
            uint ttl = BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(raw) : raw;
            uint aged = ttl > ageSeconds ? ttl - ageSeconds : 0;
            Unsafe.WriteUnaligned(ref slot, BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(aged) : aged);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void CapTtls(Span<byte> response, ReadOnlySpan<ushort> ttlOffsets, uint maxTtl)
    {
        if (ttlOffsets.IsEmpty) return;
        ref byte rRef = ref MemoryMarshal.GetReference(response);
        uint maxOffset = (uint)response.Length - 4u;
        uint maxTtlBe = BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(maxTtl) : maxTtl;
        for (int i = 0; i < ttlOffsets.Length; i++)
        {
            uint offset = ttlOffsets[i];
            if (offset > maxOffset) continue;
            ref byte slot = ref Unsafe.Add(ref rRef, (nuint)offset);
            uint raw = Unsafe.ReadUnaligned<uint>(ref slot);
            uint ttl = BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(raw) : raw;
            if (ttl > maxTtl) Unsafe.WriteUnaligned(ref slot, maxTtlBe);
        }
    }

    /// <summary>Sets the TTL of every record of a stale answer to at most <paramref name="ttl"/>.</summary>
    internal static void CapTtls(Span<byte> response, uint ttl)
    {
        if (!DnsMessageReader.TryCreate(response, out DnsMessageReader reader)) return;
        while (reader.TryReadRecord(out DnsRecordView record))
        {
            if (record.Type == DnsRecordType.OPT) continue;
            BinaryPrimitives.WriteUInt32BigEndian(response[(record.DataOffset - 6)..], Math.Min(record.Ttl, ttl));
        }
    }

    private void LaunchRefresh(int shardIdx, ChunkHandle handle, long oldExpiresAt, ReadOnlySpan<byte> query, CacheRefreshReason reason)
    {
        // The caller's buffer is reused after this call: rent a pooled copy that RefreshAsync returns in finally.
        byte[] copy = ArrayPool<byte>.Shared.Rent(query.Length);
        query.CopyTo(copy);
        Interlocked.Increment(ref _activeRefreshes);
        Metrics?.CountRefresh(reason);
        _ = RefreshAsync(shardIdx, handle, oldExpiresAt, copy, query.Length, reason);
    }

    private async Task RefreshAsync(int shardIdx, ChunkHandle handle, long oldExpiresAt, byte[] queryBuffer, int queryLength, CacheRefreshReason reason)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(DnsMessage.MaxLength);
        try
        {
            await Task.Yield();
            int length = await _inner.ForwardAsync(queryBuffer.AsMemory(0, queryLength), buffer.AsMemory(0, DnsMessage.MaxLength), _lifetime.Token).ConfigureAwait(false);
            ReadOnlySpan<byte> response = buffer.AsSpan(0, length);
            if (DnsHeader.TryRead(response, out _) && DnsMessageInfo.GetResponseCode(response) is DnsResponseCode.NoError or DnsResponseCode.NameError)
            {
                // After the grace cache, the old entry had expired: a later answer saves nothing more than the grace answer did.
                Store(queryBuffer.AsSpan(0, queryLength), response, reason == CacheRefreshReason.Grace ? CacheRefreshReason.None : reason, oldExpiresAt);
                Interlocked.Increment(ref _refreshes);
                return;
            }
            Interlocked.Increment(ref _refreshFailures);
        }
        catch (Exception)
        {
            // A failed refresh keeps the cached entry; the next request after the retry delay tries again.
            Interlocked.Increment(ref _refreshFailures);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(queryBuffer);
            ArrayPool<byte>.Shared.Return(buffer);
            // If the old entry is still live (e.g. refresh failed or TTL was 0), unlock its NextRefreshOffsetMs after the retry delay.
            Shard shard = _shards[shardIdx];
            if (!_lifetime.IsCancellationRequested)
            {
                lock (shard.Lock)
                {
                    if (shard.Blobs.TryGetMutableSpan(handle, out Span<byte> blob))
                    {
                        ref EntryMeta meta = ref ReadMutableMetaRef(blob);
                        meta.NextRefreshOffsetMs = ClampOffsetMs(Now + RefreshRetryMilliseconds - meta.StoredAt);
                    }
                }
            }
            Interlocked.Decrement(ref _activeRefreshes);
        }
    }

    /// <summary>
    /// Answers from the cache, or else from the inner client. If the inner client fails or answers "server failure",
    /// a stale response within the grace period is the answer.
    /// </summary>
    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    public async ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
    {
        int cached = TryGetCached(query.Span, responseBuffer.Span);
        if (cached > 0) return cached;
        int length;
        try
        {
            length = await QueryUpstreamAsync(query, responseBuffer, cancellationToken).ConfigureAwait(false);
        }
        catch (DnsClientException) when (!cancellationToken.IsCancellationRequested)
        {
            int stale = TryGetStale(query.Span, responseBuffer.Span);
            if (stale > 0) return stale;
            throw;
        }
        if (IsServerFailure(responseBuffer.Span[..length]))
        {
            int stale = TryGetStale(query.Span, responseBuffer.Span);
            if (stale > 0) return stale;
        }
        return length;
    }

    /// <summary>True for a response with the code "server failure".</summary>
    public static bool IsServerFailure(ReadOnlySpan<byte> response)
        => DnsHeader.TryRead(response, out _) && DnsMessageInfo.GetResponseCode(response) == DnsResponseCode.ServerFailure;

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<int> QueryUpstreamAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _misses);
        int length = await _inner.QueryAsync(query, responseBuffer, cancellationToken).ConfigureAwait(false);
        Store(query.Span, responseBuffer.Span[..length]);
        return length;
    }

    /// <summary>Stores a response if it is cacheable: a complete NOERROR or NXDOMAIN answer to a standard query.</summary>
    [SkipLocalsInit]
    public void Store(ReadOnlySpan<byte> query, ReadOnlySpan<byte> response) => Store(query, response, CacheRefreshReason.None, 0);

    [SkipLocalsInit]
    private void Store(ReadOnlySpan<byte> query, ReadOnlySpan<byte> response, CacheRefreshReason origin, long replacedExpiresAt)
    {
        if (response.Length > ushort.MaxValue || !DnsHeader.TryRead(response, out DnsHeader header) || header.IsTruncated) return;
        DnsResponseCode code = DnsMessageInfo.GetResponseCode(response);
        if (code is not (DnsResponseCode.NoError or DnsResponseCode.NameError)) return;
        Span<byte> key = stackalloc byte[MaxKeyLength];
        if (!TryBuildKey(query, key, out int keyLength)) return;

        bool negative = code == DnsResponseCode.NameError || header.AnswerCount == 0;
        uint ttl = DnsMessageInfo.GetMinimumTtl(response, _options.MaxTtl);
        if (negative) ttl = header.AuthorityCount == 0 ? _options.DefaultNegativeTtl : Math.Min(ttl, _options.MaxNegativeTtl);
        else ttl = Math.Max(ttl, _options.MinTtl);
        if (ttl == 0) return;

        long now = Now;
        if (Volatile.Read(ref _entryCount) >= _options.MaxEntries) Evict();
        else Cleanup(now);

        ReadOnlySpan<byte> keySpan = key[..keyLength];
        uint hash = HashKey(keySpan);
        bool newKey = PutEntry(hash, keySpan, response, now, now + ttl * 1000L, origin, replacedExpiresAt, carryUses: true, recordChange: true);
        Metrics?.CountStore(newKey);
    }

    /// <summary>
    /// The window before expiry in which <see cref="RefreshPopular"/> refreshes an entry: one minute, two of its calls at
    /// the 30 second interval of the server.
    /// </summary>
    public const long KeepFreshWindowMilliseconds = 60_000;

    /// <summary>An entry is popular only after this many answers (with the decayed answers of the entries before it).</summary>
    public const long KeepFreshMinimumUses = 2;

    /// <summary>
    /// Keep often used domains fresh: refreshes in the background the entries that are among the
    /// <see cref="DnsCacheOptions.KeepFreshCount"/> most used and expire in <see cref="KeepFreshWindowMilliseconds"/> (one
    /// minute), so that the next request finds a fresh answer. Call it at an interval shorter than the window, such as 30 seconds.
    /// An answer with a time to live of one minute or less is refreshed at each call.
    /// </summary>
    /// <returns>The number of refreshes started.</returns>
    public int RefreshPopular()
    {
        if (_keyPrefixLength != 0) return 0;
        int top = _options.KeepFreshCount;
        int totalEntries = Volatile.Read(ref _entryCount);
        if (top <= 0 || totalEntries == 0 || _lifetime.IsCancellationRequested) return 0;
        long now = Now;

        // Pass 1: find the use-count threshold of the top-N entries lock-free by scanning the inline EntryMeta headers.
        // Minor inaccuracies from concurrent writes are benign and self-correct on the next round.
        uint threshold = (uint)KeepFreshMinimumUses;
        if (totalEntries > top)
        {
            var heap = new PriorityQueue<uint, uint>(top + 1);
            foreach (Shard shard in _shards)
            {
                shard.Blobs.ScanPrefixUnsynchronized<EntryMeta, (PriorityQueue<uint, uint> Heap, int Top)>((Heap: heap, Top: top), static (entry, state) =>
                {
                    uint uses = entry.Uses;
                    if (uses < KeepFreshMinimumUses) return;
                    if (state.Heap.Count < state.Top) state.Heap.Enqueue(uses, uses);
                    else if (uses > state.Heap.Peek()) state.Heap.EnqueueDequeue(uses, uses);
                });
            }
            if (heap.Count == top) threshold = Math.Max(threshold, heap.Peek());
        }

        // Pass 2: collect popular entries expiring within the window and start refreshes outside the shard lock.
        var toStart = new List<(int ShardIdx, ChunkHandle Handle, long ExpiresAt, byte[] QueryBuffer, int QueryLength)>();
        Span<byte> query = stackalloc byte[MaxKeyLength + DnsHeader.Size + 11];
        for (int s = 0; s < _shards.Length && toStart.Count < top; s++)
        {
            Shard shard = _shards[s];
            lock (shard.Lock)
            {
                foreach (ChunkHandle handle in shard.Blobs)
                {
                    if (toStart.Count >= top) break;
                    Span<byte> blob = shard.Blobs.GetMutableSpan(handle);
                    ref EntryMeta entry = ref ReadMutableMetaRef(blob);
                    long expiresAt = entry.ExpiresAt;
                    if (entry.Uses < threshold || now >= expiresAt) continue;
                    long left = expiresAt - now;
                    if (left > KeepFreshWindowMilliseconds) continue;
                    if (now < entry.NextRefreshAt) continue;

                    int keyLen = ReadBlobKeyLength(blob);
                    int length = WriteQueryFromKey(blob.Slice(BlobHeaderSize, keyLen), query);
                    if (length > 0)
                    {
                        entry.NextRefreshOffsetMs = int.MaxValue;
                        byte[] copy = ArrayPool<byte>.Shared.Rent(length);
                        query[..length].CopyTo(copy);
                        toStart.Add((s, handle, expiresAt, copy, length));
                    }
                }
            }
        }

        foreach (var item in toStart)
        {
            Interlocked.Increment(ref _activeRefreshes);
            Metrics?.CountRefresh(CacheRefreshReason.KeepFresh);
            _ = RefreshAsync(item.ShardIdx, item.Handle, item.ExpiresAt, item.QueryBuffer, item.QueryLength, CacheRefreshReason.KeepFresh);
        }
        return toStart.Count;
    }

    /// <summary>
    /// Writes a query whose cache key is <paramref name="key"/>: the name, type and class, the CD bit, and an OPT record
    /// with the DO bit when the key has EDNS. Returns 0 if the buffer is too small.
    /// </summary>
    internal static int WriteQueryFromKey(ReadOnlySpan<byte> key, Span<byte> query)
    {
        if (key.Length < 5) return 0;
        int nameAndQuestion = key.Length - 1;
        byte flags = key[^1];
        bool edns = (flags & 4) != 0;
        int length = DnsHeader.Size + nameAndQuestion + (edns ? 11 : 0);
        if (length > query.Length) return 0;
        query[..DnsHeader.Size].Clear();
        BinaryPrimitives.WriteUInt16BigEndian(query, (ushort)Random.Shared.Next(ushort.MaxValue + 1));
        query[2] = 0x01; // RD
        query[3] = (byte)((flags & 1) != 0 ? 0x10 : 0); // CD
        query[5] = 1; // QDCOUNT
        query[11] = (byte)(edns ? 1 : 0); // ARCOUNT
        key[..nameAndQuestion].CopyTo(query[DnsHeader.Size..]);
        if (edns)
        {
            Span<byte> opt = query.Slice(DnsHeader.Size + nameAndQuestion, 11);
            opt.Clear();
            opt[2] = (byte)DnsRecordType.OPT;
            BinaryPrimitives.WriteUInt16BigEndian(opt[3..], 1232);
            if ((flags & 2) != 0) opt[7] = 0x80; // DO
        }
        return length;
    }

    /// <summary>At most once per <see cref="DnsCacheOptions.CleanupSeconds"/>, removes the entries past their grace period.</summary>
    private void Cleanup(long now)
    {
        long due = Volatile.Read(ref _nextCleanupAt);
        if (now < due || Interlocked.CompareExchange(ref _nextCleanupAt, now + Math.Max(1000, ToMilliseconds(_options.CleanupSeconds)), due) != due) return;
        if (Interlocked.Exchange(ref _evicting, 1) != 0) return;
        try
        {
            RemovePastRetention(now);
        }
        finally
        {
            Volatile.Write(ref _evicting, 0);
        }
    }

    /// <summary>Removes the entries past their grace period now. A periodic removal also runs as responses are stored.</summary>
    public void RemoveExpired() => RemovePastRetention(Now);

    /// <summary>
    /// Applies the limits of <see cref="Options"/> now, for a limit that became lower. Without this call a lower limit
    /// applies only when a later response is stored, and the memory of the removed entries stays in use. The call:
    /// removes the entries past their grace period; removes entries until the cache has at most
    /// <see cref="DnsCacheOptions.MaxEntries"/>, the same share from each part of the hash space, expired entries first;
    /// then makes the hash tables smaller and moves the entries that stay into as few chunks as possible, so that the
    /// other chunks go back to the pool and to the runtime.
    /// </summary>
    /// <remarks>
    /// The number of shards and the size of a chunk are set when the cache is made, from the limit at that time; this
    /// call does not change them. A cache with a much larger limit than at its start works, with more entries in each
    /// shard; a cache with a much smaller limit keeps at least one chunk of the old size for each shard in use.
    /// </remarks>
    /// <returns>
    /// False if another removal was in progress, so that this call did nothing: call it again. True in all other cases.
    /// </returns>
    public bool Trim()
    {
        if (Interlocked.Exchange(ref _evicting, 1) != 0) return false;
        try
        {
            long now = Now;
            RemovePastRetention(now);
            EvictEvenly(Math.Max(1, _options.MaxEntries), now);
            foreach (Shard shard in _shards)
            {
                lock (shard.Lock)
                {
                    if (shard.Buckets.Length == 0) continue;
                    shard.ShrinkBuckets();
                    if (shard.Count == 0)
                    {
                        shard.ClearAndRelease();
                        continue;
                    }
                    shard.Blobs.Compact();
                    shard.Blobs.TrimExcess();
                }
            }
            return true;
        }
        finally
        {
            Volatile.Write(ref _evicting, 0);
        }
    }

    /// <summary>
    /// Removes entries until the cache has at most <paramref name="limit"/>: from each shard the same share, expired
    /// entries first. The hash spreads the names over the shards, so no group of names loses all its answers, as the
    /// removal in shard order of <see cref="Evict"/> would do for a large step.
    /// </summary>
    private void EvictEvenly(int limit, long now)
    {
        int count = Volatile.Read(ref _entryCount);
        if (count <= limit) return;
        double keep = (double)limit / count;
        DnsTrafficMetrics? metrics = Metrics;
        foreach (Shard shard in _shards)
        {
            lock (shard.Lock)
            {
                // Rounded down: the sum over the shards is at most the limit.
                int target = (int)(shard.Count * keep);
                int removed = 0;
                for (int pass = 0; pass < 2 && shard.Count > target; pass++)
                {
                    int i = 0;
                    while (i < shard.Buckets.Length && shard.Count > target)
                    {
                        if (shard.Buckets[i].Hash == 0 || (pass == 0 && now < ReadMetaRef(shard.Blobs.GetSpanBySlot(shard.Buckets[i].Slot)).ExpiresAt))
                        {
                            i++;
                            continue;
                        }
                        // The removal moves a later entry to this index, or leaves it empty: the index does not advance.
                        shard.RemoveEntryAt(i);
                        removed++;
                        if (pass == 0) metrics?.CountExpired();
                        else metrics?.CountEvicted();
                    }
                }
                if (removed > 0) Interlocked.Add(ref _entryCount, -removed);
            }
        }
    }

    /// <summary>The slots of all hash tables: the entries, and the room for more. For tests and diagnosis.</summary>
    public long HashTableCapacity
    {
        get
        {
            long total = 0;
            foreach (Shard shard in _shards) total += Volatile.Read(ref shard.Buckets).Length;
            return total;
        }
    }

    /// <summary>The bytes of the chunks that hold the entries, with the bytes of removed entries that are not reclaimed yet. For tests and diagnosis.</summary>
    public long AllocatedBytes
    {
        get
        {
            long total = 0;
            foreach (Shard shard in _shards) total += shard.Blobs.AllocatedBytes;
            return total;
        }
    }

    /// <summary>
    /// True if the question name of a cache key matches the pattern. The key is one that <see cref="TakeChanges"/>,
    /// <see cref="Remove{TState}"/>, or a cache store gives, of a cache without partitions.
    /// </summary>
    [SkipLocalsInit]
    public static bool KeyMatches(ReadOnlySpan<byte> key, DnsNamePattern pattern)
    {
        ArgumentNullException.ThrowIfNull(pattern);
        if (pattern.MatchesAll) return true;
        // The key ends with the type, the class, and one octet of flags.
        int nameLength = key.Length - 5;
        Span<char> text = stackalloc char[DnsNameWire.MaxPresentationLength];
        return nameLength >= 0 && DnsNameWire.TryFormat(key[..nameLength], text, out int written, false) && pattern.IsMatch(text[..written]);
    }

    private readonly struct ExpiredCandidate(uint hash, ChunkHandle handle)
    {
        public readonly uint Hash = hash;
        public readonly ChunkHandle Handle = handle;
    }

    private void RemovePastRetention(long now)
    {
        long retention = RetentionMilliseconds;
        DnsTrafficMetrics? metrics = Metrics;
        Span<ExpiredCandidate> batch = stackalloc ExpiredCandidate[128];

        foreach (Shard shard in _shards)
        {
            // Lock-free TTL pre-scan: skip locking completely on shards with no expired entries,
            // and batch removals into small lock scopes when expired entries are found.
            Bucket[] buckets = Volatile.Read(ref shard.Buckets);
            int batchCount = 0;
            bool anyRemoved = false;

            for (int i = 0; i < buckets.Length; i++)
            {
                Bucket b = buckets[i];
                if (b.Hash == 0) continue;
                if (!shard.Blobs.TryPeekPrefixUnsynchronized(b.Slot, out EntryMeta meta, out ChunkHandle handle)) continue;
                if (!IsPastRetention(meta.ExpiresAt, now, retention)) continue;

                batch[batchCount++] = new ExpiredCandidate(b.Hash, handle);
                if (batchCount == batch.Length)
                {
                    anyRemoved |= RemoveExpiredBatch(shard, batch[..batchCount], now, retention, metrics);
                    batchCount = 0;
                }
            }
            if (batchCount > 0)
                anyRemoved |= RemoveExpiredBatch(shard, batch[..batchCount], now, retention, metrics);

            if (anyRemoved)
            {
                lock (shard.Lock)
                {
                    shard.CompactIfNeeded();
                }
            }
        }
    }

    private bool RemoveExpiredBatch(Shard shard, ReadOnlySpan<ExpiredCandidate> candidates, long now, long retention, DnsTrafficMetrics? metrics)
    {
        int removed = 0;
        lock (shard.Lock)
        {
            Bucket[] buckets = shard.Buckets;
            int len = buckets.Length;
            if (len == 0) return false;
            int mask = len - 1;

            for (int c = 0; c < candidates.Length; c++)
            {
                uint hash = candidates[c].Hash;
                ChunkHandle handle = candidates[c].Handle;
                if (!shard.Blobs.TryGetSpan(handle, out ReadOnlySpan<byte> blob)) continue;
                ref readonly EntryMeta meta = ref ReadMetaRef(blob);
                if (!IsPastRetention(meta.ExpiresAt, now, retention)) continue;

                int slot = handle.SlotIndex;
                int idx = (int)hash & mask;
                while (true)
                {
                    uint bh = buckets[idx].Hash;
                    if (bh == 0) break;
                    if (bh == hash && buckets[idx].Slot == slot)
                    {
                        shard.RemoveEntryAt(idx);
                        removed++;
                        metrics?.CountExpired();
                        break;
                    }
                    idx = (idx + 1) & mask;
                }
            }
        }
        if (removed > 0)
        {
            Interlocked.Add(ref _entryCount, -removed);
            return true;
        }
        return false;
    }

    /// <summary>
    /// Removes the entries past their grace period, then expired entries, then entries in enumeration order until the
    /// cache is 10 % below its limit.
    /// </summary>
    private void Evict()
    {
        if (Interlocked.Exchange(ref _evicting, 1) != 0) return;
        try
        {
            long now = Now;
            RemovePastRetention(now);
            int target = _options.MaxEntries - Math.Max(1, _options.MaxEntries / 10);
            if (Volatile.Read(ref _entryCount) <= target) return;
            DnsTrafficMetrics? metrics = Metrics;

            // Phase 1: remove expired entries (within grace period).
            foreach (Shard shard in _shards)
            {
                if (Volatile.Read(ref _entryCount) <= target) return;
                lock (shard.Lock)
                {
                    int removed = 0;
                    int i = 0;
                    while (i < shard.Buckets.Length && Volatile.Read(ref _entryCount) - removed > target)
                    {
                        if (shard.Buckets[i].Hash == 0) { i++; continue; }
                        if (now >= ReadMetaRef(shard.Blobs.GetSpanBySlot(shard.Buckets[i].Slot)).ExpiresAt)
                        {
                            shard.RemoveEntryAt(i);
                            removed++;
                            metrics?.CountExpired();
                            continue;
                        }
                        i++;
                    }
                    if (removed > 0)
                    {
                        Interlocked.Add(ref _entryCount, -removed);
                        shard.CompactIfNeeded();
                    }
                }
            }

            // Phase 2: evict remaining entries in bucket order until below target.
            foreach (Shard shard in _shards)
            {
                if (Volatile.Read(ref _entryCount) <= target) break;
                lock (shard.Lock)
                {
                    int removed = 0;
                    int i = 0;
                    while (i < shard.Buckets.Length && Volatile.Read(ref _entryCount) - removed > target)
                    {
                        if (shard.Buckets[i].Hash == 0) { i++; continue; }
                        shard.RemoveEntryAt(i);
                        removed++;
                        metrics?.CountEvicted();
                    }
                    if (removed > 0)
                    {
                        Interlocked.Add(ref _entryCount, -removed);
                        shard.CompactIfNeeded();
                    }
                }
            }
        }
        finally
        {
            Volatile.Write(ref _evicting, 0);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_lifetime.IsCancellationRequested) return;
        await _lifetime.CancelAsync().ConfigureAwait(false);
        // A background refresh uses the inner client: let the cancelled refreshes end first.
        for (int i = 0; i < 100 && Volatile.Read(ref _activeRefreshes) > 0; i++) await Task.Delay(10).ConfigureAwait(false);
        Clear();
        _blobPool.Clear();
        if (_ownsInner) await _inner.DisposeAsync().ConfigureAwait(false);
    }
}
