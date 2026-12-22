using System.Buffers;
using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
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
/// Entries are organized in a lock-free tiered generational store published via immutable snapshots:
/// Gen 1 (mutable lock-free active write buffer) absorbs incoming writes and hot updates, then batch-compiles
/// into Gen 2 (1-hop 128-byte aligned inline slots with zero key duplication for canonical responses) and, for
/// very large caches (&gt; 131k entries), spills older entries into Gen 3 (64-byte aligned SwissTable buckets +
/// contiguous slabs + Bloom filter). Readers never acquire locks and perform zero heap allocations.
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
    /// <summary>Maximum number of entries compiled into Gen 2 (Inline128); excess entries spill into Gen 3 (SwissTable64 archive).</summary>
    internal const int Gen2MaxEntries = 131_072;
    private const int Gen1MinBuckets = 64;
    private const int Gen1MaxBuckets = 16_384;

    /// <summary>Compatibility holder for change-list capacity inspection; actual change buffers are trimmed on drain.</summary>
    private sealed class Shard
    {
#pragma warning disable CS0649
        public List<ChunkHandle>? Changes;
#pragma warning restore CS0649
    }

    private readonly struct ChangeRecord(uint hash, int keyOffset, int keyLength, long storedAt)
    {
        public readonly uint Hash = hash;
        public readonly int KeyOffset = keyOffset;
        public readonly int KeyLength = keyLength;
        public readonly long StoredAt = storedAt;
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

    private readonly IDnsClient _inner;
    private readonly bool _ownsInner;
    private readonly DnsCacheOptions _options;
    private readonly TimeProvider _time;
    private readonly long _timestampFrequency;
    private readonly bool _useSystemClock;
    private readonly int _keyPrefixLength;
    private readonly Lock _writeLock = new();
    private readonly Shard[] _shards = [new Shard()];
    private readonly CancellationTokenSource _lifetime = new();

    [ThreadStatic]
    private static uint t_overlayProbeCounter;

    private volatile CacheSnapshot _snapshot = CacheSnapshot.Empty;
    private volatile CompiledInlineTier? _fastGen2;
    private volatile CompiledInlineTier? _fastGen2WithMetrics;
    private DnsTrafficMetrics? _metrics;
    private volatile bool _trackChanges;
    private List<ChangeRecord>? _changeRecords;
    private byte[]? _changeKeyArena;
    private int _changeKeyPos;

    private long _misses, _staleHits, _refreshes, _refreshFailures;
    /// <summary>Hits, with one exclusive slot per thread so concurrent reads never contend on a shared cache line.</summary>
    private readonly StripedCounter _hits = new();
    private long _nextCleanupAt;
    private long _structuralEpoch;
    private long _deleteVersion;
    private int _evicting, _activeRefreshes, _bgCompiling;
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
        if (_useSystemClock) CachedSystemClock.EnsureStarted();
        StripedCounter.WarmupCurrentThread();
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
    public DnsTrafficMetrics? Metrics
    {
        get => _metrics;
        set
        {
            lock (_writeLock)
            {
                _metrics = value;
                CompiledInlineTier? steady = _useSystemClock && _snapshot.Overlay is null && _snapshot.Gen3 is null
                    ? (_fastGen2WithMetrics ?? _snapshot.Gen2)
                    : null;
                _fastGen2WithMetrics = steady;
                _fastGen2 = value is null ? steady : null;
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void PublishSnapshotUnderLock(CacheSnapshot snap)
    {
        _snapshot = snap;
        RefreshFastGen2UnderLock(snap);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void RefreshFastGen2UnderLock(CacheSnapshot snap)
    {
        CompiledInlineTier? steady = _useSystemClock && snap.Overlay is null && snap.Gen3 is null ? snap.Gen2 : null;
        _fastGen2WithMetrics = steady;
        _fastGen2 = _metrics is null ? steady : null;
    }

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
                lock (_writeLock)
                {
                    ClearChangeBuffersUnderLock();
                }
            }
        }
    }

    private void ClearChangeBuffersUnderLock()
    {
        _changeRecords = null;
        _changeKeyArena = null;
        _changeKeyPos = 0;
        if (_shards[0].Changes is { } list)
        {
            list.Clear();
            list.TrimExcess();
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int ClampOffsetMs(long deltaMs) => (int)Math.Clamp(deltaMs, int.MinValue + 1, int.MaxValue - 1);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int ClampTtlMs(long deltaMs) => (int)Math.Clamp(deltaMs, int.MinValue + 1, int.MaxValue);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private uint HashKey(ReadOnlySpan<byte> key) => DnsCacheSimd.HashWireKey(key, _keyPrefixLength);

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
    [SkipLocalsInit]
    public int TakeChanges<TState>(TState state, DnsCachedChangeAction<TState> consumer)
    {
        ArgumentNullException.ThrowIfNull(consumer);
        if (!_trackChanges) return 0;
        long now = NowExact, unixNow = _time.GetUtcNow().ToUnixTimeMilliseconds();
        int added = 0;
        Span<byte> keyScratch = stackalloc byte[PartitionPrefixLength + MaxKeyLength];

        lock (_writeLock)
        {
            List<ChangeRecord>? records = _changeRecords;
            byte[]? arena = _changeKeyArena;
            if (records is null || records.Count == 0 || arena is null)
            {
                ClearChangeBuffersUnderLock();
                return 0;
            }

            CacheSnapshot snap = _snapshot;
            HashSet<ulong>? deliveredSlots = records.Count > 1 ? new HashSet<ulong>(records.Count) : null;
            // Walk newest-to-oldest or oldest-to-newest: deliver each currently live tracked entry at most once.
            for (int i = records.Count - 1; i >= 0; i--)
            {
                ChangeRecord rec = records[i];
                ReadOnlySpan<byte> key = arena.AsSpan(rec.KeyOffset, rec.KeyLength);
                if (!TryFindLiveUnderLock(snap, rec.Hash, key, keyScratch, out ulong slotId, out long storedAt, out long expiresAt, out ReadOnlySpan<byte> resp))
                    continue;
                if (storedAt != rec.StoredAt) continue; // Replaced by a newer Store or Import
                if (deliveredSlots is not null && !deliveredSlots.Add(slotId)) continue;

                consumer(state, key, resp, unixNow - (now - storedAt), unixNow - (now - expiresAt));
                added++;
            }

            ClearChangeBuffersUnderLock();
        }
        return added;
    }

    private static bool TryFindLiveUnderLock(
        CacheSnapshot snap,
        uint hash,
        ReadOnlySpan<byte> key,
        Span<byte> keyScratch,
        out ulong slotId,
        out long storedAt,
        out long expiresAt,
        out ReadOnlySpan<byte> response)
    {
        slotId = 0;
        storedAt = 0;
        expiresAt = 0;
        response = default;

        if (snap.Overlay is { } ov)
        {
            if (ov.Gen1 is { } g1)
            {
                int eIdx = g1.TryFind(hash, key);
                if (eIdx >= 0)
                {
                    ref ActiveTier.Entry e = ref g1.Entries[eIdx];
                    if ((Volatile.Read(ref e.State) & CacheEntryState.DeadMask) != 0u) return false;
                    slotId = (1UL << 56) | (uint)eIdx;
                    storedAt = e.StoredAt;
                    expiresAt = e.ExpiresAt;
                    response = g1.GetResponseSpan(in e);
                    return true;
                }
            }
            if (ov.Freezing is { } fr)
            {
                int eIdx = fr.TryFind(hash, key);
                if (eIdx >= 0)
                {
                    ref ActiveTier.Entry e = ref fr.Entries[eIdx];
                    if ((Volatile.Read(ref e.State) & CacheEntryState.DeadMask) == 0u)
                    {
                        slotId = (2UL << 56) | (uint)eIdx;
                        storedAt = e.StoredAt;
                        expiresAt = e.ExpiresAt;
                        response = fr.GetResponseSpan(in e);
                        return true;
                    }
                }
            }
        }

        if (snap.Gen2 is { } g2)
        {
            int sIdx = g2.TryFindSlot(hash, key);
            if (sIdx >= 0)
            {
                ref byte sRef = ref g2.GetSlotRef(sIdx);
                if ((Volatile.Read(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffState))) & CacheEntryState.DeadMask) == 0u)
                {
                    slotId = (3UL << 56) | (uint)sIdx;
                    storedAt = Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffStoredAt));
                    expiresAt = storedAt + (long)Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffTtlMs));
                    g2.ReadSlotParts(sIdx, keyScratch, out _, out response, out _);
                    return true;
                }
            }
        }

        if (snap.Gen3 is { } g3 && g3.TryFind(hash, key, out int cIdx, out int bOff))
        {
            ref byte eRef = ref g3.GetEntryRef(cIdx, bOff);
            if ((Volatile.Read(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffState))) & CacheEntryState.DeadMask) == 0u)
            {
                slotId = (4UL << 56) | ((ulong)(uint)cIdx << 32) | (uint)bOff;
                storedAt = Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffStoredAt));
                expiresAt = storedAt + (long)Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffTtlMs));
                g3.ReadEntryParts(cIdx, bOff, keyScratch, out _, out response, out _);
                return true;
            }
        }

        return false;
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
        long now = NowExact, unixNow = _time.GetUtcNow().ToUnixTimeMilliseconds();
        // The clocks of two servers can differ: a time in the future is now.
        long storedAt = now - Math.Max(0, unixNow - storedAtUnixMs);
        long expiresAt = now + Math.Clamp(expiresAtUnixMs - unixNow, -(long.MaxValue / 4), (long)_options.MaxTtl * 1000);
        if (now >= expiresAt && IsPastRetention(expiresAt, now, RetentionMilliseconds)) return false;

        uint hash = HashKey(key);
        if (HasSameOrNewerEntry(hash, key, storedAt)) return false;

        if (Volatile.Read(ref _entryCount) >= _options.MaxEntries) Evict();
        return PutEntry(hash, key, response, storedAt, expiresAt, CacheRefreshReason.None, 0, carryUses: false, recordChange: false, rejectIfSameOrNewer: true);
    }

    private bool HasSameOrNewerEntry(uint hash, ReadOnlySpan<byte> key, long storedAt)
    {
        CacheSnapshot snap = _snapshot;
        if (snap.Overlay is { } ov)
        {
            if (ov.Gen1 is { } g1)
            {
                int eIdx = g1.TryFind(hash, key);
                if (eIdx >= 0)
                {
                    ref ActiveTier.Entry e = ref g1.Entries[eIdx];
                    if ((Volatile.Read(ref e.State) & CacheEntryState.DeadMask) == 0u)
                        return e.StoredAt >= storedAt;
                    return false;
                }
            }
            if (ov.Freezing is { } fr)
            {
                int eIdx = fr.TryFind(hash, key);
                if (eIdx >= 0)
                {
                    ref ActiveTier.Entry e = ref fr.Entries[eIdx];
                    if ((Volatile.Read(ref e.State) & CacheEntryState.DeadMask) == 0u)
                        return e.StoredAt >= storedAt;
                }
            }
        }
        if (snap.Gen2 is { } g2)
        {
            int sIdx = g2.TryFindSlot(hash, key);
            if (sIdx >= 0)
            {
                ref byte sRef = ref g2.GetSlotRef(sIdx);
                if ((Volatile.Read(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffState))) & CacheEntryState.DeadMask) == 0u)
                    return Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffStoredAt)) >= storedAt;
            }
        }
        if (snap.Gen3 is { } g3 && g3.TryFind(hash, key, out int cIdx, out int bOff))
        {
            ref byte eRef = ref g3.GetEntryRef(cIdx, bOff);
            if ((Volatile.Read(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffState))) & CacheEntryState.DeadMask) == 0u)
                return Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffStoredAt)) >= storedAt;
        }
        return false;
    }

    /// <summary>Adds or replaces an entry in Gen 1 (promoting to Gen 2/3 when Gen 1 reaches capacity) and keeps <see cref="_entryCount"/> exact.</summary>
    /// <returns>True if the key was inserted (or, when <paramref name="rejectIfSameOrNewer"/> is false, true if the key was new).</returns>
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
        bool recordChange,
        bool rejectIfSameOrNewer = false)
    {
        Span<ushort> stackOffsets = stackalloc ushort[32];
        List<ushort>? heapOffsets = null;
        int ttlCount = ExtractTtlOffsets(response, stackOffsets, ref heapOffsets);
        ReadOnlySpan<ushort> ttls = heapOffsets is not null ? CollectionsMarshal.AsSpan(heapOffsets) : stackOffsets[..ttlCount];

        int payloadBytes = key.Length + response.Length + (ttls.Length << 1);
        int ttlMs = ClampTtlMs(expiresAt - storedAt);
        int replacedOffsetMs = origin != CacheRefreshReason.None ? ClampOffsetMs(replacedExpiresAt - storedAt) : 0;

        lock (_writeLock)
        {
            CacheSnapshot snap = _snapshot;
            ActiveTier? gen1 = snap.Overlay?.Gen1;
            ActiveTier? freezing = snap.Overlay?.Freezing;

            // Check existing live entry across tiers (for rejectIfSameOrNewer and carryUses).
            int g1Bucket = gen1 is not null ? gen1.FindBucketForWriter(hash, key) : -1;
            int frEntry = -1;
            int g2Slot = -1;
            int g3Chunk = -1, g3Off = -1;
            bool foundLive = false;
            long existingStoredAt = long.MinValue;
            uint existingUses = 0;

            if (g1Bucket >= 0)
            {
                ref ActiveTier.Entry e = ref gen1!.Entries[gen1.Buckets[g1Bucket].EntryIndex];
                uint st = Volatile.Read(ref e.State);
                if ((st & CacheEntryState.DeadMask) == 0u)
                {
                    foundLive = true;
                    existingStoredAt = e.StoredAt;
                    existingUses = CacheEntryState.GetUses(st);
                }
            }
            if (!foundLive && freezing is not null)
            {
                frEntry = freezing.TryFind(hash, key);
                if (frEntry >= 0)
                {
                    ref ActiveTier.Entry e = ref freezing.Entries[frEntry];
                    uint st = Volatile.Read(ref e.State);
                    if ((st & CacheEntryState.DeadMask) == 0u)
                    {
                        foundLive = true;
                        existingStoredAt = e.StoredAt;
                        existingUses = CacheEntryState.GetUses(st);
                    }
                    else frEntry = -1;
                }
            }
            if (!foundLive && snap.Gen2 is { } g2)
            {
                g2Slot = g2.TryFindSlot(hash, key);
                if (g2Slot >= 0)
                {
                    ref byte sRef = ref g2.GetSlotRef(g2Slot);
                    uint st = Volatile.Read(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffState)));
                    if ((st & CacheEntryState.DeadMask) == 0u)
                    {
                        foundLive = true;
                        existingStoredAt = Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffStoredAt));
                        existingUses = CacheEntryState.GetUses(st);
                    }
                    else g2Slot = -1;
                }
            }
            if (!foundLive && snap.Gen3 is { } g3 && g3.TryFind(hash, key, out int cIdx, out int bOff))
            {
                ref byte eRef = ref g3.GetEntryRef(cIdx, bOff);
                uint st = Volatile.Read(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffState)));
                if ((st & CacheEntryState.DeadMask) == 0u)
                {
                    foundLive = true;
                    existingStoredAt = Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffStoredAt));
                    existingUses = CacheEntryState.GetUses(st);
                    g3Chunk = cIdx;
                    g3Off = bOff;
                }
            }

            if (rejectIfSameOrNewer && foundLive && existingStoredAt >= storedAt)
                return false;

            uint uses = foundLive && carryUses ? existingUses >> 1 : 0u;
            uint newState = CacheEntryState.Pack(origin, uses);

            // Ensure Gen 1 exists and has room; if full, either self-compact (hot overwrite workload)
            // or batch-compile Gen 1 into Gen 2/Gen 3 (growth workload).
            if (gen1 is null)
            {
                int targetCap = ChooseGen1BucketCapacity(snap.Gen2?.InitialLiveCount ?? 0);
                int dataCap = Math.Max(payloadBytes * 2, targetCap * 160);
                gen1 = new ActiveTier(targetCap, targetCap * 2, dataCap);
                // Insert BEFORE publishing the new Gen 1 so readers never probe an empty overlay.
                gen1.PutForWriter(-1, hash, key, response, ttls, storedAt, ttlMs, replacedOffsetMs, newState, out _);
                PublishSnapshotUnderLock(new CacheSnapshot(snap.Gen2, new ActiveOverlay(gen1, freezing), snap.Gen3));
                // Mark older tier copy Superseded AFTER publishing Gen 1 so concurrent readers never miss!
                MarkOlderSuperseded(freezing, frEntry, snap.Gen2, g2Slot, snap.Gen3, g3Chunk, g3Off);
            }
            else if (gen1.CanFit(payloadBytes, mightNeedBucket: g1Bucket < 0))
            {
                gen1.PutForWriter(g1Bucket, hash, key, response, ttls, storedAt, ttlMs, replacedOffsetMs, newState, out _);
                MarkOlderSuperseded(freezing, frEntry, snap.Gen2, g2Slot, snap.Gen3, g3Chunk, g3Off);
            }
            else
            {
                // Gen 1 is full: decide between fast self-compaction (mostly overwrites of hot keys)
                // and full generational promotion into compiled Gen 2 (+ Gen 3).
                int gen1Live = gen1.LiveCount;
                int gen2Count = snap.Gen2?.InitialLiveCount ?? 0;
                bool mostlyOverwrites = gen1.BucketCapacity >= 256
                    && gen1Live <= (gen1.BucketCapacity >> 2)
                    && gen2Count >= 4_096
                    && freezing is null;

                if (mostlyOverwrites)
                {
                    ActiveTier compacted = gen1.CompactSelf(gen1.BucketCapacity);
                    int cBucket = compacted.FindBucketForWriter(hash, key);
                    if (!compacted.CanFit(payloadBytes, mightNeedBucket: cBucket < 0))
                    {
                        int biggerCap = Math.Min(Gen1MaxBuckets, compacted.BucketCapacity * 2);
                        compacted = compacted.CompactSelf(biggerCap);
                        cBucket = compacted.FindBucketForWriter(hash, key);
                    }
                    compacted.PutForWriter(cBucket, hash, key, response, ttls, storedAt, ttlMs, replacedOffsetMs, newState, out _);
                    PublishSnapshotUnderLock(new CacheSnapshot(snap.Gen2, new ActiveOverlay(compacted, null), snap.Gen3));
                    MarkOlderSuperseded(freezing, frEntry, snap.Gen2, g2Slot, snap.Gen3, g3Chunk, g3Off);
                }
                else if (freezing is null
                    && gen2Count >= 8_192
                    && !_lifetime.IsCancellationRequested
                    && Volatile.Read(ref _activeRefreshes) == 0
                    && Interlocked.CompareExchange(ref _bgCompiling, 1, 0) == 0)
                {
                    // Non-blocking freeze promotion: move full Gen 1 to Freezing, allocate a fresh Gen 1 for this
                    // write, release _writeLock in <200 ns, and batch-compile into Gen 2/Gen 3 on the ThreadPool!
                    int nextGen1Cap = ChooseGen1BucketCapacity(gen2Count);
                    var nextGen1 = new ActiveTier(nextGen1Cap, nextGen1Cap * 2, Math.Max(payloadBytes * 2, nextGen1Cap * 160));
                    nextGen1.PutForWriter(-1, hash, key, response, ttls, storedAt, ttlMs, replacedOffsetMs, newState, out _);
                    long startEpoch = _structuralEpoch;
                    long startDeleteVer = _deleteVersion;
                    PublishSnapshotUnderLock(new CacheSnapshot(snap.Gen2, new ActiveOverlay(nextGen1, gen1), snap.Gen3));
                    // Mark older copies superseded AFTER publishing nextGen1!
                    if (g1Bucket >= 0)
                        CacheEntryState.TryMarkDead(ref gen1.Entries[gen1.Buckets[g1Bucket].EntryIndex].State, CacheEntryState.Superseded);
                    MarkOlderSuperseded(null, -1, snap.Gen2, g2Slot, snap.Gen3, g3Chunk, g3Off);
                    var bgSnap = new CacheSnapshot(snap.Gen2, new ActiveOverlay(null, gen1), snap.Gen3);
                    ThreadPool.UnsafeQueueUserWorkItem(
                        static s => s.Client.CompleteFrozenBackgroundCompile(s.Snap, s.Frozen, s.Epoch, s.DelVer),
                        (Client: this, Snap: bgSnap, Frozen: gen1, Epoch: startEpoch, DelVer: startDeleteVer),
                        preferLocal: false);
                }
                else if (freezing is not null && gen1.BucketCapacity < 65_536)
                {
                    // Background compile is already in flight: expand Gen 1 in place (<0.5 ms) instead of blocking writers on a sync Gen 2 rebuild!
                    int biggerCap = Math.Min(65_536, gen1.BucketCapacity * 2);
                    ActiveTier expanded = gen1.CompactSelf(biggerCap);
                    int eBucket = expanded.FindBucketForWriter(hash, key);
                    expanded.PutForWriter(eBucket, hash, key, response, ttls, storedAt, ttlMs, replacedOffsetMs, newState, out _);
                    PublishSnapshotUnderLock(new CacheSnapshot(snap.Gen2, new ActiveOverlay(expanded, freezing), snap.Gen3));
                    MarkOlderSuperseded(freezing, frEntry, snap.Gen2, g2Slot, snap.Gen3, g3Chunk, g3Off);
                }
                else
                {
                    // Synchronously promote Gen 1 (+ Freezing + Gen 2 + Gen 3) into a fresh compiled Gen 2 (+ Gen 3),
                    // then place this new entry directly in a fresh Gen 1 (or compile including it!).
                    PromoteAndInsertUnderLock(
                        snap, hash, key, response, ttls, storedAt, ttlMs, replacedOffsetMs, newState,
                        freezing, frEntry, g2Slot, g3Chunk, g3Off);
                }
            }

            if (!foundLive)
                Interlocked.Increment(ref _entryCount);

            if (recordChange && _trackChanges)
                RecordChangeUnderLock(hash, key, storedAt);

            return rejectIfSameOrNewer ? true : !foundLive;
        }
    }

    private static void MarkOlderSuperseded(
        ActiveTier? freezing, int frEntry,
        CompiledInlineTier? gen2, int g2Slot,
        CompiledArchiveTier? gen3, int g3Chunk, int g3Off)
    {
        if (frEntry >= 0 && freezing is not null)
            CacheEntryState.TryMarkDead(ref freezing.Entries[frEntry].State, CacheEntryState.Superseded);
        if (g2Slot >= 0 && gen2 is not null)
        {
            ref byte sRef = ref gen2.GetSlotRef(g2Slot);
            CacheEntryState.TryMarkDead(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffState)), CacheEntryState.Superseded);
        }
        if (g3Chunk >= 0 && gen3 is not null)
        {
            ref byte eRef = ref gen3.GetEntryRef(g3Chunk, g3Off);
            CacheEntryState.TryMarkDead(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffState)), CacheEntryState.Superseded);
        }
    }

    private static int ChooseGen1BucketCapacity(int gen2LiveCount)
    {
        if (gen2LiveCount < 256) return Gen1MinBuckets;
        int scaled = (int)BitOperations.RoundUpToPowerOf2((uint)(gen2LiveCount / 4));
        return Math.Clamp(scaled, Gen1MinBuckets, Gen1MaxBuckets);
    }

    private void PromoteAndInsertUnderLock(
        CacheSnapshot snap,
        uint hash,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> response,
        ReadOnlySpan<ushort> ttls,
        long storedAt,
        int ttlMs,
        int replacedOffsetMs,
        uint newState,
        ActiveTier? freezing,
        int frEntry,
        int g2Slot,
        int g3Chunk,
        int g3Off)
    {
        // Build new compiled tiers from all existing live entries first, then publish with a fresh Gen 1 containing the new entry.
        (CompiledInlineTier? newGen2, CompiledArchiveTier? newGen3, _) = BuildCompiledTiers(
            snap.Gen2, snap.Overlay?.Gen1, snap.Overlay?.Freezing, snap.Gen3,
            now: 0, retention: 0, filterPastRetention: false, maxLimit: int.MaxValue, metrics: null, countMetrics: false);

        int nextGen1Cap = ChooseGen1BucketCapacity(newGen2?.InitialLiveCount ?? 0);
        int needed = key.Length + response.Length + (ttls.Length << 1);
        var nextGen1 = new ActiveTier(nextGen1Cap, nextGen1Cap * 2, Math.Max(needed * 2, nextGen1Cap * 160));
        nextGen1.PutForWriter(-1, hash, key, response, ttls, storedAt, ttlMs, replacedOffsetMs, newState, out _);

        // Supersede the same key inside newGen2 / newGen3 if it existed there!
        if (newGen2 is not null)
        {
            int newG2Slot = newGen2.TryFindSlot(hash, key);
            if (newG2Slot >= 0)
            {
                ref byte sRef = ref newGen2.GetSlotRef(newG2Slot);
                CacheEntryState.TryMarkDead(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffState)), CacheEntryState.Superseded);
            }
        }
        if (newGen3 is not null && newGen3.TryFind(hash, key, out int nc, out int no))
        {
            ref byte eRef = ref newGen3.GetEntryRef(nc, no);
            CacheEntryState.TryMarkDead(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffState)), CacheEntryState.Superseded);
        }

        _structuralEpoch++;
        PublishSnapshotUnderLock(new CacheSnapshot(newGen2, new ActiveOverlay(nextGen1, null), newGen3));
        // Mark old snapshot's copies superseded too (for any reader still finishing on old snap)
        MarkOlderSuperseded(freezing, frEntry, snap.Gen2, g2Slot, snap.Gen3, g3Chunk, g3Off);
    }

    private void RecordChangeUnderLock(uint hash, ReadOnlySpan<byte> key, long storedAt)
    {
        _changeRecords ??= [];
        int need = _changeKeyPos + key.Length;
        if (_changeKeyArena is null || need > _changeKeyArena.Length)
        {
            int newLen = Math.Max(4096, Math.Max(need, (_changeKeyArena?.Length ?? 0) * 2));
            byte[] next = GC.AllocateUninitializedArray<byte>(newLen);
            if (_changeKeyArena is not null && _changeKeyPos > 0)
                _changeKeyArena.AsSpan(0, _changeKeyPos).CopyTo(next);
            _changeKeyArena = next;
        }
        int off = _changeKeyPos;
        key.CopyTo(_changeKeyArena.AsSpan(off, key.Length));
        _changeKeyPos = off + key.Length;
        _changeRecords.Add(new ChangeRecord(hash, off, key.Length, storedAt));
    }

    /// <summary>
    /// Schedules a non-blocking background batch compilation of Gen 1 into Gen 2 (+ Gen 3) once read traffic
    /// stabilizes over Gen 1, eliminating overlay lookup overhead in steady-state read-heavy workloads.
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private void TryScheduleBackgroundCompile(ActiveTier gen1)
    {
        if (_lifetime.IsCancellationRequested || Volatile.Read(ref _activeRefreshes) > 0) return;
        int curWrites = gen1.WriteOps;
        if (curWrites - gen1.LastProbeWriteOps > 32)
        {
            gen1.LastProbeWriteOps = curWrites;
            return;
        }
        gen1.LastProbeWriteOps = curWrites;
        if (Interlocked.CompareExchange(ref _bgCompiling, 1, 0) != 0) return;

        ThreadPool.UnsafeQueueUserWorkItem(static state => state.RunBackgroundCompile(), this, preferLocal: false);
    }

    private void RunBackgroundCompile()
    {
        try
        {
            if (_lifetime.IsCancellationRequested || Volatile.Read(ref _activeRefreshes) > 0) return;

            CacheSnapshot snap;
            ActiveTier? frozen;
            long startEpoch;
            long startDeleteVer;

            lock (_writeLock)
            {
                if (_lifetime.IsCancellationRequested || Volatile.Read(ref _activeRefreshes) > 0) return;
                snap = _snapshot;
                if (snap.Overlay is null || snap.Overlay.Gen1 is null || snap.Overlay.Freezing is not null)
                    return;

                frozen = snap.Overlay.Gen1;
                startEpoch = _structuralEpoch;
                startDeleteVer = _deleteVersion;
                // Freeze Gen 1 so concurrent writers allocate a fresh Gen 1 without stalling.
                PublishSnapshotUnderLock(new CacheSnapshot(snap.Gen2, new ActiveOverlay(null, frozen), snap.Gen3));
            }

            // Compile off the write lock so neither readers nor writers block!
            FinishBackgroundCompileWork(snap, frozen, startEpoch, startDeleteVer);
        }
        finally
        {
            Volatile.Write(ref _bgCompiling, 0);
        }
    }

    private void CompleteFrozenBackgroundCompile(CacheSnapshot snap, ActiveTier frozen, long startEpoch, long startDeleteVer)
    {
        try
        {
            if (_lifetime.IsCancellationRequested) return;
            FinishBackgroundCompileWork(snap, frozen, startEpoch, startDeleteVer);
        }
        finally
        {
            Volatile.Write(ref _bgCompiling, 0);
        }
    }

    private void FinishBackgroundCompileWork(CacheSnapshot snap, ActiveTier frozen, long startEpoch, long startDeleteVer)
    {
        (CompiledInlineTier? newGen2, CompiledArchiveTier? newGen3, _) = BuildCompiledTiers(
            snap.Gen2, frozen, null, snap.Gen3,
            now: 0, retention: 0, filterPastRetention: false, maxLimit: int.MaxValue, metrics: null, countMetrics: false);

        lock (_writeLock)
        {
            if (_lifetime.IsCancellationRequested
                || _structuralEpoch != startEpoch
                || _deleteVersion != startDeleteVer)
            {
                CacheSnapshot cur = _snapshot;
                if (cur.Overlay is { } cov && ReferenceEquals(cov.Freezing, frozen))
                {
                    if (!_lifetime.IsCancellationRequested && _structuralEpoch == startEpoch)
                    {
                        (CompiledInlineTier? g2Sync, CompiledArchiveTier? g3Sync, int liveSync) = BuildCompiledTiers(
                            cur.Gen2, cur.Overlay.Gen1, cur.Overlay.Freezing, cur.Gen3,
                            now: 0, retention: 0, filterPastRetention: false, maxLimit: int.MaxValue, metrics: null, countMetrics: false);
                        _structuralEpoch++;
                        PublishSnapshotUnderLock(liveSync == 0 ? CacheSnapshot.Empty : new CacheSnapshot(g2Sync, null, g3Sync));
                        Volatile.Write(ref _entryCount, liveSync);
                    }
                }
                return;
            }

            CacheSnapshot latest = _snapshot;
            ActiveTier? concurrentGen1 = latest.Overlay?.Gen1;
            if (concurrentGen1 is not null)
            {
                // Supersede any keys written concurrently into concurrentGen1 while we were compiling!
                int used = concurrentGen1.EntryCount;
                for (int i = 0; i < used; i++)
                {
                    ref ActiveTier.Entry e = ref concurrentGen1.Entries[i];
                    if ((Volatile.Read(ref e.State) & CacheEntryState.DeadMask) != 0u) continue;
                    ReadOnlySpan<byte> k = concurrentGen1.GetKeySpan(in e);
                    if (newGen2 is not null)
                    {
                        int sIdx = newGen2.TryFindSlot(e.Hash, k);
                        if (sIdx >= 0)
                        {
                            ref byte sRef = ref newGen2.GetSlotRef(sIdx);
                            CacheEntryState.TryMarkDead(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffState)), CacheEntryState.Superseded);
                        }
                    }
                    if (newGen3 is not null && newGen3.TryFind(e.Hash, k, out int nc, out int no))
                    {
                        ref byte eRef = ref newGen3.GetEntryRef(nc, no);
                        CacheEntryState.TryMarkDead(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffState)), CacheEntryState.Superseded);
                    }
                }
                _structuralEpoch++;
                PublishSnapshotUnderLock(new CacheSnapshot(newGen2, new ActiveOverlay(concurrentGen1, null), newGen3));
            }
            else
            {
                _structuralEpoch++;
                PublishSnapshotUnderLock(newGen2 is null && newGen3 is null ? CacheSnapshot.Empty : new CacheSnapshot(newGen2, null, newGen3));
            }
        }
    }

    /// <summary>
    /// Batch-compiles live entries across all tiers into a compact Gen 2 (<see cref="CompiledInlineTier"/>)
    /// and optional Gen 3 (<see cref="CompiledArchiveTier"/>) when total live entries exceed <see cref="Gen2MaxEntries"/>.
    /// </summary>
    [SkipLocalsInit]
    private (CompiledInlineTier? Gen2, CompiledArchiveTier? Gen3, int LiveCount) BuildCompiledTiers(
        CompiledInlineTier? oldGen2,
        ActiveTier? oldGen1,
        ActiveTier? oldFreezing,
        CompiledArchiveTier? oldGen3,
        long now,
        long retention,
        bool filterPastRetention,
        int maxLimit,
        DnsTrafficMetrics? metrics,
        bool countMetrics)
    {
        Span<byte> keyScratch = stackalloc byte[PartitionPrefixLength + MaxKeyLength];

        // Pass 1: Count live entries (splitting fresh vs expired-in-grace when maxLimit applies).
        int freshCount = 0;
        int expiredInGraceCount = 0;
        long totalOverflowEstimate = 0;

        CountTierEntries(oldGen1, now, retention, filterPastRetention, countMetrics ? metrics : null, ref freshCount, ref expiredInGraceCount, ref totalOverflowEstimate);
        CountTierEntries(oldFreezing, now, retention, filterPastRetention, countMetrics ? metrics : null, ref freshCount, ref expiredInGraceCount, ref totalOverflowEstimate);
        CountGen2Entries(oldGen2, keyScratch, now, retention, filterPastRetention, countMetrics ? metrics : null, ref freshCount, ref expiredInGraceCount, ref totalOverflowEstimate);
        CountGen3Entries(oldGen3, keyScratch, now, retention, filterPastRetention, countMetrics ? metrics : null, ref freshCount, ref expiredInGraceCount, ref totalOverflowEstimate);

        int totalAvailable = freshCount + expiredInGraceCount;
        if (totalAvailable == 0) return (null, null, 0);

        int keepTotal = Math.Min(totalAvailable, maxLimit);
        int keepFresh = Math.Min(freshCount, keepTotal);
        int keepExpired = keepTotal - keepFresh;
        if (countMetrics && metrics is not null)
        {
            int dropExpired = expiredInGraceCount - keepExpired;
            for (int i = 0; i < dropExpired; i++) metrics.CountExpired();
            int dropFresh = freshCount - keepFresh;
            for (int i = 0; i < dropFresh; i++) metrics.CountEvicted();
        }

        var freshSel = new StrideSelector(keepFresh, freshCount);
        var expiredSel = new StrideSelector(keepExpired, expiredInGraceCount);

        if (keepTotal <= Gen2MaxEntries)
        {
            int slotCount = Math.Max(16, (int)BitOperations.RoundUpToPowerOf2((uint)((long)keepTotal * 8 / 5 + 1)));
            // Cap overflow slab tightly to actual needed bytes.
            byte[] overflowSlab = totalOverflowEstimate > 0 ? GC.AllocateUninitializedArray<byte>((int)Math.Min(int.MaxValue, totalOverflowEstimate)) : [];
            var newGen2 = new CompiledInlineTier(slotCount, overflowSlab, keepTotal);
            int ovPos = 0;
            int remGen2 = keepTotal;

            CopyActiveToTiers(oldGen1, newGen2, null, now, retention, filterPastRetention, ref freshSel, ref expiredSel, ref ovPos, ref remGen2);
            CopyActiveToTiers(oldFreezing, newGen2, null, now, retention, filterPastRetention, ref freshSel, ref expiredSel, ref ovPos, ref remGen2);
            CopyGen2ToTiers(oldGen2, keyScratch, newGen2, null, now, retention, filterPastRetention, ref freshSel, ref expiredSel, ref ovPos, ref remGen2);
            CopyGen3ToTiers(oldGen3, keyScratch, newGen2, null, now, retention, filterPastRetention, ref freshSel, ref expiredSel, ref ovPos, ref remGen2);

            newGen2.TrimOverflowSlab(ovPos);
            return (newGen2, null, keepTotal);
        }
        else
        {
            // Large cache (> 131k): Gen 2 gets the hottest/newest Gen2MaxEntries; Gen 3 gets the rest!
            int gen2Budget = Gen2MaxEntries;
            int gen3Count = keepTotal - gen2Budget;
            int slotCount = (int)BitOperations.RoundUpToPowerOf2((uint)((long)gen2Budget * 8 / 5 + 1));
            // Conservative overflow buffer for Gen 2 (worst case bounded by totalOverflowEstimate)
            byte[] overflowSlab = totalOverflowEstimate > 0 ? GC.AllocateUninitializedArray<byte>((int)Math.Min(128L * 1024 * 1024, totalOverflowEstimate)) : [];
            var newGen2 = new CompiledInlineTier(slotCount, overflowSlab, gen2Budget);
            var gen3Builder = new CompiledArchiveTier.Builder(gen3Count);

            int ovPos = 0;
            int remGen2 = gen2Budget;

            CopyActiveToTiers(oldGen1, newGen2, gen3Builder, now, retention, filterPastRetention, ref freshSel, ref expiredSel, ref ovPos, ref remGen2);
            CopyActiveToTiers(oldFreezing, newGen2, gen3Builder, now, retention, filterPastRetention, ref freshSel, ref expiredSel, ref ovPos, ref remGen2);
            CopyGen2ToTiers(oldGen2, keyScratch, newGen2, gen3Builder, now, retention, filterPastRetention, ref freshSel, ref expiredSel, ref ovPos, ref remGen2);
            CopyGen3ToTiers(oldGen3, keyScratch, newGen2, gen3Builder, now, retention, filterPastRetention, ref freshSel, ref expiredSel, ref ovPos, ref remGen2);

            newGen2.TrimOverflowSlab(ovPos);
            return (newGen2, gen3Builder.Build(), keepTotal);
        }
    }

    private struct StrideSelector(int keep, int total)
    {
        private readonly long _keep = keep;
        private readonly long _total = total;
        private long _acc;
        private int _remaining = keep;

        public readonly bool HasRemaining => _remaining > 0;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public bool TakeNext()
        {
            if (_remaining <= 0) return false;
            if (_keep >= _total)
            {
                _remaining--;
                return true;
            }
            _acc += _keep;
            if (_acc >= _total)
            {
                _acc -= _total;
                _remaining--;
                return true;
            }
            return false;
        }
    }

    private void CountTierEntries(
        ActiveTier? tier,
        long now,
        long retention,
        bool filterPastRetention,
        DnsTrafficMetrics? metrics,
        ref int freshCount,
        ref int expiredCount,
        ref long overflowBytes)
    {
        if (tier is null) return;
        int used = tier.EntryCount;
        for (int i = 0; i < used; i++)
        {
            ref ActiveTier.Entry e = ref tier.Entries[i];
            if ((Volatile.Read(ref e.State) & CacheEntryState.DeadMask) != 0u) continue;
            long exp = e.ExpiresAt;
            if (filterPastRetention)
            {
                if (now >= exp)
                {
                    if (IsPastRetention(exp, now, retention))
                    {
                        metrics?.CountExpired();
                        continue;
                    }
                    expiredCount++;
                }
                else freshCount++;
            }
            else freshCount++;

            ReadOnlySpan<byte> key = tier.GetKeySpan(in e);
            ReadOnlySpan<byte> resp = tier.GetResponseSpan(in e);
            if (!CompiledInlineTier.CanStoreCanonicalInline(_keyPrefixLength, key, resp, e.TtlCount, out _, out _))
                overflowBytes += CompiledInlineTier.MeasureOverflowBytes(e.KeyLen, e.RespLen, e.TtlCount);
        }
    }

    private void CountGen2Entries(
        CompiledInlineTier? tier,
        Span<byte> keyScratch,
        long now,
        long retention,
        bool filterPastRetention,
        DnsTrafficMetrics? metrics,
        ref int freshCount,
        ref int expiredCount,
        ref long overflowBytes)
    {
        if (tier is null) return;
        for (int i = 0; i < tier.SlotCount; i++)
        {
            ref byte sRef = ref tier.GetSlotRef(i);
            if (Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffHash)) == 0u) continue;
            if ((Volatile.Read(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffState))) & CacheEntryState.DeadMask) != 0u) continue;
            long storedAt = Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffStoredAt));
            long exp = storedAt + (long)Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffTtlMs));
            if (filterPastRetention)
            {
                if (now >= exp)
                {
                    if (IsPastRetention(exp, now, retention))
                    {
                        metrics?.CountExpired();
                        continue;
                    }
                    expiredCount++;
                }
                else freshCount++;
            }
            else freshCount++;

            ushort klf = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffKeyLenAndFlags));
            if ((klf & CompiledInlineTier.OverflowBit) != 0)
            {
                int keyLen = klf & CompiledInlineTier.KeyLenMask;
                int respLen = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffRespLen));
                int ttlCount = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffOverflowTtlCount));
                overflowBytes += CompiledInlineTier.MeasureOverflowBytes(keyLen, respLen, ttlCount);
            }
        }
    }

    private void CountGen3Entries(
        CompiledArchiveTier? tier,
        Span<byte> keyScratch,
        long now,
        long retention,
        bool filterPastRetention,
        DnsTrafficMetrics? metrics,
        ref int freshCount,
        ref int expiredCount,
        ref long overflowBytes)
    {
        if (tier is null) return;
        ref byte baseRef = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(tier.Buckets), (nuint)tier.BucketBaseOffset);
        for (int b = 0; b < tier.BucketCount; b++)
        {
            ref byte bRef = ref Unsafe.Add(ref baseRef, (nuint)b << CompiledArchiveTier.BucketShift);
            for (int s = 0; s < CompiledArchiveTier.SlotsPerBucket; s++)
            {
                if (Unsafe.Add(ref bRef, s) == 0) continue;
                ulong desc = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref bRef, 8 + (s << 3)));
                int cIdx = (int)((desc >> 23) & 0x1FFu);
                int bOff = (int)((desc & 0x7F_FFFFu) << 3);
                ref byte eRef = ref tier.GetEntryRef(cIdx, bOff);
                if ((Volatile.Read(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffState))) & CacheEntryState.DeadMask) != 0u) continue;
                long storedAt = Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffStoredAt));
                long exp = storedAt + (long)Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffTtlMs));
                if (filterPastRetention)
                {
                    if (now >= exp)
                    {
                        if (IsPastRetention(exp, now, retention))
                        {
                            metrics?.CountExpired();
                            continue;
                        }
                        expiredCount++;
                    }
                    else freshCount++;
                }
                else freshCount++;

                tier.ReadEntryParts(cIdx, bOff, keyScratch, out ReadOnlySpan<byte> key, out ReadOnlySpan<byte> resp, out ReadOnlySpan<ushort> ttls);
                if (!CompiledInlineTier.CanStoreCanonicalInline(_keyPrefixLength, key, resp, ttls.Length, out _, out _))
                    overflowBytes += CompiledInlineTier.MeasureOverflowBytes(key.Length, resp.Length, ttls.Length);
            }
        }
    }

    private void CopyActiveToTiers(
        ActiveTier? tier,
        CompiledInlineTier gen2,
        CompiledArchiveTier.Builder? gen3,
        long now,
        long retention,
        bool filterPastRetention,
        ref StrideSelector freshSel,
        ref StrideSelector expiredSel,
        ref int ovPos,
        ref int remGen2)
    {
        if (tier is null) return;
        int used = tier.EntryCount;
        for (int i = 0; i < used; i++)
        {
            if (!freshSel.HasRemaining && !expiredSel.HasRemaining) return;
            ref ActiveTier.Entry e = ref tier.Entries[i];
            uint st = Volatile.Read(ref e.State);
            if ((st & CacheEntryState.DeadMask) != 0u) continue;
            if (!AcceptForBuild(e.ExpiresAt, now, retention, filterPastRetention, ref freshSel, ref expiredSel)) continue;

            ReadOnlySpan<byte> key = tier.GetKeySpan(in e);
            ReadOnlySpan<byte> resp = tier.GetResponseSpan(in e);
            ReadOnlySpan<ushort> ttls = tier.GetTtlSpan(in e);
            int nextRef = Volatile.Read(ref e.NextRefreshOffsetMs);
            RouteEntryToCompiledTier(gen2, gen3, e.Hash, st, e.StoredAt, e.TtlMs, nextRef, e.ReplacedOffsetMs, key, resp, ttls, ref ovPos, ref remGen2);
        }
    }

    private void CopyGen2ToTiers(
        CompiledInlineTier? tier,
        Span<byte> keyScratch,
        CompiledInlineTier gen2,
        CompiledArchiveTier.Builder? gen3,
        long now,
        long retention,
        bool filterPastRetention,
        ref StrideSelector freshSel,
        ref StrideSelector expiredSel,
        ref int ovPos,
        ref int remGen2)
    {
        if (tier is null) return;
        for (int i = 0; i < tier.SlotCount; i++)
        {
            if (!freshSel.HasRemaining && !expiredSel.HasRemaining) return;
            ref byte sRef = ref tier.GetSlotRef(i);
            uint hash = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffHash));
            if (hash == 0u) continue;
            uint st = Volatile.Read(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffState)));
            if ((st & CacheEntryState.DeadMask) != 0u) continue;
            long storedAt = Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffStoredAt));
            int ttlMs = Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffTtlMs));
            if (!AcceptForBuild(storedAt + (long)ttlMs, now, retention, filterPastRetention, ref freshSel, ref expiredSel)) continue;

            int nextRef = Volatile.Read(ref Unsafe.As<byte, int>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffNextRefreshOffsetMs)));
            int repOff = Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffReplacedOffsetMs));
            tier.ReadSlotParts(i, keyScratch, out ReadOnlySpan<byte> key, out ReadOnlySpan<byte> resp, out ReadOnlySpan<ushort> ttls);
            RouteEntryToCompiledTier(gen2, gen3, hash, st, storedAt, ttlMs, nextRef, repOff, key, resp, ttls, ref ovPos, ref remGen2);
        }
    }

    private void CopyGen3ToTiers(
        CompiledArchiveTier? tier,
        Span<byte> keyScratch,
        CompiledInlineTier gen2,
        CompiledArchiveTier.Builder? gen3,
        long now,
        long retention,
        bool filterPastRetention,
        ref StrideSelector freshSel,
        ref StrideSelector expiredSel,
        ref int ovPos,
        ref int remGen2)
    {
        if (tier is null) return;
        ref byte baseRef = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(tier.Buckets), (nuint)tier.BucketBaseOffset);
        for (int b = 0; b < tier.BucketCount; b++)
        {
            ref byte bRef = ref Unsafe.Add(ref baseRef, (nuint)b << CompiledArchiveTier.BucketShift);
            for (int s = 0; s < CompiledArchiveTier.SlotsPerBucket; s++)
            {
                if (!freshSel.HasRemaining && !expiredSel.HasRemaining) return;
                if (Unsafe.Add(ref bRef, s) == 0) continue;
                ulong desc = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref bRef, 8 + (s << 3)));
                uint hash = (uint)(desc >> 32);
                int cIdx = (int)((desc >> 23) & 0x1FFu);
                int bOff = (int)((desc & 0x7F_FFFFu) << 3);
                ref byte eRef = ref tier.GetEntryRef(cIdx, bOff);
                uint st = Volatile.Read(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffState)));
                if ((st & CacheEntryState.DeadMask) != 0u) continue;
                long storedAt = Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffStoredAt));
                int ttlMs = Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffTtlMs));
                if (!AcceptForBuild(storedAt + (long)ttlMs, now, retention, filterPastRetention, ref freshSel, ref expiredSel)) continue;

                int nextRef = Volatile.Read(ref Unsafe.As<byte, int>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffNextRefreshOffsetMs)));
                int repOff = Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffReplacedOffsetMs));
                tier.ReadEntryParts(cIdx, bOff, keyScratch, out ReadOnlySpan<byte> key, out ReadOnlySpan<byte> resp, out ReadOnlySpan<ushort> ttls);
                RouteEntryToCompiledTier(gen2, gen3, hash, st, storedAt, ttlMs, nextRef, repOff, key, resp, ttls, ref ovPos, ref remGen2);
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool AcceptForBuild(long expiresAt, long now, long retention, bool filterPastRetention, ref StrideSelector freshSel, ref StrideSelector expiredSel)
    {
        if (!filterPastRetention)
            return freshSel.TakeNext();
        if (now >= expiresAt)
        {
            if (IsPastRetention(expiresAt, now, retention)) return false;
            return expiredSel.TakeNext();
        }
        return freshSel.TakeNext();
    }

    private void RouteEntryToCompiledTier(
        CompiledInlineTier gen2,
        CompiledArchiveTier.Builder? gen3,
        uint hash,
        uint state,
        long storedAt,
        int ttlMs,
        int nextRefreshOffsetMs,
        int replacedOffsetMs,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> resp,
        ReadOnlySpan<ushort> ttls,
        ref int ovPos,
        ref int remGen2)
    {
        bool fitsGen2Overflow = CompiledInlineTier.CanStoreCanonicalInline(_keyPrefixLength, key, resp, ttls.Length, out _, out _)
            || ovPos + CompiledInlineTier.MeasureOverflowBytes(key.Length, resp.Length, ttls.Length) <= gen2.OverflowSlab.Length;

        if (gen3 is null || (remGen2 > 0 && fitsGen2Overflow))
        {
            gen2.InsertDuringBuild(hash, state, storedAt, ttlMs, nextRefreshOffsetMs, replacedOffsetMs, _keyPrefixLength, key, resp, ttls, ref ovPos);
            remGen2--;
        }
        else
        {
            gen3.Add(hash, state, storedAt, ttlMs, nextRefreshOffsetMs, replacedOffsetMs, _keyPrefixLength, key, resp, ttls);
        }
    }

    /// <summary>Removes all entries and releases large bucket/slot tables.</summary>
    public void Clear()
    {
        lock (_writeLock)
        {
            _structuralEpoch++;
            _deleteVersion++;
            PublishSnapshotUnderLock(CacheSnapshot.Empty);
            Volatile.Write(ref _entryCount, 0);
            ClearChangeBuffersUnderLock();
        }
    }

    /// <summary>Removes all entries belonging to <paramref name="partition"/> in a partitioned cache.</summary>
    [SkipLocalsInit]
    internal int RemovePartition(uint partition)
    {
        if (_keyPrefixLength != PartitionPrefixLength) return 0;
        Span<byte> keyScratch = stackalloc byte[PartitionPrefixLength + MaxKeyLength];
        int removed = 0;

        lock (_writeLock)
        {
            CacheSnapshot snap = _snapshot;
            removed += RemoveMatchingActive(snap.Overlay?.Gen1, partition, static (k, p) => k.Length >= PartitionPrefixLength && Unsafe.ReadUnaligned<uint>(ref MemoryMarshal.GetReference(k)) == p);
            removed += RemoveMatchingActive(snap.Overlay?.Freezing, partition, static (k, p) => k.Length >= PartitionPrefixLength && Unsafe.ReadUnaligned<uint>(ref MemoryMarshal.GetReference(k)) == p);
            removed += RemoveMatchingGen2(snap.Gen2, keyScratch, partition, static (k, p) => k.Length >= PartitionPrefixLength && Unsafe.ReadUnaligned<uint>(ref MemoryMarshal.GetReference(k)) == p);
            removed += RemoveMatchingGen3(snap.Gen3, keyScratch, partition, static (k, p) => k.Length >= PartitionPrefixLength && Unsafe.ReadUnaligned<uint>(ref MemoryMarshal.GetReference(k)) == p);
            if (removed > 0)
            {
                _deleteVersion++;
                Interlocked.Add(ref _entryCount, -removed);
                RefreshFastGen2UnderLock(_snapshot);
                CompactIfMostlyDeadUnderLock();
            }
        }
        return removed;
    }

    /// <summary>Removes the entries of one name for all types.</summary>
    [SkipLocalsInit]
    public void Remove(DnsName name)
    {
        byte[] lower = new byte[name.WireLength];
        DnsNameWire.ToLower(name.Wire, lower);
        int prefix = _keyPrefixLength;
        Span<byte> keyScratch = stackalloc byte[PartitionPrefixLength + MaxKeyLength];

        lock (_writeLock)
        {
            CacheSnapshot snap = _snapshot;
            int removed = 0;
            var ctx = (Lower: lower, Prefix: prefix);
            removed += RemoveMatchingActive(snap.Overlay?.Gen1, ctx, static (k, c) =>
            {
                int nameLen = k.Length - c.Prefix - 5;
                return nameLen == c.Lower.Length && k.Slice(c.Prefix, nameLen).SequenceEqual(c.Lower);
            });
            removed += RemoveMatchingActive(snap.Overlay?.Freezing, ctx, static (k, c) =>
            {
                int nameLen = k.Length - c.Prefix - 5;
                return nameLen == c.Lower.Length && k.Slice(c.Prefix, nameLen).SequenceEqual(c.Lower);
            });
            removed += RemoveMatchingGen2(snap.Gen2, keyScratch, ctx, static (k, c) =>
            {
                int nameLen = k.Length - c.Prefix - 5;
                return nameLen == c.Lower.Length && k.Slice(c.Prefix, nameLen).SequenceEqual(c.Lower);
            });
            removed += RemoveMatchingGen3(snap.Gen3, keyScratch, ctx, static (k, c) =>
            {
                int nameLen = k.Length - c.Prefix - 5;
                return nameLen == c.Lower.Length && k.Slice(c.Prefix, nameLen).SequenceEqual(c.Lower);
            });
            if (removed > 0)
            {
                _deleteVersion++;
                Interlocked.Add(ref _entryCount, -removed);
                RefreshFastGen2UnderLock(_snapshot);
                CompactIfMostlyDeadUnderLock();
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
        Span<byte> keyScratch = stackalloc byte[PartitionPrefixLength + MaxKeyLength];

        lock (_writeLock)
        {
            CacheSnapshot snap = _snapshot;
            if (pattern.MatchesAll)
            {
                int total = 0;
                if (onRemoved is not null)
                {
                    total += DeliverAllActive(snap.Overlay?.Gen1, state, onRemoved);
                    total += DeliverAllActive(snap.Overlay?.Freezing, state, onRemoved);
                    total += DeliverAllGen2(snap.Gen2, keyScratch, state, onRemoved);
                    total += DeliverAllGen3(snap.Gen3, keyScratch, state, onRemoved);
                }
                else
                {
                    total = Volatile.Read(ref _entryCount);
                }
                _structuralEpoch++;
                _deleteVersion++;
                PublishSnapshotUnderLock(CacheSnapshot.Empty);
                Volatile.Write(ref _entryCount, 0);
                ClearChangeBuffersUnderLock();
                return total;
            }

            int prefix = _keyPrefixLength;
            char[] textBuf = ArrayPool<char>.Shared.Rent(DnsNameWire.MaxPresentationLength);
            try
            {
                int removed = 0;
                var ctx = (Pattern: pattern, Prefix: prefix, TextBuf: textBuf, State: state, OnRemoved: onRemoved);
                removed += RemoveMatchingActive(snap.Overlay?.Gen1, ctx, static (k, c) => MatchPatternAndNotify(k, c.Pattern, c.Prefix, c.TextBuf, c.State, c.OnRemoved));
                removed += RemoveMatchingActive(snap.Overlay?.Freezing, ctx, static (k, c) => MatchPatternAndNotify(k, c.Pattern, c.Prefix, c.TextBuf, c.State, c.OnRemoved));
                removed += RemoveMatchingGen2(snap.Gen2, keyScratch, ctx, static (k, c) => MatchPatternAndNotify(k, c.Pattern, c.Prefix, c.TextBuf, c.State, c.OnRemoved));
                removed += RemoveMatchingGen3(snap.Gen3, keyScratch, ctx, static (k, c) => MatchPatternAndNotify(k, c.Pattern, c.Prefix, c.TextBuf, c.State, c.OnRemoved));
                if (removed > 0)
                {
                    _deleteVersion++;
                    Interlocked.Add(ref _entryCount, -removed);
                    RefreshFastGen2UnderLock(_snapshot);
                    CompactIfMostlyDeadUnderLock();
                }
                return removed;
            }
            finally
            {
                ArrayPool<char>.Shared.Return(textBuf);
            }
        }
    }

    private static bool MatchPatternAndNotify<TState>(
        ReadOnlySpan<byte> key,
        DnsNamePattern pattern,
        int prefix,
        char[] textBuf,
        TState state,
        DnsRemovedKeyAction<TState>? onRemoved)
    {
        int nameLen = key.Length - prefix - 5;
        if (nameLen >= 0
            && DnsNameWire.TryFormat(key.Slice(prefix, nameLen), textBuf, out int written, false)
            && pattern.IsMatch(textBuf.AsSpan(0, written)))
        {
            onRemoved?.Invoke(state, key);
            return true;
        }
        return false;
    }

    private delegate bool KeyPredicate<in TContext>(ReadOnlySpan<byte> key, TContext context);

    private static int RemoveMatchingActive<TContext>(ActiveTier? tier, TContext ctx, KeyPredicate<TContext> pred)
    {
        if (tier is null) return 0;
        int removed = 0;
        int used = tier.EntryCount;
        for (int i = 0; i < used; i++)
        {
            ref ActiveTier.Entry e = ref tier.Entries[i];
            if ((Volatile.Read(ref e.State) & CacheEntryState.DeadMask) != 0u) continue;
            if (pred(tier.GetKeySpan(in e), ctx) && CacheEntryState.TryMarkDead(ref e.State, CacheEntryState.Deleted))
            {
                tier.DecrementLiveCount();
                removed++;
            }
        }
        return removed;
    }

    private static int RemoveMatchingGen2<TContext>(CompiledInlineTier? tier, Span<byte> keyScratch, TContext ctx, KeyPredicate<TContext> pred)
    {
        if (tier is null) return 0;
        int removed = 0;
        for (int i = 0; i < tier.SlotCount; i++)
        {
            ref byte sRef = ref tier.GetSlotRef(i);
            if (Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffHash)) == 0u) continue;
            ref uint stRef = ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffState));
            if ((Volatile.Read(ref stRef) & CacheEntryState.DeadMask) != 0u) continue;
            tier.ReadSlotParts(i, keyScratch, out ReadOnlySpan<byte> key, out _, out _);
            if (pred(key, ctx) && CacheEntryState.TryMarkDead(ref stRef, CacheEntryState.Deleted))
                removed++;
        }
        return removed;
    }

    private static int RemoveMatchingGen3<TContext>(CompiledArchiveTier? tier, Span<byte> keyScratch, TContext ctx, KeyPredicate<TContext> pred)
    {
        if (tier is null) return 0;
        int removed = 0;
        ref byte baseRef = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(tier.Buckets), (nuint)tier.BucketBaseOffset);
        for (int b = 0; b < tier.BucketCount; b++)
        {
            ref byte bRef = ref Unsafe.Add(ref baseRef, (nuint)b << CompiledArchiveTier.BucketShift);
            for (int s = 0; s < CompiledArchiveTier.SlotsPerBucket; s++)
            {
                if (Unsafe.Add(ref bRef, s) == 0) continue;
                ulong desc = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref bRef, 8 + (s << 3)));
                int cIdx = (int)((desc >> 23) & 0x1FFu);
                int bOff = (int)((desc & 0x7F_FFFFu) << 3);
                ref byte eRef = ref tier.GetEntryRef(cIdx, bOff);
                ref uint stRef = ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffState));
                if ((Volatile.Read(ref stRef) & CacheEntryState.DeadMask) != 0u) continue;
                tier.ReadEntryParts(cIdx, bOff, keyScratch, out ReadOnlySpan<byte> key, out _, out _);
                if (pred(key, ctx) && CacheEntryState.TryMarkDead(ref stRef, CacheEntryState.Deleted))
                    removed++;
            }
        }
        return removed;
    }

    private static int DeliverAllActive<TState>(ActiveTier? tier, TState state, DnsRemovedKeyAction<TState> onRemoved)
    {
        if (tier is null) return 0;
        int count = 0;
        int used = tier.EntryCount;
        for (int i = 0; i < used; i++)
        {
            ref ActiveTier.Entry e = ref tier.Entries[i];
            if ((Volatile.Read(ref e.State) & CacheEntryState.DeadMask) != 0u) continue;
            onRemoved(state, tier.GetKeySpan(in e));
            count++;
        }
        return count;
    }

    private static int DeliverAllGen2<TState>(CompiledInlineTier? tier, Span<byte> keyScratch, TState state, DnsRemovedKeyAction<TState> onRemoved)
    {
        if (tier is null) return 0;
        int count = 0;
        for (int i = 0; i < tier.SlotCount; i++)
        {
            ref byte sRef = ref tier.GetSlotRef(i);
            if (Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffHash)) == 0u) continue;
            if ((Volatile.Read(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffState))) & CacheEntryState.DeadMask) != 0u) continue;
            tier.ReadSlotParts(i, keyScratch, out ReadOnlySpan<byte> key, out _, out _);
            onRemoved(state, key);
            count++;
        }
        return count;
    }

    private static int DeliverAllGen3<TState>(CompiledArchiveTier? tier, Span<byte> keyScratch, TState state, DnsRemovedKeyAction<TState> onRemoved)
    {
        if (tier is null) return 0;
        int count = 0;
        ref byte baseRef = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(tier.Buckets), (nuint)tier.BucketBaseOffset);
        for (int b = 0; b < tier.BucketCount; b++)
        {
            ref byte bRef = ref Unsafe.Add(ref baseRef, (nuint)b << CompiledArchiveTier.BucketShift);
            for (int s = 0; s < CompiledArchiveTier.SlotsPerBucket; s++)
            {
                if (Unsafe.Add(ref bRef, s) == 0) continue;
                ulong desc = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref bRef, 8 + (s << 3)));
                int cIdx = (int)((desc >> 23) & 0x1FFu);
                int bOff = (int)((desc & 0x7F_FFFFu) << 3);
                ref byte eRef = ref tier.GetEntryRef(cIdx, bOff);
                if ((Volatile.Read(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffState))) & CacheEntryState.DeadMask) != 0u) continue;
                tier.ReadEntryParts(cIdx, bOff, keyScratch, out ReadOnlySpan<byte> key, out _, out _);
                onRemoved(state, key);
                count++;
            }
        }
        return count;
    }

    private void CompactIfMostlyDeadUnderLock()
    {
        int live = Volatile.Read(ref _entryCount);
        if (live <= 0)
        {
            _structuralEpoch++;
            PublishSnapshotUnderLock(CacheSnapshot.Empty);
            Volatile.Write(ref _entryCount, 0);
            return;
        }
        CacheSnapshot snap = _snapshot;
        long initial = (snap.Gen2?.InitialLiveCount ?? 0) + (snap.Gen3?.InitialLiveCount ?? 0);
        if (initial >= 1024 && live * 2 < initial)
        {
            (CompiledInlineTier? g2, CompiledArchiveTier? g3, int rebuilt) = BuildCompiledTiers(
                snap.Gen2, snap.Overlay?.Gen1, snap.Overlay?.Freezing, snap.Gen3,
                now: 0, retention: 0, filterPastRetention: false, maxLimit: int.MaxValue, metrics: null, countMetrics: false);
            _structuralEpoch++;
            PublishSnapshotUnderLock(rebuilt == 0 ? CacheSnapshot.Empty : new CacheSnapshot(g2, null, g3));
            Volatile.Write(ref _entryCount, rebuilt);
        }
    }

    /// <summary>The time in milliseconds of a monotonic clock (cached 15 ms system tick on reads, exact on custom TimeProvider).</summary>
    private long Now
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => _useSystemClock ? Volatile.Read(ref CachedTickHolder.TickMs) : GetCustomNowMs();
    }

    /// <summary>Exact monotonic millisecond clock that also refreshes <see cref="CachedTickHolder.TickMs"/> on writes/maintenance.</summary>
    private long NowExact
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get => _useSystemClock ? CachedSystemClock.Refresh() : GetCustomNowMs();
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
    [MethodImpl(MethodImplOptions.AggressiveOptimization)]
    public unsafe int TryGetCached(ReadOnlySpan<byte> query, Span<byte> responseBuffer)
    {
        CompiledInlineTier? gen2 = _fastGen2;
        int qLen = query.Length;
        // ZERO-CALL, ZERO-SPILL LEAF HOT PATH: steady-state Gen 2 canonical inline lookup for plain queries
        // with 16..32 byte questions ([QNAME][QTYPE][QCLASS], i.e. nameLen = 12..28, qLen = 28..44).
        // Fixed response offset 36 (16B-aligned question at 48), single-compare klf tag, 2-load Vector128
        // question compare, 2-load Vector256 copy, zero-STLF ID/RD/TTL patch, zero-call stack-page hit increment.
        if (Sse42.X64.IsSupported && Avx.IsSupported && BitConverter.IsLittleEndian
            && gen2 is not null && (uint)(qLen - 28) <= 16u)
        {
            ref byte qRef = ref MemoryMarshal.GetReference(query);
            if ((Unsafe.Add(ref qRef, 2) & 0xF8) != 0) return 0;
            if (Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref qRef, 4)) != 0x0000_0000_0000_0100UL)
                return TryGetCachedSlowDispatch(query, responseBuffer);

            uint keyFlags = (uint)(Unsafe.Add(ref qRef, 3) & 0x10) >> 4;
            uint questionLen = (uint)(qLen - DnsHeader.Size);
            nuint qTail = (nuint)(qLen - 28); // questionLen - 16 (0..16)
            ref byte questionRef = ref Unsafe.Add(ref qRef, DnsHeader.Size);

            ulong w0 = Unsafe.ReadUnaligned<ulong>(ref questionRef) | DnsCacheSimd.AsciiCaseBitMask;
            ulong w2 = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref questionRef, qTail)) | DnsCacheSimd.AsciiCaseBitMask;
            uint c0 = (uint)Sse42.X64.Crc32(DnsCacheSimd.HashSeed0 ^ questionLen, w0 + (w2 << 1));
            ulong w1 = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref questionRef, 8)) | DnsCacheSimd.AsciiCaseBitMask;
            ulong w3 = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref questionRef, qTail + 8)) | DnsCacheSimd.AsciiCaseBitMask;
            uint c1 = (uint)Sse42.X64.Crc32(DnsCacheSimd.HashSeed1 ^ keyFlags, w1 + (w3 << 2));
            uint hash = (c0 ^ c1) | 0x8000_0000u;

            // Single 16-bit tag verifies KeyLen, KeyFlags, Overflow=0, Canonical=1, MultiTtl=0 (respOff=36), RespLen in 32..64!
            uint expectedFast = (questionLen + 1u) | (keyFlags << CompiledInlineTier.KeyFlagsShift) | CompiledInlineTier.FastInlineTagBits;
            // gen2 is kept live through HotSamplingActive check below, so pinned AlignedSlotsAddr is 100% GC-safe.
            ref byte baseRef = ref Unsafe.AsRef<byte>((void*)gen2.AlignedSlotsAddr);
            int mask = gen2.Mask;
            int idx = (int)hash & mask;

            while (true)
            {
                ref byte slotRef = ref Unsafe.Add(ref baseRef, (nuint)idx << CompiledInlineTier.SlotShift);
                uint bh = Unsafe.ReadUnaligned<uint>(ref slotRef);
                if (bh == 0u)
                    return FinishMissOrHotFallback(gen2, hash, expectedFast, query, responseBuffer);

                if (bh == hash)
                {
                    uint klf = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffKeyLenAndFlags));
                    if (klf == expectedFast)
                    {
                        ref byte storedQuestion = ref Unsafe.Add(ref slotRef, CompiledInlineTier.FixedInlineQuestionOffset);
                        Vector128<byte> d0 = Vector128.LoadUnsafe(ref questionRef) ^ Vector128.LoadUnsafe(ref storedQuestion);
                        Vector128<byte> d1 = Vector128.LoadUnsafe(ref Unsafe.Add(ref questionRef, qTail)) ^ Vector128.LoadUnsafe(ref Unsafe.Add(ref storedQuestion, qTail));
                        Vector128<byte> diff = d0 | d1;
                        if (diff == Vector128<byte>.Zero)
                        {
                            uint state = Volatile.Read(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffState)));
                            if ((state & (CacheEntryState.DeadMask | CacheEntryState.OriginMask)) != 0u)
                                return (state & CacheEntryState.Deleted) != 0u ? 0 : TryGetCachedSlowDispatch(query, responseBuffer);

                            long elapsedMs = Volatile.Read(ref CachedTickHolder.TickMs) - Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffStoredAt));
                            if (elapsedMs >= (long)Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffTtlMs)))
                                return TryGetCachedSlowDispatch(query, responseBuffer);

                            DnsCacheOptions opts = _options;
                            if (((ulong)(uint)opts.KeepFreshCount | (ulong)opts.RefreshAgeSeconds) != 0UL)
                                return TryGetCachedSlowDispatch(query, responseBuffer);

                            int respLen = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffRespLen));
                            if (respLen > responseBuffer.Length) return 0;

                            ref byte srcRef = ref Unsafe.Add(ref slotRef, CompiledInlineTier.FixedInlineRespOffset);
                            ref byte dstRef = ref MemoryMarshal.GetReference(responseBuffer);
                            nuint rTail = (nuint)(respLen - 32);
                            Vector256<byte> v0 = Vector256.LoadUnsafe(ref srcRef);
                            Vector256<byte> v1 = Vector256.LoadUnsafe(ref Unsafe.Add(ref srcRef, rTail));
                            v0.StoreUnsafe(ref dstRef);
                            v1.StoreUnsafe(ref Unsafe.Add(ref dstRef, rTail));

                            // Patch query ID and RD bit reading byte 2 from read-only srcRef (ZERO STLF stall!).
                            Unsafe.WriteUnaligned(ref dstRef, Unsafe.ReadUnaligned<ushort>(ref Unsafe.Subtract(ref questionRef, DnsHeader.Size)));
                            Unsafe.Add(ref dstRef, 2) = (byte)((Unsafe.Add(ref srcRef, 2) & 0xFE) | (Unsafe.Add(ref Unsafe.Subtract(ref questionRef, DnsHeader.Size), 2) & 0x01));

                            // Age TTL(s) reading original TTL from read-only srcRef (ZERO STLF stall!).
                            uint ttlPair = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffInlineTtlPair));
                            if (elapsedMs >= 1000L && ttlPair != 0u)
                            {
                                uint ageSeconds = (uint)elapsedMs / 1000u;
                                AgeSingleTtlFromSrcBranchless(ref srcRef, ref dstRef, (nuint)(ttlPair & 0xFFFFu), ageSeconds);
                                nuint off1Ttl = (nuint)(ttlPair >> 16);
                                if (off1Ttl != 0)
                                    AgeSingleTtlFromSrcBranchless(ref srcRef, ref dstRef, off1Ttl, ageSeconds);
                            }

                            // Zero-call thread-exclusive hit increment via current thread's 64 KB stack page tag.
                            Unsafe.SkipInit(out int stackMarker);
                            nuint sp = (nuint)Unsafe.AsPointer(ref stackMarker);
                            ulong stackPage = (ulong)sp >> 16;
                            ref long hitSlot = ref Unsafe.AddByteOffset(
                                ref MemoryMarshal.GetArrayDataReference(_hits.Slots),
                                StripedCounterRegistry.SlotByteOffsetForStackPointer(sp));
                            if (Unsafe.Add(ref hitSlot, 1) == (long)stackPage)
                            {
                                hitSlot++;
                                // Reading HotSamplingActive also keeps 'gen2' GC-alive through the entire lookup!
                                if (gen2.HotSamplingActive != 0 && (hitSlot & 31L) == 0L)
                                    return FinishHitSampleSlow(gen2, idx, hitSlot, respLen);
                                return respLen;
                            }
                            GC.KeepAlive(gen2);
                            return FinishHitClaimSlow(stackPage, respLen);
                        }
                        if ((diff & Vector128.Create(unchecked((byte)~0x20))) == Vector128<byte>.Zero)
                            return TryGetCachedSlowDispatch(query, responseBuffer);
                    }
                    else if ((klf & CompiledInlineTier.KeyLenAndFlagsMask) == (expectedFast & CompiledInlineTier.KeyLenAndFlagsMask))
                    {
                        return TryGetCachedSlowDispatch(query, responseBuffer);
                    }
                }
                idx = (idx + 1) & mask;
            }
        }
        return TryGetCachedSlowDispatch(query, responseBuffer);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private int FinishHitClaimSlow(ulong stackPage, int respLen)
    {
        _hits.ClaimAndIncrementSlow(stackPage);
        return respLen;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private int FinishHitSampleSlow(CompiledInlineTier gen2, int slotIdx, long threadHitCount, int respLen)
    {
        if (gen2.RecordHotSample(slotIdx, threadHitCount) && !_lifetime.IsCancellationRequested)
        {
            long delVer = Volatile.Read(ref _deleteVersion);
            long epoch = Volatile.Read(ref _structuralEpoch);
            ThreadPool.UnsafeQueueUserWorkItem(
                static s => s.Client.TryInstallHotTier(s.Gen2, s.Epoch, s.DelVer),
                (Client: this, Gen2: gen2, Epoch: epoch, DelVer: delVer),
                preferLocal: false);
        }
        return respLen;
    }

    private void TryInstallHotTier(CompiledInlineTier gen2, long expectedEpoch, long expectedDelVer)
    {
        if (_lifetime.IsCancellationRequested) return;
        CompiledInlineTier? hotTier = gen2.TryCompileHotTier();
        if (hotTier is null)
        {
            gen2.EnterHotSamplingCooldown();
            return;
        }

        lock (_writeLock)
        {
            if (_lifetime.IsCancellationRequested
                || _structuralEpoch != expectedEpoch
                || _deleteVersion != expectedDelVer
                || !_useSystemClock)
                return;

            CacheSnapshot snap = _snapshot;
            if (snap.Overlay is not null || snap.Gen3 is not null || !ReferenceEquals(snap.Gen2, gen2))
                return;

            hotTier.HotWindowStartHits = _hits.Read();
            _fastGen2WithMetrics = hotTier;
            if (_metrics is null) _fastGen2 = hotTier;
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private int FinishMissOrHotFallback(CompiledInlineTier table, uint hash, uint expectedFast, ReadOnlySpan<byte> query, Span<byte> responseBuffer)
    {
        if (table.FallbackGen2 is { } gen2)
        {
            // Periodically monitor windowed L0 hot miss rate (1-in-64 misses, zero contention) to adapt to workload shifts.
            if ((hash & 63u) == 0u)
            {
                int sm = Interlocked.Increment(ref table.HotSampledMisses);
                if ((sm & 255) == 0)
                {
                    long nowHits = _hits.Read();
                    long prevHits = Interlocked.Exchange(ref table.HotWindowStartHits, nowHits);
                    long windowHits = nowHits - prevHits;
                    // 256 sampled misses * 64 = 16,384 L0 misses in this window; detach if miss rate > 50% (< 32,768 total hits).
                    if (windowHits < 32_768L)
                    {
                        lock (_writeLock)
                        {
                            if (ReferenceEquals(_fastGen2WithMetrics, table))
                            {
                                gen2.EnterHotSamplingCooldown();
                                _fastGen2WithMetrics = gen2;
                                if (ReferenceEquals(_fastGen2, table)) _fastGen2 = gen2;
                            }
                        }
                    }
                }
            }
            return ProbeFallbackGen2WithHash(gen2, hash, expectedFast, query, responseBuffer);
        }

        int nameLen = query.Length - 16;
        ref byte qnameRef = ref Unsafe.Add(ref MemoryMarshal.GetReference(query), DnsHeader.Size);
        if (Unsafe.Add(ref qnameRef, (nuint)(nameLen - 1)) != 0 || DnsCacheSimd.HasEmbeddedZero8To32(ref qnameRef, nameLen))
            return TryGetCachedZeroCopy(query, responseBuffer);
        return 0;
    }

    /// <summary>Probes the full Gen 2 table directly after an L0 hot-tier miss using the already-computed hash.</summary>
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.AggressiveOptimization)]
    private int ProbeFallbackGen2WithHash(CompiledInlineTier gen2, uint hash, uint expectedFast, ReadOnlySpan<byte> query, Span<byte> responseBuffer)
    {
        int qLen = query.Length;
        ref byte qRef = ref MemoryMarshal.GetReference(query);
        ref byte questionRef = ref Unsafe.Add(ref qRef, DnsHeader.Size);
        nuint qTail = (nuint)(qLen - 28);
        ref byte baseRef = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(gen2.Slots), (nuint)gen2.BaseOffset);
        int mask = gen2.Mask;
        int idx = (int)hash & mask;

        while (true)
        {
            ref byte slotRef = ref Unsafe.Add(ref baseRef, (nuint)idx << CompiledInlineTier.SlotShift);
            uint bh = Unsafe.ReadUnaligned<uint>(ref slotRef);
            if (bh == 0u)
            {
                int nameLen = qLen - 16;
                if (Unsafe.Add(ref questionRef, (nuint)(nameLen - 1)) != 0 || DnsCacheSimd.HasEmbeddedZero8To32(ref questionRef, nameLen))
                    return TryGetCachedZeroCopy(query, responseBuffer);
                return 0;
            }
            if (bh == hash)
            {
                uint klf = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffKeyLenAndFlags));
                if (klf == expectedFast)
                {
                    ref byte storedQuestion = ref Unsafe.Add(ref slotRef, CompiledInlineTier.FixedInlineQuestionOffset);
                    Vector128<byte> d0 = Vector128.LoadUnsafe(ref questionRef) ^ Vector128.LoadUnsafe(ref storedQuestion);
                    Vector128<byte> d1 = Vector128.LoadUnsafe(ref Unsafe.Add(ref questionRef, qTail)) ^ Vector128.LoadUnsafe(ref Unsafe.Add(ref storedQuestion, qTail));
                    Vector128<byte> diff = d0 | d1;
                    if (diff == Vector128<byte>.Zero)
                    {
                        uint state = Volatile.Read(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffState)));
                        if ((state & (CacheEntryState.DeadMask | CacheEntryState.OriginMask)) != 0u)
                            return (state & CacheEntryState.Deleted) != 0u ? 0 : TryGetCachedZeroCopy(query, responseBuffer);

                        long elapsedMs = Volatile.Read(ref CachedTickHolder.TickMs) - Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffStoredAt));
                        if (elapsedMs >= (long)Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffTtlMs)))
                            return TryGetCachedZeroCopy(query, responseBuffer);

                        DnsCacheOptions opts = _options;
                        if (((ulong)(uint)opts.KeepFreshCount | (ulong)opts.RefreshAgeSeconds) != 0UL)
                            return TryGetCachedZeroCopy(query, responseBuffer);

                        int respLen = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffRespLen));
                        if (respLen > responseBuffer.Length) return 0;

                        ref byte srcRef = ref Unsafe.Add(ref slotRef, CompiledInlineTier.FixedInlineRespOffset);
                        ref byte dstRef = ref MemoryMarshal.GetReference(responseBuffer);
                        nuint rTail = (nuint)(respLen - 32);
                        Vector256<byte> v0 = Vector256.LoadUnsafe(ref srcRef);
                        Vector256<byte> v1 = Vector256.LoadUnsafe(ref Unsafe.Add(ref srcRef, rTail));
                        v0.StoreUnsafe(ref dstRef);
                        v1.StoreUnsafe(ref Unsafe.Add(ref dstRef, rTail));

                        Unsafe.WriteUnaligned(ref dstRef, Unsafe.ReadUnaligned<ushort>(ref qRef));
                        Unsafe.Add(ref dstRef, 2) = (byte)((Unsafe.Add(ref srcRef, 2) & 0xFE) | (Unsafe.Add(ref qRef, 2) & 0x01));

                        uint ttlPair = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffInlineTtlPair));
                        if (elapsedMs >= 1000L && ttlPair != 0u)
                        {
                            uint ageSeconds = (uint)elapsedMs / 1000u;
                            AgeSingleTtlFromSrcBranchless(ref srcRef, ref dstRef, (nuint)(ttlPair & 0xFFFFu), ageSeconds);
                            nuint off1Ttl = (nuint)(ttlPair >> 16);
                            if (off1Ttl != 0)
                                AgeSingleTtlFromSrcBranchless(ref srcRef, ref dstRef, off1Ttl, ageSeconds);
                        }

                        _hits.Increment();
                        return respLen;
                    }
                    if ((diff & Vector128.Create(unchecked((byte)~0x20))) == Vector128<byte>.Zero)
                        return TryGetCachedZeroCopy(query, responseBuffer);
                }
                else if ((klf & CompiledInlineTier.KeyLenAndFlagsMask) == (expectedFast & CompiledInlineTier.KeyLenAndFlagsMask))
                {
                    return TryGetCachedZeroCopy(query, responseBuffer);
                }
            }
            idx = (idx + 1) & mask;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void AgeSingleTtlFromSrcBranchless(ref byte srcRef, ref byte dstRef, nuint offset, uint ageSeconds)
    {
        uint ttl = BinaryPrimitives.ReverseEndianness(Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref srcRef, offset)));
        long rem = (long)ttl - ageSeconds;
        uint aged = (uint)(rem & ~(rem >> 63));
        Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstRef, offset), BinaryPrimitives.ReverseEndianness(aged));
    }

    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.AggressiveOptimization)]
    private int TryGetCachedSlowDispatch(ReadOnlySpan<byte> query, Span<byte> responseBuffer)
    {
        if (_metrics is { } metrics)
            return TryGetCachedWithMetrics(metrics, query, responseBuffer);
        return TryGetCachedZeroCopy(query, responseBuffer);
    }

    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.NoInlining | MethodImplOptions.AggressiveOptimization)]
    private unsafe int TryGetCachedWithMetrics(DnsTrafficMetrics metrics, ReadOnlySpan<byte> query, Span<byte> responseBuffer)
    {
        long start = DnsTrafficMetrics.SampleLookup() ? System.Diagnostics.Stopwatch.GetTimestamp() : 0;
        int length;
        CompiledInlineTier? gen2 = _fastGen2WithMetrics;
        int qLen = query.Length;
        if (Sse42.X64.IsSupported && Avx.IsSupported && BitConverter.IsLittleEndian
            && gen2 is not null && (uint)(qLen - 28) <= 16u)
        {
            length = TryGetCachedFastForMetrics(gen2, query, responseBuffer);
        }
        else
        {
            length = TryGetCachedZeroCopy(query, responseBuffer);
        }
        if (start != 0) metrics.RecordLookupTime(start);
        metrics.CountLookup(length > 0);
        return length;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private unsafe int TryGetCachedFastForMetrics(CompiledInlineTier gen2, ReadOnlySpan<byte> query, Span<byte> responseBuffer)
    {
        int qLen = query.Length;
        ref byte qRef = ref MemoryMarshal.GetReference(query);
        if ((Unsafe.Add(ref qRef, 2) & 0xF8) != 0) return 0;
        if (Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref qRef, 4)) != 0x0000_0000_0000_0100UL)
            return TryGetCachedZeroCopy(query, responseBuffer);

        uint keyFlags = (uint)(Unsafe.Add(ref qRef, 3) & 0x10) >> 4;
        uint questionLen = (uint)(qLen - DnsHeader.Size);
        nuint qTail = (nuint)(qLen - 28);
        ref byte questionRef = ref Unsafe.Add(ref qRef, DnsHeader.Size);

        ulong w0 = Unsafe.ReadUnaligned<ulong>(ref questionRef) | DnsCacheSimd.AsciiCaseBitMask;
        ulong w2 = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref questionRef, qTail)) | DnsCacheSimd.AsciiCaseBitMask;
        uint c0 = (uint)Sse42.X64.Crc32(DnsCacheSimd.HashSeed0 ^ questionLen, w0 + (w2 << 1));
        ulong w1 = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref questionRef, 8)) | DnsCacheSimd.AsciiCaseBitMask;
        ulong w3 = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref questionRef, qTail + 8)) | DnsCacheSimd.AsciiCaseBitMask;
        uint c1 = (uint)Sse42.X64.Crc32(DnsCacheSimd.HashSeed1 ^ keyFlags, w1 + (w3 << 2));
        uint hash = (c0 ^ c1) | 0x8000_0000u;

        uint expectedFast = (questionLen + 1u) | (keyFlags << CompiledInlineTier.KeyFlagsShift) | CompiledInlineTier.FastInlineTagBits;
        ref byte baseRef = ref Unsafe.AsRef<byte>((void*)gen2.AlignedSlotsAddr);
        int mask = gen2.Mask;
        int idx = (int)hash & mask;

        while (true)
        {
            ref byte slotRef = ref Unsafe.Add(ref baseRef, (nuint)idx << CompiledInlineTier.SlotShift);
            uint bh = Unsafe.ReadUnaligned<uint>(ref slotRef);
            if (bh == 0u)
                return FinishMissOrHotFallback(gen2, hash, expectedFast, query, responseBuffer);

            if (bh == hash)
            {
                uint klf = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffKeyLenAndFlags));
                if (klf == expectedFast)
                {
                    ref byte storedQuestion = ref Unsafe.Add(ref slotRef, CompiledInlineTier.FixedInlineQuestionOffset);
                    Vector128<byte> d0 = Vector128.LoadUnsafe(ref questionRef) ^ Vector128.LoadUnsafe(ref storedQuestion);
                    Vector128<byte> d1 = Vector128.LoadUnsafe(ref Unsafe.Add(ref questionRef, qTail)) ^ Vector128.LoadUnsafe(ref Unsafe.Add(ref storedQuestion, qTail));
                    Vector128<byte> diff = d0 | d1;
                    if (diff == Vector128<byte>.Zero)
                    {
                        uint state = Volatile.Read(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffState)));
                        if ((state & (CacheEntryState.DeadMask | CacheEntryState.OriginMask)) != 0u)
                            return (state & CacheEntryState.Deleted) != 0u ? 0 : TryGetCachedZeroCopy(query, responseBuffer);

                        long elapsedMs = Volatile.Read(ref CachedTickHolder.TickMs) - Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffStoredAt));
                        if (elapsedMs >= (long)Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffTtlMs)))
                            return TryGetCachedZeroCopy(query, responseBuffer);

                        DnsCacheOptions opts = _options;
                        if (((ulong)(uint)opts.KeepFreshCount | (ulong)opts.RefreshAgeSeconds) != 0UL)
                            return TryGetCachedZeroCopy(query, responseBuffer);

                        int respLen = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffRespLen));
                        if (respLen > responseBuffer.Length) return 0;

                        ref byte srcRef = ref Unsafe.Add(ref slotRef, CompiledInlineTier.FixedInlineRespOffset);
                        ref byte dstRef = ref MemoryMarshal.GetReference(responseBuffer);
                        nuint rTail = (nuint)(respLen - 32);
                        Vector256<byte> v0 = Vector256.LoadUnsafe(ref srcRef);
                        Vector256<byte> v1 = Vector256.LoadUnsafe(ref Unsafe.Add(ref srcRef, rTail));
                        v0.StoreUnsafe(ref dstRef);
                        v1.StoreUnsafe(ref Unsafe.Add(ref dstRef, rTail));

                        Unsafe.WriteUnaligned(ref dstRef, Unsafe.ReadUnaligned<ushort>(ref qRef));
                        Unsafe.Add(ref dstRef, 2) = (byte)((Unsafe.Add(ref srcRef, 2) & 0xFE) | (Unsafe.Add(ref qRef, 2) & 0x01));

                        uint ttlPair = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffInlineTtlPair));
                        if (elapsedMs >= 1000L && ttlPair != 0u)
                        {
                            uint ageSeconds = (uint)elapsedMs / 1000u;
                            AgeSingleTtlFromSrcBranchless(ref srcRef, ref dstRef, (nuint)(ttlPair & 0xFFFFu), ageSeconds);
                            nuint off1Ttl = (nuint)(ttlPair >> 16);
                            if (off1Ttl != 0)
                                AgeSingleTtlFromSrcBranchless(ref srcRef, ref dstRef, off1Ttl, ageSeconds);
                        }

                        Unsafe.SkipInit(out int stackMarker);
                        nuint sp = (nuint)Unsafe.AsPointer(ref stackMarker);
                        ulong stackPage = (ulong)sp >> 16;
                        ref long hitSlot = ref Unsafe.AddByteOffset(
                            ref MemoryMarshal.GetArrayDataReference(_hits.Slots),
                            StripedCounterRegistry.SlotByteOffsetForStackPointer(sp));
                        if (Unsafe.Add(ref hitSlot, 1) == (long)stackPage)
                        {
                            hitSlot++;
                            if (gen2.HotSamplingActive != 0 && (hitSlot & 31L) == 0L)
                                return FinishHitSampleSlow(gen2, idx, hitSlot, respLen);
                            return respLen;
                        }
                        GC.KeepAlive(gen2);
                        return FinishHitClaimSlow(stackPage, respLen);
                    }
                    if ((diff & Vector128.Create(unchecked((byte)~0x20))) == Vector128<byte>.Zero)
                        return TryGetCachedZeroCopy(query, responseBuffer);
                }
                else if ((klf & CompiledInlineTier.KeyLenAndFlagsMask) == (expectedFast & CompiledInlineTier.KeyLenAndFlagsMask))
                {
                    return TryGetCachedZeroCopy(query, responseBuffer);
                }
            }
            idx = (idx + 1) & mask;
        }
    }

    /// <summary>
    /// Zero-copy, zero-stackalloc hot lookup path: parses standard plain and EDNS(0) queries directly from the wire,
    /// fuses SIMD ASCII case-folding into dual-lane CRC32 hashing, probes Gen 2 (1-hop 128B aligned inline slots)
    /// reusing the pre-folded Vector128 registers for a 4-instruction SIMD compare, and copies inline responses
    /// with overlapped Vector256/Vector128 loads/stores.
    /// Cold helpers take only compact arguments so qLo/qHi never become address-taken stack spills!
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private int TryGetCachedZeroCopy(ReadOnlySpan<byte> query, Span<byte> responseBuffer)
    {
        int qLen = query.Length;
        if (!BitConverter.IsLittleEndian || (uint)(qLen - 17) > 265u)
            return TryGetCachedFallback(query, responseBuffer);

        ref byte qRef = ref MemoryMarshal.GetReference(query);
        if ((Unsafe.Add(ref qRef, 2) & 0xF8) != 0) return 0;

        ulong counts = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref qRef, 4));
        int nameLen;
        uint qtypeClass;
        byte keyFlags;

        if (counts == 0x0000_0000_0000_0100UL)
        {
            // Standard plain query: QD=1, AN=0, NS=0, AR=0
            nameLen = qLen - 16;
            if ((uint)(nameLen - 1) >= 255u || Unsafe.Add(ref qRef, (nuint)(qLen - 5)) != 0)
                return TryGetCachedFallback(query, responseBuffer);
            qtypeClass = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref qRef, (nuint)(qLen - 4)));
            keyFlags = (byte)((Unsafe.Add(ref qRef, 3) & 0x10) >> 4);
        }
        else if (counts == 0x0100_0000_0000_0100UL && qLen >= 28)
        {
            // Standard EDNS(0) query: QD=1, AN=0, NS=0, AR=1 with 11-byte empty root OPT record
            int optPos = qLen - 11;
            nameLen = qLen - 27;
            if ((uint)(nameLen - 1) >= 255u
                || Unsafe.Add(ref qRef, (nuint)(optPos - 5)) != 0
                || Unsafe.Add(ref qRef, (nuint)optPos) != 0
                || Unsafe.Add(ref qRef, (nuint)(optPos + 1)) != 0
                || Unsafe.Add(ref qRef, (nuint)(optPos + 2)) != (byte)DnsRecordType.OPT
                || Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref qRef, (nuint)(optPos + 9))) != 0)
                return TryGetCachedFallback(query, responseBuffer);

            qtypeClass = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref qRef, (nuint)(optPos - 4)));
            keyFlags = (byte)(((Unsafe.Add(ref qRef, 3) & 0x10) >> 4) | 4 | ((Unsafe.Add(ref qRef, (nuint)(optPos + 7)) & 0x80) >> 6));
        }
        else
        {
            return TryGetCachedFallback(query, responseBuffer);
        }

        ref byte qnameRef = ref Unsafe.Add(ref qRef, DnsHeader.Size);
        uint hash = DnsCacheSimd.HashQuestionAndFlags(ref qnameRef, nameLen + 4, keyFlags);

        CacheSnapshot snap = _snapshot;
        if (snap.Overlay is not null)
            return LookupWithOverlayCompact(snap, hash, nameLen, qtypeClass, keyFlags, query, responseBuffer);

        CompiledInlineTier? gen2 = snap.Gen2;
        if (gen2 is not null)
        {
            int keyLen = nameLen + 5;
            ushort expectedCanonical = (ushort)((keyLen & CompiledInlineTier.KeyLenMask) | (keyFlags << CompiledInlineTier.KeyFlagsShift) | CompiledInlineTier.CanonicalBit);
            ref byte baseRef = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(gen2.Slots), (nuint)gen2.BaseOffset);
            int mask = gen2.Mask;
            int idx = (int)hash & mask;
            while (true)
            {
                ref byte slotRef = ref Unsafe.Add(ref baseRef, (nuint)idx << CompiledInlineTier.SlotShift);
                uint bh = Unsafe.ReadUnaligned<uint>(ref slotRef);
                if (bh == 0u) break;
                if (bh == hash)
                {
                    ushort klf = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffKeyLenAndFlags));
                    if ((klf & CompiledInlineTier.CanonicalInlineCheckMask) == expectedCanonical)
                    {
                        bool multiTtl = (klf & CompiledInlineTier.MultiTtlBit) != 0;
                        int respOff = !multiTtl
                            ? CompiledInlineTier.FixedInlineRespOffset
                            : CompiledInlineTier.HeaderSize + 2 + (Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.HeaderSize)) << 1);
                        if (DnsCacheSimd.EqualsQuestionFolded(ref Unsafe.Add(ref slotRef, respOff + 12), ref qnameRef, nameLen, qtypeClass))
                        {
                            int served = ServeGen2InlineHitZeroCopy(ref slotRef, multiTtl, respOff, query, responseBuffer);
                            if (served >= 0) return served;
                            return TryGetCachedFallback(query, responseBuffer);
                        }
                    }
                    else if ((klf & (CompiledInlineTier.OverflowBit | CompiledInlineTier.KeyLenMask)) == (CompiledInlineTier.OverflowBit | keyLen))
                    {
                        int ovServed = TryServeGen2OverflowCompact(gen2, ref slotRef, nameLen, qtypeClass, keyFlags, query, responseBuffer);
                        if (ovServed >= 0) return ovServed;
                        if (ovServed == -2) return TryGetCachedFallback(query, responseBuffer);
                    }
                }
                idx = (idx + 1) & mask;
            }
        }

        if (snap.Gen3 is not null)
            return TryGetCachedFallback(query, responseBuffer);

        if (DnsCacheSimd.HasEmbeddedZero(ref qnameRef, nameLen))
            return TryGetCachedFallback(query, responseBuffer);

        return 0;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private int ServeGen2InlineHitZeroCopy(
        ref byte slotRef,
        bool multiTtl,
        int respOff,
        ReadOnlySpan<byte> query,
        Span<byte> responseBuffer)
    {
        ref uint stateRef = ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffState));
        uint state = Volatile.Read(ref stateRef);
        if ((state & CacheEntryState.DeadMask) != 0u)
            return (state & CacheEntryState.Superseded) != 0u ? -2 : 0;

        long storedAt = Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffStoredAt));
        int ttlMs = Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffTtlMs));
        long now = Now;
        long elapsedMs = now - storedAt;
        if (elapsedMs >= (long)ttlMs)
            return HandleExpiredGen2InlineCompact(ref slotRef, multiTtl, respOff, query, responseBuffer);

        int respLen = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffRespLen));
        if (respLen > responseBuffer.Length) return 0;

        ref byte srcRef = ref Unsafe.Add(ref slotRef, respOff);
        ref byte dstRef = ref MemoryMarshal.GetReference(responseBuffer);
        DnsCacheSimd.CopyInlineResponse(ref srcRef, ref dstRef, respLen);

        // Stamp query ID and RD bit (read byte 2 from srcRef to avoid STLF hazard!).
        ref byte qRef = ref MemoryMarshal.GetReference(query);
        Unsafe.WriteUnaligned(ref dstRef, Unsafe.ReadUnaligned<ushort>(ref qRef));
        Unsafe.Add(ref dstRef, 2) = (byte)((Unsafe.Add(ref srcRef, 2) & 0xFE) | (Unsafe.Add(ref qRef, 2) & 0x01));

        // Age TTLs inline (elapsedMs < ttlMs <= int.MaxValue, so (uint)elapsedMs / 1000u cannot overflow!).
        if (elapsedMs >= 1000L)
        {
            if (!multiTtl)
            {
                uint ttlPair = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffInlineTtlPair));
                if (ttlPair != 0u)
                {
                    uint ageSeconds = (uint)elapsedMs / 1000u;
                    AgeSingleTtlFromSrcBranchless(ref srcRef, ref dstRef, (nuint)(ttlPair & 0xFFFFu), ageSeconds);
                    nuint off1 = (nuint)(ttlPair >> 16);
                    if (off1 != 0) AgeSingleTtlFromSrcBranchless(ref srcRef, ref dstRef, off1, ageSeconds);
                }
            }
            else
            {
                AgeGen2InlineMultiTtls(ref slotRef, responseBuffer[..respLen], (uint)elapsedMs / 1000u);
            }
        }

        _hits.Increment();
        DnsCacheOptions opts = _options;
        if (((ulong)(uint)opts.KeepFreshCount | (ulong)opts.RefreshAgeSeconds | (state & CacheEntryState.OriginMask)) != 0UL)
            HandlePostHitFeaturesSlow(ref slotRef, state, now, query);
        return respLen;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void HandlePostHitFeaturesSlow(ref byte slotRef, uint state, long now, ReadOnlySpan<byte> query)
    {
        ref uint stateRef = ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffState));
        long storedAt = Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffStoredAt));
        if (_options.KeepFreshCount > 0)
            CacheEntryState.RecordUse(ref stateRef, state);
        if ((state & CacheEntryState.OriginMask) != 0u && Metrics is { } m)
            RecordSavedIfEligible(ref stateRef, state, storedAt, Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffReplacedOffsetMs)), now, m);
        if (_options.RefreshAgeSeconds > 0)
        {
            long expiresAt = storedAt + (long)Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffTtlMs));
            TryTriggerRefreshAheadCompact(ref slotRef, storedAt, expiresAt, now, query);
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void AgeGen2InlineMultiTtls(ref byte slotRef, Span<byte> response, uint ageSeconds)
    {
        int ttlCount = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.HeaderSize));
        ReadOnlySpan<ushort> ttls = MemoryMarshal.Cast<byte, ushort>(
            MemoryMarshal.CreateReadOnlySpan(ref Unsafe.Add(ref slotRef, CompiledInlineTier.HeaderSize + 2), ttlCount << 1));
        AgeTtls(response, ttls, ageSeconds);
    }

    /// <summary>
    /// Fast zero-copy Gen 2 overflow match and serve (for multi-record/EDNS responses &gt; 96 bytes).
    /// Returns &gt;0 on hit, 0 on definite miss/unservable, -1 if key did not match, -2 if superseded.
    /// </summary>
    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private int TryServeGen2OverflowCompact(
        CompiledInlineTier gen2,
        ref byte slotRef,
        int nameLen,
        uint qtypeClass,
        byte keyFlags,
        ReadOnlySpan<byte> query,
        Span<byte> responseBuffer)
    {
        int keyLen = nameLen + 5;
        ushort ovFlags = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffOverflowFlags));
        uint slabOff = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffOverflowSlabOffset));
        ref byte qnameRef = ref Unsafe.Add(ref MemoryMarshal.GetReference(query), DnsHeader.Size);
        int respStart;

        if ((ovFlags & CompiledInlineTier.OverflowInlineKeyFlag) != 0)
        {
            ref byte storedKeyRef = ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffOverflowInlineKey);
            if (Unsafe.Add(ref storedKeyRef, (nuint)(nameLen + 4)) != keyFlags) return -1;
            if (!EqualsOverflowQuestion(ref storedKeyRef, ref qnameRef, nameLen, qtypeClass)) return -1;
            respStart = (int)slabOff;
        }
        else
        {
            ref byte storedKeyRef = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(gen2.OverflowSlab), (nuint)slabOff);
            if (Unsafe.Add(ref storedKeyRef, (nuint)(nameLen + 4)) != keyFlags) return -1;
            if (!EqualsOverflowQuestion(ref storedKeyRef, ref qnameRef, nameLen, qtypeClass)) return -1;
            respStart = (int)slabOff + keyLen;
        }

        ref uint stateRef = ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffState));
        uint state = Volatile.Read(ref stateRef);
        if ((state & CacheEntryState.DeadMask) != 0u)
            return (state & CacheEntryState.Superseded) != 0u ? -2 : 0;

        long storedAt = Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffStoredAt));
        int ttlMs = Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffTtlMs));
        long expiresAt = storedAt + (long)ttlMs;
        long now = Now;
        int respLen = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffRespLen));
        int ttlCount = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffOverflowTtlCount));

        if (now >= expiresAt)
            return TryGetCachedFallback(query, responseBuffer);

        if (respLen > responseBuffer.Length) return 0;

        ref byte dstRef = ref MemoryMarshal.GetReference(responseBuffer);
        ref byte srcRef = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(gen2.OverflowSlab), (nuint)respStart);
        Unsafe.CopyBlockUnaligned(ref dstRef, ref srcRef, (uint)respLen);

        ref byte qRef = ref MemoryMarshal.GetReference(query);
        Unsafe.WriteUnaligned(ref dstRef, Unsafe.ReadUnaligned<ushort>(ref qRef));
        Unsafe.Add(ref dstRef, 2) = (byte)((Unsafe.Add(ref srcRef, 2) & 0xFE) | (Unsafe.Add(ref qRef, 2) & 0x01));

        long elapsedMs = now - storedAt;
        if (elapsedMs >= 1000L && ttlCount != 0)
        {
            uint ageSeconds = (uint)Math.Min(uint.MaxValue, (ulong)elapsedMs / 1000UL);
            ref byte ttlBaseRef = ref Unsafe.Add(ref srcRef, (nuint)respLen);
            uint maxOffset = (uint)respLen - 4u;
            for (int i = 0; i < ttlCount; i++)
            {
                uint offset = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref ttlBaseRef, (nuint)(i << 1)));
                if (offset <= maxOffset) AgeSingleTtlFromSrcBranchless(ref srcRef, ref dstRef, offset, ageSeconds);
            }
        }

        _hits.Increment();
        if (_options.KeepFreshCount > 0)
            CacheEntryState.RecordUse(ref stateRef, state);
        if ((state & CacheEntryState.OriginMask) != 0u && Metrics is { } m)
            RecordSavedIfEligible(ref stateRef, state, storedAt, Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffReplacedOffsetMs)), now, m);
        if (_options.RefreshAgeSeconds > 0)
            TryTriggerRefreshAheadCompact(ref slotRef, storedAt, expiresAt, now, query);
        return respLen;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool EqualsOverflowQuestion(ref byte storedRef, ref byte queryQNameRef, int nameLen, uint qtypeClass)
    {
        if (Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref storedRef, (nuint)nameLen)) != qtypeClass) return false;
        if (Sse2.IsSupported && nameLen >= 16)
        {
            nuint off = 0;
            nuint limit = (nuint)(nameLen - 16);
            while (off < limit)
            {
                Vector128<byte> qv = Vector128.LoadUnsafe(ref Unsafe.Add(ref queryQNameRef, off));
                Vector128<byte> sv = Vector128.LoadUnsafe(ref Unsafe.Add(ref storedRef, off));
                if (qv != sv && DnsCacheSimd.FoldAscii128(qv) != sv)
                    return false;
                off += 16;
            }
            Vector128<byte> qTail = Vector128.LoadUnsafe(ref Unsafe.Add(ref queryQNameRef, limit));
            Vector128<byte> sTail = Vector128.LoadUnsafe(ref Unsafe.Add(ref storedRef, limit));
            return qTail == sTail || DnsCacheSimd.FoldAscii128(qTail) == sTail;
        }
        for (int i = 0; i < nameLen; i++)
        {
            byte b = Unsafe.Add(ref queryQNameRef, i);
            if ((uint)(b - 'A') <= 25u) b |= 0x20;
            if (b != Unsafe.Add(ref storedRef, i)) return false;
        }
        return true;
    }

    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private int TryGetCachedFallback(ReadOnlySpan<byte> query, Span<byte> responseBuffer)
    {
        Span<byte> key = stackalloc byte[MaxKeyLength];
        return TryBuildKey(query, key, out int keyLength)
            ? Lookup(key[..keyLength], query, responseBuffer, LookupMode.Normal, allowRefresh: true)
            : 0;
    }

    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private int LookupWithOverlayCompact(
        CacheSnapshot snap,
        uint hash,
        int nameLen,
        uint qtypeClass,
        byte keyFlags,
        ReadOnlySpan<byte> query,
        Span<byte> responseBuffer)
    {
        Span<byte> key = stackalloc byte[MaxKeyLength];
        ref byte qnameRef = ref Unsafe.Add(ref MemoryMarshal.GetReference(query), DnsHeader.Size);
        ref byte dstKeyRef = ref MemoryMarshal.GetReference(key);
        int keyLen = nameLen + 5;
        if (Sse2.IsSupported && nameLen >= 16)
        {
            nuint off = 0;
            nuint limit = (nuint)(nameLen - 16);
            while (off < limit)
            {
                DnsCacheSimd.FoldAscii128(Vector128.LoadUnsafe(ref Unsafe.Add(ref qnameRef, off))).StoreUnsafe(ref Unsafe.Add(ref dstKeyRef, off));
                off += 16;
            }
            DnsCacheSimd.FoldAscii128(Vector128.LoadUnsafe(ref Unsafe.Add(ref qnameRef, limit))).StoreUnsafe(ref Unsafe.Add(ref dstKeyRef, limit));
        }
        else
        {
            for (int i = 0; i < nameLen; i++)
            {
                byte b = Unsafe.Add(ref qnameRef, i);
                if ((uint)(b - 'A') <= 25u) b |= 0x20;
                Unsafe.Add(ref dstKeyRef, i) = b;
            }
        }
        Unsafe.WriteUnaligned(ref Unsafe.Add(ref dstKeyRef, (nuint)nameLen), qtypeClass);
        Unsafe.Add(ref dstKeyRef, (nuint)(nameLen + 4)) = keyFlags;

        int res = LookupWithOverlay(snap, hash, key[..keyLen], query, responseBuffer, LookupMode.Normal, allowRefresh: true);
        if (res == 0)
        {
            for (int i = 0; i < nameLen - 1; i++)
            {
                if (Unsafe.Add(ref qnameRef, i) == 0)
                    return TryGetCachedFallback(query, responseBuffer);
            }
        }
        return res;
    }

    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private int HandleExpiredGen2InlineCompact(
        ref byte slotRef,
        bool multiTtl,
        int respOff,
        ReadOnlySpan<byte> query,
        Span<byte> responseBuffer)
    {
        Span<byte> key = stackalloc byte[MaxKeyLength];
        if (!TryBuildKey(query, key, out int keyLen)) return 0;
        uint hash = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffHash));
        uint state = Volatile.Read(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffState)));
        long storedAt = Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffStoredAt));
        long expiresAt = storedAt + (long)Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffTtlMs));
        return HandleExpiredGen2Inline(ref slotRef, multiTtl, respOff, state, storedAt, expiresAt, Now, hash, key[..keyLen], query, responseBuffer, LookupMode.Normal, allowRefresh: true);
    }

    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private void TryTriggerRefreshAheadCompact(
        ref byte slotRef,
        long storedAt,
        long expiresAt,
        long now,
        ReadOnlySpan<byte> query)
    {
        long refreshAge = ToMilliseconds(_options.RefreshAgeSeconds);
        if (refreshAge <= 0 || now - storedAt < refreshAge || _lifetime.IsCancellationRequested) return;
        ref int nextRefreshRef = ref Unsafe.As<byte, int>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffNextRefreshOffsetMs));
        int curRef = Volatile.Read(ref nextRefreshRef);
        if (curRef != int.MaxValue && now >= storedAt + (long)curRef
            && Interlocked.CompareExchange(ref nextRefreshRef, int.MaxValue, curRef) == curRef)
        {
            Span<byte> key = stackalloc byte[MaxKeyLength];
            if (!TryBuildKey(query, key, out int keyLen)) return;
            uint hash = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffHash));
            LaunchRefresh(hash, key[..keyLen], storedAt, expiresAt, query, CacheRefreshReason.Ahead);
        }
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
        return TryBuildKey(query, key, out int keyLength)
            ? Lookup(key[..keyLength], query, responseBuffer, LookupMode.Stale, allowRefresh: false)
            : 0;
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

        long now = NowExact;
        if (Volatile.Read(ref _entryCount) >= _options.MaxEntries) Evict();
        else Cleanup(now);

        ReadOnlySpan<byte> keySpan = key[..(PartitionPrefixLength + keyLength)];
        uint hash = HashKey(keySpan);
        PutEntry(hash, keySpan, response, now, now + ttl * 1000L, CacheRefreshReason.None, 0, carryUses: true, recordChange: false);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private int Lookup(ReadOnlySpan<byte> key, ReadOnlySpan<byte> query, Span<byte> responseBuffer, LookupMode mode, bool allowRefresh)
    {
        uint hash = HashKey(key);
        CacheSnapshot snap = _snapshot;
        if (snap.Overlay is null)
        {
            CompiledInlineTier? gen2 = snap.Gen2;
            if (gen2 is not null)
            {
                int res = LookupGen2Fast(gen2, hash, key, query, responseBuffer, mode, allowRefresh);
                if (res >= 0) return res;
                if (res == -2) return LookupRetryAfterSuperseded(hash, key, query, responseBuffer, mode, allowRefresh);
            }
            if (snap.Gen3 is { } gen3)
                return LookupGen3(gen3, hash, key, query, responseBuffer, mode, allowRefresh);
            return 0;
        }
        return LookupWithOverlay(snap, hash, key, query, responseBuffer, mode, allowRefresh);
    }

    /// <summary>
    /// Steady-state Gen 2 (1-hop 128B aligned inline table) lookup.
    /// Returns &gt;0 on hit, 0 on definite miss/unservable, -1 if absent in Gen 2, -2 if superseded by a concurrent write.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private int LookupGen2Fast(
        CompiledInlineTier gen2,
        uint hash,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> query,
        Span<byte> responseBuffer,
        LookupMode mode,
        bool allowRefresh)
    {
        int keyLen = key.Length;
        byte keyFlags = Unsafe.Add(ref MemoryMarshal.GetReference(key), keyLen - 1);
        ushort expectedCanonical = (ushort)((keyLen & CompiledInlineTier.KeyLenMask) | ((keyFlags & 7) << CompiledInlineTier.KeyFlagsShift) | CompiledInlineTier.CanonicalBit);

        ref byte baseRef = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(gen2.Slots), (nuint)gen2.BaseOffset);
        int mask = gen2.Mask;
        int idx = (int)hash & mask;
        while (true)
        {
            ref byte slotRef = ref Unsafe.Add(ref baseRef, (nuint)idx << CompiledInlineTier.SlotShift);
            uint bh = Unsafe.ReadUnaligned<uint>(ref slotRef);
            if (bh == 0u) return -1;
            if (bh == hash)
            {
                ushort klf = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffKeyLenAndFlags));
                if ((klf & CompiledInlineTier.CanonicalInlineCheckMask) == expectedCanonical)
                {
                    bool multiTtl = (klf & CompiledInlineTier.MultiTtlBit) != 0;
                    int respOff = !multiTtl
                        ? CompiledInlineTier.FixedInlineRespOffset
                        : CompiledInlineTier.HeaderSize + 2 + (Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.HeaderSize)) << 1);
                    if (MemoryMarshal.CreateReadOnlySpan(ref Unsafe.Add(ref slotRef, respOff + 12), keyLen - 1).SequenceEqual(key[..(keyLen - 1)]))
                    {
                        return ServeGen2InlineHit(ref slotRef, multiTtl, respOff, hash, key, query, responseBuffer, mode, allowRefresh);
                    }
                }
                else if ((klf & (CompiledInlineTier.OverflowBit | CompiledInlineTier.KeyLenMask)) == (CompiledInlineTier.OverflowBit | keyLen))
                {
                    if (gen2.MatchOverflowKey(ref slotRef, key))
                        return ServeGen2OverflowHit(gen2, ref slotRef, keyLen, hash, key, query, responseBuffer, mode, allowRefresh);
                }
            }
            idx = (idx + 1) & mask;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private int ServeGen2InlineHit(
        ref byte slotRef,
        bool multiTtl,
        int respOff,
        uint hash,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> query,
        Span<byte> responseBuffer,
        LookupMode mode,
        bool allowRefresh)
    {
        ref uint stateRef = ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffState));
        uint state = Volatile.Read(ref stateRef);
        if ((state & CacheEntryState.DeadMask) != 0u)
            return (state & CacheEntryState.Superseded) != 0u ? -2 : 0;

        long storedAt = Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffStoredAt));
        long expiresAt = storedAt + (long)Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffTtlMs));
        long now = Now;
        if (now >= expiresAt)
            return HandleExpiredGen2Inline(ref slotRef, multiTtl, respOff, state, storedAt, expiresAt, now, hash, key, query, responseBuffer, mode, allowRefresh);

        int respLen = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffRespLen));
        if (respLen > responseBuffer.Length) return 0;

        ref byte srcRef = ref Unsafe.Add(ref slotRef, respOff);
        ref byte dstRef = ref MemoryMarshal.GetReference(responseBuffer);
        DnsCacheSimd.CopyInlineResponse(ref srcRef, ref dstRef, respLen);

        // Stamp query ID and RD bit.
        ref byte qRef = ref MemoryMarshal.GetReference(query);
        Unsafe.WriteUnaligned(ref dstRef, Unsafe.ReadUnaligned<ushort>(ref qRef));
        Unsafe.Add(ref dstRef, 2) = (byte)((Unsafe.Add(ref srcRef, 2) & 0xFE) | (Unsafe.Add(ref qRef, 2) & 0x01));

        // Age TTLs inline.
        long elapsedMs = now - storedAt;
        if (elapsedMs >= 1000L)
        {
            if (!multiTtl)
            {
                uint ttlPair = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffInlineTtlPair));
                if (ttlPair != 0u)
                {
                    uint ageSeconds = (uint)Math.Min(uint.MaxValue, (ulong)elapsedMs / 1000UL);
                    AgeSingleTtlFromSrcBranchless(ref srcRef, ref dstRef, (nuint)(ttlPair & 0xFFFFu), ageSeconds);
                    nuint off1 = (nuint)(ttlPair >> 16);
                    if (off1 != 0) AgeSingleTtlFromSrcBranchless(ref srcRef, ref dstRef, off1, ageSeconds);
                }
            }
            else
            {
                uint ageSeconds = (uint)Math.Min(uint.MaxValue, (ulong)elapsedMs / 1000UL);
                int ttlCount = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.HeaderSize));
                ReadOnlySpan<ushort> ttls = MemoryMarshal.Cast<byte, ushort>(
                    MemoryMarshal.CreateReadOnlySpan(ref Unsafe.Add(ref slotRef, CompiledInlineTier.HeaderSize + 2), ttlCount << 1));
                AgeTtls(responseBuffer[..respLen], ttls, ageSeconds);
            }
        }

        if (mode == LookupMode.Normal)
        {
            _hits.Increment();
            if (_options.KeepFreshCount > 0)
                CacheEntryState.RecordUse(ref stateRef, state);
            if ((state & CacheEntryState.OriginMask) != 0u && Metrics is { } m)
                RecordSavedIfEligible(ref stateRef, state, storedAt, Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffReplacedOffsetMs)), now, m);
            if (allowRefresh && _options.RefreshAgeSeconds > 0)
                TryTriggerRefreshAhead(ref Unsafe.As<byte, int>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffNextRefreshOffsetMs)), storedAt, expiresAt, now, hash, key, query);
        }
        return respLen;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private int ServeGen2OverflowHit(
        CompiledInlineTier gen2,
        ref byte slotRef,
        int keyLen,
        uint hash,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> query,
        Span<byte> responseBuffer,
        LookupMode mode,
        bool allowRefresh)
    {
        ref uint stateRef = ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffState));
        uint state = Volatile.Read(ref stateRef);
        if ((state & CacheEntryState.DeadMask) != 0u)
            return (state & CacheEntryState.Superseded) != 0u ? -2 : 0;

        long storedAt = Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffStoredAt));
        int ttlMs = Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffTtlMs));
        int repOff = Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffReplacedOffsetMs));
        ref int nextRefreshRef = ref Unsafe.As<byte, int>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffNextRefreshOffsetMs));

        int respLen = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffRespLen));
        uint slabOff = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffOverflowSlabOffset));
        int ttlCount = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffOverflowTtlCount));
        ushort ovFlags = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffOverflowFlags));
        int respStart = (int)slabOff + ((ovFlags & CompiledInlineTier.OverflowInlineKeyFlag) != 0 ? 0 : keyLen);

        ReadOnlySpan<byte> storedResp = gen2.OverflowSlab.AsSpan(respStart, respLen);
        ReadOnlySpan<ushort> ttls = ttlCount == 0
            ? default
            : MemoryMarshal.Cast<byte, ushort>(gen2.OverflowSlab.AsSpan(respStart + respLen, ttlCount << 1));

        return ServeCommonEntry(ref stateRef, ref nextRefreshRef, state, storedAt, ttlMs, repOff, storedResp, ttls, hash, key, query, responseBuffer, mode, allowRefresh);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private int HandleExpiredGen2Inline(
        ref byte slotRef,
        bool multiTtl,
        int respOff,
        uint state,
        long storedAt,
        long expiresAt,
        long now,
        uint hash,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> query,
        Span<byte> responseBuffer,
        LookupMode mode,
        bool allowRefresh)
    {
        ref uint stateRef = ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffState));
        ref int nextRefreshRef = ref Unsafe.As<byte, int>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffNextRefreshOffsetMs));
        int ttlMs = (int)(expiresAt - storedAt);
        int repOff = Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffReplacedOffsetMs));
        int respLen = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffRespLen));
        ReadOnlySpan<byte> storedResp = MemoryMarshal.CreateReadOnlySpan(ref Unsafe.Add(ref slotRef, respOff), respLen);
        ReadOnlySpan<ushort> ttls;
        if (!multiTtl)
        {
            uint ttlPair = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffInlineTtlPair));
            int ttlCount = ttlPair == 0u ? 0 : (ttlPair >> 16) == 0u ? 1 : 2;
            ttls = ttlCount == 0
                ? default
                : MemoryMarshal.Cast<byte, ushort>(MemoryMarshal.CreateReadOnlySpan(ref Unsafe.Add(ref slotRef, CompiledInlineTier.OffInlineTtlPair), ttlCount << 1));
        }
        else
        {
            ttls = MemoryMarshal.Cast<byte, ushort>(MemoryMarshal.CreateReadOnlySpan(
                ref Unsafe.Add(ref slotRef, CompiledInlineTier.HeaderSize + 2),
                Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, CompiledInlineTier.HeaderSize)) << 1));
        }

        return ServeCommonEntry(ref stateRef, ref nextRefreshRef, state, storedAt, ttlMs, repOff, storedResp, ttls, hash, key, query, responseBuffer, mode, allowRefresh);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private int LookupRetryAfterSuperseded(uint hash, ReadOnlySpan<byte> key, ReadOnlySpan<byte> query, Span<byte> responseBuffer, LookupMode mode, bool allowRefresh)
    {
        CacheSnapshot snap = _snapshot;
        if (snap.Overlay is not null)
            return LookupWithOverlay(snap, hash, key, query, responseBuffer, mode, allowRefresh);
        if (snap.Gen2 is { } gen2)
        {
            int res = LookupGen2Fast(gen2, hash, key, query, responseBuffer, mode, allowRefresh);
            if (res >= 0) return res;
        }
        if (snap.Gen3 is { } gen3)
            return LookupGen3(gen3, hash, key, query, responseBuffer, mode, allowRefresh);
        return 0;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private int LookupWithOverlay(CacheSnapshot snap, uint hash, ReadOnlySpan<byte> key, ReadOnlySpan<byte> query, Span<byte> responseBuffer, LookupMode mode, bool allowRefresh)
    {
        ActiveOverlay ov = snap.Overlay!;
        if (ov.Gen1 is { } g1)
        {
            // Thread-local read probe counter triggers background batch-compilation once writes settle,
            // with zero shared-cache-line writes across concurrent reader threads!
            if ((++t_overlayProbeCounter & 2047u) == 0u)
                TryScheduleBackgroundCompile(g1);

            int eIdx = g1.TryFind(hash, key);
            if (eIdx >= 0)
            {
                ref ActiveTier.Entry e = ref g1.Entries[eIdx];
                uint st = Volatile.Read(ref e.State);
                if ((st & CacheEntryState.DeadMask) != 0u)
                {
                    if ((st & CacheEntryState.Deleted) != 0u) return 0;
                    // Rare concurrent overwrite race: retry from fresh snapshot.
                    return LookupRetryAfterSuperseded(hash, key, query, responseBuffer, mode, allowRefresh);
                }
                return ServeCommonEntry(
                    ref e.State, ref e.NextRefreshOffsetMs, st, e.StoredAt, e.TtlMs, e.ReplacedOffsetMs,
                    g1.GetResponseSpan(in e), g1.GetTtlSpan(in e), hash, key, query, responseBuffer, mode, allowRefresh);
            }
        }

        if (ov.Freezing is { } fr)
        {
            int eIdx = fr.TryFind(hash, key);
            if (eIdx >= 0)
            {
                ref ActiveTier.Entry e = ref fr.Entries[eIdx];
                uint st = Volatile.Read(ref e.State);
                if ((st & CacheEntryState.DeadMask) == 0u)
                {
                    return ServeCommonEntry(
                        ref e.State, ref e.NextRefreshOffsetMs, st, e.StoredAt, e.TtlMs, e.ReplacedOffsetMs,
                        fr.GetResponseSpan(in e), fr.GetTtlSpan(in e), hash, key, query, responseBuffer, mode, allowRefresh);
                }
                if ((st & CacheEntryState.Superseded) != 0u)
                    return LookupRetryAfterSuperseded(hash, key, query, responseBuffer, mode, allowRefresh);
                return 0;
            }
        }

        if (snap.Gen2 is { } gen2)
        {
            int res = LookupGen2Fast(gen2, hash, key, query, responseBuffer, mode, allowRefresh);
            if (res >= 0) return res;
            if (res == -2) return LookupRetryAfterSuperseded(hash, key, query, responseBuffer, mode, allowRefresh);
        }

        if (snap.Gen3 is { } gen3)
            return LookupGen3(gen3, hash, key, query, responseBuffer, mode, allowRefresh);

        return 0;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private int LookupGen3(CompiledArchiveTier gen3, uint hash, ReadOnlySpan<byte> key, ReadOnlySpan<byte> query, Span<byte> responseBuffer, LookupMode mode, bool allowRefresh)
    {
        if (!gen3.TryFind(hash, key, out int cIdx, out int bOff)) return 0;
        ref byte eRef = ref gen3.GetEntryRef(cIdx, bOff);
        ref uint stateRef = ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffState));
        uint st = Volatile.Read(ref stateRef);
        if ((st & CacheEntryState.DeadMask) != 0u)
            return (st & CacheEntryState.Superseded) != 0u ? LookupRetryAfterSuperseded(hash, key, query, responseBuffer, mode, allowRefresh) : 0;

        long storedAt = Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffStoredAt));
        int ttlMs = Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffTtlMs));
        int repOff = Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffReplacedOffsetMs));
        ref int nextRefreshRef = ref Unsafe.As<byte, int>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffNextRefreshOffsetMs));

        byte[] chunk = gen3.SlabChunks[cIdx];
        int keyLen = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffKeyLen));
        int respLen = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffRespLen));
        int ttlCount = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffTtlCount));
        ushort flags = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffFlags));
        int respStart = bOff + CompiledArchiveTier.EntryHeaderSize + ((flags & CompiledArchiveTier.FlagCanonical) != 0 ? 0 : keyLen);

        ReadOnlySpan<byte> storedResp = chunk.AsSpan(respStart, respLen);
        ReadOnlySpan<ushort> ttls = ttlCount == 0
            ? default
            : MemoryMarshal.Cast<byte, ushort>(chunk.AsSpan(respStart + respLen, ttlCount << 1));

        return ServeCommonEntry(ref stateRef, ref nextRefreshRef, st, storedAt, ttlMs, repOff, storedResp, ttls, hash, key, query, responseBuffer, mode, allowRefresh);
    }

    private int ServeCommonEntry(
        ref uint stateRef,
        ref int nextRefreshRef,
        uint state,
        long storedAt,
        int ttlMs,
        int replacedOffsetMs,
        ReadOnlySpan<byte> storedResp,
        ReadOnlySpan<ushort> ttls,
        uint hash,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> query,
        Span<byte> responseBuffer,
        LookupMode mode,
        bool allowRefresh)
    {
        long now = Now;
        long expiresAt = storedAt + (long)ttlMs;
        bool refresh = false;
        uint? staleTtl = null;

        if (now >= expiresAt)
        {
            long expiredFor = now - expiresAt;
            if (IsPastRetention(expiresAt, now, RetentionMilliseconds))
            {
                ExpireEntrySlow(ref stateRef);
                return 0;
            }
            if (mode == LookupMode.Normal && expiredFor < ToMilliseconds(_options.QuickReplyStaleSeconds))
                refresh = allowRefresh;
            else if (mode != LookupMode.Stale || expiredFor >= ToMilliseconds(_options.StaleSeconds))
                return 0;
            staleTtl = _options.StaleTtl;
        }
        else if (allowRefresh)
        {
            long refreshAge = ToMilliseconds(_options.RefreshAgeSeconds);
            refresh = refreshAge > 0 && now - storedAt >= refreshAge;
        }

        if (storedResp.Length > responseBuffer.Length) return 0;
        ref byte dstRef = ref MemoryMarshal.GetReference(responseBuffer);
        Unsafe.CopyBlockUnaligned(ref dstRef, ref MemoryMarshal.GetReference(storedResp), (uint)storedResp.Length);
        Span<byte> response = responseBuffer[..storedResp.Length];

        ref byte qRef = ref MemoryMarshal.GetReference(query);
        Unsafe.WriteUnaligned(ref dstRef, Unsafe.ReadUnaligned<ushort>(ref qRef));
        Unsafe.Add(ref dstRef, 2) = (byte)((Unsafe.Add(ref dstRef, 2) & 0xFE) | (Unsafe.Add(ref qRef, 2) & 0x01));

        if (staleTtl is uint cap)
        {
            CapTtls(response, ttls, cap);
        }
        else
        {
            long elapsedMs = now - storedAt;
            uint ageSeconds = elapsedMs <= 0 ? 0u : (uint)Math.Min(uint.MaxValue, (ulong)elapsedMs / 1000UL);
            AgeTtls(response, ttls, ageSeconds);
        }

        if (mode == LookupMode.Normal)
        {
            _hits.Increment();
            if (_options.KeepFreshCount > 0)
                CacheEntryState.RecordUse(ref stateRef, state);
            if (Metrics is { } metrics)
            {
                if (staleTtl is not null) metrics.CountSaved(CacheRefreshReason.Grace);
                else if ((state & CacheEntryState.OriginMask) != 0u)
                    RecordSavedIfEligible(ref stateRef, state, storedAt, replacedOffsetMs, now, metrics);
            }
        }

        bool startedRefresh = false;
        if (refresh && !_lifetime.IsCancellationRequested)
        {
            int curRef = Volatile.Read(ref nextRefreshRef);
            if (curRef != int.MaxValue && now >= storedAt + (long)curRef
                && Interlocked.CompareExchange(ref nextRefreshRef, int.MaxValue, curRef) == curRef)
            {
                startedRefresh = true;
                LaunchRefresh(hash, key, storedAt, expiresAt, query, staleTtl is null ? CacheRefreshReason.Ahead : CacheRefreshReason.Grace);
            }
        }
        if (!startedRefresh && staleTtl is not null)
        {
            Interlocked.Increment(ref _staleHits);
            Metrics?.CountStaleAnswer();
        }
        return storedResp.Length;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void ExpireEntrySlow(ref uint stateRef)
    {
        lock (_writeLock)
        {
            if (CacheEntryState.TryMarkDead(ref stateRef, CacheEntryState.Deleted))
            {
                _deleteVersion++;
                Interlocked.Decrement(ref _entryCount);
                Metrics?.CountExpired();
            }
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void RecordSavedIfEligible(ref uint stateRef, uint state, long storedAt, int replacedOffsetMs, long now, DnsTrafficMetrics metrics)
    {
        if ((state & CacheEntryState.SavedCounted) != 0u) return;
        if (now < storedAt + (long)replacedOffsetMs) return;
        if ((Interlocked.Or(ref stateRef, CacheEntryState.SavedCounted) & CacheEntryState.SavedCounted) == 0u)
            metrics.CountSaved(CacheEntryState.GetOrigin(state));
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void TryTriggerRefreshAhead(ref int nextRefreshRef, long storedAt, long expiresAt, long now, uint hash, ReadOnlySpan<byte> key, ReadOnlySpan<byte> query)
    {
        long refreshAge = ToMilliseconds(_options.RefreshAgeSeconds);
        if (refreshAge <= 0 || now - storedAt < refreshAge || _lifetime.IsCancellationRequested) return;
        int curRef = Volatile.Read(ref nextRefreshRef);
        if (curRef != int.MaxValue && now >= storedAt + (long)curRef
            && Interlocked.CompareExchange(ref nextRefreshRef, int.MaxValue, curRef) == curRef)
        {
            LaunchRefresh(hash, key, storedAt, expiresAt, query, CacheRefreshReason.Ahead);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void AgeSingleTtl(ref byte dstRef, uint offset, uint ageSeconds)
    {
        ref byte slot = ref Unsafe.Add(ref dstRef, (nuint)offset);
        uint raw = Unsafe.ReadUnaligned<uint>(ref slot);
        uint ttl = BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(raw) : raw;
        uint aged = ttl > ageSeconds ? ttl - ageSeconds : 0u;
        Unsafe.WriteUnaligned(ref slot, BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(aged) : aged);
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
            AgeSingleTtl(ref rRef, offset, ageSeconds);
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

    private void LaunchRefresh(uint keyHash, ReadOnlySpan<byte> key, long entryStoredAt, long oldExpiresAt, ReadOnlySpan<byte> query, CacheRefreshReason reason)
    {
        byte[] queryCopy = ArrayPool<byte>.Shared.Rent(query.Length);
        query.CopyTo(queryCopy);
        byte[] keyCopy = ArrayPool<byte>.Shared.Rent(key.Length);
        key.CopyTo(keyCopy);
        Interlocked.Increment(ref _activeRefreshes);
        Metrics?.CountRefresh(reason);
        _ = RefreshAsync(keyHash, keyCopy, key.Length, entryStoredAt, oldExpiresAt, queryCopy, query.Length, reason);
    }

    private async Task RefreshAsync(uint keyHash, byte[] keyBuffer, int keyLength, long entryStoredAt, long oldExpiresAt, byte[] queryBuffer, int queryLength, CacheRefreshReason reason)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(DnsMessage.MaxLength);
        bool storedReplacement = false;
        try
        {
            await Task.Yield();
            int length = await _inner.ForwardAsync(queryBuffer.AsMemory(0, queryLength), buffer.AsMemory(0, DnsMessage.MaxLength), _lifetime.Token).ConfigureAwait(false);
            ReadOnlySpan<byte> response = buffer.AsSpan(0, length);
            if (DnsHeader.TryRead(response, out _) && DnsMessageInfo.GetResponseCode(response) is DnsResponseCode.NoError or DnsResponseCode.NameError)
            {
                // After the grace cache, the old entry had expired: a later answer saves nothing more than the grace answer did.
                storedReplacement = Store(queryBuffer.AsSpan(0, queryLength), response, reason == CacheRefreshReason.Grace ? CacheRefreshReason.None : reason, oldExpiresAt);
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
            try
            {
                if (!storedReplacement && !_lifetime.IsCancellationRequested)
                {
                    UnlockNextRefreshAfterFailure(keyHash, keyBuffer.AsSpan(0, keyLength), entryStoredAt);
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(keyBuffer);
                ArrayPool<byte>.Shared.Return(queryBuffer);
                ArrayPool<byte>.Shared.Return(buffer);
                Interlocked.Decrement(ref _activeRefreshes);
            }
        }
    }

    private void UnlockNextRefreshAfterFailure(uint hash, ReadOnlySpan<byte> key, long expectedStoredAt)
    {
        long retryAt = NowExact + RefreshRetryMilliseconds;
        lock (_writeLock)
        {
            CacheSnapshot snap = _snapshot;
            if (snap.Overlay is { } ov)
            {
                if (ov.Gen1 is { } g1 && TryUnlockActive(g1, hash, key, expectedStoredAt, retryAt)) return;
                if (ov.Freezing is { } fr && TryUnlockActive(fr, hash, key, expectedStoredAt, retryAt)) return;
            }
            if (snap.Gen2 is { } g2)
            {
                int sIdx = g2.TryFindSlot(hash, key);
                if (sIdx >= 0)
                {
                    ref byte sRef = ref g2.GetSlotRef(sIdx);
                    if ((Volatile.Read(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffState))) & CacheEntryState.DeadMask) == 0u
                        && Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffStoredAt)) == expectedStoredAt)
                    {
                        Volatile.Write(ref Unsafe.As<byte, int>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffNextRefreshOffsetMs)), ClampOffsetMs(retryAt - expectedStoredAt));
                        return;
                    }
                }
            }
            if (snap.Gen3 is { } g3 && g3.TryFind(hash, key, out int cIdx, out int bOff))
            {
                ref byte eRef = ref g3.GetEntryRef(cIdx, bOff);
                if ((Volatile.Read(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffState))) & CacheEntryState.DeadMask) == 0u
                    && Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffStoredAt)) == expectedStoredAt)
                {
                    Volatile.Write(ref Unsafe.As<byte, int>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffNextRefreshOffsetMs)), ClampOffsetMs(retryAt - expectedStoredAt));
                }
            }
        }
    }

    private static bool TryUnlockActive(ActiveTier tier, uint hash, ReadOnlySpan<byte> key, long expectedStoredAt, long retryAt)
    {
        int eIdx = tier.TryFind(hash, key);
        if (eIdx < 0) return false;
        ref ActiveTier.Entry e = ref tier.Entries[eIdx];
        if ((Volatile.Read(ref e.State) & CacheEntryState.DeadMask) != 0u || e.StoredAt != expectedStoredAt) return false;
        Volatile.Write(ref e.NextRefreshOffsetMs, ClampOffsetMs(retryAt - expectedStoredAt));
        return true;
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
    private bool Store(ReadOnlySpan<byte> query, ReadOnlySpan<byte> response, CacheRefreshReason origin, long replacedExpiresAt)
    {
        if (response.Length > ushort.MaxValue || !DnsHeader.TryRead(response, out DnsHeader header) || header.IsTruncated) return false;
        DnsResponseCode code = DnsMessageInfo.GetResponseCode(response);
        if (code is not (DnsResponseCode.NoError or DnsResponseCode.NameError)) return false;
        Span<byte> key = stackalloc byte[MaxKeyLength];
        if (!TryBuildKey(query, key, out int keyLength)) return false;

        bool negative = code == DnsResponseCode.NameError || header.AnswerCount == 0;
        uint ttl = DnsMessageInfo.GetMinimumTtl(response, _options.MaxTtl);
        if (negative) ttl = header.AuthorityCount == 0 ? _options.DefaultNegativeTtl : Math.Min(ttl, _options.MaxNegativeTtl);
        else ttl = Math.Max(ttl, _options.MinTtl);
        if (ttl == 0) return false;

        long now = NowExact;
        if (Volatile.Read(ref _entryCount) >= _options.MaxEntries) Evict();
        else Cleanup(now);

        ReadOnlySpan<byte> keySpan = key[..keyLength];
        uint hash = HashKey(keySpan);
        bool newKey = PutEntry(hash, keySpan, response, now, now + ttl * 1000L, origin, replacedExpiresAt, carryUses: true, recordChange: true);
        Metrics?.CountStore(newKey);
        return true;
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
    [SkipLocalsInit]
    public int RefreshPopular()
    {
        if (_keyPrefixLength != 0) return 0;
        int top = _options.KeepFreshCount;
        int totalEntries = Volatile.Read(ref _entryCount);
        if (top <= 0 || totalEntries == 0 || _lifetime.IsCancellationRequested) return 0;
        long now = NowExact;

        CacheSnapshot snap = _snapshot;

        // Pass 1: lock-free scan to determine the top-N use-count threshold.
        uint threshold = (uint)KeepFreshMinimumUses;
        if (totalEntries > top)
        {
            var heap = new PriorityQueue<uint, uint>(top + 1);
            ScanUsesActive(snap.Overlay?.Gen1, heap, top);
            ScanUsesActive(snap.Overlay?.Freezing, heap, top);
            ScanUsesGen2(snap.Gen2, heap, top);
            ScanUsesGen3(snap.Gen3, heap, top);
            if (heap.Count == top) threshold = Math.Max(threshold, heap.Peek());
        }

        // Pass 2: collect popular entries expiring within the window.
        var toStart = new List<(uint Hash, byte[] KeyBuf, int KeyLen, long StoredAt, long ExpiresAt, byte[] QueryBuf, int QueryLen)>();
        Span<byte> queryScratch = stackalloc byte[MaxKeyLength + DnsHeader.Size + 11];
        Span<byte> keyScratch = stackalloc byte[MaxKeyLength];

        CollectPopularActive(snap.Overlay?.Gen1, threshold, now, top, queryScratch, toStart);
        CollectPopularActive(snap.Overlay?.Freezing, threshold, now, top, queryScratch, toStart);
        CollectPopularGen2(snap.Gen2, threshold, now, top, keyScratch, queryScratch, toStart);
        CollectPopularGen3(snap.Gen3, threshold, now, top, keyScratch, queryScratch, toStart);

        foreach (var item in toStart)
        {
            Interlocked.Increment(ref _activeRefreshes);
            Metrics?.CountRefresh(CacheRefreshReason.KeepFresh);
            _ = RefreshAsync(item.Hash, item.KeyBuf, item.KeyLen, item.StoredAt, item.ExpiresAt, item.QueryBuf, item.QueryLen, CacheRefreshReason.KeepFresh);
        }
        return toStart.Count;
    }

    private static void AddUseToHeap(uint uses, PriorityQueue<uint, uint> heap, int top)
    {
        if (uses < KeepFreshMinimumUses) return;
        if (heap.Count < top) heap.Enqueue(uses, uses);
        else if (uses > heap.Peek()) heap.EnqueueDequeue(uses, uses);
    }

    private static void ScanUsesActive(ActiveTier? tier, PriorityQueue<uint, uint> heap, int top)
    {
        if (tier is null) return;
        int used = tier.EntryCount;
        for (int i = 0; i < used; i++)
        {
            uint st = Volatile.Read(ref tier.Entries[i].State);
            if ((st & CacheEntryState.DeadMask) != 0u) continue;
            AddUseToHeap(CacheEntryState.GetUses(st), heap, top);
        }
    }

    private static void ScanUsesGen2(CompiledInlineTier? tier, PriorityQueue<uint, uint> heap, int top)
    {
        if (tier is null) return;
        for (int i = 0; i < tier.SlotCount; i++)
        {
            ref byte sRef = ref tier.GetSlotRef(i);
            if (Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffHash)) == 0u) continue;
            uint st = Volatile.Read(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffState)));
            if ((st & CacheEntryState.DeadMask) != 0u) continue;
            AddUseToHeap(CacheEntryState.GetUses(st), heap, top);
        }
    }

    private static void ScanUsesGen3(CompiledArchiveTier? tier, PriorityQueue<uint, uint> heap, int top)
    {
        if (tier is null) return;
        ref byte baseRef = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(tier.Buckets), (nuint)tier.BucketBaseOffset);
        for (int b = 0; b < tier.BucketCount; b++)
        {
            ref byte bRef = ref Unsafe.Add(ref baseRef, (nuint)b << CompiledArchiveTier.BucketShift);
            for (int s = 0; s < CompiledArchiveTier.SlotsPerBucket; s++)
            {
                if (Unsafe.Add(ref bRef, s) == 0) continue;
                ulong desc = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref bRef, 8 + (s << 3)));
                ref byte eRef = ref tier.GetEntryRef((int)((desc >> 23) & 0x1FFu), (int)((desc & 0x7F_FFFFu) << 3));
                uint st = Volatile.Read(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffState)));
                if ((st & CacheEntryState.DeadMask) != 0u) continue;
                AddUseToHeap(CacheEntryState.GetUses(st), heap, top);
            }
        }
    }

    private static void TryCollectPopularEntry(
        uint hash,
        uint state,
        long storedAt,
        long expiresAt,
        ref int nextRefreshRef,
        ReadOnlySpan<byte> key,
        uint threshold,
        long now,
        Span<byte> queryScratch,
        List<(uint Hash, byte[] KeyBuf, int KeyLen, long StoredAt, long ExpiresAt, byte[] QueryBuf, int QueryLen)> toStart)
    {
        if ((state & CacheEntryState.DeadMask) != 0u) return;
        if (CacheEntryState.GetUses(state) < threshold || now >= expiresAt) return;
        if (expiresAt - now > KeepFreshWindowMilliseconds) return;
        int curRef = Volatile.Read(ref nextRefreshRef);
        if (curRef == int.MaxValue || now < storedAt + (long)curRef) return;

        int qLen = WriteQueryFromKey(key, queryScratch);
        if (qLen <= 0) return;
        if (Interlocked.CompareExchange(ref nextRefreshRef, int.MaxValue, curRef) != curRef) return;

        byte[] qCopy = ArrayPool<byte>.Shared.Rent(qLen);
        queryScratch[..qLen].CopyTo(qCopy);
        byte[] kCopy = ArrayPool<byte>.Shared.Rent(key.Length);
        key.CopyTo(kCopy);
        toStart.Add((hash, kCopy, key.Length, storedAt, expiresAt, qCopy, qLen));
    }

    private static void CollectPopularActive(
        ActiveTier? tier, uint threshold, long now, int top, Span<byte> queryScratch,
        List<(uint Hash, byte[] KeyBuf, int KeyLen, long StoredAt, long ExpiresAt, byte[] QueryBuf, int QueryLen)> toStart)
    {
        if (tier is null || toStart.Count >= top) return;
        int used = tier.EntryCount;
        for (int i = 0; i < used && toStart.Count < top; i++)
        {
            ref ActiveTier.Entry e = ref tier.Entries[i];
            uint st = Volatile.Read(ref e.State);
            TryCollectPopularEntry(e.Hash, st, e.StoredAt, e.ExpiresAt, ref e.NextRefreshOffsetMs, tier.GetKeySpan(in e), threshold, now, queryScratch, toStart);
        }
    }

    private static void CollectPopularGen2(
        CompiledInlineTier? tier, uint threshold, long now, int top, Span<byte> keyScratch, Span<byte> queryScratch,
        List<(uint Hash, byte[] KeyBuf, int KeyLen, long StoredAt, long ExpiresAt, byte[] QueryBuf, int QueryLen)> toStart)
    {
        if (tier is null || toStart.Count >= top) return;
        for (int i = 0; i < tier.SlotCount && toStart.Count < top; i++)
        {
            ref byte sRef = ref tier.GetSlotRef(i);
            uint hash = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffHash));
            if (hash == 0u) continue;
            uint st = Volatile.Read(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffState)));
            if ((st & CacheEntryState.DeadMask) != 0u || CacheEntryState.GetUses(st) < threshold) continue;
            long storedAt = Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffStoredAt));
            long expiresAt = storedAt + (long)Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffTtlMs));
            if (now >= expiresAt || expiresAt - now > KeepFreshWindowMilliseconds) continue;
            tier.ReadSlotParts(i, keyScratch, out ReadOnlySpan<byte> key, out _, out _);
            ref int nextRefreshRef = ref Unsafe.As<byte, int>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffNextRefreshOffsetMs));
            TryCollectPopularEntry(hash, st, storedAt, expiresAt, ref nextRefreshRef, key, threshold, now, queryScratch, toStart);
        }
    }

    private static void CollectPopularGen3(
        CompiledArchiveTier? tier, uint threshold, long now, int top, Span<byte> keyScratch, Span<byte> queryScratch,
        List<(uint Hash, byte[] KeyBuf, int KeyLen, long StoredAt, long ExpiresAt, byte[] QueryBuf, int QueryLen)> toStart)
    {
        if (tier is null || toStart.Count >= top) return;
        ref byte baseRef = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(tier.Buckets), (nuint)tier.BucketBaseOffset);
        for (int b = 0; b < tier.BucketCount && toStart.Count < top; b++)
        {
            ref byte bRef = ref Unsafe.Add(ref baseRef, (nuint)b << CompiledArchiveTier.BucketShift);
            for (int s = 0; s < CompiledArchiveTier.SlotsPerBucket && toStart.Count < top; s++)
            {
                if (Unsafe.Add(ref bRef, s) == 0) continue;
                ulong desc = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref bRef, 8 + (s << 3)));
                uint hash = (uint)(desc >> 32);
                int cIdx = (int)((desc >> 23) & 0x1FFu);
                int bOff = (int)((desc & 0x7F_FFFFu) << 3);
                ref byte eRef = ref tier.GetEntryRef(cIdx, bOff);
                uint st = Volatile.Read(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffState)));
                if ((st & CacheEntryState.DeadMask) != 0u || CacheEntryState.GetUses(st) < threshold) continue;
                long storedAt = Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffStoredAt));
                long expiresAt = storedAt + (long)Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffTtlMs));
                if (now >= expiresAt || expiresAt - now > KeepFreshWindowMilliseconds) continue;
                tier.ReadEntryParts(cIdx, bOff, keyScratch, out ReadOnlySpan<byte> key, out _, out _);
                ref int nextRefreshRef = ref Unsafe.As<byte, int>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffNextRefreshOffsetMs));
                TryCollectPopularEntry(hash, st, storedAt, expiresAt, ref nextRefreshRef, key, threshold, now, queryScratch, toStart);
            }
        }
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
    public void RemoveExpired() => RemovePastRetention(NowExact);

    /// <summary>
    /// Applies the limits of <see cref="Options"/> now, for a limit that became lower. Without this call a lower limit
    /// applies only when a later response is stored, and the memory of the removed entries stays in use.
    /// </summary>
    /// <returns>False if another removal was in progress, so that this call did nothing: call it again. True in all other cases.</returns>
    public bool Trim()
    {
        if (Interlocked.Exchange(ref _evicting, 1) != 0) return false;
        try
        {
            long now = NowExact;
            long retention = RetentionMilliseconds;
            int limit = Math.Max(1, _options.MaxEntries);
            DnsTrafficMetrics? metrics = Metrics;

            lock (_writeLock)
            {
                CacheSnapshot snap = _snapshot;
                (CompiledInlineTier? newGen2, CompiledArchiveTier? newGen3, int liveCount) = BuildCompiledTiers(
                    snap.Gen2, snap.Overlay?.Gen1, snap.Overlay?.Freezing, snap.Gen3,
                    now, retention, filterPastRetention: true, maxLimit: limit, metrics, countMetrics: true);
                _structuralEpoch++;
                _deleteVersion++;
                PublishSnapshotUnderLock(liveCount == 0 ? CacheSnapshot.Empty : new CacheSnapshot(newGen2, null, newGen3));
                Volatile.Write(ref _entryCount, liveCount);
            }
            return true;
        }
        finally
        {
            Volatile.Write(ref _evicting, 0);
        }
    }

    /// <summary>The slots of all hash tables: the entries, and the room for more. For tests and diagnosis.</summary>
    public long HashTableCapacity => _snapshot.HashTableCapacity;

    /// <summary>The bytes of the tiers that hold the entries. For tests and diagnosis.</summary>
    public long AllocatedBytes => _snapshot.AllocatedBytes;

    /// <summary>
    /// True if the question name of a cache key matches the pattern. The key is one that <see cref="TakeChanges"/>,
    /// <see cref="Remove{TState}"/>, or a cache store gives, of a cache without partitions.
    /// </summary>
    [SkipLocalsInit]
    public static bool KeyMatches(ReadOnlySpan<byte> key, DnsNamePattern pattern)
    {
        ArgumentNullException.ThrowIfNull(pattern);
        if (pattern.MatchesAll) return true;
        int nameLength = key.Length - 5;
        Span<char> text = stackalloc char[DnsNameWire.MaxPresentationLength];
        return nameLength >= 0 && DnsNameWire.TryFormat(key[..nameLength], text, out int written, false) && pattern.IsMatch(text[..written]);
    }

    private void RemovePastRetention(long now)
    {
        long retention = RetentionMilliseconds;
        DnsTrafficMetrics? metrics = Metrics;

        lock (_writeLock)
        {
            CacheSnapshot snap = _snapshot;
            int removed = 0;
            removed += ExpireActive(snap.Overlay?.Gen1, now, retention);
            removed += ExpireActive(snap.Overlay?.Freezing, now, retention);
            removed += ExpireGen2(snap.Gen2, now, retention);
            removed += ExpireGen3(snap.Gen3, now, retention);
            if (removed > 0)
            {
                _deleteVersion++;
                Interlocked.Add(ref _entryCount, -removed);
                if (metrics is not null)
                    for (int i = 0; i < removed; i++) metrics.CountExpired();
                RefreshFastGen2UnderLock(_snapshot);
                CompactIfMostlyDeadUnderLock();
            }
        }
    }

    private static int ExpireActive(ActiveTier? tier, long now, long retention)
    {
        if (tier is null) return 0;
        int removed = 0;
        int used = tier.EntryCount;
        for (int i = 0; i < used; i++)
        {
            ref ActiveTier.Entry e = ref tier.Entries[i];
            if ((Volatile.Read(ref e.State) & CacheEntryState.DeadMask) != 0u) continue;
            if (IsPastRetention(e.ExpiresAt, now, retention) && CacheEntryState.TryMarkDead(ref e.State, CacheEntryState.Deleted))
            {
                tier.DecrementLiveCount();
                removed++;
            }
        }
        return removed;
    }

    private static int ExpireGen2(CompiledInlineTier? tier, long now, long retention)
    {
        if (tier is null) return 0;
        int removed = 0;
        for (int i = 0; i < tier.SlotCount; i++)
        {
            ref byte sRef = ref tier.GetSlotRef(i);
            if (Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffHash)) == 0u) continue;
            ref uint stRef = ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffState));
            if ((Volatile.Read(ref stRef) & CacheEntryState.DeadMask) != 0u) continue;
            long storedAt = Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffStoredAt));
            long exp = storedAt + (long)Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref sRef, CompiledInlineTier.OffTtlMs));
            if (IsPastRetention(exp, now, retention) && CacheEntryState.TryMarkDead(ref stRef, CacheEntryState.Deleted))
                removed++;
        }
        return removed;
    }

    private static int ExpireGen3(CompiledArchiveTier? tier, long now, long retention)
    {
        if (tier is null) return 0;
        int removed = 0;
        ref byte baseRef = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(tier.Buckets), (nuint)tier.BucketBaseOffset);
        for (int b = 0; b < tier.BucketCount; b++)
        {
            ref byte bRef = ref Unsafe.Add(ref baseRef, (nuint)b << CompiledArchiveTier.BucketShift);
            for (int s = 0; s < CompiledArchiveTier.SlotsPerBucket; s++)
            {
                if (Unsafe.Add(ref bRef, s) == 0) continue;
                ulong desc = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref bRef, 8 + (s << 3)));
                ref byte eRef = ref tier.GetEntryRef((int)((desc >> 23) & 0x1FFu), (int)((desc & 0x7F_FFFFu) << 3));
                ref uint stRef = ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffState));
                if ((Volatile.Read(ref stRef) & CacheEntryState.DeadMask) != 0u) continue;
                long storedAt = Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffStoredAt));
                long exp = storedAt + (long)Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref eRef, CompiledArchiveTier.OffTtlMs));
                if (IsPastRetention(exp, now, retention) && CacheEntryState.TryMarkDead(ref stRef, CacheEntryState.Deleted))
                    removed++;
            }
        }
        return removed;
    }

    /// <summary>
    /// Removes the entries past their grace period, then expired entries, then entries in slot order until the
    /// cache is 10 % below its limit.
    /// </summary>
    private void Evict()
    {
        if (Interlocked.Exchange(ref _evicting, 1) != 0) return;
        try
        {
            long now = NowExact;
            long retention = RetentionMilliseconds;
            int target = Math.Max(0, _options.MaxEntries - Math.Max(1, _options.MaxEntries / 10));
            DnsTrafficMetrics? metrics = Metrics;

            lock (_writeLock)
            {
                CacheSnapshot snap = _snapshot;
                (CompiledInlineTier? newGen2, CompiledArchiveTier? newGen3, int liveCount) = BuildCompiledTiers(
                    snap.Gen2, snap.Overlay?.Gen1, snap.Overlay?.Freezing, snap.Gen3,
                    now, retention, filterPastRetention: true, maxLimit: target, metrics, countMetrics: true);
                _structuralEpoch++;
                _deleteVersion++;
                PublishSnapshotUnderLock(liveCount == 0 ? CacheSnapshot.Empty : new CacheSnapshot(newGen2, null, newGen3));
                Volatile.Write(ref _entryCount, liveCount);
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
        // Let cancelled background refreshes and any background compile finish cleanly.
        for (int i = 0; i < 100 && (Volatile.Read(ref _activeRefreshes) > 0 || Volatile.Read(ref _bgCompiling) != 0); i++)
            await Task.Delay(10).ConfigureAwait(false);
        Clear();
        if (_ownsInner) await _inner.DisposeAsync().ConfigureAwait(false);
    }
}
