using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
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
/// With <see cref="DnsCacheOptions.StaleSeconds"/>, an expired response can be the answer when the upstream servers fail.
/// With <see cref="DnsCacheOptions.QuickReplyStaleSeconds"/> and <see cref="DnsCacheOptions.RefreshAgeSeconds"/>, a
/// cached response is the answer at once while a background query to the upstream servers refreshes it for the next
/// request. One refresh per entry runs at a time; the refresh does not use the caller's cancellation token.
/// </remarks>
public sealed class CachingDnsClient : IDnsClient
{
    private sealed class Entry
    {
        public required byte[] Response;
        public ushort[]? TtlOffsets;
        public long StoredAt;
        public long ExpiresAt;
        /// <summary>The earliest time for the next background refresh; a refresh moves it forward.</summary>
        public long NextRefreshAt;
        /// <summary>The answers from this entry, plus half of those of the entry it replaced: the use of the name, decaying.</summary>
        public long Uses;
        /// <summary>The background refresh that stored this entry, or <see cref="CacheRefreshReason.None"/>.</summary>
        public CacheRefreshReason Origin;
        /// <summary>For an entry from a background refresh: the expiry of the entry that it replaced.</summary>
        public long ReplacedExpiresAt;
        /// <summary>1 after the first answer that the entry it replaced could not have given (a request saved).</summary>
        public int SavedCounted;
    }

    /// <summary>The upstream path of the cache: a miss query without the stale fallback.</summary>
    private sealed class UpstreamClient(CachingDnsClient cache) : IDnsClient
    {
        public ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
            => cache.QueryUpstreamAsync(query, responseBuffer, cancellationToken);

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private enum LookupMode
    {
        /// <summary>A normal lookup: fresh entries, and stale entries inside the quick reply window.</summary>
        Normal,
        /// <summary>The upstream servers failed: also stale entries inside the grace period.</summary>
        Stale,
    }

    /// <summary>Compares key arrays by content and permits lookups with a span.</summary>
    private sealed class KeyComparer : IEqualityComparer<byte[]>, IAlternateEqualityComparer<ReadOnlySpan<byte>, byte[]>
    {
        private static readonly ulong s_seed = (ulong)Random.Shared.NextInt64();

        public bool Equals(byte[]? x, byte[]? y) => x.AsSpan().SequenceEqual(y);
        public int GetHashCode([DisallowNull] byte[] obj) => GetHashCode(obj.AsSpan());
        public bool Equals(ReadOnlySpan<byte> alternate, byte[] other) => alternate.SequenceEqual(other);
        public byte[] Create(ReadOnlySpan<byte> alternate) => alternate.ToArray();

        public int GetHashCode(ReadOnlySpan<byte> alternate)
        {
            if (Sse42.X64.IsSupported)
            {
                int len = alternate.Length;
                ulong h = s_seed ^ ((ulong)(uint)len * 0x9E3779B97F4A7C15UL);
                ref byte r = ref MemoryMarshal.GetReference(alternate);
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
                return (int)h;
            }
            var hash = new HashCode();
            hash.AddBytes(alternate);
            return hash.ToHashCode();
        }
    }

    internal const int MaxKeyLength = DnsName.MaxWireLength + 5;
    /// <summary>The wait after a failed background refresh before the next one for the same entry, in milliseconds.</summary>
    private const long RefreshRetryMilliseconds = 30_000;

    private readonly IDnsClient _inner;
    private readonly bool _ownsInner;
    private readonly DnsCacheOptions _options;
    private readonly TimeProvider _time;
    private readonly long _timestampFrequency;
    private readonly ConcurrentDictionary<byte[], Entry> _entries = new(new KeyComparer());
    private readonly ConcurrentDictionary<byte[], Entry>.AlternateLookup<ReadOnlySpan<byte>> _lookup;
    private readonly CancellationTokenSource _lifetime = new();
    /// <summary>The entries stored since the last <see cref="TakeChanges"/>, or null if the changes are not tracked.</summary>
    private volatile ConcurrentDictionary<byte[], Entry>? _changes;
    private long _misses, _staleHits, _refreshes, _refreshFailures;
    /// <summary>Hits, with one counter for each processor: each hit counts, and a shared counter would move one cache line between all cores.</summary>
    private readonly StripedCounter _hits = new();
    private long _nextCleanupAt;
    private int _evicting, _activeRefreshes;
    /// <summary>
    /// The number of entries, kept by each add and remove. <see cref="ConcurrentDictionary{TKey,TValue}.Count"/> takes every
    /// lock of the dictionary (up to 1024), which is too slow for each store. Every add and remove goes through
    /// <see cref="Put"/>, <see cref="TryRemoveKey"/> or <see cref="TryRemovePair"/> (or the expiry in a lookup), so it stays exact.
    /// </summary>
    private int _entryCount;

    /// <param name="inner">The client that answers cache misses.</param>
    /// <param name="options">Cache limits, or null for the defaults.</param>
    /// <param name="ownsInner">Dispose <paramref name="inner"/> together with this client.</param>
    public CachingDnsClient(IDnsClient inner, DnsCacheOptions? options = null, bool ownsInner = true)
        : this(inner, options, ownsInner, null)
    {
    }

    /// <param name="inner">The client that answers cache misses.</param>
    /// <param name="options">Cache limits, or null for the defaults.</param>
    /// <param name="ownsInner">Dispose <paramref name="inner"/> together with this client.</param>
    /// <param name="timeProvider">The clock, or null for the system clock. For tests.</param>
    public CachingDnsClient(IDnsClient inner, DnsCacheOptions? options, bool ownsInner, TimeProvider? timeProvider)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        _options = options ?? new DnsCacheOptions();
        _ownsInner = ownsInner;
        _time = timeProvider ?? TimeProvider.System;
        _timestampFrequency = _time.TimestampFrequency;
        _lookup = _entries.GetAlternateLookup<ReadOnlySpan<byte>>();
        Upstream = new UpstreamClient(this);
    }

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
    /// <see cref="Import"/> adds are not recorded. The default is false.
    /// </summary>
    public bool TrackChanges
    {
        get => _changes is not null;
        set => _changes = value ? _changes ?? new ConcurrentDictionary<byte[], Entry>(new KeyComparer()) : null;
    }

    /// <summary>
    /// Moves the responses stored since the last call to <paramref name="output"/>, one for each key, and forgets them.
    /// A response that was removed or replaced since it was stored is left out.
    /// </summary>
    /// <returns>The number of added responses.</returns>
    public int TakeChanges(ICollection<DnsCachedResponse> output)
    {
        ArgumentNullException.ThrowIfNull(output);
        ConcurrentDictionary<byte[], Entry>? changes = _changes;
        if (changes is null || changes.IsEmpty) return 0;
        long now = Now, unixNow = _time.GetUtcNow().ToUnixTimeMilliseconds();
        int added = 0;
        foreach (KeyValuePair<byte[], Entry> pair in changes)
        {
            // Removes the pair only if it is unchanged: a response stored during this call stays for the next call.
            if (!changes.TryRemove(pair)) continue;
            if (!_entries.TryGetValue(pair.Key, out Entry? current) || !ReferenceEquals(current, pair.Value)) continue;
            output.Add(new DnsCachedResponse(pair.Key, current.Response, unixNow - (now - current.StoredAt), unixNow - (now - current.ExpiresAt)));
            added++;
        }
        return added;
    }

    /// <summary>
    /// Adds a response from a store or from another server. The response is not added if it is past its grace period,
    /// or if the cache has a response for the key that was stored at the same time or later.
    /// </summary>
    /// <returns>True if the response was added.</returns>
    public bool Import(DnsCachedResponse response)
    {
        byte[]? key = response.Key, message = response.Response;
        if (key is null || key.Length is < 6 or > MaxKeyLength || message is null || !DnsHeader.TryRead(message, out _)) return false;
        if (response.ExpiresAt <= response.StoredAt) return false;
        long now = Now, unixNow = _time.GetUtcNow().ToUnixTimeMilliseconds();
        // The clocks of two servers can differ: a time in the future is now.
        long storedAt = now - Math.Max(0, unixNow - response.StoredAt);
        long expiresAt = now + Math.Clamp(response.ExpiresAt - unixNow, -(long.MaxValue / 4), (long)_options.MaxTtl * 1000);
        if (now >= expiresAt && IsPastRetention(expiresAt, now, RetentionMilliseconds)) return false;
        if (_lookup.TryGetValue(key, out Entry? existing) && existing.StoredAt >= storedAt) return false;
        if (Volatile.Read(ref _entryCount) >= _options.MaxEntries) Evict();
        Put(key, new Entry { Response = message, TtlOffsets = ExtractTtlOffsets(message), StoredAt = storedAt, ExpiresAt = expiresAt }, false);
        return true;
    }

    /// <summary>Adds or replaces an entry and keeps <see cref="_entryCount"/> exact.</summary>
    /// <param name="carryUses">Give the new entry half of the uses of the entry it replaces.</param>
    /// <returns>True if the key was new.</returns>
    private bool Put(byte[] key, Entry entry, bool carryUses)
    {
        while (true)
        {
            if (_entries.TryAdd(key, entry))
            {
                Interlocked.Increment(ref _entryCount);
                return true;
            }
            if (!_entries.TryGetValue(key, out Entry? previous)) continue;
            // The use of the name carries over to the new answer, halved, so that a name that is no longer asked for fades.
            if (carryUses) entry.Uses = Volatile.Read(ref previous.Uses) / 2;
            if (_entries.TryUpdate(key, entry, previous)) return false;
        }
    }

    /// <summary>Removes the key and keeps <see cref="_entryCount"/> exact.</summary>
    private bool TryRemoveKey(byte[] key)
    {
        if (!_entries.TryRemove(key, out _)) return false;
        Interlocked.Decrement(ref _entryCount);
        return true;
    }

    /// <summary>Removes the pair if the key still has this entry, and keeps <see cref="_entryCount"/> exact.</summary>
    private bool TryRemovePair(KeyValuePair<byte[], Entry> pair)
    {
        if (!_entries.TryRemove(pair)) return false;
        Interlocked.Decrement(ref _entryCount);
        return true;
    }

    /// <summary>Removes all entries.</summary>
    public void Clear()
    {
        // Not ConcurrentDictionary.Clear: an entry stored during the removal stays, and the kept count stays exact.
        foreach (byte[] key in _entries.Keys) TryRemoveKey(key);
    }

    /// <summary>Removes the entries of one name for all types.</summary>
    [SkipLocalsInit]
    public void Remove(DnsName name)
    {
        Span<byte> lower = stackalloc byte[DnsName.MaxWireLength];
        DnsNameWire.ToLower(name.Wire, lower);
        lower = lower[..name.WireLength];
        foreach (byte[] key in _entries.Keys)
            if (key.AsSpan(0, key.Length - 5).SequenceEqual(lower)) TryRemoveKey(key);
    }

    /// <summary>Removes the entries of the names that match the pattern, for all types.</summary>
    /// <returns>The number of removed entries.</returns>
    public int Remove(DnsNamePattern pattern) => Remove(pattern, null);

    /// <summary>Removes the entries of the names that match the pattern, for all types.</summary>
    /// <param name="removedKeys">Receives the keys of the removed entries, or null.</param>
    /// <returns>The number of removed entries.</returns>
    public int Remove(DnsNamePattern pattern, ICollection<byte[]>? removedKeys)
    {
        ArgumentNullException.ThrowIfNull(pattern);
        int removed = 0;
        if (pattern.MatchesAll)
        {
            // Not Clear: an entry stored during the removal stays, and the count is exact.
            foreach (byte[] key in _entries.Keys)
                if (TryRemoveKey(key))
                {
                    removed++;
                    removedKeys?.Add(key);
                }
            return removed;
        }
        Span<char> text = stackalloc char[DnsNameWire.MaxPresentationLength];
        foreach (byte[] key in _entries.Keys)
        {
            if (!DnsNameWire.TryFormat(key.AsSpan(0, key.Length - 5), text, out int written, false)) continue;
            if (pattern.IsMatch(text[..written]) && TryRemoveKey(key))
            {
                removed++;
                removedKeys?.Add(key);
            }
        }
        return removed;
    }

    /// <summary>The time in milliseconds of a monotonic clock.</summary>
    private long Now
    {
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        get
        {
            long timestamp = _time.GetTimestamp();
            long frequency = _timestampFrequency;
            if (frequency == 10_000_000L) return timestamp / 10_000L;
            return timestamp / frequency * 1000 + timestamp % frequency * 1000 / frequency;
        }
    }

    /// <summary>Seconds to milliseconds, with negative values as 0 and no overflow.</summary>
    private static long ToMilliseconds(long seconds) => seconds <= 0 ? 0 : seconds >= long.MaxValue / 1000 ? long.MaxValue / 2 : seconds * 1000;

    /// <summary>How long an expired entry stays, in milliseconds: the longer of the grace period and the quick reply window.</summary>
    public long RetentionMilliseconds => Math.Max(ToMilliseconds(_options.StaleSeconds), ToMilliseconds(_options.QuickReplyStaleSeconds));

    private static bool IsPastRetention(Entry entry, long now, long retention) => IsPastRetention(entry.ExpiresAt, now, retention);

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
        if (metrics is null) return TryBuildKey(query, key, out int keyLength) ? Lookup(key[..keyLength], query, responseBuffer, LookupMode.Normal) : 0;
        long start = DnsTrafficMetrics.SampleLookup() ? System.Diagnostics.Stopwatch.GetTimestamp() : 0;
        int length = TryBuildKey(query, key, out int measuredKeyLength) ? Lookup(key[..measuredKeyLength], query, responseBuffer, LookupMode.Normal) : 0;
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
        return TryBuildKey(query, key, out int keyLength) ? Lookup(key[..keyLength], query, responseBuffer, LookupMode.Stale) : 0;
    }

    private int Lookup(ReadOnlySpan<byte> key, ReadOnlySpan<byte> query, Span<byte> responseBuffer, LookupMode mode)
    {
        if (!_lookup.TryGetValue(key, out Entry? entry)) return 0;
        long now = Now;
        bool refresh = false;
        uint? staleTtl = null;
        if (now >= entry.ExpiresAt)
        {
            long expiredFor = now - entry.ExpiresAt;
            if (IsPastRetention(entry, now, RetentionMilliseconds))
            {
                if (_lookup.TryRemove(key, out _))
                {
                    Interlocked.Decrement(ref _entryCount);
                    Metrics?.CountExpired();
                }
                return 0;
            }
            // After an upstream failure, a stale answer starts no refresh: the upstream servers just failed.
            if (mode == LookupMode.Normal && expiredFor < ToMilliseconds(_options.QuickReplyStaleSeconds)) refresh = true;
            else if (mode != LookupMode.Stale || expiredFor >= ToMilliseconds(_options.StaleSeconds)) return 0;
            staleTtl = _options.StaleTtl;
        }
        else
        {
            long refreshAge = ToMilliseconds(_options.RefreshAgeSeconds);
            refresh = refreshAge > 0 && now - entry.StoredAt >= refreshAge;
        }

        byte[] stored = entry.Response;
        if (stored.Length > responseBuffer.Length) return 0;
        Unsafe.CopyBlockUnaligned(ref MemoryMarshal.GetReference(responseBuffer), ref MemoryMarshal.GetArrayDataReference(stored), (uint)stored.Length);
        Span<byte> response = responseBuffer[..stored.Length];
        // Restore the identifier and the RD bit of this query.
        ref byte rRef = ref MemoryMarshal.GetReference(response);
        ref byte qRef = ref MemoryMarshal.GetReference(query);
        Unsafe.WriteUnaligned(ref rRef, Unsafe.ReadUnaligned<ushort>(ref qRef));
        Unsafe.Add(ref rRef, 2) = (byte)((Unsafe.Add(ref rRef, 2) & 0xFE) | (Unsafe.Add(ref qRef, 2) & 0x01));
        if (staleTtl is uint ttl) CapTtls(response, entry.TtlOffsets, ttl);
        else
        {
            long elapsedMs = now - entry.StoredAt;
            uint ageSeconds = elapsedMs <= 0 ? 0u : (uint)Math.Min(uint.MaxValue, (ulong)elapsedMs / 1000UL);
            AgeTtls(response, entry.TtlOffsets, ageSeconds);
        }

        // A normal lookup that gives an answer is a hit, whichever caller made it (QueryAsync or a script through TryGetCached).
        if (mode == LookupMode.Normal)
        {
            _hits.Increment();
            CountUse(entry);
            if (Metrics is { } metrics)
            {
                // A request saved: without the feature, this answer would have waited for the upstream servers.
                if (staleTtl is not null) metrics.CountSaved(CacheRefreshReason.Grace);
                else if (entry.Origin != CacheRefreshReason.None && now >= entry.ReplacedExpiresAt
                    && Volatile.Read(ref entry.SavedCounted) == 0 && Interlocked.Exchange(ref entry.SavedCounted, 1) == 0)
                    metrics.CountSaved(entry.Origin);
            }
        }
        if (refresh) StartRefresh(entry, query, now, staleTtl is null ? CacheRefreshReason.Ahead : CacheRefreshReason.Grace);
        else if (staleTtl is not null)
        {
            Interlocked.Increment(ref _staleHits);
            Metrics?.CountStaleAnswer();
        }
        return stored.Length;
    }

    /// <summary>Below this many uses an entry counts each use; above it a sample of the uses.</summary>
    private const long ExactUses = 64;
    /// <summary>Above <see cref="ExactUses"/>, one use in this many counts, with this weight.</summary>
    private const int UseSampleRate = 16;
    [ThreadStatic] private static int t_useTick;

    /// <summary>
    /// Counts an answer from the entry. A popular entry is read by every core: a write for each answer would move its
    /// cache line between them. Above <see cref="ExactUses"/>, one answer in <see cref="UseSampleRate"/> adds
    /// <see cref="UseSampleRate"/>, which keeps the expected count.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void CountUse(Entry entry)
    {
        if (Volatile.Read(ref entry.Uses) < ExactUses) Interlocked.Increment(ref entry.Uses);
        else if ((++t_useTick & (UseSampleRate - 1)) == 0) Interlocked.Add(ref entry.Uses, UseSampleRate);
    }

    private static ushort[]? ExtractTtlOffsets(ReadOnlySpan<byte> response)
    {
        if (!DnsMessageReader.TryCreate(response, out DnsMessageReader reader)) return null;
        int total = reader.Header.AnswerCount + reader.Header.AuthorityCount + reader.Header.AdditionalCount;
        if (total == 0) return null;
        Span<ushort> stackOffsets = total <= 32 ? stackalloc ushort[32] : default;
        List<ushort>? heapOffsets = total > 32 ? new List<ushort>(total) : null;
        int count = 0;
        while (reader.TryReadRecord(out DnsRecordView record))
        {
            if (record.Type == DnsRecordType.OPT) continue;
            ushort off = (ushort)(record.DataOffset - 6);
            if (heapOffsets is not null) heapOffsets.Add(off);
            else stackOffsets[count++] = off;
        }
        if (heapOffsets is not null) return heapOffsets.Count == 0 ? null : [.. heapOffsets];
        return count == 0 ? null : stackOffsets[..count].ToArray();
    }

    /// <summary>Lowers the TTL of every record by the age of the cache entry.</summary>
    private static void AgeTtls(Span<byte> response, ushort[]? ttlOffsets, uint ageSeconds)
    {
        if (ageSeconds == 0 || ttlOffsets is null) return;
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

    private static void CapTtls(Span<byte> response, ushort[]? ttlOffsets, uint maxTtl)
    {
        if (ttlOffsets is null) return;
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

    /// <summary>Starts a background query that replaces the entry, unless a refresh of the entry already runs.</summary>
    private bool StartRefresh(Entry entry, ReadOnlySpan<byte> query, long now, CacheRefreshReason reason)
    {
        long next = Volatile.Read(ref entry.NextRefreshAt);
        if (now < next || Interlocked.CompareExchange(ref entry.NextRefreshAt, long.MaxValue, next) != next) return false;
        if (_lifetime.IsCancellationRequested) return false;
        // The caller's buffer is reused after this call: the refresh needs its own copy.
        byte[] copy = query.ToArray();
        Interlocked.Increment(ref _activeRefreshes);
        Metrics?.CountRefresh(reason);
        _ = RefreshAsync(entry, copy, reason);
        return true;
    }

    private async Task RefreshAsync(Entry entry, byte[] query, CacheRefreshReason reason)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(DnsMessage.MaxLength);
        try
        {
            await Task.Yield();
            int length = await _inner.ForwardAsync(query, buffer.AsMemory(0, DnsMessage.MaxLength), _lifetime.Token).ConfigureAwait(false);
            ReadOnlySpan<byte> response = buffer.AsSpan(0, length);
            if (DnsHeader.TryRead(response, out _) && DnsMessageInfo.GetResponseCode(response) is DnsResponseCode.NoError or DnsResponseCode.NameError)
            {
                // After the grace cache, the old entry had expired: a later answer saves nothing more than the grace answer did.
                Store(query, response, reason == CacheRefreshReason.Grace ? CacheRefreshReason.None : reason, entry.ExpiresAt);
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
            ArrayPool<byte>.Shared.Return(buffer);
            // A stored response replaces the entry. If the response was not stored (for example TTL 0), the entry stays
            // and must not stay locked: the next refresh waits only the retry delay.
            Volatile.Write(ref entry.NextRefreshAt, Now + RefreshRetryMilliseconds);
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

    private void Store(ReadOnlySpan<byte> query, ReadOnlySpan<byte> response, CacheRefreshReason origin, long replacedExpiresAt)
    {
        if (!DnsHeader.TryRead(response, out DnsHeader header) || header.IsTruncated) return;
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
        byte[] stored = key[..keyLength].ToArray();
        var entry = new Entry
        {
            Response = response.ToArray(), TtlOffsets = ExtractTtlOffsets(response), StoredAt = now, ExpiresAt = now + ttl * 1000L,
            Origin = origin, ReplacedExpiresAt = replacedExpiresAt,
        };
        bool newKey = Put(stored, entry, true);
        Metrics?.CountStore(newKey);
        // The writer of a shared store takes the change later: the answer to the client does not wait for the store.
        // A newer response of the same key replaces the older one, which then is not written.
        if (_changes is { } changes) changes[stored] = entry;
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
        int top = _options.KeepFreshCount;
        if (top <= 0 || _entries.IsEmpty || _lifetime.IsCancellationRequested) return 0;
        long now = Now;
        // The use count of the last of the most used entries: a heap of the top counts.
        long threshold = KeepFreshMinimumUses;
        if (Volatile.Read(ref _entryCount) > top)
        {
            var heap = new PriorityQueue<long, long>(top + 1);
            foreach (KeyValuePair<byte[], Entry> pair in _entries)
            {
                long uses = Volatile.Read(ref pair.Value.Uses);
                if (uses < KeepFreshMinimumUses) continue;
                if (heap.Count < top) heap.Enqueue(uses, uses);
                else if (uses > heap.Peek()) heap.EnqueueDequeue(uses, uses);
            }
            if (heap.Count == top) threshold = Math.Max(threshold, heap.Peek());
        }
        int started = 0;
        Span<byte> query = stackalloc byte[MaxKeyLength + DnsHeader.Size + 11];
        foreach (KeyValuePair<byte[], Entry> pair in _entries)
        {
            Entry entry = pair.Value;
            if (Volatile.Read(ref entry.Uses) < threshold || now >= entry.ExpiresAt) continue;
            long left = entry.ExpiresAt - now;
            if (left > KeepFreshWindowMilliseconds) continue;
            int length = WriteQueryFromKey(pair.Key, query);
            if (length > 0 && StartRefresh(entry, query[..length], now, CacheRefreshReason.KeepFresh)) started++;
            if (started >= top) break;
        }
        return started;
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

    private void RemovePastRetention(long now)
    {
        long retention = RetentionMilliseconds;
        DnsTrafficMetrics? metrics = Metrics;
        foreach (KeyValuePair<byte[], Entry> pair in _entries)
            if (IsPastRetention(pair.Value, now, retention) && TryRemovePair(pair)) metrics?.CountExpired();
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
            foreach (KeyValuePair<byte[], Entry> pair in _entries)
            {
                if (now >= pair.Value.ExpiresAt && TryRemovePair(pair)) metrics?.CountExpired();
                if (Volatile.Read(ref _entryCount) <= target) return;
            }
            foreach (KeyValuePair<byte[], Entry> pair in _entries)
            {
                if (TryRemoveKey(pair.Key)) metrics?.CountEvicted();
                if (Volatile.Read(ref _entryCount) <= target) break;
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
        if (_ownsInner) await _inner.DisposeAsync().ConfigureAwait(false);
    }
}
