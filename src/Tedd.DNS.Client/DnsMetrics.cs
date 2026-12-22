using System.Collections.Concurrent;
using System.Diagnostics;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Tedd.DNS.Client;

/// <summary>
/// A latency histogram for one time interval, filled by many threads without locks. Times are in nanoseconds; the
/// buckets are logarithmic with four steps for each power of two (at most about 19 % from the true value).
/// </summary>
public sealed class LatencyRecorder
{
    internal const int BucketCount = 256;
    // One shard for each processor (at most 16): a record writes only to the shard of its processor, so that records on many
    // cores do not move one cache line between them. A shard is one stride of a flat array: count, sum, min, max, padding,
    // then the buckets. The stride is a multiple of 16 longs (128 bytes).
    private const int CountIndex = 0, SumIndex = 1, MinIndex = 2, MaxIndex = 3, BucketsIndex = 16;
    private const int Stride = BucketsIndex + BucketCount;
    private const int MaxShards = 16;
    private static readonly int s_shardMask = (int)BitOperations.RoundUpToPowerOf2((uint)Math.Clamp(Environment.ProcessorCount, 1, MaxShards)) - 1;
    // The first shard starts one stride into the array: away from the array header and the object before it.
    private readonly long[] _data = CreateData();
    private int _hasData;

    /// <summary>True if no measurement has been recorded in this recorder yet.</summary>
    public bool IsEmpty => Volatile.Read(ref _hasData) == 0;

    private static long[] CreateData()
    {
        long[] data = new long[(s_shardMask + 2) * Stride];
        for (int shard = 1; shard <= s_shardMask + 1; shard++) data[shard * Stride + MinIndex] = long.MaxValue;
        return data;
    }

    /// <summary>The bucket of a time: two bits below the highest set bit give four steps in each power of two.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int BucketOf(long nanoseconds)
    {
        ulong v = (ulong)Math.Max(1, nanoseconds);
        int exponent = 63 - BitOperations.LeadingZeroCount(v);
        if (exponent < 2) return (int)v;
        return exponent * 4 + (int)((v >> (exponent - 2)) & 3);
    }

    /// <summary>The middle of a bucket in nanoseconds.</summary>
    public static double ValueOf(int bucket)
    {
        if (bucket < 8) return bucket;
        int exponent = bucket / 4;
        long low = (1L << exponent) + (bucket % 4) * (1L << (exponent - 2));
        return low + (1L << (exponent - 2)) / 2.0;
    }

    public void Record(long nanoseconds)
    {
        if (nanoseconds < 0) nanoseconds = 0;
        if (Volatile.Read(ref _hasData) == 0) Volatile.Write(ref _hasData, 1);
        ref long shard = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(_data),
            (nuint)(uint)((Thread.GetCurrentProcessorId() & s_shardMask) + 1) * Stride);
        Interlocked.Increment(ref Unsafe.Add(ref shard, CountIndex));
        Interlocked.Add(ref Unsafe.Add(ref shard, SumIndex), nanoseconds);
        Interlocked.Increment(ref Unsafe.Add(ref shard, BucketsIndex + BucketOf(nanoseconds)));
        ref long minRef = ref Unsafe.Add(ref shard, MinIndex);
        long min = Volatile.Read(ref minRef);
        while (nanoseconds < min)
        {
            long seen = Interlocked.CompareExchange(ref minRef, nanoseconds, min);
            if (seen == min) break;
            min = seen;
        }
        ref long maxRef = ref Unsafe.Add(ref shard, MaxIndex);
        long max = Volatile.Read(ref maxRef);
        while (nanoseconds > max)
        {
            long seen = Interlocked.CompareExchange(ref maxRef, nanoseconds, max);
            if (seen == max) break;
            max = seen;
        }
    }

    /// <summary>Records the time since <paramref name="startTimestamp"/> (<see cref="Stopwatch.GetTimestamp"/>).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void RecordSince(long startTimestamp) => Record(ElapsedNanoseconds(startTimestamp));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static long ElapsedNanoseconds(long startTimestamp)
    {
        long ticks = Stopwatch.GetTimestamp() - startTimestamp;
        return Stopwatch.Frequency == 1_000_000_000 ? ticks : (long)(ticks * (1_000_000_000.0 / Stopwatch.Frequency));
    }

    /// <summary>The recorded values. Call it after the recorder is no longer current; a late write may be lost.</summary>
    public LatencySnapshot ToSnapshot()
    {
        long count = 0, sum = 0, min = long.MaxValue, max = 0;
        long[] buckets = new long[BucketCount];
        for (int shard = Stride; shard < _data.Length; shard += Stride)
        {
            count += Volatile.Read(ref _data[shard + CountIndex]);
            sum += Volatile.Read(ref _data[shard + SumIndex]);
            min = Math.Min(min, Volatile.Read(ref _data[shard + MinIndex]));
            max = Math.Max(max, Volatile.Read(ref _data[shard + MaxIndex]));
            for (int i = 0; i < BucketCount; i++) buckets[i] += Volatile.Read(ref _data[shard + BucketsIndex + i]);
        }
        if (count == 0) return LatencySnapshot.Empty;
        int first = 0, last = BucketCount - 1;
        while (first < BucketCount && buckets[first] == 0) first++;
        while (last > first && buckets[last] == 0) last--;
        if (first == BucketCount) return LatencySnapshot.Empty;
        int[] counts = new int[last - first + 1];
        for (int i = 0; i < counts.Length; i++) counts[i] = (int)Math.Min(int.MaxValue, buckets[first + i]);
        return new LatencySnapshot(count, sum, min, max, first, counts);
    }
}

/// <summary>
/// The latency of the operations in an interval: count, sum, extremes, and a compact histogram for percentiles.
/// Snapshots of several intervals merge into one.
/// </summary>
public sealed class LatencySnapshot
{
    public static LatencySnapshot Empty { get; } = new(0, 0, 0, 0, 0, []);

    private readonly int _first;
    private readonly int[] _counts;

    internal LatencySnapshot(long count, long sumNanoseconds, long minNanoseconds, long maxNanoseconds, int first, int[] counts)
    {
        Count = count;
        SumNanoseconds = sumNanoseconds;
        MinNanoseconds = count == 0 ? 0 : minNanoseconds;
        MaxNanoseconds = maxNanoseconds;
        _first = first;
        _counts = counts;
    }

    public long Count { get; }
    public long SumNanoseconds { get; }
    public long MinNanoseconds { get; }
    public long MaxNanoseconds { get; }
    public double AverageNanoseconds => Count == 0 ? 0 : SumNanoseconds / (double)Count;

    /// <summary>The time below which the fraction <paramref name="quantile"/> (0 to 1) of the operations ended, in nanoseconds.</summary>
    public double Percentile(double quantile)
    {
        long total = 0;
        foreach (int c in _counts) total += c;
        if (total == 0) return 0;
        long rank = (long)Math.Ceiling(Math.Clamp(quantile, 0, 1) * total);
        if (rank < 1) rank = 1;
        long seen = 0;
        for (int i = 0; i < _counts.Length; i++)
        {
            seen += _counts[i];
            if (seen >= rank) return Math.Clamp(LatencyRecorder.ValueOf(_first + i), MinNanoseconds, MaxNanoseconds);
        }
        return MaxNanoseconds;
    }

    /// <summary>One snapshot of several, as if one recorder had recorded them all.</summary>
    public static LatencySnapshot Merge(IEnumerable<LatencySnapshot> snapshots)
    {
        long count = 0, sum = 0, min = long.MaxValue, max = 0;
        long[]? buckets = null;
        foreach (LatencySnapshot s in snapshots)
        {
            if (s.Count == 0) continue;
            buckets ??= new long[LatencyRecorder.BucketCount];
            count += s.Count;
            sum += s.SumNanoseconds;
            min = Math.Min(min, s.MinNanoseconds);
            max = Math.Max(max, s.MaxNanoseconds);
            for (int i = 0; i < s._counts.Length; i++) buckets[s._first + i] += s._counts[i];
        }
        if (buckets is null) return Empty;
        int first = 0, last = buckets.Length - 1;
        while (first < last && buckets[first] == 0) first++;
        while (last > first && buckets[last] == 0) last--;
        int[] counts = new int[last - first + 1];
        for (int i = 0; i < counts.Length; i++) counts[i] = (int)Math.Min(int.MaxValue, buckets[first + i]);
        return new LatencySnapshot(count, sum, min, max, first, counts);
    }
}

/// <summary>Why the answer cache refreshed an entry in the background.</summary>
public enum CacheRefreshReason : byte
{
    None = 0,
    /// <summary>Keep often used domains fresh: a popular entry shortly before its expiry, without a request.</summary>
    KeepFresh = 1,
    /// <summary>Refresh ahead of time: a request for an entry older than the refresh age, before its expiry.</summary>
    Ahead = 2,
    /// <summary>Serve from the grace cache: a request for an entry that expired a short time ago.</summary>
    Grace = 3,
}

/// <summary>Cctor-free TLS tick counter for <see cref="DnsTrafficMetrics.SampleLookup"/>.</summary>
internal static class DnsMetricsTls
{
    [ThreadStatic]
    internal static int LookupTick;
}

/// <summary>
/// Counters and latencies of the DNS traffic of a server, which the answer caches and the upstream clients fill. A
/// sampler calls <see cref="TakeInterval"/> at a fixed interval to keep a history.
/// </summary>
public sealed class DnsTrafficMetrics
{
    /// <summary>One in this many cache lookups is timed: two clock reads cost more than a part of the lookup itself.</summary>
    public const int LookupSampleRate = 8;

    private sealed class ServerState
    {
        public LatencyRecorder Latency = new();
        public long Failures;
    }

    private LatencyRecorder _upstream = new(), _lookup = new();
    private long _upstreamFailures, _staleAnswers, _inserted, _replaced, _expired, _evicted;
    // Lookups and hits share one exclusive 128B-padded slot per thread (one TLS read, one cache line!).
    private readonly StripedCounterPair _lookupAndHits = new();
    private long _lastLookups, _lastHits;
    private readonly long[] _refreshes = new long[4], _saved = new long[4];
    private readonly ConcurrentDictionary<string, ServerState> _servers = new(StringComparer.Ordinal);

    /// <summary>True for the lookups that are timed (one in <see cref="LookupSampleRate"/> on each thread).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool SampleLookup() => (++DnsMetricsTls.LookupTick & (LookupSampleRate - 1)) == 0;

    public void RecordUpstream(long startTimestamp, bool failed)
    {
        Volatile.Read(ref _upstream).RecordSince(startTimestamp);
        if (failed) Interlocked.Increment(ref _upstreamFailures);
    }

    /// <summary>Records one query sent to a specific forwarding upstream DNS server.</summary>
    public void RecordUpstreamServer(string server, long startTimestamp, bool failed)
    {
        ServerState state = _servers.GetOrAdd(server, static _ => new ServerState());
        Volatile.Read(ref state.Latency).RecordSince(startTimestamp);
        if (failed) Interlocked.Increment(ref state.Failures);
    }

    public void RecordLookupTime(long startTimestamp) => Volatile.Read(ref _lookup).RecordSince(startTimestamp);
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void CountLookup(bool hit) => _lookupAndHits.IncrementLookupAndOptionalHit(hit);

    public void CountStaleAnswer() => Interlocked.Increment(ref _staleAnswers);
    public void CountStore(bool newKey) => Interlocked.Increment(ref newKey ? ref _inserted : ref _replaced);
    public void CountExpired() => Interlocked.Increment(ref _expired);
    public void CountEvicted() => Interlocked.Increment(ref _evicted);
    public void CountRefresh(CacheRefreshReason reason) => Interlocked.Increment(ref _refreshes[(int)reason & 3]);

    /// <summary>
    /// Counts a request saved: an answer from the cache that without the feature would have waited for the upstream
    /// servers (a grace answer, or the first answer after the old entry's expiry from an entry that a refresh stored).
    /// </summary>
    public void CountSaved(CacheRefreshReason reason) => Interlocked.Increment(ref _saved[(int)reason & 3]);

    /// <summary>Ends the current interval: returns its values and starts a new one.</summary>
    public DnsTrafficInterval TakeInterval()
    {
        LatencyRecorder upstream = Interlocked.Exchange(ref _upstream, new LatencyRecorder());
        LatencyRecorder lookup = Interlocked.Exchange(ref _lookup, new LatencyRecorder());
        UpstreamServerSnapshot[] servers = TakeServerSnapshots();
        (long totalLookups, long totalHits) = _lookupAndHits.ReadBoth();
        long prevLookups = Interlocked.Exchange(ref _lastLookups, totalLookups);
        long prevHits = Interlocked.Exchange(ref _lastHits, totalHits);
        return new DnsTrafficInterval(upstream.ToSnapshot(), lookup.ToSnapshot(),
            Interlocked.Exchange(ref _upstreamFailures, 0), Math.Max(0, totalLookups - prevLookups), Math.Max(0, totalHits - prevHits),
            Interlocked.Exchange(ref _staleAnswers, 0), Interlocked.Exchange(ref _inserted, 0), Interlocked.Exchange(ref _replaced, 0),
            Interlocked.Exchange(ref _expired, 0), Interlocked.Exchange(ref _evicted, 0),
            new CacheFeatureCounts(Interlocked.Exchange(ref _refreshes[1], 0), Interlocked.Exchange(ref _refreshes[2], 0), Interlocked.Exchange(ref _refreshes[3], 0)),
            new CacheFeatureCounts(Interlocked.Exchange(ref _saved[1], 0), Interlocked.Exchange(ref _saved[2], 0), Interlocked.Exchange(ref _saved[3], 0)),
            servers);
    }

    private UpstreamServerSnapshot[] TakeServerSnapshots()
    {
        if (_servers.IsEmpty) return [];
        List<UpstreamServerSnapshot>? list = null;
        foreach (KeyValuePair<string, ServerState> entry in _servers)
        {
            ServerState state = entry.Value;
            if (Volatile.Read(ref state.Latency).IsEmpty && Volatile.Read(ref state.Failures) == 0) continue;
            LatencyRecorder recorder = Interlocked.Exchange(ref state.Latency, new LatencyRecorder());
            long failures = Interlocked.Exchange(ref state.Failures, 0);
            LatencySnapshot snapshot = recorder.ToSnapshot();
            if (snapshot.Count == 0 && failures == 0) continue;
            list ??= [];
            list.Add(new UpstreamServerSnapshot(entry.Key, snapshot, failures));
        }
        return list is null ? [] : [.. list];
    }
}

/// <summary>The latency and failure count of one forwarding upstream DNS server in an interval.</summary>
public sealed record UpstreamServerSnapshot(string Server, LatencySnapshot Latency, long Failures);

/// <summary>The traffic of one interval.</summary>
/// <param name="Upstream">The time of each query to the upstream servers (or of each resolution from the root servers).</param>
/// <param name="Lookup">The time of the sampled lookups in the answer cache.</param>
/// <param name="UpstreamFailures">Upstream queries that failed (no answer, or an error).</param>
/// <param name="Lookups">Lookups in the answer cache.</param>
/// <param name="Hits">Lookups that the cache answered.</param>
/// <param name="StaleAnswers">Expired answers sent after an upstream failure.</param>
/// <param name="Inserted">Answers for names and types that were not in the cache.</param>
/// <param name="Replaced">Answers that replaced an answer in the cache (a refresh or a new query after expiry).</param>
/// <param name="Expired">Answers removed after their time to live and grace period.</param>
/// <param name="Evicted">Answers removed because the cache was full.</param>
/// <param name="Refreshes">Background refreshes that started, for each feature.</param>
/// <param name="Saved">Requests saved for each feature: answers from the cache that without it would have waited for the upstream servers.</param>
/// <param name="UpstreamServers">The latency and failure counts of each forwarding upstream DNS server that answered or failed in this interval.</param>
public sealed record DnsTrafficInterval(LatencySnapshot Upstream, LatencySnapshot Lookup, long UpstreamFailures, long Lookups, long Hits,
    long StaleAnswers, long Inserted, long Replaced, long Expired, long Evicted, CacheFeatureCounts Refreshes, CacheFeatureCounts Saved,
    IReadOnlyList<UpstreamServerSnapshot>? UpstreamServers = null)
{
    public IReadOnlyList<UpstreamServerSnapshot> UpstreamServers { get; init; } = UpstreamServers ?? [];
}

/// <summary>A count for each background refresh feature of the answer cache.</summary>
public readonly record struct CacheFeatureCounts(long KeepFresh, long Ahead, long Grace)
{
    public long Total => KeepFresh + Ahead + Grace;
    public static CacheFeatureCounts operator +(CacheFeatureCounts a, CacheFeatureCounts b) => new(a.KeepFresh + b.KeepFresh, a.Ahead + b.Ahead, a.Grace + b.Grace);
}

/// <summary>Times the queries of an inner client into <see cref="DnsTrafficMetrics"/>.</summary>
public sealed class MeasuredDnsClient(IDnsClient inner, DnsTrafficMetrics metrics, bool ownsInner = true) : IDnsClient
{
    public IDnsClient Inner => inner;

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    public async ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
    {
        long start = Stopwatch.GetTimestamp();
        bool failed = true;
        try
        {
            int length = await inner.QueryAsync(query, responseBuffer, cancellationToken).ConfigureAwait(false);
            failed = CachingDnsClient.IsServerFailure(responseBuffer.Span[..length]);
            return length;
        }
        finally
        {
            // A query that the caller cancelled says nothing about the servers.
            if (!cancellationToken.IsCancellationRequested) metrics.RecordUpstream(start, failed);
        }
    }

    public ValueTask DisposeAsync() => ownsInner ? inner.DisposeAsync() : ValueTask.CompletedTask;
}
