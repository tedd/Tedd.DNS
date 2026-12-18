using System.Diagnostics;
using System.Numerics;
using System.Runtime.CompilerServices;

namespace Tedd.DNS.Client;

/// <summary>
/// A latency histogram for one time interval, filled by many threads without locks. Times are in nanoseconds; the
/// buckets are logarithmic with four steps for each power of two (at most about 19 % from the true value).
/// </summary>
public sealed class LatencyRecorder
{
    internal const int BucketCount = 256;
    private long _count, _sum, _min = long.MaxValue, _max;
    private readonly long[] _buckets = new long[BucketCount];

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
        Interlocked.Increment(ref _count);
        Interlocked.Add(ref _sum, nanoseconds);
        Interlocked.Increment(ref _buckets[BucketOf(nanoseconds)]);
        long min = Volatile.Read(ref _min);
        while (nanoseconds < min)
        {
            long seen = Interlocked.CompareExchange(ref _min, nanoseconds, min);
            if (seen == min) break;
            min = seen;
        }
        long max = Volatile.Read(ref _max);
        while (nanoseconds > max)
        {
            long seen = Interlocked.CompareExchange(ref _max, nanoseconds, max);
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
        long count = Volatile.Read(ref _count);
        if (count == 0) return LatencySnapshot.Empty;
        int first = 0, last = BucketCount - 1;
        while (first < BucketCount && Volatile.Read(ref _buckets[first]) == 0) first++;
        while (last > first && Volatile.Read(ref _buckets[last]) == 0) last--;
        if (first == BucketCount) return LatencySnapshot.Empty;
        int[] counts = new int[last - first + 1];
        for (int i = 0; i < counts.Length; i++) counts[i] = (int)Math.Min(int.MaxValue, Volatile.Read(ref _buckets[first + i]));
        return new LatencySnapshot(count, Volatile.Read(ref _sum), Volatile.Read(ref _min), Volatile.Read(ref _max), first, counts);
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

/// <summary>
/// Counters and latencies of the DNS traffic of a server, which the answer caches and the upstream clients fill. A
/// sampler calls <see cref="TakeInterval"/> at a fixed interval to keep a history.
/// </summary>
public sealed class DnsTrafficMetrics
{
    /// <summary>One in this many cache lookups is timed: two clock reads cost more than a part of the lookup itself.</summary>
    public const int LookupSampleRate = 8;

    [ThreadStatic] private static int t_lookupTick;

    private LatencyRecorder _upstream = new(), _lookup = new();
    private long _upstreamFailures, _lookups, _hits, _staleAnswers, _inserted, _replaced, _expired, _evicted;
    private readonly long[] _refreshes = new long[4], _saved = new long[4];

    /// <summary>True for the lookups that are timed (one in <see cref="LookupSampleRate"/> on each thread).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool SampleLookup() => (++t_lookupTick & (LookupSampleRate - 1)) == 0;

    public void RecordUpstream(long startTimestamp, bool failed)
    {
        Volatile.Read(ref _upstream).RecordSince(startTimestamp);
        if (failed) Interlocked.Increment(ref _upstreamFailures);
    }

    public void RecordLookupTime(long startTimestamp) => Volatile.Read(ref _lookup).RecordSince(startTimestamp);
    public void CountLookup(bool hit)
    {
        Interlocked.Increment(ref _lookups);
        if (hit) Interlocked.Increment(ref _hits);
    }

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
        return new DnsTrafficInterval(upstream.ToSnapshot(), lookup.ToSnapshot(),
            Interlocked.Exchange(ref _upstreamFailures, 0), Interlocked.Exchange(ref _lookups, 0), Interlocked.Exchange(ref _hits, 0),
            Interlocked.Exchange(ref _staleAnswers, 0), Interlocked.Exchange(ref _inserted, 0), Interlocked.Exchange(ref _replaced, 0),
            Interlocked.Exchange(ref _expired, 0), Interlocked.Exchange(ref _evicted, 0),
            new CacheFeatureCounts(Interlocked.Exchange(ref _refreshes[1], 0), Interlocked.Exchange(ref _refreshes[2], 0), Interlocked.Exchange(ref _refreshes[3], 0)),
            new CacheFeatureCounts(Interlocked.Exchange(ref _saved[1], 0), Interlocked.Exchange(ref _saved[2], 0), Interlocked.Exchange(ref _saved[3], 0)));
    }
}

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
public sealed record DnsTrafficInterval(LatencySnapshot Upstream, LatencySnapshot Lookup, long UpstreamFailures, long Lookups, long Hits,
    long StaleAnswers, long Inserted, long Replaced, long Expired, long Evicted, CacheFeatureCounts Refreshes, CacheFeatureCounts Saved);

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
