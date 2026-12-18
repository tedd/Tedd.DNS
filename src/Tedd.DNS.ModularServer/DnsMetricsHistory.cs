using Tedd.DNS.Client;

namespace Tedd.DNS.Modular;

/// <summary>The traffic of one sample interval, with the size of the answer caches at its end.</summary>
/// <param name="End">The end of the interval (UTC).</param>
/// <param name="Seconds">The length of the interval.</param>
/// <param name="CacheEntries">The answers in all answer caches at the end of the interval.</param>
/// <param name="EmergencyEntries">The entries in the emergency cache at the end of the interval.</param>
public sealed record DnsMetricsSample(DateTimeOffset End, double Seconds, DnsTrafficInterval Traffic, int CacheEntries, int EmergencyEntries);

/// <summary>
/// A fixed history of <see cref="DnsMetricsSample"/>: one sample each <see cref="Interval"/>, for the last
/// <see cref="Capacity"/> intervals (24 hours by default). The history is in memory: a restart empties it.
/// </summary>
public sealed class DnsMetricsHistory
{
    public static readonly TimeSpan DefaultInterval = TimeSpan.FromSeconds(10);

    private readonly DnsMetricsSample?[] _ring;
    private readonly Lock _lock = new();
    private int _next, _count;
    private DateTimeOffset _lastEnd;

    public DnsMetricsHistory(DnsTrafficMetrics traffic, TimeSpan? interval = null, TimeSpan? length = null)
    {
        Traffic = traffic;
        Interval = interval ?? DefaultInterval;
        TimeSpan total = length ?? TimeSpan.FromHours(24);
        Capacity = Math.Max(2, (int)Math.Ceiling(total / Interval));
        _ring = new DnsMetricsSample?[Capacity];
        _lastEnd = DateTimeOffset.UtcNow;
    }

    /// <summary>The counters that the caches and upstream clients fill.</summary>
    public DnsTrafficMetrics Traffic { get; }
    public TimeSpan Interval { get; }
    public int Capacity { get; }

    /// <summary>Ends the current interval and keeps it as a sample.</summary>
    public DnsMetricsSample TakeSample(int cacheEntries, int emergencyEntries, DateTimeOffset? now = null)
    {
        DateTimeOffset end = now ?? DateTimeOffset.UtcNow;
        DnsTrafficInterval traffic = Traffic.TakeInterval();
        lock (_lock)
        {
            double seconds = Math.Max(0.001, (end - _lastEnd).TotalSeconds);
            _lastEnd = end;
            var sample = new DnsMetricsSample(end, seconds, traffic, cacheEntries, emergencyEntries);
            _ring[_next] = sample;
            _next = (_next + 1) % Capacity;
            if (_count < Capacity) _count++;
            return sample;
        }
    }

    /// <summary>The samples that end after <paramref name="since"/>, oldest first.</summary>
    public IReadOnlyList<DnsMetricsSample> GetSamples(DateTimeOffset since)
    {
        lock (_lock)
        {
            var result = new List<DnsMetricsSample>(_count);
            int start = (_next - _count + Capacity) % Capacity;
            for (int i = 0; i < _count; i++)
            {
                DnsMetricsSample? sample = _ring[(start + i) % Capacity];
                if (sample is not null && sample.End > since) result.Add(sample);
            }
            return result;
        }
    }

    /// <summary>The time of the oldest sample, or null without samples.</summary>
    public DateTimeOffset? Oldest
    {
        get
        {
            lock (_lock) return _count == 0 ? null : _ring[(_next - _count + Capacity) % Capacity]?.End;
        }
    }
}
