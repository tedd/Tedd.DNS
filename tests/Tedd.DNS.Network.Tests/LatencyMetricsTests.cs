namespace Tedd.DNS.Network.Tests;

/// <summary>The latency histogram of the traffic metrics.</summary>
[TestClass]
public sealed class LatencyMetricsTests
{
    [TestMethod]
    public void Snapshot_GivesCountExtremesAverageAndPercentiles()
    {
        var recorder = new LatencyRecorder();
        for (int i = 1; i <= 100; i++) recorder.Record(i * 1_000_000L); // 1 ms to 100 ms
        LatencySnapshot snapshot = recorder.ToSnapshot();

        Assert.AreEqual(100, snapshot.Count);
        Assert.AreEqual(1_000_000L, snapshot.MinNanoseconds);
        Assert.AreEqual(100_000_000L, snapshot.MaxNanoseconds);
        Assert.AreEqual(50_500_000d, snapshot.AverageNanoseconds, 1);
        double p90 = snapshot.Percentile(0.9);
        Assert.IsTrue(p90 is > 90_000_000 * 0.8 and < 90_000_000 * 1.2, $"p90 {p90}");
        double p50 = snapshot.Percentile(0.5);
        Assert.IsTrue(p50 is > 50_000_000 * 0.8 and < 50_000_000 * 1.2, $"p50 {p50}");
    }

    [TestMethod]
    public void Merge_CombinesIntervals()
    {
        var metrics = new DnsTrafficMetrics();
        long start = System.Diagnostics.Stopwatch.GetTimestamp();
        metrics.RecordUpstream(start, failed: false);
        DnsTrafficInterval first = metrics.TakeInterval();
        metrics.RecordUpstream(start, failed: true);
        metrics.RecordUpstream(start, failed: false);
        DnsTrafficInterval second = metrics.TakeInterval();

        Assert.AreEqual(1, first.Upstream.Count);
        Assert.AreEqual(2, second.Upstream.Count);
        Assert.AreEqual(1, second.UpstreamFailures);
        LatencySnapshot merged = LatencySnapshot.Merge([first.Upstream, second.Upstream, LatencySnapshot.Empty]);
        Assert.AreEqual(3, merged.Count);
        Assert.AreEqual(Math.Min(first.Upstream.MinNanoseconds, second.Upstream.MinNanoseconds), merged.MinNanoseconds);
        Assert.AreEqual(0, metrics.TakeInterval().Upstream.Count);
    }

    [TestMethod]
    public void BucketOf_IsMonotonicAndValueOfIsNear()
    {
        int previous = -1;
        for (long v = 1; v < 1L << 40; v = v * 5 / 4 + 1)
        {
            int bucket = LatencyRecorder.BucketOf(v);
            Assert.IsGreaterThanOrEqualTo(previous, bucket);
            previous = bucket;
            double middle = LatencyRecorder.ValueOf(bucket);
            Assert.IsLessThanOrEqualTo(v * 0.2 + 1, Math.Abs(middle - v), $"{v} -> {middle}");
        }
    }
}
