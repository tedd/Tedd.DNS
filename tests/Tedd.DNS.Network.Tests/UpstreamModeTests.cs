using System.Diagnostics;
using System.Net;
using Tedd.DNS.Network.Tests.Infrastructure;

namespace Tedd.DNS.Network.Tests;

[TestClass]
public sealed class UpstreamModeTests
{
    public TestContext TestContext { get; set; } = null!;

    private sealed class DelayedClient(IPAddress answer, int delayMs, DnsResponseCode code = DnsResponseCode.NoError) : IDnsClient
    {
        private int _calls;
        public int Calls => Volatile.Read(ref _calls);

        public async ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _calls);
            if (delayMs > 0) await Task.Delay(delayMs, cancellationToken).ConfigureAwait(false);
            if (code == DnsResponseCode.NoError)
                return DnsResponses.WriteAddresses(query.Span, responseBuffer.Span, answer.GetAddressBytes(), 4, 60);
            DnsMessage request = DnsMessage.Parse(query.Span);
            DnsMessage response = DnsMessage.CreateResponse(request, code);
            return response.Write(responseBuffer.Span);
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class FailingClient(int delayMs = 0) : IDnsClient
    {
        private int _calls;
        public int Calls => Volatile.Read(ref _calls);

        public async ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _calls);
            if (delayMs > 0) await Task.Delay(delayMs, cancellationToken).ConfigureAwait(false);
            throw new DnsClientException("Simulated upstream failure.");
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    [TestMethod]
    public void TrafficMetrics_RecordsPerServerSnapshotsAndSkipsIdleServers()
    {
        var metrics = new DnsTrafficMetrics();
        long start = Stopwatch.GetTimestamp();
        metrics.RecordUpstreamServer("1.1.1.1", start, failed: false);
        metrics.RecordUpstreamServer("1.1.1.1", start, failed: false);
        metrics.RecordUpstreamServer("8.8.8.8", start, failed: true);

        DnsTrafficInterval first = metrics.TakeInterval();
        Assert.HasCount(2, first.UpstreamServers);

        UpstreamServerSnapshot cf = first.UpstreamServers.Single(s => s.Server == "1.1.1.1");
        Assert.AreEqual(2, cf.Latency.Count);
        Assert.AreEqual(0, cf.Failures);

        UpstreamServerSnapshot google = first.UpstreamServers.Single(s => s.Server == "8.8.8.8");
        Assert.AreEqual(1, google.Latency.Count);
        Assert.AreEqual(1, google.Failures);

        // Next interval with no traffic should return no per-server snapshots.
        DnsTrafficInterval second = metrics.TakeInterval();
        Assert.IsEmpty(second.UpstreamServers);
    }

    [TestMethod]
    public async Task FailoverMode_UsesPrimaryAndFailsOverToSecondaryWithMetrics()
    {
        var metrics = new DnsTrafficMetrics();
        var primary = new FailingClient();
        var secondary = new DelayedClient(IPAddress.Parse("10.0.0.2"), delayMs: 5);
        await using var client = new UpstreamDnsClient(
            [new NamedDnsClient("primary", primary), new NamedDnsClient("secondary", secondary)],
            DnsUpstreamMode.Failover,
            metrics,
            attempts: 1);

        DnsMessage response = await client.QueryAsync("host.test", DnsRecordType.A);
        Assert.AreEqual(DnsResponseCode.NoError, response.ResponseCode);
        Assert.AreEqual(IPAddress.Parse("10.0.0.2"), ((ARecordData)response.Answers[0].Data).Address);
        Assert.AreEqual(1, primary.Calls);
        Assert.AreEqual(1, secondary.Calls);

        DnsTrafficInterval interval = metrics.TakeInterval();
        UpstreamServerSnapshot p = interval.UpstreamServers.Single(s => s.Server == "primary");
        UpstreamServerSnapshot s2 = interval.UpstreamServers.Single(s => s.Server == "secondary");
        Assert.AreEqual(1, p.Latency.Count);
        Assert.AreEqual(1, p.Failures);
        Assert.AreEqual(1, s2.Latency.Count);
        Assert.AreEqual(0, s2.Failures);
    }

    [TestMethod]
    public async Task RoundRobinMode_SpreadsQueriesAcrossAllServersAndCollectsMetrics()
    {
        var metrics = new DnsTrafficMetrics();
        var first = new DelayedClient(IPAddress.Parse("10.0.0.1"), delayMs: 0);
        var second = new DelayedClient(IPAddress.Parse("10.0.0.2"), delayMs: 0);
        var third = new DelayedClient(IPAddress.Parse("10.0.0.3"), delayMs: 0);
        await using var client = new UpstreamDnsClient(
            [
                new NamedDnsClient("s1", first),
                new NamedDnsClient("s2", second),
                new NamedDnsClient("s3", third),
            ],
            DnsUpstreamMode.RoundRobin,
            metrics);

        for (int i = 0; i < 9; i++)
        {
            DnsMessage response = await client.QueryAsync("host.test", DnsRecordType.A);
            Assert.AreEqual(DnsResponseCode.NoError, response.ResponseCode);
        }

        Assert.AreEqual(3, first.Calls);
        Assert.AreEqual(3, second.Calls);
        Assert.AreEqual(3, third.Calls);

        DnsTrafficInterval interval = metrics.TakeInterval();
        Assert.HasCount(3, interval.UpstreamServers);
        foreach (UpstreamServerSnapshot snap in interval.UpstreamServers)
        {
            Assert.AreEqual(3, snap.Latency.Count);
            Assert.AreEqual(0, snap.Failures);
        }
    }

    [TestMethod]
    public async Task ParallelMode_ReturnsFastestAnswerAndStillCollectsMetricsForAllServers()
    {
        var metrics = new DnsTrafficMetrics();
        var fast = new DelayedClient(IPAddress.Parse("10.0.0.1"), delayMs: 10);
        var slow = new DelayedClient(IPAddress.Parse("10.0.0.2"), delayMs: 120);
        await using var client = new UpstreamDnsClient(
            [
                new NamedDnsClient("slow", slow),
                new NamedDnsClient("fast", fast),
            ],
            DnsUpstreamMode.Parallel,
            metrics);

        var sw = Stopwatch.StartNew();
        DnsMessage response = await client.QueryAsync("host.test", DnsRecordType.A);
        sw.Stop();

        Assert.AreEqual(DnsResponseCode.NoError, response.ResponseCode);
        Assert.AreEqual(IPAddress.Parse("10.0.0.1"), ((ARecordData)response.Answers[0].Data).Address);
        Assert.IsLessThan(100L, sw.ElapsedMilliseconds, $"Expected fast answer before slow server finished, took {sw.ElapsedMilliseconds} ms.");

        // Wait for the slower server to finish in the background so its metrics are recorded.
        await TestNet.WaitUntilAsync(() => slow.Calls == 1, "slow server called");
        await Task.Delay(180, TestContext.CancellationToken);

        DnsTrafficInterval interval = metrics.TakeInterval();
        Assert.HasCount(2, interval.UpstreamServers);
        UpstreamServerSnapshot fastSnap = interval.UpstreamServers.Single(s => s.Server == "fast");
        UpstreamServerSnapshot slowSnap = interval.UpstreamServers.Single(s => s.Server == "slow");
        Assert.AreEqual(1, fastSnap.Latency.Count);
        Assert.AreEqual(0, fastSnap.Failures);
        Assert.AreEqual(1, slowSnap.Latency.Count);
        Assert.AreEqual(0, slowSnap.Failures);
        Assert.IsGreaterThan(fastSnap.Latency.AverageNanoseconds, slowSnap.Latency.AverageNanoseconds);
    }

    [TestMethod]
    public async Task ParallelMode_FastServerFailureFallsBackToSlowerValidServer()
    {
        var metrics = new DnsTrafficMetrics();
        var fastServFail = new DelayedClient(IPAddress.Parse("10.0.0.1"), delayMs: 5, DnsResponseCode.ServerFailure);
        var slowerGood = new DelayedClient(IPAddress.Parse("10.0.0.2"), delayMs: 40, DnsResponseCode.NoError);
        await using var client = new UpstreamDnsClient(
            [
                new NamedDnsClient("bad", fastServFail),
                new NamedDnsClient("good", slowerGood),
            ],
            DnsUpstreamMode.Parallel,
            metrics);

        DnsMessage response = await client.QueryAsync("host.test", DnsRecordType.A);

        Assert.AreEqual(DnsResponseCode.NoError, response.ResponseCode);
        Assert.AreEqual(IPAddress.Parse("10.0.0.2"), ((ARecordData)response.Answers[0].Data).Address);

        DnsTrafficInterval interval = metrics.TakeInterval();
        UpstreamServerSnapshot badSnap = interval.UpstreamServers.Single(s => s.Server == "bad");
        UpstreamServerSnapshot goodSnap = interval.UpstreamServers.Single(s => s.Server == "good");
        Assert.AreEqual(1, badSnap.Failures);
        Assert.AreEqual(0, goodSnap.Failures);
    }

    [TestMethod]
    public async Task ParallelMode_AllServersReturnServerFailure_ReturnsFailureResponse()
    {
        var metrics = new DnsTrafficMetrics();
        var s1 = new DelayedClient(IPAddress.Parse("10.0.0.1"), delayMs: 5, DnsResponseCode.ServerFailure);
        var s2 = new DelayedClient(IPAddress.Parse("10.0.0.2"), delayMs: 15, DnsResponseCode.Refused);
        await using var client = new UpstreamDnsClient(
            [new NamedDnsClient("s1", s1), new NamedDnsClient("s2", s2)],
            DnsUpstreamMode.Parallel,
            metrics);

        DnsMessage response = await client.QueryAsync("host.test", DnsRecordType.A);
        Assert.IsTrue(response.ResponseCode is DnsResponseCode.ServerFailure or DnsResponseCode.Refused);

        DnsTrafficInterval interval = metrics.TakeInterval();
        Assert.HasCount(2, interval.UpstreamServers);
        Assert.IsTrue(interval.UpstreamServers.All(s => s.Failures == 1));
    }

    [TestMethod]
    public async Task ParallelMode_AllServersThrow_ThrowsDnsClientException()
    {
        var metrics = new DnsTrafficMetrics();
        var s1 = new FailingClient(5);
        var s2 = new FailingClient(15);
        await using var client = new UpstreamDnsClient(
            [new NamedDnsClient("s1", s1), new NamedDnsClient("s2", s2)],
            DnsUpstreamMode.Parallel,
            metrics);

        await Assert.ThrowsExactlyAsync<DnsClientException>(async () => await client.QueryAsync("host.test", DnsRecordType.A));

        DnsTrafficInterval interval = metrics.TakeInterval();
        Assert.HasCount(2, interval.UpstreamServers);
        Assert.IsTrue(interval.UpstreamServers.All(s => s.Failures == 1));
    }
}
