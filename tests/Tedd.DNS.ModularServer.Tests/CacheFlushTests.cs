using System.Net;
using static Tedd.DNS.ModularServer.Tests.TestHost;

namespace Tedd.DNS.ModularServer.Tests;

/// <summary><see cref="DnsNamePattern"/>, <see cref="CachingDnsClient.Remove(DnsNamePattern)"/>, and the cache flush of the server.</summary>
[TestClass]
public sealed class CacheFlushTests
{
    /// <summary>Answers each A question with 10.5.5.5.</summary>
    private sealed class Upstream : IAsyncDisposable
    {
        private readonly DnsServer _server;
        public int Requests;

        public Upstream()
        {
            _server = new DnsServer(new DelegateDnsHandler(request =>
            {
                Interlocked.Increment(ref Requests);
                DnsMessage response = DnsMessage.CreateResponse(request);
                if (request.Questions[0].Type == DnsRecordType.A) response.AddAnswer(IPAddress.Parse("10.5.5.5"), 300);
                return response;
            }), new DnsListenEndpoint(IPAddress.Loopback, 0, DnsListenProtocols.Udp));
            _server.Start();
        }

        public IPEndPoint EndPoint => _server.LocalEndPoints[0];
        public ValueTask DisposeAsync() => _server.DisposeAsync();
    }

    [TestMethod]
    [DataRow("*", "anything.example.org", true)]
    [DataRow("example.org", "example.org", true)]
    [DataRow("example.org", "EXAMPLE.org.", true)]
    [DataRow("example.org", "www.example.org", false)]
    [DataRow("*.example.org", "example.org", true)]
    [DataRow("*.example.org", "a.b.example.org", true)]
    [DataRow("*.example.org", "badexample.org", false)]
    [DataRow("ads*.example.org", "ads1.cdn.example.org", true)]
    [DataRow("ads*.example.org", "www.ads.example.org", false)]
    [DataRow("*tracker*", "my.tracker.net", true)]
    [DataRow("*tracker*", "example.net", false)]
    [DataRow("Example.ORG.", "example.org", true)]
    public void Pattern_Matches(string pattern, string name, bool expected) =>
        Assert.AreEqual(expected, DnsNamePattern.Parse(pattern).IsMatch(name));

    [TestMethod]
    [DataRow("")]
    [DataRow("   ")]
    [DataRow("exa mple.org")]
    [DataRow("a..b")]
    [DataRow(".example.org")]
    [DataRow("ex?mple.org")]
    public void Pattern_RejectsInvalidText(string text)
    {
        Assert.IsFalse(DnsNamePattern.TryParse(text, out _, out string? error));
        Assert.IsFalse(string.IsNullOrEmpty(error));
    }

    [TestMethod]
    public void Remove_RemovesTheMatchingNamesForAllTypesAndFlags()
    {
        var cache = new CachingDnsClient(new DelegateClient(), null);
        Store(cache, "www.example.org", DnsRecordType.A);
        Store(cache, "www.example.org", DnsRecordType.AAAA);
        Store(cache, "WWW.Example.org", DnsRecordType.A, dnssecOk: true);
        Store(cache, "example.org", DnsRecordType.A);
        Store(cache, "example.net", DnsRecordType.A);
        Assert.AreEqual(5, cache.Count);

        Assert.AreEqual(3, cache.Remove(DnsNamePattern.Parse("www.example.org")));
        Assert.AreEqual(2, cache.Count);
        Assert.AreEqual(1, cache.Remove(DnsNamePattern.Parse("*.example.org")));
        Assert.AreEqual(0, cache.Remove(DnsNamePattern.Parse("*.example.org")));
        Assert.AreEqual(1, cache.Remove(DnsNamePattern.All));
        Assert.AreEqual(0, cache.Count);
    }

    [TestMethod]
    public async Task Server_FlushesDirectly_AndOnAChangedRequestInTheStore()
    {
        await using var upstream = new Upstream();
        var io = new MemoryIoModule();
        // The servers of this test are upstream servers: the default mode resolves from the root servers.
        await io.SetConfigAsync(DnsConfigKeys.Resolution, DnsConfigKeys.ResolutionForward);
        await io.SetConfigAsync(DnsConfigKeys.Upstreams, upstream.EndPoint.ToString());
        // A request that is in the store before the start is old: it must not flush.
        await io.SetConfigAsync(DnsConfigKeys.CacheFlush, "old *");
        Assert.IsTrue(await ModularDnsServer.InstallDefaultScriptAsync(io));
        await using ModularDnsServer server = await StartAsync(io);

        async Task FillAsync()
        {
            foreach (string name in new[] { "a.example.org", "b.example.org", "other.test" })
                Assert.AreEqual("10.5.5.5", AddressOf(await AskAsync(server, name)));
        }

        await FillAsync();
        Assert.AreEqual(3, server.GetStatistics().CacheEntries);

        Assert.AreEqual(2, server.FlushCache(DnsNamePattern.Parse("*.example.org")));
        Assert.AreEqual(1, server.GetStatistics().CacheEntries);

        await FillAsync();
        await io.SetConfigAsync(DnsConfigKeys.CacheFlush, "n1 other.test");
        await server.PollAsync();
        Assert.AreEqual(2, server.GetStatistics().CacheEntries);

        // Another configuration change does not repeat the flush.
        await FillAsync();
        await io.SetConfigAsync(DnsConfigKeys.LogFlushSeconds, "6");
        await server.PollAsync();
        Assert.AreEqual(3, server.GetStatistics().CacheEntries);

        await io.SetConfigAsync(DnsConfigKeys.CacheFlush, "n2 *");
        await server.PollAsync();
        Assert.AreEqual(0, server.GetStatistics().CacheEntries);
    }

    [TestMethod]
    public async Task Server_CountsHitsAndRecordsMetrics_OnTheScriptForwardPath()
    {
        await using var upstream = new Upstream();
        var io = new MemoryIoModule();
        // The servers of this test are upstream servers: the default mode resolves from the root servers.
        await io.SetConfigAsync(DnsConfigKeys.Resolution, DnsConfigKeys.ResolutionForward);
        await io.SetConfigAsync(DnsConfigKeys.Upstreams, upstream.EndPoint.ToString());
        Assert.IsTrue(await ModularDnsServer.InstallDefaultScriptAsync(io));
        await using ModularDnsServer server = await StartAsync(io);
        server.TakeMetricsSample();

        for (int i = 0; i < 3; i++) Assert.AreEqual("10.5.5.5", AddressOf(await AskAsync(server, "metrics.example.org")));

        ModularServerStatistics statistics = server.GetStatistics();
        Assert.AreEqual(2, statistics.CacheHits);
        Assert.AreEqual(1, statistics.CacheMisses);

        DnsMetricsSample sample = server.TakeMetricsSample();
        Assert.AreEqual(3, sample.Traffic.Lookups);
        Assert.AreEqual(2, sample.Traffic.Hits);
        Assert.AreEqual(1, sample.Traffic.Inserted);
        Assert.AreEqual(1, sample.Traffic.Upstream.Count);
        Assert.AreEqual(0, sample.Traffic.UpstreamFailures);
        Assert.IsGreaterThan(0L, sample.Traffic.Upstream.MaxNanoseconds);
        Assert.AreEqual(1, sample.CacheEntries);
        Assert.HasCount(2, server.Metrics.GetSamples(DateTimeOffset.MinValue));
    }

    private sealed class DelegateClient : IDnsClient
    {
        public ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default) =>
            throw new DnsClientException("Not used.");

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private static void Store(CachingDnsClient cache, string name, DnsRecordType type, bool dnssecOk = false)
    {
        DnsMessage query = DnsMessage.CreateQuery(DnsName.Parse(name), type);
        if (dnssecOk) query.Edns = new DnsEdns { DnssecOk = true };
        byte[] queryData = query.ToArray();
        byte[] response = new byte[512];
        int length = DnsResponses.WriteAddresses(queryData, response, [192, 0, 2, 1], 4, 60);
        cache.Store(queryData, response.AsSpan(0, length));
    }
}
