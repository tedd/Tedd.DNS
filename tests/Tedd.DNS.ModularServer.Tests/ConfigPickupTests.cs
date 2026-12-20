using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using static Tedd.DNS.ModularServer.Tests.TestHost;

namespace Tedd.DNS.ModularServer.Tests;

/// <summary>
/// A server applies a changed setting of the store in full at its next poll, with no restart and with no DNS question
/// in between: it is the server of a cluster where the administrator did not make the change.
/// </summary>
[TestClass]
public sealed class ConfigPickupTests
{
    public TestContext TestContext { get; set; } = null!;

    /// <summary>Answers each A question with 10.7.7.7 and the given TTL, and counts the requests.</summary>
    private sealed class Upstream : IAsyncDisposable
    {
        private readonly DnsServer _server;
        private int _requests;

        public Upstream(uint ttl = 300)
        {
            _server = new DnsServer(new DelegateDnsHandler(request =>
            {
                Interlocked.Increment(ref _requests);
                DnsMessage response = DnsMessage.CreateResponse(request);
                if (request.Questions[0].Type == DnsRecordType.A) response.AddAnswer(IPAddress.Parse("10.7.7.7"), ttl);
                return response;
            }), new DnsListenEndpoint(IPAddress.Loopback, 0, DnsListenProtocols.Udp));
            _server.Start();
        }

        public int Requests => Volatile.Read(ref _requests);
        public IPEndPoint EndPoint => _server.LocalEndPoints[0];
        public ValueTask DisposeAsync() => _server.DisposeAsync();
    }

    private static async Task<MemoryIoModule> StoreAsync(Upstream upstream)
    {
        var io = new MemoryIoModule();
        await io.SetConfigAsync(DnsConfigKeys.Resolution, DnsConfigKeys.ResolutionForward);
        await io.SetConfigAsync(DnsConfigKeys.Upstreams, upstream.EndPoint.ToString());
        Assert.IsTrue(await ModularDnsServer.InstallDefaultScriptAsync(io));
        return io;
    }

    private static async Task<int> RowCountAsync(MemoryIoModule io) => (await io.ReadCacheAsync(0)).Count;

    [TestMethod]
    public async Task ALowerCacheSize_RemovesAnswersAtTheNextPoll_OnAServerThatGetsNoQuestion()
    {
        await using var upstream = new Upstream();
        MemoryIoModule io = await StoreAsync(upstream);
        await using ModularDnsServer first = await StartAsync(io);
        await using ModularDnsServer second = await StartAsync(io);
        for (int i = 0; i < 600; i++) await AskAsync(second, $"host{i}.example.org");
        Assert.AreEqual(600, second.GetStatistics().CacheEntries);

        // The administrator changes the size on the first server: the store has the new value.
        await io.SetConfigAsync(DnsConfigKeys.CacheMaxEntries, "100");
        await first.PollAsync();
        Assert.AreEqual(600, second.GetStatistics().CacheEntries, "The second server did not look at the store yet.");

        await second.PollAsync();
        int entries = second.GetStatistics().CacheEntries;
        Assert.IsLessThanOrEqualTo(100, entries);
        Assert.IsGreaterThan(0, entries, "Each part of the cache keeps its share of the answers.");

        // The answers that stay are complete: the server gives each of them without a question to the upstream server.
        int requests = upstream.Requests, cached = 0;
        for (int i = 0; i < 600 && cached < entries; i++)
        {
            int before = upstream.Requests;
            Assert.AreEqual("10.7.7.7", AddressOf(await AskAsync(second, $"host{i}.example.org")));
            if (upstream.Requests == before) cached++;
            else break;
        }
        Assert.IsLessThanOrEqualTo(requests + 1, upstream.Requests);
    }

    [TestMethod]
    public async Task AShorterGracePeriod_RemovesTheExpiredAnswers_AndTheirRowsInTheStore_AtTheNextPoll()
    {
        await using var upstream = new Upstream(ttl: 1);
        MemoryIoModule io = await StoreAsync(upstream);
        await using ModularDnsServer server = await StartAsync(io);
        for (int i = 0; i < 20; i++) await AskAsync(server, $"host{i}.example.org");
        await server.WriteSharedCacheAsync();
        Assert.AreEqual(20, await RowCountAsync(io));

        await Task.Delay(1_300, TestContext.CancellationToken);
        Assert.AreEqual(20, server.GetStatistics().CacheEntries, "Expired, and inside the default grace period of three days.");
        Assert.AreEqual(20, await RowCountAsync(io));

        await io.SetConfigAsync(DnsConfigKeys.CacheStaleSeconds, "0");
        await server.PollAsync();
        Assert.AreEqual(0, server.GetStatistics().CacheEntries, "No question came: the poll removed the answers.");
        // The writer deletes the rows in the background, at once and not at its next deletion 10 minutes later.
        for (int i = 0; i < 500 && await RowCountAsync(io) != 0; i++) await Task.Delay(10, TestContext.CancellationToken);
        Assert.AreEqual(0, await RowCountAsync(io));
    }

    [TestMethod]
    public async Task ALongerGracePeriod_AndALargerSize_RemoveNothing()
    {
        await using var upstream = new Upstream();
        MemoryIoModule io = await StoreAsync(upstream);
        await using ModularDnsServer server = await StartAsync(io);
        for (int i = 0; i < 50; i++) await AskAsync(server, $"host{i}.example.org");

        await io.SetConfigAsync(DnsConfigKeys.CacheMaxEntries, "10m");
        await io.SetConfigAsync(DnsConfigKeys.CacheStaleSeconds, "604800");
        await server.PollAsync();
        Assert.AreEqual(50, server.GetStatistics().CacheEntries);
        for (int i = 0; i < 50; i++) await AskAsync(server, $"host{i}.example.org");
        Assert.AreEqual(50, upstream.Requests);
    }

    [TestMethod]
    public async Task TheCacheSwitch_AppliesToTheClientsThatScriptsChoose()
    {
        await using var upstream = new Upstream();
        MemoryIoModule io = await StoreAsync(upstream);
        await using ModularDnsServer server = await StartAsync(io);
        string servers = upstream.EndPoint.ToString();
        Assert.IsInstanceOfType<CachingDnsClient>(server.GetClient(servers));

        await io.SetConfigAsync(DnsConfigKeys.CacheEnabled, "false");
        await server.PollAsync();
        IDnsClient withoutCache = server.GetClient(servers);
        Assert.IsNotInstanceOfType<CachingDnsClient>(withoutCache, "The switch is off: a script gets a client without a cache.");
        byte[] query = DnsMessage.CreateQuery("direct.example.org", DnsRecordType.A).ToArray(), buffer = new byte[4096];
        await withoutCache.QueryAsync(query, buffer, TestContext.CancellationToken);
        await withoutCache.QueryAsync(query, buffer, TestContext.CancellationToken);
        Assert.AreEqual(2, upstream.Requests);

        await io.SetConfigAsync(DnsConfigKeys.CacheEnabled, "true");
        await server.PollAsync();
        Assert.IsInstanceOfType<CachingDnsClient>(server.GetClient(servers));
    }

    [TestMethod]
    public async Task AFailedReloadOfTheConfiguration_IsTriedAgainAtTheNextPoll()
    {
        await using var upstream = new Upstream();
        MemoryIoModule memory = await StoreAsync(upstream);
        var io = new CacheSharingTests.FailingCacheIo(memory);
        await using ModularDnsServer server = await StartAsync(io);

        await memory.SetConfigAsync(DnsConfigKeys.Unhandled, "servfail");
        io.ConfigReadFailures = 1;
        await server.PollAsync();
        Assert.AreEqual("", server.Config.Get(DnsConfigKeys.Unhandled, ""), "The store did not answer: the old values stay.");

        // The token of the store did not change again. The change is not applied yet, so the server reads it now.
        await server.PollAsync();
        Assert.AreEqual("servfail", server.Config.Get(DnsConfigKeys.Unhandled, ""));
        Assert.AreEqual(0, await server.PollAsync(), "An applied change is not read again.");
    }

    [TestMethod]
    public async Task AChangedLogRetention_PurgesTheQueryLogAtTheSamePoll_NotOneHourLater()
    {
        await using var upstream = new Upstream();
        MemoryIoModule memory = await StoreAsync(upstream);
        var io = new CacheSharingTests.FailingCacheIo(memory);
        await using ModularDnsServer server = await StartAsync(io);
        int Purges()
        {
            lock (io.LogPurges) return io.LogPurges.Count;
        }

        // The first pass of the poll task purges with the default of 30 days.
        server.RequestPoll();
        await WaitForAsync(() => Purges() == 1);

        await memory.SetConfigAsync(DnsConfigKeys.LogRetentionDays, "7");
        server.RequestPoll();
        await WaitForAsync(() => Purges() == 2);
        long before;
        lock (io.LogPurges) before = io.LogPurges[1];
        long expected = DateTimeOffset.UtcNow.AddDays(-7).ToUnixTimeMilliseconds();
        Assert.IsLessThan(60_000, Math.Abs(expected - before), "The purge uses the new retention of 7 days.");

        // A poll with no change of the retention does not purge again in the same hour.
        await memory.SetConfigAsync(DnsConfigKeys.Unhandled, "servfail");
        server.RequestPoll();
        await WaitForAsync(() => server.Config.Get(DnsConfigKeys.Unhandled, "") == "servfail");
        await Task.Delay(100, TestContext.CancellationToken);
        Assert.AreEqual(2, Purges());
    }

    /// <summary>The SHA-256 thumbprint of the certificate that a TLS listener sends.</summary>
    private async Task<string> ServedThumbprintAsync(IPEndPoint endPoint)
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(endPoint, TestContext.CancellationToken);
        string? thumbprint = null;
        await using var tls = new SslStream(tcp.GetStream(), false, (_, certificate, _, _) =>
        {
            thumbprint = certificate is null ? null : Convert.ToHexString(SHA256.HashData(certificate.GetRawCertData()));
            return true;
        });
        await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = "localhost" }, TestContext.CancellationToken);
        return thumbprint ?? throw new AssertFailedException("The listener sent no certificate.");
    }

    private static IPEndPoint DohEndPoint(ModularDnsServer server)
    {
        var url = new Uri(server.DohUrls.Single());
        return new IPEndPoint(IPAddress.Parse(url.Host), url.Port);
    }

    [TestMethod]
    public async Task ANewCertificateInTheStore_StartsTheTlsListenersAgain_WithThatCertificate()
    {
        var io = new MemoryIoModule();
        await using var server = new ModularDnsServer(io, new ModularDnsServerOptions
        {
            ListenOverride = "udp://127.0.0.1:0, tls://127.0.0.1:0",
            DohListenOverride = "127.0.0.1:0",
            SyncIntervalOverride = TimeSpan.FromHours(1),
        });
        await server.StartAsync(TestContext.CancellationToken);
        Assert.IsNull(server.ListenerError, server.ListenerError);
        Assert.IsNull(server.DohError, server.DohError);
        IPEndPoint tls = server.LocalEndPoints[1], doh = DohEndPoint(server);
        string own = await ServedThumbprintAsync(tls);
        Assert.AreEqual(own, await ServedThumbprintAsync(doh));

        // The server stored its own certificate at the start. That change of the store is not a new certificate.
        await server.PollAsync(TestContext.CancellationToken);
        Assert.AreEqual(tls, server.LocalEndPoints[1], "The DNS listeners did not start again.");
        Assert.AreEqual(doh, DohEndPoint(server), "DNS over HTTPS did not start again.");

        // Another server of the cluster imports a certificate: the store has it, and this server reads it at a poll.
        using X509Certificate2 imported = DnsCertificate.CreateSelfSigned("imported.test", ["localhost"], [IPAddress.Loopback]);
        string thumbprint = Convert.ToHexString(SHA256.HashData(imported.RawData));
        Assert.AreNotEqual(own, thumbprint);
        await io.SetConfigAsync(DnsConfigKeys.Certificate, Convert.ToBase64String(imported.Export(X509ContentType.Pfx)));
        await server.PollAsync(TestContext.CancellationToken);
        Assert.IsNull(server.ListenerError, server.ListenerError);
        Assert.IsNull(server.DohError, server.DohError);
        Assert.AreEqual(thumbprint, await ServedThumbprintAsync(server.LocalEndPoints[1]), "DNS over TLS sends the imported certificate.");
        Assert.AreEqual(thumbprint, await ServedThumbprintAsync(DohEndPoint(server)), "DNS over HTTPS sends the imported certificate.");

        // A change of another setting keeps the listeners.
        tls = server.LocalEndPoints[1];
        await io.SetConfigAsync(DnsConfigKeys.Unhandled, "servfail");
        await server.PollAsync(TestContext.CancellationToken);
        Assert.AreEqual(tls, server.LocalEndPoints[1]);
    }

    [TestMethod]
    public async Task ANewCertificate_DoesNotStartListenersWithoutTlsAgain()
    {
        var io = new MemoryIoModule();
        await using var server = new ModularDnsServer(io, new ModularDnsServerOptions
        {
            ListenOverride = "udp://127.0.0.1:0",
            SyncIntervalOverride = TimeSpan.FromHours(1),
        });
        await server.StartAsync(TestContext.CancellationToken);
        IPEndPoint udp = server.LocalEndPoints[0];
        using X509Certificate2 imported = DnsCertificate.CreateSelfSigned("imported.test", ["localhost"], [IPAddress.Loopback]);
        await io.SetConfigAsync(DnsConfigKeys.Certificate, Convert.ToBase64String(imported.Export(X509ContentType.Pfx)));
        await server.PollAsync(TestContext.CancellationToken);
        Assert.AreEqual(udp, server.LocalEndPoints[0], "Port 53 has no certificate: the listener stays.");
    }
}
