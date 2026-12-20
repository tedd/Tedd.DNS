using System.Net;
using System.Net.Security;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Tedd.DNS.Client.Doh;
using Tedd.DNS.Server.Doh;
using static Tedd.DNS.ModularServer.Tests.TestHost;

namespace Tedd.DNS.ModularServer.Tests;

/// <summary>The modular server with real sockets on the loopback interface: a client, the server, and an upstream server in one process.</summary>
[TestClass]
public sealed class ListenerTests
{
    /// <summary>An upstream server that answers each A question with 10.5.5.5 and counts its requests.</summary>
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
    public async Task ForwardsCachesAndLogsOverUdpTlsAndHttps()
    {
        await using var upstream = new Upstream();
        var io = new MemoryIoModule();
        // The servers of this test are upstream servers: the default mode resolves from the root servers.
        await io.SetConfigAsync(DnsConfigKeys.Resolution, DnsConfigKeys.ResolutionForward);
        await io.SetConfigAsync(DnsConfigKeys.Upstreams, upstream.EndPoint.ToString());
        Assert.IsTrue(await ModularDnsServer.InstallDefaultScriptAsync(io));
        await using var server = new ModularDnsServer(io, new ModularDnsServerOptions
        {
            ListenOverride = "udp://127.0.0.1:0, tls://127.0.0.1:0",
            DohListenOverride = "127.0.0.1:0",
            SyncIntervalOverride = TimeSpan.FromHours(1),
        });
        await server.StartAsync();
        Assert.IsNull(server.ListenerError, server.ListenerError);
        AssertAllLoaded(server);
        Assert.HasCount(2, server.LocalEndPoints);
        Assert.IsNotNull((await io.GetConfigAsync()).GetValueOrDefault(DnsConfigKeys.Certificate), "The self-signed certificate is stored for the cluster.");

        // UDP: the first answer comes from upstream, the second from the cache.
        await using (var udp = new DnsClient(server.LocalEndPoints[0]))
        {
            Assert.AreEqual("10.5.5.5", AddressOf(await udp.QueryAsync("www.example.org", DnsRecordType.A)));
            Assert.AreEqual("10.5.5.5", AddressOf(await udp.QueryAsync("www.example.org", DnsRecordType.A)));
        }
        Assert.AreEqual(1, upstream.Requests);

        // DNS over TLS with the server's self-signed certificate.
        var tlsOptions = new TcpDnsTransportOptions
        {
            Tls = new SslClientAuthenticationOptions { TargetHost = "localhost", RemoteCertificateValidationCallback = (_, _, _, _) => true },
        };
        await using (var tls = new TcpDnsTransport(server.LocalEndPoints[1], tlsOptions))
            Assert.AreEqual("10.5.5.5", AddressOf(await tls.QueryAsync("tls.example.org", DnsRecordType.A)));

        // DNS over HTTPS.
        string url = server.DohUrls.Single().TrimEnd('/') + "/dns-query";
        Assert.AreNotEqual(443, new Uri(url).Port, "The explicit port 0 is a port that the operating system selects, not the default port.");
        var handler = new SocketsHttpHandler { SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true } };
        await using (var doh = new DohDnsClient(new DohClientOptions { Endpoint = new Uri(url), Handler = handler }))
            Assert.AreEqual("10.5.5.5", AddressOf(await doh.QueryAsync("doh.example.org", DnsRecordType.A)));

        ModularServerStatistics statistics = server.GetStatistics();
        Assert.AreEqual(4, statistics.Requests);
        Assert.AreEqual(3, statistics[DnsQueryStatus.Forwarded]);
        Assert.AreEqual(1, statistics[DnsQueryStatus.Cached]);
        Assert.AreEqual(3, upstream.Requests);

        await server.FlushLogAsync();
        List<LogLine> lines = await ReadLogAsync(io);
        Assert.HasCount(4, lines);
        CollectionAssert.AreEquivalent(new[] { DnsTransportProtocol.Udp, DnsTransportProtocol.Udp, DnsTransportProtocol.Tls, DnsTransportProtocol.Https },
            lines.Select(l => l.Protocol).ToArray());
        Assert.IsTrue(lines.All(l => l.Source == "127.0.0.1"));
        Assert.AreEqual(1, lines.Count(l => l.Status == DnsQueryStatus.Cached));
    }

    [TestMethod]
    public async Task UpstreamFailureGivesServerFailure()
    {
        // A UDP port that was open and is closed again: no server answers there.
        IPEndPoint closed;
        await using (var temporary = new Upstream()) closed = temporary.EndPoint;

        var io = new MemoryIoModule();
        // The servers of this test are upstream servers: the default mode resolves from the root servers.
        await io.SetConfigAsync(DnsConfigKeys.Resolution, DnsConfigKeys.ResolutionForward);
        await io.SetConfigAsync(DnsConfigKeys.Upstreams, closed.ToString());
        await ModularDnsServer.InstallDefaultScriptAsync(io);
        await using ModularDnsServer server = await StartAsync(io);
        DnsMessage answer = (await AskAsync(server, "www.example.org"))!;
        Assert.AreEqual(DnsResponseCode.ServerFailure, answer.ResponseCode);
        Assert.AreEqual(1, server.GetStatistics()[DnsQueryStatus.Error]);
    }

    [TestMethod]
    public async Task UpstreamChangeInTheConfigurationIsApplied()
    {
        await using var first = new Upstream();
        await using var second = new Upstream();
        var io = new MemoryIoModule();
        // The servers of this test are upstream servers: the default mode resolves from the root servers.
        await io.SetConfigAsync(DnsConfigKeys.Resolution, DnsConfigKeys.ResolutionForward);
        await io.SetConfigAsync(DnsConfigKeys.Upstreams, first.EndPoint.ToString());
        await io.SetConfigAsync(DnsConfigKeys.CacheEnabled, "false");
        await ModularDnsServer.InstallDefaultScriptAsync(io);
        await using ModularDnsServer server = await StartAsync(io);

        Assert.AreEqual("10.5.5.5", AddressOf(await AskAsync(server, "a.example.org")));
        Assert.AreEqual("10.5.5.5", AddressOf(await AskAsync(server, "a.example.org")));
        Assert.AreEqual(2, first.Requests, "With the cache off each request goes upstream.");

        await io.SetConfigAsync(DnsConfigKeys.Upstreams, second.EndPoint.ToString());
        await server.PollAsync();
        Assert.AreEqual("10.5.5.5", AddressOf(await AskAsync(server, "b.example.org")));
        Assert.AreEqual(2, first.Requests);
        Assert.AreEqual(1, second.Requests);

        await io.SetConfigAsync(DnsConfigKeys.Upstreams, "not an address");
        await server.PollAsync();
        Assert.AreEqual("10.5.5.5", AddressOf(await AskAsync(server, "c.example.org")), "An invalid server list keeps the previous servers.");
        Assert.AreEqual(2, second.Requests);
    }

    [TestMethod]
    public async Task DohSwitchAndVersions_FollowTheStore_WithoutARestartOfTheDnsListeners()
    {
        await using var upstream = new Upstream();
        var io = new MemoryIoModule();
        // The servers of this test are upstream servers: the default mode resolves from the root servers.
        await io.SetConfigAsync(DnsConfigKeys.Resolution, DnsConfigKeys.ResolutionForward);
        await io.SetConfigAsync(DnsConfigKeys.Upstreams, upstream.EndPoint.ToString());
        await ModularDnsServer.InstallDefaultScriptAsync(io);
        await io.SetConfigAsync(DnsConfigKeys.DohListen, "127.0.0.1:0");
        await using var server = new ModularDnsServer(io, new ModularDnsServerOptions
        {
            ListenOverride = "udp://127.0.0.1:0",
            SyncIntervalOverride = TimeSpan.FromHours(1),
        });
        await server.StartAsync();
        Assert.IsNull(server.DohError, server.DohError);
        Assert.HasCount(1, server.DohUrls, "An absent switch is on, so present installations keep DNS over HTTPS.");
        Assert.AreEqual(HttpProtocols.Http1AndHttp2, server.DohProtocols);
        IPEndPoint udp = server.LocalEndPoints.Single();

        await io.SetConfigAsync(DnsConfigKeys.DohEnabled, "false");
        await server.PollAsync();
        Assert.IsEmpty(server.DohUrls);
        Assert.AreEqual(HttpProtocols.None, server.DohProtocols);
        Assert.AreEqual(udp, server.LocalEndPoints.Single(), "A change of DNS over HTTPS leaves the DNS listeners open.");

        await io.SetConfigAsync(DnsConfigKeys.DohEnabled, "true");
        await io.SetConfigAsync(DnsConfigKeys.DohProtocols, "http2, http3");
        await server.PollAsync();
        Assert.IsNull(server.DohError, server.DohError);
        Assert.HasCount(1, server.DohUrls);
        if (DohServer.IsHttp3Supported)
        {
            Assert.AreEqual(HttpProtocols.Http2 | HttpProtocols.Http3, server.DohProtocols);
            Assert.IsNull(server.DohHttp3Unavailable);
        }
        else
        {
            Assert.AreEqual(HttpProtocols.Http2, server.DohProtocols);
            Assert.IsNotNull(server.DohHttp3Unavailable);
        }
        Assert.AreEqual(udp, server.LocalEndPoints.Single());

        string url = server.DohUrls.Single().TrimEnd('/') + "/dns-query";
        var handler = new SocketsHttpHandler { SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true } };
        await using var doh = new DohDnsClient(new DohClientOptions { Endpoint = new Uri(url), Handler = handler, HttpVersionPolicy = HttpVersionPolicy.RequestVersionExact });
        Assert.AreEqual("10.5.5.5", AddressOf(await doh.QueryAsync("doh.example.org", DnsRecordType.A)));
        Assert.AreEqual(HttpVersion.Version20, doh.LastHttpVersion);
    }

    [TestMethod]
    public async Task DohFailure_IsReportedOnItsOwn_AndTheDnsListenersStayOpen()
    {
        using var blocker = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        blocker.Start();
        var io = new MemoryIoModule();
        await ModularDnsServer.InstallDefaultScriptAsync(io);
        await io.SetConfigAsync(DnsConfigKeys.DohListen, blocker.LocalEndpoint.ToString());
        await using var server = new ModularDnsServer(io, new ModularDnsServerOptions
        {
            ListenOverride = "udp://127.0.0.1:0",
            SyncIntervalOverride = TimeSpan.FromHours(1),
        });
        await server.StartAsync();

        Assert.IsNotNull(server.DohError);
        Assert.IsEmpty(server.DohUrls);
        Assert.IsNull(server.ListenerError, server.ListenerError);
        Assert.HasCount(1, server.LocalEndPoints);

        // A new address starts DNS over HTTPS and removes the error.
        await io.SetConfigAsync(DnsConfigKeys.DohListen, "127.0.0.1:0");
        await server.PollAsync();
        Assert.IsNull(server.DohError, server.DohError);
        Assert.HasCount(1, server.DohUrls);
    }

    [TestMethod]
    [DataRow(null, HttpProtocols.Http1AndHttp2)]
    [DataRow("", HttpProtocols.Http1AndHttp2)]
    [DataRow("nonsense", HttpProtocols.Http1AndHttp2)]
    [DataRow("http3", HttpProtocols.Http3)]
    [DataRow("h2 h3", HttpProtocols.Http2 | HttpProtocols.Http3)]
    [DataRow("HTTP1, http2, http3", HttpProtocols.Http1AndHttp2AndHttp3)]
    public void DohProtocols_AreRead(string? text, HttpProtocols expected)
    {
        Assert.AreEqual(expected, ModularDnsServer.ParseDohProtocols(text));
        Assert.AreEqual(expected, ModularDnsServer.ParseDohProtocols(ModularDnsServer.FormatDohProtocols(expected)));
    }

    [TestMethod]
    public void DohEndPoints_AreRead()
    {
        Assert.AreEqual(new IPEndPoint(IPAddress.IPv6Any, 443), ModularDnsServer.ParseDohEndPoints("*").Single(), "One dual-mode socket for IPv4 and IPv6.");
        Assert.AreEqual(new IPEndPoint(IPAddress.IPv6Any, 8443), ModularDnsServer.ParseDohEndPoints("*:8443").Single());
        Assert.AreEqual(new IPEndPoint(IPAddress.Parse("192.0.2.1"), 443), ModularDnsServer.ParseDohEndPoints("192.0.2.1").Single());
        Assert.AreEqual(new IPEndPoint(IPAddress.Parse("2001:db8::1"), 8443), ModularDnsServer.ParseDohEndPoints("[2001:db8::1]:8443").Single());
        Assert.AreEqual(new IPEndPoint(IPAddress.Parse("2001:db8::1"), 443), ModularDnsServer.ParseDohEndPoints("2001:db8::1").Single());
        Assert.ThrowsExactly<FormatException>(() => ModularDnsServer.ParseDohEndPoints("*:x").ToArray());
        Assert.ThrowsExactly<FormatException>(() => ModularDnsServer.ParseDohEndPoints("*:70000").ToArray());
        Assert.ThrowsExactly<FormatException>(() => ModularDnsServer.ParseDohEndPoints("dns.example").ToArray());
    }

    [TestMethod]
    public async Task ListenFailureIsReportedAndTheServerStaysUsable()
    {
        await using var blocker = new Upstream();
        var io = new MemoryIoModule();
        await ModularDnsServer.InstallDefaultScriptAsync(io);
        await using var server = new ModularDnsServer(io, new ModularDnsServerOptions
        {
            ListenOverride = "udp://" + blocker.EndPoint,
            SyncIntervalOverride = TimeSpan.FromHours(1),
        });
        await server.StartAsync();
        Assert.IsNotNull(server.ListenerError);
        Assert.Contains(blocker.EndPoint.Port.ToString(), server.ListenerError);
        Assert.IsEmpty(server.LocalEndPoints);
        Assert.IsTrue(server.IsRunning);
    }
}
