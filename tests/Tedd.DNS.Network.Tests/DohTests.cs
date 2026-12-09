using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Logging;
using Tedd.DNS.Client.Doh;
using Tedd.DNS.Network.Tests.Infrastructure;
using Tedd.DNS.Server.Doh;

namespace Tedd.DNS.Network.Tests;

[TestClass]
public sealed class DohTests
{
    private const string DnsMessageType = "application/dns-message";

    /// <summary>An in-process DNS over HTTPS server on 127.0.0.1 with a port that the operating system selected.</summary>
    private sealed class DohFixture : IAsyncDisposable
    {
        private readonly DohServer _server;

        private DohFixture(DohServer server, TestZone zone, Uri endpoint)
        {
            _server = server;
            Zone = zone;
            Endpoint = endpoint;
        }

        public TestZone Zone { get; }
        public Uri Endpoint { get; }

        public static async Task<DohFixture> StartAsync(bool tls = true, HttpProtocols protocols = HttpProtocols.Http1AndHttp2)
        {
            var zone = new TestZone();
            var options = new DohServerOptions { Certificate = tls ? TestCertificate.Instance : null, Protocols = protocols };
            options.Endpoints.Add(new IPEndPoint(IPAddress.Loopback, 0));
            var server = new DohServer(zone, options);
            await server.StartAsync();
            // Kestrel reports the bound port in the URL list after the start.
            var bound = new Uri(server.Urls.Single());
            Assert.AreNotEqual(0, bound.Port);
            Assert.AreEqual(tls ? "https" : "http", bound.Scheme);
            return new DohFixture(server, zone, new Uri(bound, "/dns-query"));
        }

        public ValueTask DisposeAsync() => _server.DisposeAsync();
    }

    /// <summary>Records every HTTP exchange and trusts only the test certificate.</summary>
    private sealed class RecordingHandler : DelegatingHandler
    {
        public RecordingHandler() : base(new SocketsHttpHandler
        {
            UseProxy = false,
            SslOptions = { RemoteCertificateValidationCallback = TestCertificate.AcceptOnlyTestCertificate() },
        })
        {
        }

        public ConcurrentQueue<(HttpMethod Method, Uri Uri, Version ResponseVersion, HttpStatusCode Status, string? RequestContentType)> Exchanges { get; } = new();

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            HttpResponseMessage response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
            Exchanges.Enqueue((request.Method, request.RequestUri!, response.Version, response.StatusCode, request.Content?.Headers.ContentType?.MediaType));
            return response;
        }
    }

    private static HttpClient CreateRawClient(Version version) => new(new RecordingHandler(), disposeHandler: true)
    {
        DefaultRequestVersion = version,
        DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
    };

    [TestMethod]
    [DataRow(false, 2, DisplayName = "POST over HTTP/2")]
    [DataRow(false, 1, DisplayName = "POST over HTTP/1.1")]
    [DataRow(true, 2, DisplayName = "GET over HTTP/2")]
    [DataRow(true, 1, DisplayName = "GET over HTTP/1.1")]
    public async Task Query_ReturnsAnswer(bool useGet, int httpMajorVersion)
    {
        await using DohFixture fixture = await DohFixture.StartAsync();
        Version version = httpMajorVersion == 2 ? HttpVersion.Version20 : HttpVersion.Version11;
        var recorder = new RecordingHandler();
        await using var client = new DohDnsClient(new DohClientOptions
        {
            Endpoint = fixture.Endpoint,
            UseGet = useGet,
            HttpVersion = version,
            HttpVersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Handler = recorder,
        });
        byte[] buffer = new byte[DnsMessage.MaxLength];

        for (ushort id = 0x5001; id <= 0x5003; id++)
        {
            int length = await client.QueryAsync(TestNet.BuildQuery("host.test", DnsRecordType.A, id), buffer);
            DnsMessage response = DnsMessage.Parse(buffer.AsSpan(0, length));
            // The identifier is 0 on the wire; the client restores the identifier of the query.
            Assert.AreEqual(id, response.Id);
            TestNet.AssertHostAnswer(response);
        }

        Assert.HasCount(3, recorder.Exchanges);
        foreach ((HttpMethod method, Uri uri, Version responseVersion, HttpStatusCode status, string? contentType) in recorder.Exchanges)
        {
            Assert.AreEqual(useGet ? HttpMethod.Get : HttpMethod.Post, method);
            Assert.AreEqual(version, responseVersion);
            Assert.AreEqual(HttpStatusCode.OK, status);
            if (useGet)
            {
                Assert.StartsWith("?dns=", uri.Query);
                Assert.DoesNotContain("=", uri.Query[5..]);
                Assert.IsNull(contentType);
            }
            else Assert.AreEqual(DnsMessageType, contentType);
        }
        Assert.HasCount(3, fixture.Zone.Requests);
        foreach (RequestSnapshot seen in fixture.Zone.Requests)
        {
            Assert.AreEqual((ushort)0, seen.Id);
            Assert.AreEqual(DnsTransportProtocol.Https, seen.Protocol);
            Assert.AreEqual(IPAddress.Loopback, seen.Remote.Address);
            Assert.AreEqual(new IPEndPoint(IPAddress.Loopback, fixture.Endpoint.Port), seen.Local);
            Assert.AreEqual(DnsMessage.MaxLength, seen.ResponseBufferLength);
        }
    }

    [TestMethod]
    [DataRow("a.test", 2, DisplayName = "HTTP/2, length 3n")]
    [DataRow("ab.test", 2, DisplayName = "HTTP/2, length 3n+1")]
    [DataRow("abc.test", 2, DisplayName = "HTTP/2, length 3n+2")]
    [DataRow("a.test", 1, DisplayName = "HTTP/1.1, length 3n")]
    [DataRow("ab.test", 1, DisplayName = "HTTP/1.1, length 3n+1")]
    [DataRow("abc.test", 1, DisplayName = "HTTP/1.1, length 3n+2")]
    public async Task Get_Base64UrlWithoutPadding_IsAccepted(string name, int httpMajorVersion)
    {
        await using DohFixture fixture = await DohFixture.StartAsync();
        Version version = httpMajorVersion == 2 ? HttpVersion.Version20 : HttpVersion.Version11;
        using HttpClient http = CreateRawClient(version);
        // Without EDNS the three names give query lengths of 24, 25, and 26 octets: every base64 remainder.
        byte[] query = TestNet.BuildQuery(name, DnsRecordType.A, id: 0, edns: false);
        string encoded = Base64Url.EncodeToString(query);
        Assert.DoesNotContain("=", encoded);
        // SendAsync takes the version from the request, not from the defaults of the client.
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(fixture.Endpoint, "?dns=" + encoded))
        {
            Version = version,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(DnsMessageType));

        using HttpResponseMessage response = await http.SendAsync(request);
        byte[] body = await response.Content.ReadAsByteArrayAsync();

        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        Assert.AreEqual(version, response.Version);
        Assert.AreEqual(DnsMessageType, response.Content.Headers.ContentType?.MediaType);
        Assert.AreEqual(body.Length, response.Content.Headers.ContentLength);
        DnsMessage message = DnsMessage.Parse(body);
        Assert.AreEqual(DnsResponseCode.NameError, message.ResponseCode);
        Assert.AreEqual(DnsName.Parse(name), message.Questions.Single().Name);
        Assert.AreEqual(name, fixture.Zone.Requests.Single().Name);
    }

    [TestMethod]
    public async Task Get_AllQueryLengths_RoundTrip()
    {
        await using DohFixture fixture = await DohFixture.StartAsync();
        using HttpClient http = CreateRawClient(HttpVersion.Version20);

        // Names of 1 to 40 characters in the first label, with and without EDNS: many lengths and base64 remainders.
        for (int i = 1; i <= 40; i++)
        {
            string name = new string('x', i) + ".test";
            byte[] query = TestNet.BuildQuery(name, DnsRecordType.A, id: 0, edns: i % 2 == 0);
            using HttpResponseMessage response = await http.GetAsync(new Uri(fixture.Endpoint, "?dns=" + Base64Url.EncodeToString(query)));
            Assert.AreEqual(HttpStatusCode.OK, response.StatusCode, name);
            DnsMessage message = DnsMessage.Parse(await response.Content.ReadAsByteArrayAsync());
            Assert.AreEqual(DnsName.Parse(name), message.Questions.Single().Name);
        }
    }

    [TestMethod]
    public async Task Response_CacheControl_FollowsTheSmallestTtl()
    {
        await using DohFixture fixture = await DohFixture.StartAsync();
        using HttpClient http = CreateRawClient(HttpVersion.Version20);

        using HttpResponseMessage positive = await http.GetAsync(new Uri(fixture.Endpoint,
            "?dns=" + Base64Url.EncodeToString(TestNet.BuildQuery("ttl.test", DnsRecordType.A, 0))));
        using HttpResponseMessage negative = await http.GetAsync(new Uri(fixture.Endpoint,
            "?dns=" + Base64Url.EncodeToString(TestNet.BuildQuery("missing.test", DnsRecordType.A, 0))));

        Assert.AreEqual(TimeSpan.FromSeconds(TestZone.TtlRecordTtl), positive.Headers.CacheControl?.MaxAge);
        Assert.IsTrue(negative.Headers.CacheControl?.NoStore);
    }

    [TestMethod]
    [DataRow("?dns=!!!not-base64!!!", DisplayName = "Invalid base64url")]
    [DataRow("", DisplayName = "No dns parameter")]
    [DataRow("?dns=", DisplayName = "Empty dns parameter")]
    [DataRow("?dns=AAAB", DisplayName = "Shorter than a header")]
    public async Task Get_InvalidRequest_Returns400(string queryString)
    {
        await using DohFixture fixture = await DohFixture.StartAsync();
        using HttpClient http = CreateRawClient(HttpVersion.Version20);

        using HttpResponseMessage response = await http.GetAsync(new Uri(fixture.Endpoint.AbsoluteUri + queryString));

        Assert.AreEqual(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.AreEqual(0, fixture.Zone.Calls);
    }

    [TestMethod]
    public async Task Post_InvalidRequests_ReturnClientErrors()
    {
        await using DohFixture fixture = await DohFixture.StartAsync();
        using HttpClient http = CreateRawClient(HttpVersion.Version20);
        byte[] query = TestNet.BuildQuery("host.test", DnsRecordType.A, 0);

        using var wrongType = new ByteArrayContent(query);
        wrongType.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        using HttpResponseMessage unsupported = await http.PostAsync(fixture.Endpoint, wrongType);

        using var noType = new ByteArrayContent(query);
        using HttpResponseMessage missing = await http.PostAsync(fixture.Endpoint, noType);

        using var tooShort = new ByteArrayContent(query[..8]);
        tooShort.Headers.ContentType = new MediaTypeHeaderValue(DnsMessageType);
        using HttpResponseMessage shortMessage = await http.PostAsync(fixture.Endpoint, tooShort);

        byte[] responseMessage = (byte[])query.Clone();
        responseMessage[2] |= 0x80;
        using var notAQuery = new ByteArrayContent(responseMessage);
        notAQuery.Headers.ContentType = new MediaTypeHeaderValue(DnsMessageType);
        using HttpResponseMessage qrSet = await http.PostAsync(fixture.Endpoint, notAQuery);

        using HttpResponseMessage wrongPath = await http.GetAsync(new Uri(fixture.Endpoint, "/other?dns=" + Base64Url.EncodeToString(query)));
        using HttpResponseMessage wrongMethod = await http.PutAsync(fixture.Endpoint, new ByteArrayContent(query));

        Assert.AreEqual(HttpStatusCode.UnsupportedMediaType, unsupported.StatusCode);
        Assert.AreEqual(HttpStatusCode.UnsupportedMediaType, missing.StatusCode);
        Assert.AreEqual(HttpStatusCode.BadRequest, shortMessage.StatusCode);
        Assert.AreEqual(HttpStatusCode.BadRequest, qrSet.StatusCode);
        Assert.AreEqual(HttpStatusCode.NotFound, wrongPath.StatusCode);
        Assert.AreEqual(HttpStatusCode.MethodNotAllowed, wrongMethod.StatusCode);
        Assert.AreEqual(0, fixture.Zone.Calls);
    }

    [TestMethod]
    public async Task Post_ContentTypeWithParameter_IsAccepted()
    {
        await using DohFixture fixture = await DohFixture.StartAsync();
        using HttpClient http = CreateRawClient(HttpVersion.Version11);
        using var content = new ByteArrayContent(TestNet.BuildQuery("host.test", DnsRecordType.A, 0));
        content.Headers.TryAddWithoutValidation("Content-Type", "Application/DNS-Message; charset=binary");

        using HttpResponseMessage response = await http.PostAsync(fixture.Endpoint, content);

        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        TestNet.AssertHostAnswer(DnsMessage.Parse(await response.Content.ReadAsByteArrayAsync()));
    }

    [TestMethod]
    public async Task HandlerDropsRequest_Returns403_AndClientThrows()
    {
        await using DohFixture fixture = await DohFixture.StartAsync();
        await using var client = new DohDnsClient(new DohClientOptions { Endpoint = fixture.Endpoint, Handler = new RecordingHandler() });

        DnsClientException exception = await Assert.ThrowsExactlyAsync<DnsClientException>(
            async () => await client.QueryAsync("drop.test", DnsRecordType.A));

        Assert.Contains("HTTP 403", exception.Message);
    }

    [TestMethod]
    [DataRow("throw.test")]
    [DataRow("throwasync.test")]
    public async Task HandlerThrows_ReturnsServerFailure(string name)
    {
        await using DohFixture fixture = await DohFixture.StartAsync();
        await using var client = new DohDnsClient(new DohClientOptions { Endpoint = fixture.Endpoint, Handler = new RecordingHandler() });

        DnsMessage response = await client.QueryAsync(name, DnsRecordType.A);

        Assert.AreEqual(DnsResponseCode.ServerFailure, response.ResponseCode);
        Assert.AreEqual(DnsName.Parse(name), response.Questions.Single().Name);
        Assert.IsEmpty(response.Answers);
    }

    [TestMethod]
    public async Task Query_LargeResponse_IsComplete()
    {
        await using DohFixture fixture = await DohFixture.StartAsync();
        await using var client = new DohDnsClient(new DohClientOptions { Endpoint = fixture.Endpoint, Handler = new RecordingHandler() });

        DnsMessage response = await client.QueryAsync("big.test", DnsRecordType.TXT);

        Assert.IsFalse(response.IsTruncated);
        Assert.HasCount(TestZone.BigRecordCount, response.Answers);
    }

    [TestMethod]
    public async Task Query_ResponseLargerThanBuffer_ThrowsDnsResponseTooLargeException()
    {
        await using DohFixture fixture = await DohFixture.StartAsync();
        await using var client = new DohDnsClient(new DohClientOptions { Endpoint = fixture.Endpoint, Handler = new RecordingHandler() });
        byte[] buffer = new byte[600];

        await Assert.ThrowsExactlyAsync<DnsResponseTooLargeException>(
            async () => await client.QueryAsync(TestNet.BuildQuery("big.test", DnsRecordType.TXT, 5), buffer));
    }

    [TestMethod]
    public async Task Query_SlowServer_ThrowsDnsTimeoutException()
    {
        await using DohFixture fixture = await DohFixture.StartAsync();
        fixture.Zone.SlowDelay = TimeSpan.FromSeconds(5);
        await using var client = new DohDnsClient(new DohClientOptions
        {
            Endpoint = fixture.Endpoint,
            Handler = new RecordingHandler(),
            Timeout = TimeSpan.FromMilliseconds(300),
        });
        // The first query sets up the connection, so that the timeout below measures only the handler.
        TestNet.AssertHostAnswer(await client.QueryAsync("host.test", DnsRecordType.A));

        await Assert.ThrowsExactlyAsync<DnsTimeoutException>(async () => await client.QueryAsync("slow.test", DnsRecordType.A));
    }

    [TestMethod]
    public async Task Query_UntrustedCertificate_ThrowsDnsClientException()
    {
        await using DohFixture fixture = await DohFixture.StartAsync();
        // The default handler verifies against the system trust store, which does not have the test certificate.
        await using var client = new DohDnsClient(new DohClientOptions { Endpoint = fixture.Endpoint });

        await Assert.ThrowsExactlyAsync<DnsClientException>(async () => await client.QueryAsync("host.test", DnsRecordType.A));

        Assert.AreEqual(0, fixture.Zone.Calls);
    }

    [TestMethod]
    public async Task Queries_ConcurrentOverHttp2_AllAnswered()
    {
        await using DohFixture fixture = await DohFixture.StartAsync();
        var recorder = new RecordingHandler();
        await using var client = new DohDnsClient(new DohClientOptions
        {
            Endpoint = fixture.Endpoint,
            Handler = recorder,
            HttpVersionPolicy = HttpVersionPolicy.RequestVersionExact,
        });
        string[] names = ["host.test", "www.test", "ttl.test", "missing.test"];

        await Parallel.ForEachAsync(Enumerable.Range(0, 200), new ParallelOptions { MaxDegreeOfParallelism = 32 }, async (i, cancellationToken) =>
        {
            string name = names[i % names.Length];
            DnsMessage response = await client.QueryAsync(name, DnsRecordType.A, cancellationToken: cancellationToken);
            Assert.AreEqual(DnsName.Parse(name), response.Questions.Single().Name);
            Assert.AreEqual(name == "missing.test" ? DnsResponseCode.NameError : DnsResponseCode.NoError, response.ResponseCode);
        });

        Assert.HasCount(200, recorder.Exchanges);
        Assert.IsTrue(recorder.Exchanges.All(e => e.ResponseVersion == HttpVersion.Version20));
    }

    [TestMethod]
    public async Task PlainHttp_Http11_ReturnsAnswer()
    {
        await using DohFixture fixture = await DohFixture.StartAsync(tls: false);
        var recorder = new RecordingHandler();
        await using var client = new DohDnsClient(new DohClientOptions
        {
            Endpoint = fixture.Endpoint,
            Handler = recorder,
            HttpVersion = HttpVersion.Version11,
        });

        TestNet.AssertHostAnswer(await client.QueryAsync("host.test", DnsRecordType.A));

        Assert.AreEqual(HttpVersion.Version11, recorder.Exchanges.Single().ResponseVersion);
    }

    [TestMethod]
    public async Task PlainHttp_Http2WithPriorKnowledge_ReturnsAnswer()
    {
        await using DohFixture fixture = await DohFixture.StartAsync(tls: false, HttpProtocols.Http2);
        var recorder = new RecordingHandler();
        await using var client = new DohDnsClient(new DohClientOptions
        {
            Endpoint = fixture.Endpoint,
            Handler = recorder,
            UseGet = true,
            HttpVersionPolicy = HttpVersionPolicy.RequestVersionExact,
        });

        TestNet.AssertHostAnswer(await client.QueryAsync("host.test", DnsRecordType.A));

        Assert.AreEqual(HttpVersion.Version20, recorder.Exchanges.Single().ResponseVersion);
    }

    [TestMethod]
    public async Task Http11OnlyServer_ClientWithDefaultPolicy_UsesTheLowerVersion()
    {
        await using DohFixture fixture = await DohFixture.StartAsync(tls: true, HttpProtocols.Http1);
        var recorder = new RecordingHandler();
        await using var client = new DohDnsClient(new DohClientOptions { Endpoint = fixture.Endpoint, Handler = recorder });

        TestNet.AssertHostAnswer(await client.QueryAsync("host.test", DnsRecordType.A));

        Assert.AreEqual(HttpVersion.Version11, recorder.Exchanges.Single().ResponseVersion);
    }

    [TestMethod]
    public async Task CachingClient_OverDoh_ServesTheSecondQueryFromTheCache()
    {
        await using DohFixture fixture = await DohFixture.StartAsync();
        await using var client = new CachingDnsClient(new DohDnsClient(new DohClientOptions { Endpoint = fixture.Endpoint, Handler = new RecordingHandler() }));
        byte[] buffer = new byte[DnsMessage.MaxLength];

        int first = await client.QueryAsync(TestNet.BuildQuery("host.test", DnsRecordType.A, 0x0101), buffer);
        Assert.AreEqual((ushort)0x0101, DnsMessage.Parse(buffer.AsSpan(0, first)).Id);
        int second = await client.QueryAsync(TestNet.BuildQuery("host.test", DnsRecordType.A, 0x0202), buffer);

        DnsMessage response = DnsMessage.Parse(buffer.AsSpan(0, second));
        Assert.AreEqual((ushort)0x0202, response.Id);
        TestNet.AssertHostAnswer(response);
        Assert.AreEqual(1, client.Hits);
        Assert.AreEqual(1, fixture.Zone.Calls);
    }

    private static void RequireHttp3()
    {
        if (!DohServer.IsHttp3Supported || !DohDnsClient.IsHttp3Supported)
            Assert.Inconclusive("This system has no QUIC support (Windows 11 or Windows Server 2022 and later, or libmsquic).");
    }

    [TestMethod]
    [DataRow(false, DisplayName = "POST over HTTP/3")]
    [DataRow(true, DisplayName = "GET over HTTP/3")]
    public async Task Http3_Exact_ReturnsAnswer(bool useGet)
    {
        RequireHttp3();
        await using DohFixture fixture = await DohFixture.StartAsync(protocols: HttpProtocols.Http1AndHttp2AndHttp3);
        var recorder = new RecordingHandler();
        await using var client = new DohDnsClient(new DohClientOptions
        {
            Endpoint = fixture.Endpoint,
            UseGet = useGet,
            HttpVersion = HttpVersion.Version30,
            HttpVersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Handler = recorder,
        });
        byte[] buffer = new byte[DnsMessage.MaxLength];

        for (ushort id = 0x6001; id <= 0x6003; id++)
        {
            int length = await client.QueryAsync(TestNet.BuildQuery("host.test", DnsRecordType.A, id), buffer);
            DnsMessage response = DnsMessage.Parse(buffer.AsSpan(0, length));
            Assert.AreEqual(id, response.Id);
            TestNet.AssertHostAnswer(response);
        }

        Assert.HasCount(3, recorder.Exchanges);
        Assert.IsTrue(recorder.Exchanges.All(e => e.ResponseVersion == HttpVersion.Version30 && e.Status == HttpStatusCode.OK));
        Assert.AreEqual(HttpVersion.Version30, client.LastHttpVersion);
        Assert.IsTrue(fixture.Zone.Requests.All(r => r.Protocol == DnsTransportProtocol.Https && r.Remote.Address.Equals(IPAddress.Loopback)));
    }

    [TestMethod]
    public async Task Http3_LargeResponse_IsComplete()
    {
        RequireHttp3();
        await using DohFixture fixture = await DohFixture.StartAsync(protocols: HttpProtocols.Http3);
        await using var client = new DohDnsClient(new DohClientOptions
        {
            Endpoint = fixture.Endpoint,
            HttpVersion = HttpVersion.Version30,
            HttpVersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Handler = new RecordingHandler(),
        });

        DnsMessage response = await client.QueryAsync("big.test", DnsRecordType.TXT);

        Assert.HasCount(TestZone.BigRecordCount, response.Answers);
        Assert.AreEqual(HttpVersion.Version30, client.LastHttpVersion);
    }

    [TestMethod]
    public async Task Http3_ClientWithLowerPolicy_ChangesToHttp3AfterAltSvc()
    {
        RequireHttp3();
        await using DohFixture fixture = await DohFixture.StartAsync(protocols: HttpProtocols.Http1AndHttp2AndHttp3);

        // The server announces HTTP/3 on its HTTP/2 responses.
        using (HttpClient http = CreateRawClient(HttpVersion.Version20))
        {
            using HttpResponseMessage response = await http.GetAsync(new Uri(fixture.Endpoint, "?dns=" + Base64Url.EncodeToString(TestNet.BuildQuery("host.test", DnsRecordType.A, 0))));
            Assert.AreEqual(HttpVersion.Version20, response.Version);
            Assert.IsTrue(response.Headers.TryGetValues("Alt-Svc", out IEnumerable<string>? altSvc));
            Assert.Contains($"h3=\":{fixture.Endpoint.Port}\"", string.Join(",", altSvc));
        }

        var recorder = new RecordingHandler();
        await using var client = new DohDnsClient(new DohClientOptions { Endpoint = fixture.Endpoint, HttpVersion = HttpVersion.Version30, Handler = recorder });
        // The first query goes over HTTP/2; the client uses HTTP/3 after it read Alt-Svc.
        for (int i = 0; i < 20 && client.LastHttpVersion != HttpVersion.Version30; i++)
        {
            TestNet.AssertHostAnswer(await client.QueryAsync("host.test", DnsRecordType.A));
            if (client.LastHttpVersion != HttpVersion.Version30) await Task.Delay(50);
        }

        Assert.AreEqual(HttpVersion.Version20, recorder.Exchanges.First().ResponseVersion);
        Assert.AreEqual(HttpVersion.Version30, client.LastHttpVersion);
    }

    [TestMethod]
    public async Task Http3_AnnouncedButNotReachable_ClientWithLowerPolicy_UsesHttp2()
    {
        RequireHttp3();
        // A UDP port that refuses: it was bound, and is free again.
        int closedPort;
        using (var udp = new System.Net.Sockets.UdpClient(new IPEndPoint(IPAddress.Loopback, 0))) closedPort = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;

        // An HTTP/2 server that announces HTTP/3 on that port.
        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseKestrelCore().UseKestrelHttpsConfiguration().ConfigureKestrel(kestrel =>
            kestrel.Listen(IPAddress.Loopback, 0, listen =>
            {
                listen.Protocols = HttpProtocols.Http1AndHttp2;
                listen.UseHttps(TestCertificate.Instance);
            }));
        await using WebApplication app = builder.Build();
        var zone = new TestZone();
        app.Use((context, next) =>
        {
            context.Response.Headers.AltSvc = $"h3=\":{closedPort}\"; ma=86400";
            return next(context);
        });
        app.MapDnsOverHttps("/dns-query", zone);
        await app.StartAsync();
        var endpoint = new Uri(new Uri(app.Urls.Single()), "/dns-query");

        var recorder = new RecordingHandler();
        await using var client = new DohDnsClient(new DohClientOptions { Endpoint = endpoint, HttpVersion = HttpVersion.Version30, Handler = recorder });
        for (int i = 0; i < 5; i++)
        {
            TestNet.AssertHostAnswer(await client.QueryAsync("host.test", DnsRecordType.A));
            Assert.AreEqual(HttpVersion.Version20, client.LastHttpVersion);
        }
        Assert.AreEqual(5, zone.Calls);
        await app.StopAsync();
    }

    [TestMethod]
    public async Task Http3_WithoutCertificate_IsLeftOut()
    {
        var options = new DohServerOptions { Protocols = HttpProtocols.Http1AndHttp2AndHttp3 };
        options.Endpoints.Add(new IPEndPoint(IPAddress.Loopback, 0));
        await using var server = new DohServer(new TestZone(), options);

        Assert.AreEqual(HttpProtocols.Http1, server.Protocols);
        Assert.IsNotNull(server.Http3Unavailable);

        var only3 = new DohServerOptions { Protocols = HttpProtocols.Http3 };
        only3.Endpoints.Add(new IPEndPoint(IPAddress.Loopback, 0));
        Assert.ThrowsExactly<ArgumentException>(() => new DohServer(new TestZone(), only3));
    }

    [TestMethod]
    public async Task Http2OnlyServer_DoesNotAnnounceHttp3()
    {
        await using DohFixture fixture = await DohFixture.StartAsync();
        using HttpClient http = CreateRawClient(HttpVersion.Version20);

        using HttpResponseMessage response = await http.GetAsync(new Uri(fixture.Endpoint, "?dns=" + Base64Url.EncodeToString(TestNet.BuildQuery("host.test", DnsRecordType.A, 0))));

        Assert.IsFalse(response.Headers.Contains("Alt-Svc"));
    }

    [TestMethod]
    public void Client_RelativeOrUnsupportedEndpoint_IsRejected()
    {
        Assert.ThrowsExactly<ArgumentException>(() => new DohDnsClient(new DohClientOptions { Endpoint = new Uri("/dns-query", UriKind.Relative) }));
        Assert.ThrowsExactly<ArgumentException>(() => new DohDnsClient(new DohClientOptions { Endpoint = new Uri("ftp://127.0.0.1/dns-query") }));
    }

    [TestMethod]
    public void Server_WithoutEndpoints_IsRejected()
    {
        Assert.ThrowsExactly<ArgumentException>(() => new DohServer(new TestZone(), new DohServerOptions()));
    }
}
