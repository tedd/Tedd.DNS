using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using Tedd.DNS.Network.Tests.Infrastructure;

namespace Tedd.DNS.Network.Tests;

[TestClass]
public sealed class TlsTests
{
    private static TestServer StartTlsServer(DnsListenProtocols protocols = DnsListenProtocols.Tls)
        => TestServer.Start(null, null, new DnsListenEndpoint(IPAddress.Loopback, 0, protocols, TestCertificate.Instance));

    [TestMethod]
    public async Task Query_TlsAddressWithCertificateName_ReturnsAnswer()
    {
        await using TestServer server = StartTlsServer();
        var observed = new List<SslPolicyErrors>();
        await using DnsClient client = TestServer.CreateClient($"tls://127.0.0.1:{server.Port}#localhost",
            o => o.TlsCertificateValidationCallback = TestCertificate.AcceptOnlyTestCertificate(e => { lock (observed) observed.Add(e); }));

        DnsMessage first = await client.QueryAsync("host.test", DnsRecordType.A);
        DnsMessage second = await client.QueryAsync("host.test", DnsRecordType.AAAA);

        TestNet.AssertHostAnswer(first);
        Assert.AreEqual(IPAddress.Parse(TestZone.HostAddress6), TestNet.SingleAddress(second, DnsRecordType.AAAA));
        Assert.IsTrue(server.Zone.Requests.All(r => r.Protocol == DnsTransportProtocol.Tls));
        // Both queries used one TLS session: one handshake, one client port.
        Assert.HasCount(1, observed);
        Assert.AreEqual(SslPolicyErrors.None, observed[0] & SslPolicyErrors.RemoteCertificateNameMismatch);
        Assert.HasCount(1, server.Zone.Requests.Select(r => r.Remote.Port).Distinct().ToArray());
    }

    [TestMethod]
    public async Task Query_TlsAddressWithoutName_MatchesTheAddressInTheCertificate()
    {
        await using TestServer server = StartTlsServer();
        await using DnsClient client = TestServer.CreateClient($"tls://127.0.0.1:{server.Port}",
            o => o.TlsCertificateValidationCallback = TestCertificate.AcceptOnlyTestCertificate());

        DnsMessage response = await client.QueryAsync("host.test", DnsRecordType.A);

        TestNet.AssertHostAnswer(response);
    }

    [TestMethod]
    public async Task Query_SelfSignedCertificateWithoutCallback_FailsVerification()
    {
        await using TestServer server = StartTlsServer();
        await using DnsClient client = TestServer.CreateClient($"tls://127.0.0.1:{server.Port}#localhost", o => o.Attempts = 1);

        DnsClientException exception = await Assert.ThrowsExactlyAsync<DnsClientException>(
            async () => await client.QueryAsync("host.test", DnsRecordType.A));

        Assert.IsInstanceOfType<AuthenticationException>(exception.InnerException);
        Assert.IsEmpty(server.Zone.Requests);
    }

    [TestMethod]
    public async Task Query_WrongCertificateName_IsRejectedByTheCallback()
    {
        await using TestServer server = StartTlsServer();
        var observed = new List<SslPolicyErrors>();
        await using DnsClient client = TestServer.CreateClient($"tls://127.0.0.1:{server.Port}#wrong.example", o =>
        {
            o.Attempts = 1;
            o.TlsCertificateValidationCallback = TestCertificate.AcceptOnlyTestCertificate(e => { lock (observed) observed.Add(e); });
        });

        await Assert.ThrowsExactlyAsync<DnsClientException>(async () => await client.QueryAsync("host.test", DnsRecordType.A));

        Assert.HasCount(1, observed);
        Assert.AreEqual(SslPolicyErrors.RemoteCertificateNameMismatch, observed[0] & SslPolicyErrors.RemoteCertificateNameMismatch);
        Assert.IsEmpty(server.Zone.Requests);
    }

    [TestMethod]
    public async Task TcpDnsTransport_WithTlsOptions_SendsSeveralQueriesOnOneConnection()
    {
        await using TestServer server = StartTlsServer();
        await using var transport = new TcpDnsTransport(server.EndPoint, new TcpDnsTransportOptions
        {
            Tls = new SslClientAuthenticationOptions
            {
                TargetHost = "localhost",
                RemoteCertificateValidationCallback = TestCertificate.AcceptOnlyTestCertificate(),
            },
        });
        byte[] buffer = new byte[DnsMessage.MaxLength];

        for (ushort id = 1; id <= 10; id++)
        {
            int length = await transport.QueryAsync(TestNet.BuildQuery("host.test", DnsRecordType.A, id), buffer);
            DnsMessage response = DnsMessage.Parse(buffer.AsSpan(0, length));
            Assert.AreEqual(id, response.Id);
            TestNet.AssertHostAnswer(response);
        }

        Assert.HasCount(1, server.Zone.Requests.Select(r => r.Remote.Port).Distinct().ToArray());
        Assert.AreEqual(1, server.Server.OpenTcpConnections);
    }

    [TestMethod]
    public async Task Query_LargeResponseOverTls_IsComplete()
    {
        await using TestServer server = StartTlsServer();
        await using DnsClient client = TestServer.CreateClient($"tls://127.0.0.1:{server.Port}#localhost",
            o => o.TlsCertificateValidationCallback = TestCertificate.AcceptOnlyTestCertificate());

        DnsMessage response = await client.QueryAsync("big.test", DnsRecordType.TXT);

        Assert.IsFalse(response.IsTruncated);
        Assert.HasCount(TestZone.BigRecordCount, response.Answers);
    }

    [TestMethod]
    public async Task Queries_ConcurrentOverTls_AllAnswered()
    {
        var handler = new FastHandler();
        await using TestServer server = TestServer.Start(handler, null, new DnsListenEndpoint(IPAddress.Loopback, 0, DnsListenProtocols.Tls, TestCertificate.Instance));
        await using DnsClient client = TestServer.CreateClient($"tls://127.0.0.1:{server.Port}#localhost", o =>
        {
            o.MaxTcpConnectionsPerServer = 4;
            o.TlsCertificateValidationCallback = TestCertificate.AcceptOnlyTestCertificate();
        });

        await Parallel.ForEachAsync(Enumerable.Range(0, 200), new ParallelOptions { MaxDegreeOfParallelism = 32 }, async (i, cancellationToken) =>
        {
            DnsMessage response = await client.QueryAsync($"q{i}.tls.test", DnsRecordType.A, cancellationToken: cancellationToken);
            Assert.AreEqual(FastHandler.AddressFor(i), TestNet.SingleAddress(response));
        });

        Assert.AreEqual(200, handler.Calls);
    }

    [TestMethod]
    public async Task UdpAndTlsOnOneEndpoint_ShareThePort()
    {
        await using TestServer server = StartTlsServer(DnsListenProtocols.Udp | DnsListenProtocols.Tls);
        Assert.HasCount(1, server.Server.LocalEndPoints.Select(e => e.Port).Distinct().ToArray());
        await using DnsClient udp = server.CreateClient();
        await using DnsClient tls = TestServer.CreateClient($"tls://127.0.0.1:{server.Port}#localhost",
            o => o.TlsCertificateValidationCallback = TestCertificate.AcceptOnlyTestCertificate());

        TestNet.AssertHostAnswer(await udp.QueryAsync("host.test", DnsRecordType.A));
        TestNet.AssertHostAnswer(await tls.QueryAsync("host.test", DnsRecordType.A));

        CollectionAssert.AreEqual(new[] { DnsTransportProtocol.Udp, DnsTransportProtocol.Tls }, server.Zone.Requests.Select(r => r.Protocol).ToArray());
    }

    [TestMethod]
    public async Task PlainTcpClientOnTlsPort_DoesNotDisturbTheServer()
    {
        await using TestServer server = StartTlsServer();
        using (var plain = new TcpClient())
        {
            await plain.ConnectAsync(server.EndPoint);
            byte[] query = TestNet.BuildQuery("host.test", DnsRecordType.A, 1);
            byte[] frame = [(byte)(query.Length >> 8), (byte)query.Length, .. query];
            await plain.GetStream().WriteAsync(frame);
            // The server reads the query as a TLS record, fails the handshake, and closes the connection.
            await TestNet.WaitUntilAsync(() => server.Server.OpenTcpConnections == 0, "the server closes the connection without TLS");
        }
        await using DnsClient client = TestServer.CreateClient($"tls://127.0.0.1:{server.Port}#localhost",
            o => o.TlsCertificateValidationCallback = TestCertificate.AcceptOnlyTestCertificate());

        TestNet.AssertHostAnswer(await client.QueryAsync("host.test", DnsRecordType.A));

        Assert.HasCount(1, server.Zone.Requests);
        Assert.AreEqual(0, server.Server.Errors);
    }

    [TestMethod]
    public void TlsEndpointWithoutCertificate_FailsAtStart()
    {
        var server = new DnsServer(new TestZone(), new DnsListenEndpoint(IPAddress.Loopback, 0, DnsListenProtocols.Tls));

        InvalidOperationException exception = Assert.ThrowsExactly<InvalidOperationException>(server.Start);

        Assert.Contains("certificate", exception.Message);
        Assert.IsEmpty(server.LocalEndPoints);
    }

    [TestMethod]
    public void TcpAndTlsOnOneEndpoint_IsRejected()
    {
        Assert.ThrowsExactly<ArgumentException>(
            () => new DnsListenEndpoint(IPAddress.Loopback, 0, DnsListenProtocols.Tcp | DnsListenProtocols.Tls, TestCertificate.Instance));
    }
}
