using System.Net;
using Tedd.DNS.Network.Tests.Infrastructure;

namespace Tedd.DNS.Network.Tests;

[TestClass]
public sealed class TcpTransportTests
{
    [TestMethod]
    public async Task Query_TcpAddress_UsesTcp()
    {
        await using TestServer server = TestServer.Start();
        await using DnsClient client = TestServer.CreateClient(server.TcpAddress);

        DnsMessage response = await client.QueryAsync("host.test", DnsRecordType.A);

        TestNet.AssertHostAnswer(response);
        RequestSnapshot seen = server.Zone.Requests.Single();
        Assert.AreEqual(DnsTransportProtocol.Tcp, seen.Protocol);
        Assert.AreEqual(DnsMessage.MaxLength, seen.ResponseBufferLength);
    }

    [TestMethod]
    public async Task Query_TcpDnsTransport_BufferApi_ReturnsResponseWithQueryIdentifier()
    {
        await using TestServer server = TestServer.Start();
        await using var transport = new TcpDnsTransport(server.EndPoint);
        byte[] query = TestNet.BuildQuery("host.test", DnsRecordType.A, id: 0x1234);
        byte[] buffer = new byte[DnsMessage.MaxLength];

        int length = await transport.QueryAsync(query, buffer);

        DnsMessage response = DnsMessage.Parse(buffer.AsSpan(0, length));
        Assert.AreEqual((ushort)0x1234, response.Id);
        TestNet.AssertHostAnswer(response);
        Assert.AreEqual(server.EndPoint, transport.Server);
    }

    [TestMethod]
    public async Task Query_OverIPv6_ReturnsAnswer()
    {
        TestNet.RequireIPv6Loopback();
        await using TestServer server = TestServer.Start(null, null, new DnsListenEndpoint(IPAddress.IPv6Loopback, 0));
        await using DnsClient client = TestServer.CreateClient($"tcp://[::1]:{server.PortV6}");

        DnsMessage response = await client.QueryAsync("host.test", DnsRecordType.A);

        TestNet.AssertHostAnswer(response);
        RequestSnapshot seen = server.Zone.Requests.Single();
        Assert.AreEqual(DnsTransportProtocol.Tcp, seen.Protocol);
        Assert.AreEqual(IPAddress.IPv6Loopback, seen.Local.Address);
    }

    [TestMethod]
    public async Task Queries_InSequence_UseOnePooledConnection()
    {
        await using TestServer server = TestServer.Start();
        await using var transport = new TcpDnsTransport(server.EndPoint);
        byte[] buffer = new byte[DnsMessage.MaxLength];

        for (int i = 0; i < 25; i++)
        {
            byte[] query = TestNet.BuildQuery("host.test", i % 2 == 0 ? DnsRecordType.A : DnsRecordType.AAAA, id: (ushort)(1000 + i));
            int length = await transport.QueryAsync(query, buffer);
            DnsMessage response = DnsMessage.Parse(buffer.AsSpan(0, length));
            Assert.AreEqual((ushort)(1000 + i), response.Id);
            Assert.HasCount(1, response.Answers);
        }

        // One connection: every request came from the same client port.
        Assert.HasCount(25, server.Zone.Requests);
        Assert.HasCount(1, server.Zone.Requests.Select(r => r.Remote.Port).Distinct().ToArray());
        Assert.AreEqual(1, server.Server.OpenTcpConnections);
    }

    [TestMethod]
    public async Task Queries_Concurrent_AllAnsweredWithinConnectionLimit()
    {
        const int queries = 400, maxConnections = 8;
        var handler = new FastHandler();
        await using TestServer server = TestServer.Start(handler);
        await using DnsClient client = TestServer.CreateClient(server.TcpAddress, o => o.MaxTcpConnectionsPerServer = maxConnections);
        int peakConnections = 0;

        await Parallel.ForEachAsync(Enumerable.Range(0, queries), new ParallelOptions { MaxDegreeOfParallelism = 64 }, async (i, cancellationToken) =>
        {
            DnsMessage response = await client.QueryAsync($"q{i}.load.test", DnsRecordType.A, cancellationToken: cancellationToken);
            Assert.AreEqual(FastHandler.AddressFor(i), TestNet.SingleAddress(response));
            InterlockedMax(ref peakConnections, server.Server.OpenTcpConnections);
        });

        Assert.AreEqual(queries, handler.Calls);
        Assert.IsLessThanOrEqualTo(maxConnections, peakConnections);
        Assert.IsGreaterThan(0, peakConnections);
    }

    private static void InterlockedMax(ref int location, int value)
    {
        int current;
        while ((current = Volatile.Read(ref location)) < value && Interlocked.CompareExchange(ref location, value, current) != current) { }
    }

    [TestMethod]
    public async Task Query_LargeResponse_IsComplete()
    {
        await using TestServer server = TestServer.Start();
        await using DnsClient client = TestServer.CreateClient(server.TcpAddress);

        DnsMessage response = await client.QueryAsync("big.test", DnsRecordType.TXT);

        Assert.IsFalse(response.IsTruncated);
        Assert.HasCount(TestZone.BigRecordCount, response.Answers);
        for (int i = 0; i < TestZone.BigRecordCount; i++)
            Assert.AreEqual(TestZone.BigText(i), ((TextRecordData)response.Answers[i].Data).Text);
    }

    [TestMethod]
    public async Task PooledConnection_ClosedByServer_IsReplacedWithoutError()
    {
        await using TestServer server = TestServer.Start(null, o => o.TcpIdleTimeout = TimeSpan.FromMilliseconds(250));
        await using var transport = new TcpDnsTransport(server.EndPoint);
        byte[] buffer = new byte[DnsMessage.MaxLength];

        int length = await transport.QueryAsync(TestNet.BuildQuery("host.test", DnsRecordType.A, 1), buffer);
        TestNet.AssertHostAnswer(DnsMessage.Parse(buffer.AsSpan(0, length)));
        await TestNet.WaitUntilAsync(() => server.Server.OpenTcpConnections == 0, "the server closes the idle connection");

        length = await transport.QueryAsync(TestNet.BuildQuery("host.test", DnsRecordType.A, 2), buffer);

        DnsMessage response = DnsMessage.Parse(buffer.AsSpan(0, length));
        Assert.AreEqual((ushort)2, response.Id);
        TestNet.AssertHostAnswer(response);
        Assert.HasCount(2, server.Zone.Requests.Select(r => r.Remote.Port).Distinct().ToArray());
    }

    [TestMethod]
    public async Task Query_ClosedPort_ThrowsDnsClientException()
    {
        // Port 1 on loopback has no listener: the connect is refused.
        await using var transport = new TcpDnsTransport(new IPEndPoint(IPAddress.Loopback, 1), new TcpDnsTransportOptions { Timeout = TimeSpan.FromSeconds(8) });
        byte[] buffer = new byte[512];

        DnsClientException exception = await Assert.ThrowsExactlyAsync<DnsClientException>(
            async () => await transport.QueryAsync(TestNet.BuildQuery("host.test", DnsRecordType.A, 1), buffer));

        Assert.Contains("tcp://127.0.0.1:1", exception.Message);
    }

    [TestMethod]
    public async Task Query_ResponseLargerThanBuffer_ThrowsDnsResponseTooLargeException()
    {
        await using TestServer server = TestServer.Start();
        await using var transport = new TcpDnsTransport(server.EndPoint);
        byte[] buffer = new byte[1000];

        await Assert.ThrowsExactlyAsync<DnsResponseTooLargeException>(
            async () => await transport.QueryAsync(TestNet.BuildQuery("big.test", DnsRecordType.TXT, 1), buffer));

        // The transport drops the connection with the unread response and works again on a new one.
        int length = await transport.QueryAsync(TestNet.BuildQuery("host.test", DnsRecordType.A, 2), buffer);
        TestNet.AssertHostAnswer(DnsMessage.Parse(buffer.AsSpan(0, length)));
    }
}
