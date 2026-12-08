using System.Net;
using System.Net.Sockets;
using Tedd.DNS.Network.Tests.Infrastructure;

namespace Tedd.DNS.Network.Tests;

[TestClass]
public sealed class RobustnessTests
{
    public TestContext TestContext { get; set; } = null!;

    /// <summary>Sends a datagram and does not wait for a response.</summary>
    private static async Task SendDatagramAsync(IPEndPoint server, byte[] datagram)
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        await socket.SendToAsync(datagram, SocketFlags.None, server);
    }

    private static async Task<TcpClient> ConnectAsync(TestServer server)
    {
        var client = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
        await client.ConnectAsync(server.EndPoint);
        return client;
    }

    /// <summary>True if the server closed the connection: the read ends, or fails with a reset.</summary>
    private static async Task<bool> IsClosedByServerAsync(TcpClient client, int timeoutMilliseconds = 10_000)
    {
        using var timeout = new CancellationTokenSource(timeoutMilliseconds);
        try
        {
            return await client.GetStream().ReadAsync(new byte[1], timeout.Token) == 0;
        }
        catch (IOException)
        {
            return true;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
    }

    private static async Task AssertServesAsync(TestServer server)
    {
        await using DnsClient udp = server.CreateClient();
        await using DnsClient tcp = TestServer.CreateClient(server.TcpAddress);
        TestNet.AssertHostAnswer(await udp.QueryAsync("host.test", DnsRecordType.A));
        TestNet.AssertHostAnswer(await tcp.QueryAsync("host.test", DnsRecordType.A));
    }

    // ---- UDP ----

    [TestMethod]
    public async Task GarbageDatagram_ReachesTheHandler_AndTheServerContinues()
    {
        await using TestServer server = TestServer.Start();
        // Twelve header octets that claim 0xFFFF records in every section, then octets that are no valid name.
        byte[] garbage = new byte[64];
        garbage.AsSpan().Fill(0xFF);
        garbage[0] = 0xDE;
        garbage[1] = 0xAD;
        garbage[2] = 0x01;
        garbage[3] = 0x00;

        byte[]? datagram = await TestNet.UdpExchangeAsync(server.EndPoint, garbage);

        // The QR bit is clear, so the datagram is a request for the server. The test handler answers FORMERR for what it cannot parse.
        Assert.IsNotNull(datagram);
        Assert.IsGreaterThanOrEqualTo(DnsHeader.Size, datagram.Length);
        Assert.IsTrue(DnsHeader.TryRead(datagram, out DnsHeader header));
        Assert.AreEqual((ushort)0xDEAD, header.Id);
        Assert.IsTrue(header.IsResponse);
        Assert.AreEqual(DnsResponseCode.FormatError, header.ResponseCode);
        Assert.AreEqual(1, server.Zone.Calls);
        Assert.AreEqual(0, server.Server.Errors);
        await AssertServesAsync(server);
    }

    [TestMethod]
    public async Task DatagramWithResponseBit_IsDroppedWithoutAHandlerCall()
    {
        await using TestServer server = TestServer.Start();
        byte[] response = TestNet.BuildQuery("host.test", DnsRecordType.A, 7);
        response[2] |= 0x80;

        byte[]? datagram = await TestNet.UdpExchangeAsync(server.EndPoint, response, timeoutMilliseconds: 400);

        // A server never answers a response: that would let two servers send to each other without end.
        Assert.IsNull(datagram);
        await TestNet.WaitUntilAsync(() => server.Server.RequestsDropped == 1, "the datagram is counted as dropped");
        Assert.AreEqual(1, server.Server.RequestsReceived);
        Assert.AreEqual(0, server.Zone.Calls);
        await AssertServesAsync(server);
    }

    [TestMethod]
    public async Task DatagramsShorterThanAHeader_AreDropped_AndLaterQueriesSucceed()
    {
        await using TestServer server = TestServer.Start();

        await SendDatagramAsync(server.EndPoint, []);
        await SendDatagramAsync(server.EndPoint, [0x12]);
        await SendDatagramAsync(server.EndPoint, [0x12, 0x34, 0x01, 0x00, 0x00]);
        await SendDatagramAsync(server.EndPoint, new byte[11]);

        await TestNet.WaitUntilAsync(() => server.Server.RequestsDropped == 4, "four short datagrams are counted as dropped");
        Assert.AreEqual(4, server.Server.RequestsReceived);
        Assert.AreEqual(0, server.Zone.Calls);
        Assert.AreEqual(0, server.Server.ResponsesSent);
        Assert.AreEqual(0, server.Server.Errors);
        await AssertServesAsync(server);
    }

    [TestMethod]
    public async Task HeaderOnlyDatagram_GetsAFormatErrorFromTheTestHandler()
    {
        await using TestServer server = TestServer.Start();
        byte[] headerOnly = [0x00, 0x2A, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

        byte[]? datagram = await TestNet.UdpExchangeAsync(server.EndPoint, headerOnly);

        Assert.IsNotNull(datagram);
        DnsMessage response = DnsMessage.Parse(datagram);
        Assert.AreEqual((ushort)42, response.Id);
        Assert.AreEqual(DnsResponseCode.FormatError, response.ResponseCode);
    }

    [TestMethod]
    public async Task DatagramLargerThanTheRequestLimit_IsIgnored_AndLaterQueriesSucceed()
    {
        await using TestServer server = TestServer.Start();
        byte[] oversized = new byte[6000];
        TestNet.BuildQuery("host.test", DnsRecordType.A, 9).CopyTo(oversized, 0);

        byte[]? datagram = await TestNet.UdpExchangeAsync(server.EndPoint, oversized, timeoutMilliseconds: 400);

        // The operating systems differ: Windows fails the receive, Linux cuts the datagram. Neither may stop the server.
        TestContext.WriteLine(datagram is null ? "No response to the oversized datagram." : $"Response of {datagram.Length} octets to the oversized datagram.");
        await AssertServesAsync(server);
        Assert.AreEqual(0, server.Server.Errors);
    }

    [TestMethod]
    public async Task ManyMalformedDatagrams_DoNotExhaustTheServer()
    {
        await using TestServer server = TestServer.Start();
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        var random = new Random(12345);
        byte[] datagram = new byte[300];

        for (int i = 0; i < 2000; i++)
        {
            random.NextBytes(datagram);
            await socket.SendToAsync(datagram.AsMemory(0, 1 + i % 300), SocketFlags.None, server.EndPoint);
        }

        await AssertServesAsync(server);
        Assert.AreEqual(0, server.Server.Errors, string.Join(Environment.NewLine, server.Errors.Select(e => e.Exception.ToString())));
    }

    // ---- TCP ----

    [TestMethod]
    public async Task TcpClient_ConnectsAndDisconnectsWithoutData_ServerContinues()
    {
        await using TestServer server = TestServer.Start();

        using (TcpClient client = await ConnectAsync(server))
            await TestNet.WaitUntilAsync(() => server.Server.OpenTcpConnections == 1, "the connection is accepted");

        await TestNet.WaitUntilAsync(() => server.Server.OpenTcpConnections == 0, "the connection is released");
        Assert.AreEqual(0, server.Server.Errors);
        await AssertServesAsync(server);
    }

    [TestMethod]
    [DataRow(1, DisplayName = "Half a length prefix")]
    [DataRow(2, DisplayName = "A length prefix without a message")]
    [DataRow(12, DisplayName = "A length prefix and part of the message")]
    public async Task TcpClient_SendsAPartialFrameAndDisconnects_ServerContinues(int octets)
    {
        await using TestServer server = TestServer.Start();
        byte[] query = TestNet.BuildQuery("host.test", DnsRecordType.A, 3);
        byte[] frame = [(byte)(query.Length >> 8), (byte)query.Length, .. query];

        using (TcpClient client = await ConnectAsync(server))
        {
            await client.GetStream().WriteAsync(frame.AsMemory(0, octets));
            await TestNet.WaitUntilAsync(() => server.Server.OpenTcpConnections == 1, "the connection is accepted");
        }

        await TestNet.WaitUntilAsync(() => server.Server.OpenTcpConnections == 0, "the connection is released");
        Assert.AreEqual(0, server.Zone.Calls);
        Assert.AreEqual(0, server.Server.RequestsReceived);
        Assert.AreEqual(0, server.Server.Errors);
        await AssertServesAsync(server);
    }

    [TestMethod]
    public async Task TcpClient_SendsAPartialFrameAndResets_ServerContinues()
    {
        await using TestServer server = TestServer.Start();

        using (TcpClient client = await ConnectAsync(server))
        {
            await client.GetStream().WriteAsync(new byte[] { 0x00, 0x40, 0x01, 0x02, 0x03 });
            await TestNet.WaitUntilAsync(() => server.Server.OpenTcpConnections == 1, "the connection is accepted");
            // A zero linger time makes the close an abort: the server sees a reset in the middle of a frame.
            client.LingerState = new LingerOption(true, 0);
        }

        await TestNet.WaitUntilAsync(() => server.Server.OpenTcpConnections == 0, "the connection is released");
        Assert.AreEqual(0, server.Server.Errors);
        await AssertServesAsync(server);
    }

    [TestMethod]
    public async Task TcpFrame_ShorterThanAHeader_ClosesTheConnection()
    {
        await using TestServer server = TestServer.Start();
        using TcpClient client = await ConnectAsync(server);

        await client.GetStream().WriteAsync(new byte[] { 0x00, 0x05, 1, 2, 3, 4, 5 });

        Assert.IsTrue(await IsClosedByServerAsync(client));
        Assert.AreEqual(0, server.Zone.Calls);
        await AssertServesAsync(server);
    }

    [TestMethod]
    public async Task TcpConnection_WithoutARequest_IsClosedAfterTheIdleTimeout()
    {
        await using TestServer server = TestServer.Start(null, o => o.TcpIdleTimeout = TimeSpan.FromMilliseconds(300));
        using TcpClient client = await ConnectAsync(server);
        // A request restarts the idle time; the connection then closes without a further request.
        byte[] response = await TestNet.TcpExchangeAsync(client.GetStream(), TestNet.BuildQuery("host.test", DnsRecordType.A, 5));
        TestNet.AssertHostAnswer(DnsMessage.Parse(response));

        Assert.IsTrue(await IsClosedByServerAsync(client));

        await TestNet.WaitUntilAsync(() => server.Server.OpenTcpConnections == 0, "the idle connection is released");
        Assert.AreEqual(0, server.Server.Errors);
    }

    [TestMethod]
    public async Task TcpPipelining_TwoQueriesInOneWrite_BothAnsweredInOrder()
    {
        await using TestServer server = TestServer.Start();
        using TcpClient client = await ConnectAsync(server);
        byte[] first = TestNet.BuildQuery("host.test", DnsRecordType.A, 0x0001);
        byte[] second = TestNet.BuildQuery("ttl.test", DnsRecordType.A, 0x0002);
        byte[] both = [(byte)(first.Length >> 8), (byte)first.Length, .. first, (byte)(second.Length >> 8), (byte)second.Length, .. second];
        NetworkStream stream = client.GetStream();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        await stream.WriteAsync(both, timeout.Token);
        var responses = new List<DnsMessage>();
        byte[] prefix = new byte[2];
        for (int i = 0; i < 2; i++)
        {
            await stream.ReadExactlyAsync(prefix, timeout.Token);
            byte[] message = new byte[(prefix[0] << 8) | prefix[1]];
            await stream.ReadExactlyAsync(message, timeout.Token);
            responses.Add(DnsMessage.Parse(message));
        }

        Assert.AreEqual((ushort)1, responses[0].Id);
        Assert.AreEqual(IPAddress.Parse(TestZone.HostAddress), TestNet.SingleAddress(responses[0]));
        Assert.AreEqual((ushort)2, responses[1].Id);
        Assert.AreEqual(IPAddress.Parse(TestZone.TtlAddress), TestNet.SingleAddress(responses[1]));
    }

    [TestMethod]
    public async Task TcpQuery_SentOctetByOctet_IsAnswered()
    {
        await using TestServer server = TestServer.Start();
        using TcpClient client = await ConnectAsync(server);
        byte[] query = TestNet.BuildQuery("host.test", DnsRecordType.A, 0x0F0F);
        byte[] frame = [(byte)(query.Length >> 8), (byte)query.Length, .. query];
        NetworkStream stream = client.GetStream();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        foreach (byte octet in frame)
        {
            await stream.WriteAsync(new[] { octet }, timeout.Token);
            await stream.FlushAsync(timeout.Token);
        }
        byte[] prefix = new byte[2];
        await stream.ReadExactlyAsync(prefix, timeout.Token);
        byte[] message = new byte[(prefix[0] << 8) | prefix[1]];
        await stream.ReadExactlyAsync(message, timeout.Token);

        DnsMessage response = DnsMessage.Parse(message);
        Assert.AreEqual((ushort)0x0F0F, response.Id);
        TestNet.AssertHostAnswer(response);
    }

    [TestMethod]
    public async Task TcpMessageWithResponseBit_IsDropped_AndTheConnectionStaysOpen()
    {
        await using TestServer server = TestServer.Start();
        using TcpClient client = await ConnectAsync(server);
        byte[] notAQuery = TestNet.BuildQuery("host.test", DnsRecordType.A, 1);
        notAQuery[2] |= 0x80;
        byte[] frame = [(byte)(notAQuery.Length >> 8), (byte)notAQuery.Length, .. notAQuery];

        await client.GetStream().WriteAsync(frame);
        byte[] response = await TestNet.TcpExchangeAsync(client.GetStream(), TestNet.BuildQuery("host.test", DnsRecordType.A, 2));

        // The only response on the connection answers the second message.
        Assert.AreEqual((ushort)2, DnsMessage.Parse(response).Id);
        Assert.AreEqual(1, server.Server.RequestsDropped);
        Assert.AreEqual(1, server.Zone.Calls);
    }

    [TestMethod]
    public async Task MaxTcpConnections_ConnectionsAboveTheLimitAreClosedAtOnce()
    {
        await using TestServer server = TestServer.Start(null, o => o.MaxTcpConnections = 2);
        using TcpClient first = await ConnectAsync(server);
        using TcpClient second = await ConnectAsync(server);
        await TestNet.TcpExchangeAsync(first.GetStream(), TestNet.BuildQuery("host.test", DnsRecordType.A, 1));
        await TestNet.TcpExchangeAsync(second.GetStream(), TestNet.BuildQuery("host.test", DnsRecordType.A, 2));
        Assert.AreEqual(2, server.Server.OpenTcpConnections);

        using TcpClient third = await ConnectAsync(server);

        Assert.IsTrue(await IsClosedByServerAsync(third));
        Assert.AreEqual(2, server.Server.OpenTcpConnections);
        Assert.AreEqual(1, server.Server.RequestsDropped);
        // The connections below the limit still work, and a place becomes free when one closes.
        byte[] response = await TestNet.TcpExchangeAsync(first.GetStream(), TestNet.BuildQuery("host.test", DnsRecordType.A, 3));
        Assert.AreEqual((ushort)3, DnsMessage.Parse(response).Id);
        second.Dispose();
        await TestNet.WaitUntilAsync(() => server.Server.OpenTcpConnections == 1, "the closed connection is released");
        using TcpClient fourth = await ConnectAsync(server);
        response = await TestNet.TcpExchangeAsync(fourth.GetStream(), TestNet.BuildQuery("host.test", DnsRecordType.A, 4));
        Assert.AreEqual((ushort)4, DnsMessage.Parse(response).Id);
    }

    // ---- Handler failures ----

    [TestMethod]
    [DataRow("throw.test", false, DisplayName = "Synchronous throw, UDP")]
    [DataRow("throwasync.test", false, DisplayName = "Asynchronous throw, UDP")]
    [DataRow("throw.test", true, DisplayName = "Synchronous throw, TCP")]
    [DataRow("throwasync.test", true, DisplayName = "Asynchronous throw, TCP")]
    public async Task HandlerThrows_ServerAnswersServerFailure_AndReportsTheError(string name, bool tcp)
    {
        await using TestServer server = TestServer.Start();
        await using DnsClient client = TestServer.CreateClient(tcp ? server.TcpAddress : server.UdpAddress);
        byte[] query = TestNet.BuildQuery(name, DnsRecordType.A, id: 0x5E5E);
        byte[] buffer = new byte[4096];

        int length = await client.QueryAsync(query, buffer);

        DnsMessage response = DnsMessage.Parse(buffer.AsSpan(0, length));
        Assert.AreEqual((ushort)0x5E5E, response.Id);
        Assert.IsTrue(response.IsResponse);
        Assert.AreEqual(DnsResponseCode.ServerFailure, response.ResponseCode);
        Assert.AreEqual(DnsName.Parse(name), response.Questions.Single().Name);
        Assert.IsEmpty(response.Answers);
        Assert.IsNotNull(response.Edns);
        Assert.AreEqual(1, server.Zone.CallsFor(name));
        await TestNet.WaitUntilAsync(() => server.Server.Errors == 1 && server.Errors.Count == 1, "the error is reported");
        (Exception exception, string what) = server.Errors.Single();
        Assert.IsInstanceOfType<InvalidOperationException>(exception);
        Assert.AreEqual(TestZone.HandlerFailureMessage, exception.Message);
        Assert.AreEqual("DNS request handler", what);
        await TestNet.WaitUntilAsync(() => server.Server.ResponsesSent == 1, "the failure response is counted");
        // The failure does not affect later requests, also on the same TCP connection.
        TestNet.AssertHostAnswer(await client.QueryAsync("host.test", DnsRecordType.A));
    }

    [TestMethod]
    public async Task ErrorHandlerThatThrows_DoesNotStopTheServer()
    {
        await using TestServer server = TestServer.Start(null, o => o.ErrorHandler = (_, _) => throw new InvalidOperationException("The error handler failed."));
        await using DnsClient client = server.CreateClient();

        DnsMessage failure = await client.QueryAsync("throw.test", DnsRecordType.A);
        DnsMessage later = await client.QueryAsync("host.test", DnsRecordType.A);

        Assert.AreEqual(DnsResponseCode.ServerFailure, failure.ResponseCode);
        TestNet.AssertHostAnswer(later);
        Assert.AreEqual(1, server.Server.Errors);
    }

    [TestMethod]
    public async Task HandlerReturnsZero_Udp_NoResponseIsSent()
    {
        await using TestServer server = TestServer.Start();

        byte[]? datagram = await TestNet.UdpExchangeAsync(server.EndPoint, TestNet.BuildQuery("drop.test", DnsRecordType.A, 1), timeoutMilliseconds: 500);

        Assert.IsNull(datagram);
        Assert.AreEqual(1, server.Zone.CallsFor("drop.test"));
        await TestNet.WaitUntilAsync(() => server.Server.RequestsDropped == 1, "the request is counted as dropped");
        Assert.AreEqual(0, server.Server.ResponsesSent);
        Assert.AreEqual(0, server.Server.Errors);
        await AssertServesAsync(server);
    }

    [TestMethod]
    public async Task HandlerReturnsZero_Tcp_NoResponseIsSent_AndTheConnectionStaysOpen()
    {
        await using TestServer server = TestServer.Start();
        using TcpClient client = await ConnectAsync(server);
        byte[] dropped = TestNet.BuildQuery("drop.test", DnsRecordType.A, 1);
        byte[] frame = [(byte)(dropped.Length >> 8), (byte)dropped.Length, .. dropped];

        await client.GetStream().WriteAsync(frame);
        byte[] response = await TestNet.TcpExchangeAsync(client.GetStream(), TestNet.BuildQuery("host.test", DnsRecordType.A, 2));

        Assert.AreEqual((ushort)2, DnsMessage.Parse(response).Id);
        Assert.AreEqual(1, server.Zone.CallsFor("drop.test"));
        Assert.AreEqual(1, server.Server.RequestsDropped);
    }

    [TestMethod]
    public async Task MaxConcurrentUdpRequests_RequestsAboveTheLimitAreDropped()
    {
        await using TestServer server = TestServer.Start(null, o => o.MaxConcurrentUdpRequests = 1);
        server.Zone.SlowDelay = TimeSpan.FromMilliseconds(1500);

        Task<byte[]?> slow = TestNet.UdpExchangeAsync(server.EndPoint, TestNet.BuildQuery("slow.test", DnsRecordType.A, 1));
        await TestNet.WaitUntilAsync(() => server.Zone.CallsFor("slow.test") == 1, "the slow request is in the handler");
        // The slow request occupies the only place: this request is dropped before the handler.
        byte[]? overLimit = await TestNet.UdpExchangeAsync(server.EndPoint, TestNet.BuildQuery("host.test", DnsRecordType.A, 2), timeoutMilliseconds: 300);
        byte[]? slowResponse = await slow;

        Assert.IsNull(overLimit);
        Assert.AreEqual(0, server.Zone.CallsFor("host.test"));
        Assert.AreEqual(1, server.Server.RequestsDropped);
        Assert.IsNotNull(slowResponse);
        Assert.AreEqual((ushort)1, DnsMessage.Parse(slowResponse).Id);
        // The place is free again after the slow request. The server releases it after the send, which can be a
        // moment after the response arrived here, so the query is repeated until it is accepted.
        byte[]? afterwards = null;
        for (int attempt = 0; attempt < 20 && afterwards is null; attempt++)
            afterwards = await TestNet.UdpExchangeAsync(server.EndPoint, TestNet.BuildQuery("host.test", DnsRecordType.A, 3), timeoutMilliseconds: 250);
        Assert.IsNotNull(afterwards);
        Assert.AreEqual((ushort)3, DnsMessage.Parse(afterwards).Id);
    }

    [TestMethod]
    public async Task Stop_WhileRequestsAreInTheHandler_CompletesWithoutErrors()
    {
        TestServer server = TestServer.Start();
        server.Zone.SlowDelay = TimeSpan.FromSeconds(30);
        Task<byte[]?> pending = TestNet.UdpExchangeAsync(server.EndPoint, TestNet.BuildQuery("slow.test", DnsRecordType.A, 1), timeoutMilliseconds: 1000);
        await TestNet.WaitUntilAsync(() => server.Zone.CallsFor("slow.test") == 1, "the slow request is in the handler");

        Task stop = server.DisposeAsync().AsTask();
        await stop.WaitAsync(TimeSpan.FromSeconds(10), TestContext.CancellationToken);

        Assert.IsNull(await pending);
        Assert.AreEqual(0, server.Server.Errors, string.Join(Environment.NewLine, server.Errors.Select(e => e.Exception.ToString())));
    }
}
