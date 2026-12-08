using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Tedd.DNS.Network.Tests.Infrastructure;

namespace Tedd.DNS.Network.Tests;

[TestClass]
public sealed class ServerBindingTests
{
    public TestContext TestContext { get; set; } = null!;

    private static async Task<DnsMessage> QueryUdpAsync(IPEndPoint server, string name = "host.test")
    {
        await using var transport = new UdpDnsTransport(server);
        return await transport.QueryAsync(name, DnsRecordType.A);
    }

    private static async Task<DnsMessage> QueryTcpAsync(IPEndPoint server, string name = "host.test")
    {
        await using var transport = new TcpDnsTransport(server);
        return await transport.QueryAsync(name, DnsRecordType.A);
    }

    private static bool CanBind(IPAddress address)
    {
        try
        {
            using var socket = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            socket.Bind(new IPEndPoint(address, 0));
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
    }

    [TestMethod]
    public async Task PortZero_UdpAndTcpOfOneEndpointGetTheSamePort()
    {
        // Repeated, because two independent binds to port 0 can get the same number by chance.
        for (int round = 0; round < 25; round++)
        {
            await using TestServer server = TestServer.Start();

            IReadOnlyList<IPEndPoint> local = server.Server.LocalEndPoints;
            Assert.HasCount(2, local);
            Assert.AreNotEqual(0, local[0].Port);
            Assert.AreEqual(local[0].Port, local[1].Port);
            Assert.IsTrue(local.All(e => e.Address.Equals(IPAddress.Loopback)));
            TestNet.AssertHostAnswer(await QueryUdpAsync(server.EndPoint));
            TestNet.AssertHostAnswer(await QueryTcpAsync(server.EndPoint));
        }
    }

    [TestMethod]
    public async Task PortZero_LoopbackPair_EachAddressSharesItsPortBetweenUdpAndTcp()
    {
        TestNet.RequireIPv6Loopback();
        await using TestServer server = TestServer.Start(null, null, DnsListenEndpoint.Loopback(0));

        IReadOnlyList<IPEndPoint> local = server.Server.LocalEndPoints;
        Assert.HasCount(4, local);
        foreach (IGrouping<IPAddress, IPEndPoint> perAddress in local.GroupBy(e => e.Address))
        {
            Assert.HasCount(2, perAddress.ToArray());
            Assert.HasCount(1, perAddress.Select(e => e.Port).Distinct().ToArray());
        }
        TestNet.AssertHostAnswer(await QueryUdpAsync(server.EndPoint));
        TestNet.AssertHostAnswer(await QueryTcpAsync(server.EndPoint));
        TestNet.AssertHostAnswer(await QueryUdpAsync(server.EndPointV6));
        TestNet.AssertHostAnswer(await QueryTcpAsync(server.EndPointV6));
    }

    [TestMethod]
    public async Task SeveralExplicitEndpoints_AllAnswer_AndTheHandlerSeesEachLocalAddress()
    {
        var endpoints = new List<DnsListenEndpoint>
        {
            new(IPAddress.Loopback, 0, DnsListenProtocols.Udp),
            new(IPAddress.Loopback, 0, DnsListenProtocols.Tcp),
            new(IPAddress.Loopback, 0),
        };
        // Every address in 127.0.0.0/8 is a loopback address on Windows and Linux, but not on macOS.
        IPAddress second = IPAddress.Parse("127.0.0.2");
        if (CanBind(second)) endpoints.Add(new DnsListenEndpoint(second, 0));
        if (TestNet.HasIPv6Loopback) endpoints.Add(new DnsListenEndpoint(IPAddress.IPv6Loopback, 0));
        await using TestServer server = TestServer.Start(null, null, endpoints.ToArray());

        IReadOnlyList<IPEndPoint> local = server.Server.LocalEndPoints;
        // One UDP socket, one TCP socket, then one of each for every endpoint with both transports.
        Assert.HasCount(2 + 2 * (endpoints.Count - 2), local);
        TestNet.AssertHostAnswer(await QueryUdpAsync(local[0]));
        TestNet.AssertHostAnswer(await QueryTcpAsync(local[1]));
        for (int i = 2; i < local.Count; i += 2)
        {
            Assert.AreEqual(local[i], local[i + 1]);
            TestNet.AssertHostAnswer(await QueryUdpAsync(local[i]));
            TestNet.AssertHostAnswer(await QueryTcpAsync(local[i]));
        }

        RequestSnapshot[] seen = server.Zone.Requests.ToArray();
        Assert.HasCount(local.Count, seen);
        for (int i = 0; i < local.Count; i++)
        {
            Assert.AreEqual(local[i], seen[i].Local, $"Request {i}.");
            Assert.AreEqual(i % 2 == 0 ? DnsTransportProtocol.Udp : DnsTransportProtocol.Tcp, seen[i].Protocol);
            Assert.IsTrue(IPAddress.IsLoopback(seen[i].Remote.Address));
        }
    }

    [TestMethod]
    public async Task InterfaceEndpoints_BindEveryAddressOfTheLoopbackInterface()
    {
        NetworkInterface? loopback = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n => n.NetworkInterfaceType == NetworkInterfaceType.Loopback);
        if (loopback is null) Assert.Inconclusive("This machine has no loopback network interface.");
        DnsListenEndpoint[] endpoints = DnsListenEndpoint.Parse($"if:{loopback.Name}:0");
        Assert.IsNotEmpty(endpoints);
        await using TestServer server = TestServer.Start(null, null, endpoints);

        Assert.HasCount(endpoints.Length * 2, server.Server.LocalEndPoints);
        foreach (IPEndPoint local in server.Server.LocalEndPoints.Distinct())
        {
            // A scoped IPv6 address (for example fe80::1%lo0 on macOS) needs no special treatment: the bound endpoint has the scope.
            TestNet.AssertHostAnswer(await QueryUdpAsync(local));
            TestNet.AssertHostAnswer(await QueryTcpAsync(local));
        }
        CollectionAssert.AreEquivalent(
            server.Server.LocalEndPoints.Select(e => e.Address.ToString()).ToArray(),
            server.Zone.Requests.Select(r => r.Local.Address.ToString()).ToArray());
    }

    [TestMethod]
    [DataRow(false, DisplayName = "DnsListenEndpoint.Any(0)")]
    [DataRow(true, DisplayName = "DnsListenEndpoint.Parse(\"*:0\")")]
    public async Task Wildcard_PortZero_HandlerSeesTheRealLocalAddress(bool parse)
    {
        DnsListenEndpoint[] endpoints = parse ? DnsListenEndpoint.Parse("*:0") : DnsListenEndpoint.Any(0);
        await using TestServer server = TestServer.Start(null, null, endpoints);

        IReadOnlyList<IPEndPoint> local = server.Server.LocalEndPoints;
        TestContext.WriteLine("Bound: " + string.Join(", ", local));
        foreach (AddressFamily family in endpoints.Select(e => e.Address.AddressFamily))
        {
            IPAddress loopback = family == AddressFamily.InterNetwork ? IPAddress.Loopback : IPAddress.IPv6Loopback;
            IPAddress wildcard = family == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any;
            IPEndPoint[] ofFamily = local.Where(e => e.AddressFamily == family).ToArray();
            // One port for the whole endpoint: every UDP socket (one for each local address) and the TCP listener.
            int port = ofFamily[0].Port;
            Assert.AreNotEqual(0, port);
            Assert.IsTrue(ofFamily.All(e => e.Port == port), $"All {family} sockets share one port.");
            // The default UDP mode binds each address, so that no UDP socket has the wildcard address. The last entry is the TCP listener.
            Assert.AreEqual(new IPEndPoint(wildcard, port), ofFamily[^1]);
            Assert.IsTrue(ofFamily[..^1].All(e => !e.Address.Equals(wildcard)));
            if (family == AddressFamily.InterNetworkV6 && !TestNet.HasIPv6Loopback) continue;
            Assert.IsTrue(ofFamily[..^1].Any(e => e.Address.Equals(loopback)));

            var target = new IPEndPoint(loopback, port);
            int before = server.Zone.Requests.Count;
            TestNet.AssertHostAnswer(await QueryUdpAsync(target));
            TestNet.AssertHostAnswer(await QueryTcpAsync(target));

            RequestSnapshot[] seen = server.Zone.Requests.Skip(before).ToArray();
            Assert.HasCount(2, seen);
            Assert.AreEqual(DnsTransportProtocol.Udp, seen[0].Protocol);
            Assert.AreEqual(target, seen[0].Local);
            Assert.AreEqual(DnsTransportProtocol.Tcp, seen[1].Protocol);
            Assert.AreEqual(target, seen[1].Local);
        }
    }

    [TestMethod]
    public async Task Wildcard_SingleSocketMode_UdpLocalAddressIsTheWildcardWithTheRealPort()
    {
        await using TestServer server = TestServer.Start(null, o => o.UdpWildcardMode = UdpWildcardMode.SingleSocket,
            new DnsListenEndpoint(IPAddress.Any, 0));

        IReadOnlyList<IPEndPoint> local = server.Server.LocalEndPoints;
        Assert.HasCount(2, local);
        Assert.AreEqual(local[0], local[1]);
        Assert.AreEqual(IPAddress.Any, local[0].Address);
        var target = new IPEndPoint(IPAddress.Loopback, local[0].Port);
        TestNet.AssertHostAnswer(await QueryUdpAsync(target));
        TestNet.AssertHostAnswer(await QueryTcpAsync(target));

        RequestSnapshot[] seen = server.Zone.Requests.ToArray();
        // Documented for this mode: one wildcard socket cannot tell which address a datagram arrived on.
        Assert.AreEqual(new IPEndPoint(IPAddress.Any, target.Port), seen[0].Local);
        // A TCP connection always knows its local address.
        Assert.AreEqual(target, seen[1].Local);
    }

    [TestMethod]
    [DataRow(DnsListenProtocols.UdpAndTcp, "UDP")]
    [DataRow(DnsListenProtocols.Udp, "UDP")]
    [DataRow(DnsListenProtocols.Tcp, "TCP")]
    public async Task PortInUse_ThrowsDnsBindException(DnsListenProtocols protocols, string expectedProtocol)
    {
        await using TestServer first = TestServer.Start();
        var second = new DnsServer(new TestZone(), new DnsListenEndpoint(IPAddress.Loopback, first.Port, protocols));

        DnsBindException exception = Assert.ThrowsExactly<DnsBindException>(second.Start);

        Assert.AreEqual(first.EndPoint, exception.EndPoint);
        Assert.AreEqual(SocketError.AddressAlreadyInUse, exception.SocketErrorCode);
        Assert.IsInstanceOfType<SocketException>(exception.InnerException);
        Assert.Contains(expectedProtocol, exception.Message);
        Assert.Contains(first.EndPoint.ToString(), exception.Message);
        await second.DisposeAsync();
        // The first server is not disturbed.
        TestNet.AssertHostAnswer(await QueryUdpAsync(first.EndPoint));
        TestNet.AssertHostAnswer(await QueryTcpAsync(first.EndPoint));
    }

    [TestMethod]
    public async Task Restart_OnTheSamePort_WhileAnOldConnectionIsInTimeWait_Binds()
    {
        var endpoint = new DnsListenEndpoint(IPAddress.Loopback, 0, DnsListenProtocols.Tcp);
        using var client = new TcpClient();
        int port;
        await using (TestServer first = TestServer.Start(null, null, endpoint))
        {
            port = first.Port;
            await client.ConnectAsync(first.EndPoint);
            byte[] response = await TestNet.TcpExchangeAsync(client.GetStream(), TestNet.BuildQuery("host.test", DnsRecordType.A, 7));
            TestNet.AssertHostAnswer(DnsMessage.Parse(response));
        }
        // The server closed the connection first, so its side of the connection is in TIME_WAIT on the listen port.
        using (var timeout = new CancellationTokenSource(5000))
        {
            try
            {
                Assert.AreEqual(0, await client.GetStream().ReadAsync(new byte[1], timeout.Token), "The server closed the connection.");
            }
            catch (IOException)
            {
                // The server reset the connection. Then there is no TIME_WAIT, and the restart must bind all the same.
            }
        }
        client.Close();

        await using TestServer second = TestServer.Start(null, null, new DnsListenEndpoint(IPAddress.Loopback, port, DnsListenProtocols.Tcp));
        TestNet.AssertHostAnswer(await QueryTcpAsync(second.EndPoint));
    }

    [TestMethod]
    public async Task FailedStart_ReleasesTheSocketsThatWereBound()
    {
        await using TestServer first = TestServer.Start();
        var second = new DnsServer(new TestZone(),
            new DnsListenEndpoint(IPAddress.Loopback, 0),
            new DnsListenEndpoint(IPAddress.Loopback, first.Port));

        Assert.ThrowsExactly<DnsBindException>(second.Start);

        // The first endpoint was bound before the second one failed: its port must be free again for both transports.
        int released = second.LocalEndPoints[0].Port;
        using (var udp = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
        using (var tcp = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
        {
            udp.Bind(new IPEndPoint(IPAddress.Loopback, released));
            tcp.Bind(new IPEndPoint(IPAddress.Loopback, released));
        }
        await second.DisposeAsync();
    }

    [TestMethod]
    public async Task Start_Twice_Throws()
    {
        await using TestServer server = TestServer.Start();

        Assert.ThrowsExactly<InvalidOperationException>(server.Server.Start);

        TestNet.AssertHostAnswer(await QueryUdpAsync(server.EndPoint));
    }

    [TestMethod]
    public async Task Start_WithoutEndpoints_Throws()
    {
        await using var server = new DnsServer(new TestZone(), new DnsServerOptions());

        Assert.ThrowsExactly<InvalidOperationException>(server.Start);
        Assert.IsEmpty(server.LocalEndPoints);
    }

    [TestMethod]
    public async Task Counters_CountRequestsAndResponsesOfBothTransports()
    {
        await using TestServer server = TestServer.Start();
        Assert.AreEqual(0, server.Server.RequestsReceived);
        await using DnsClient udp = server.CreateClient();
        await using DnsClient tcp = TestServer.CreateClient(server.TcpAddress);

        for (int i = 0; i < 20; i++) await udp.QueryAsync("host.test", DnsRecordType.A);
        for (int i = 0; i < 5; i++) await tcp.QueryAsync("missing.test", DnsRecordType.A);

        Assert.AreEqual(25, server.Server.RequestsReceived);
        // The server counts a response after the send completes, which can be after the client has the answer.
        await TestNet.WaitUntilAsync(() => server.Server.ResponsesSent == 25, "25 responses are counted");
        Assert.AreEqual(0, server.Server.RequestsDropped);
        Assert.AreEqual(0, server.Server.Errors);
        Assert.AreEqual(1, server.Server.OpenTcpConnections);
        Assert.IsEmpty(server.Errors);
    }

    [TestMethod]
    public async Task Context_Udp_HasTheRequesterAndTheBoundEndPoint()
    {
        await using TestServer server = TestServer.Start();
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var requester = (IPEndPoint)socket.LocalEndPoint!;
        byte[] buffer = new byte[4096];
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        await socket.SendToAsync(TestNet.BuildQuery("host.test", DnsRecordType.A, 0x0C0C), SocketFlags.None, server.EndPoint, timeout.Token);
        SocketReceiveFromResult received = await socket.ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), timeout.Token);

        // The response leaves from the address and port the request was sent to.
        Assert.AreEqual(server.EndPoint, received.RemoteEndPoint);
        Assert.AreEqual((ushort)0x0C0C, DnsMessage.Parse(buffer.AsSpan(0, received.ReceivedBytes)).Id);
        RequestSnapshot seen = server.Zone.Requests.Single();
        Assert.AreEqual(requester, seen.Remote);
        Assert.AreEqual(server.EndPoint, seen.Local);
        Assert.AreEqual(DnsTransportProtocol.Udp, seen.Protocol);
        Assert.IsTrue(seen.HasServer);
        Assert.AreEqual((ushort)0x0C0C, seen.Id);
    }

    [TestMethod]
    public async Task Context_Tcp_HasTheRequesterAndTheBoundEndPoint()
    {
        await using TestServer server = TestServer.Start();
        using var client = new TcpClient(AddressFamily.InterNetwork);
        await client.ConnectAsync(server.EndPoint);
        var requester = (IPEndPoint)client.Client.LocalEndPoint!;

        byte[] response = await TestNet.TcpExchangeAsync(client.GetStream(), TestNet.BuildQuery("host.test", DnsRecordType.A, 0x0D0D));

        Assert.AreEqual((ushort)0x0D0D, DnsMessage.Parse(response).Id);
        RequestSnapshot seen = server.Zone.Requests.Single();
        Assert.AreEqual(requester, seen.Remote);
        Assert.AreEqual(server.EndPoint, seen.Local);
        Assert.AreEqual(DnsTransportProtocol.Tcp, seen.Protocol);
        Assert.IsTrue(seen.HasServer);
    }

    [TestMethod]
    public async Task Stop_ClosesListenersAndConnections()
    {
        TestServer server = TestServer.Start();
        using var connection = new TcpClient(AddressFamily.InterNetwork);
        await connection.ConnectAsync(server.EndPoint);
        await TestNet.TcpExchangeAsync(connection.GetStream(), TestNet.BuildQuery("host.test", DnsRecordType.A, 1));
        Assert.AreEqual(1, server.Server.OpenTcpConnections);
        IPEndPoint endPoint = server.EndPoint;

        await server.Server.StopAsync();
        await server.Server.StopAsync();

        await TestNet.WaitUntilAsync(() => server.Server.OpenTcpConnections == 0, "open connections are closed");
        // The open connection is closed by the server: the read ends or fails.
        byte[] one = new byte[1];
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try
        {
            Assert.AreEqual(0, await connection.GetStream().ReadAsync(one, timeout.Token));
        }
        catch (IOException)
        {
            // A reset is as good as a close.
        }
        using var probe = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        await Assert.ThrowsAsync<SocketException>(async () => await probe.ConnectAsync(endPoint, timeout.Token));
        await using var udp = new UdpDnsTransport(endPoint, TimeSpan.FromMilliseconds(300));
        await Assert.ThrowsAsync<DnsClientException>(async () => await udp.QueryAsync("host.test", DnsRecordType.A));
        await server.DisposeAsync();
    }
}
