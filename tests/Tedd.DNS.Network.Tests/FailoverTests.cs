using System.Diagnostics;
using System.Net;
using Tedd.DNS.Network.Tests.Infrastructure;

namespace Tedd.DNS.Network.Tests;

[TestClass]
public sealed class FailoverTests
{
    public TestContext TestContext { get; set; } = null!;

    private static DnsClient CreateClient(Action<DnsClientOptions> configure, params IPEndPoint[] servers)
    {
        var options = new DnsClientOptions();
        foreach (IPEndPoint server in servers) options.Servers.Add(new DnsServerAddress(server));
        configure(options);
        return new DnsClient(options);
    }

    private static DelegateDnsHandler AlwaysAnswer(DnsResponseCode code)
        => new(request => DnsMessage.CreateResponse(request, code));

    [TestMethod]
    public async Task FirstServerIsAClosedPort_SecondServerAnswers()
    {
        await using TestServer server = TestServer.Start();
        // Port 1 on loopback has no listener: the operating system refuses the datagram or nothing answers.
        await using DnsClient client = CreateClient(o => o.Timeout = TimeSpan.FromSeconds(1), new IPEndPoint(IPAddress.Loopback, 1), server.EndPoint);
        var stopwatch = Stopwatch.StartNew();

        DnsMessage response = await client.QueryAsync("host.test", DnsRecordType.A);

        TestContext.WriteLine($"Failover from a closed port took {stopwatch.ElapsedMilliseconds} ms.");
        TestNet.AssertHostAnswer(response);
        Assert.AreEqual(1, server.Zone.CallsFor("host.test"));
    }

    [TestMethod]
    public async Task FirstServerDoesNotAnswer_SecondServerAnswersAfterTheTimeout()
    {
        using var silent = new BlackHole();
        await using TestServer server = TestServer.Start();
        await using DnsClient client = CreateClient(o => o.Timeout = TimeSpan.FromMilliseconds(300), silent.EndPoint, server.EndPoint);
        var stopwatch = Stopwatch.StartNew();

        DnsMessage response = await client.QueryAsync("host.test", DnsRecordType.A);

        TestNet.AssertHostAnswer(response);
        Assert.IsGreaterThanOrEqualTo(250L, stopwatch.ElapsedMilliseconds);
        Assert.AreEqual(1, silent.Datagrams);
        Assert.AreEqual(1, server.Zone.CallsFor("host.test"));
    }

    [TestMethod]
    [DataRow(1)]
    [DataRow(3)]
    public async Task NoServerAnswers_ThrowsDnsTimeoutExceptionAfterAllAttempts(int attempts)
    {
        using var silent = new BlackHole();
        await using DnsClient client = CreateClient(o =>
        {
            o.Timeout = TimeSpan.FromMilliseconds(200);
            o.Attempts = attempts;
        }, silent.EndPoint);
        var stopwatch = Stopwatch.StartNew();

        DnsTimeoutException exception = await Assert.ThrowsExactlyAsync<DnsTimeoutException>(
            async () => await client.QueryAsync("host.test", DnsRecordType.A));

        Assert.Contains(silent.EndPoint.ToString(), exception.Message);
        // Each attempt waits the full timeout; the lower bound leaves room for timer granularity.
        Assert.IsGreaterThanOrEqualTo(attempts * 150L, stopwatch.ElapsedMilliseconds);
        await TestNet.WaitUntilAsync(() => silent.Datagrams == attempts, $"{attempts} datagrams arrive");
        await Task.Delay(100, TestContext.CancellationToken);
        Assert.AreEqual(attempts, silent.Datagrams);
    }

    [TestMethod]
    public async Task Attempts_CoverEveryServerInOrder()
    {
        using var first = new BlackHole();
        using var second = new BlackHole();
        await using DnsClient client = CreateClient(o =>
        {
            o.Timeout = TimeSpan.FromMilliseconds(100);
            o.Attempts = 2;
        }, first.EndPoint, second.EndPoint);

        await Assert.ThrowsExactlyAsync<DnsTimeoutException>(async () => await client.QueryAsync("host.test", DnsRecordType.A));

        await TestNet.WaitUntilAsync(() => first.Datagrams == 2 && second.Datagrams == 2, "two passes over both servers");
    }

    [TestMethod]
    public async Task HandlerSendsNoResponse_ClientTimesOut()
    {
        await using TestServer server = TestServer.Start();
        await using DnsClient client = server.CreateClient(o =>
        {
            o.Timeout = TimeSpan.FromMilliseconds(200);
            o.Attempts = 2;
        });

        await Assert.ThrowsExactlyAsync<DnsTimeoutException>(async () => await client.QueryAsync("drop.test", DnsRecordType.A));

        Assert.AreEqual(2, server.Zone.CallsFor("drop.test"));
        // The server and the client both work after the timeout.
        TestNet.AssertHostAnswer(await client.QueryAsync("host.test", DnsRecordType.A));
    }

    [TestMethod]
    [DataRow(DnsResponseCode.ServerFailure)]
    [DataRow(DnsResponseCode.Refused)]
    public async Task FirstServerAnswersWithAFailureCode_SecondServerAnswers(DnsResponseCode code)
    {
        await using TestServer failing = TestServer.Start(AlwaysAnswer(code));
        await using TestServer server = TestServer.Start();
        await using DnsClient client = CreateClient(_ => { }, failing.EndPoint, server.EndPoint);

        DnsMessage response = await client.QueryAsync("host.test", DnsRecordType.A);

        TestNet.AssertHostAnswer(response);
        Assert.AreEqual(1, failing.Server.RequestsReceived);
    }

    [TestMethod]
    public async Task FailoverOnServerFailureDisabled_ReturnsTheFailureResponse()
    {
        await using TestServer failing = TestServer.Start(AlwaysAnswer(DnsResponseCode.ServerFailure));
        await using TestServer server = TestServer.Start();
        await using DnsClient client = CreateClient(o => o.FailoverOnServerFailure = false, failing.EndPoint, server.EndPoint);

        DnsMessage response = await client.QueryAsync("host.test", DnsRecordType.A);

        Assert.AreEqual(DnsResponseCode.ServerFailure, response.ResponseCode);
        Assert.AreEqual(0, server.Zone.Calls);
    }

    [TestMethod]
    public async Task AllServersAnswerWithAFailureCode_ReturnsTheLastFailureResponse()
    {
        await using TestServer first = TestServer.Start(AlwaysAnswer(DnsResponseCode.ServerFailure));
        await using TestServer second = TestServer.Start(AlwaysAnswer(DnsResponseCode.Refused));
        await using DnsClient client = CreateClient(o => o.Attempts = 2, first.EndPoint, second.EndPoint);

        DnsMessage response = await client.QueryAsync("host.test", DnsRecordType.A);

        Assert.AreEqual(DnsResponseCode.Refused, response.ResponseCode);
        Assert.AreEqual(2, first.Server.RequestsReceived);
        Assert.AreEqual(2, second.Server.RequestsReceived);
    }

    [TestMethod]
    public async Task NameError_DoesNotFailOver()
    {
        await using TestServer first = TestServer.Start();
        await using TestServer second = TestServer.Start();
        await using DnsClient client = CreateClient(_ => { }, first.EndPoint, second.EndPoint);

        DnsMessage response = await client.QueryAsync("missing.test", DnsRecordType.A);

        Assert.AreEqual(DnsResponseCode.NameError, response.ResponseCode);
        Assert.AreEqual(0, second.Zone.Calls);
    }

    [TestMethod]
    public async Task RotateServers_SpreadsQueriesOverAllServers()
    {
        await using TestServer first = TestServer.Start();
        await using TestServer second = TestServer.Start();
        await using DnsClient client = CreateClient(o => o.RotateServers = true, first.EndPoint, second.EndPoint);

        for (int i = 0; i < 10; i++) TestNet.AssertHostAnswer(await client.QueryAsync("host.test", DnsRecordType.A));

        Assert.AreEqual(5, first.Zone.Calls);
        Assert.AreEqual(5, second.Zone.Calls);
    }

    [TestMethod]
    public async Task WithoutRotation_OnlyTheFirstServerIsUsed()
    {
        await using TestServer first = TestServer.Start();
        await using TestServer second = TestServer.Start();
        await using DnsClient client = CreateClient(_ => { }, first.EndPoint, second.EndPoint);

        for (int i = 0; i < 10; i++) TestNet.AssertHostAnswer(await client.QueryAsync("host.test", DnsRecordType.A));

        Assert.AreEqual(10, first.Zone.Calls);
        Assert.AreEqual(0, second.Zone.Calls);
    }

    [TestMethod]
    public async Task FailoverDnsClient_UsesTheNextClientAfterAFailure()
    {
        using var silent = new BlackHole();
        await using TestServer server = TestServer.Start();
        await using var client = new FailoverDnsClient(
            new UdpDnsTransport(silent.EndPoint, TimeSpan.FromMilliseconds(150)),
            new TcpDnsTransport(server.EndPoint));

        DnsMessage response = await client.QueryAsync("host.test", DnsRecordType.A);

        TestNet.AssertHostAnswer(response);
        Assert.AreEqual(DnsTransportProtocol.Tcp, server.Zone.Requests.Single().Protocol);
        Assert.AreEqual(1, silent.Datagrams);
    }

    [TestMethod]
    public void Client_WithoutServers_IsRejected()
    {
        Assert.ThrowsExactly<ArgumentException>(() => new DnsClient(new DnsClientOptions()));
        Assert.ThrowsExactly<ArgumentException>(() => new FailoverDnsClient());
    }

    [TestMethod]
    public async Task DisposedTransport_ThrowsObjectDisposedException()
    {
        await using TestServer server = TestServer.Start();
        var transport = new UdpDnsTransport(server.EndPoint);
        byte[] buffer = new byte[512];
        await transport.QueryAsync(TestNet.BuildQuery("host.test", DnsRecordType.A, 1), buffer);
        await transport.DisposeAsync();

        await Assert.ThrowsExactlyAsync<ObjectDisposedException>(
            async () => await transport.QueryAsync(TestNet.BuildQuery("host.test", DnsRecordType.A, 2), buffer));
    }
}
