using System.Net;
using System.Net.Sockets;

namespace Tedd.DNS.Llmnr.Tests;

[TestClass]
public sealed class LlmnrClientServerTests
{
    private static LlmnrServer CreateLoopbackServer(
        ILlmnrRequestHandler handler,
        bool enableTcp = false,
        IPAddress? bindAddress = null,
        Action<NetEndPoint, ReadOnlyMemory<byte>>? observer = null,
        Action<Exception, string>? errorHandler = null)
    {
        var options = new LlmnrServerOptions
        {
            JoinMulticast = false,
            EnableTcp = enableTcp,
            ReuseAddress = false,
            ResponseObserver = observer,
            ErrorHandler = errorHandler,
        };
        options.ListenEndPoints.Add(new IPEndPoint(bindAddress ?? IPAddress.Loopback, 0));
        var server = new LlmnrServer(handler, options);
        server.Start();
        return server;
    }

    private static LlmnrClient CreateLoopbackClient(
        IPEndPoint[] endpoints,
        int timeoutMs = 400,
        int maxAttempts = 1,
        bool ignoreTentative = true,
        bool enableTcpFallback = true)
    {
        var options = new LlmnrClientOptions
        {
            Timeout = TimeSpan.FromMilliseconds(timeoutMs),
            MaxAttempts = maxAttempts,
            IgnoreTentative = ignoreTentative,
            EnableTcpFallback = enableTcpFallback,
        };
        foreach (IPEndPoint ep in endpoints) options.TargetEndPoints.Add(ep);
        return new LlmnrClient(options);
    }

    private static LlmnrClient CreateLoopbackClient(IPEndPoint endpoint, int timeoutMs = 400, int maxAttempts = 1, bool ignoreTentative = true, bool enableTcpFallback = true)
        => CreateLoopbackClient([endpoint], timeoutMs, maxAttempts, ignoreTentative, enableTcpFallback);

    [TestMethod]
    public async Task ClientAndServerResolveForwardAndReverseOverUdp()
    {
        var hosts = new LlmnrHostHandler()
            .AddHost("printer", [IPAddress.Parse("192.168.1.50"), IPAddress.Parse("fd00::50")]);

        await using LlmnrServer server = CreateLoopbackServer(hosts);
        await using LlmnrClient client = CreateLoopbackClient(server.LocalEndPoints[0]);

        IPAddress[] addresses = await client.ResolveAsync("printer");
        CollectionAssert.AreEquivalent(
            new[] { IPAddress.Parse("192.168.1.50"), IPAddress.Parse("fd00::50") },
            addresses);

        string[] revV4 = await client.ResolveReverseAsync(IPAddress.Parse("192.168.1.50"));
        CollectionAssert.AreEqual(new[] { "printer" }, revV4);

        string[] revV6 = await client.ResolveReverseAsync(IPAddress.Parse("fd00::50"));
        CollectionAssert.AreEqual(new[] { "printer" }, revV6);

        // Allocation-free buffer API.
        byte[] queryBuf = new byte[LlmnrMessage.MaxQueryLength];
        byte[] respBuf = new byte[LlmnrConstants.DefaultUdpBufferSize];
        int qLen = LlmnrMessage.WriteQuery(queryBuf, LlmnrMessage.NextId(), DnsName.Parse("printer"), DnsRecordType.A);
        int rLen = await client.QueryAsync(queryBuf.AsMemory(0, qLen), respBuf);
        Assert.IsGreaterThan(0, rLen);
        Assert.IsTrue(DnsMessageReader.TryCreate(respBuf.AsSpan(0, rLen), out DnsMessageReader reader));
        Assert.AreEqual(1, reader.Header.AnswerCount);

        // Unknown host times out cleanly and returns null (no NXDOMAIN).
        DnsMessage? missing = await client.QueryAsync("doesnotexist", DnsRecordType.A);
        Assert.IsNull(missing);

        Assert.IsGreaterThanOrEqualTo(5L, server.RequestsReceived);
        Assert.IsGreaterThanOrEqualTo(4L, server.ResponsesSent);
        Assert.AreEqual(0L, server.Errors);
    }

    [TestMethod]
    public async Task IPv6LoopbackForwardAndReverseResolution()
    {
        if (!Socket.OSSupportsIPv6) return;

        var hosts = new LlmnrHostHandler().AddHost("v6box", IPAddress.Parse("fd00::99"));
        await using LlmnrServer server = CreateLoopbackServer(hosts, bindAddress: IPAddress.IPv6Loopback);
        await using var client = new LlmnrClient(server.LocalEndPoints[0]);

        DnsMessage? reply = await client.QueryAsync("v6box", DnsRecordType.AAAA);
        Assert.IsNotNull(reply);
        Assert.HasCount(1, reply.Answers);
        Assert.AreEqual("fd00::99", ((AaaaRecordData)reply.Answers[0].Data).Address.ToString());

        string[] rev = await client.ResolveReverseAsync(IPAddress.Parse("fd00::99"));
        CollectionAssert.AreEqual(new[] { "v6box" }, rev);
    }

    [TestMethod]
    public async Task TentativeResponseIsIgnoredByDefaultAndAcceptedWhenConfigured()
    {
        var handler = new DelegateLlmnrHandler(request =>
        {
            DnsMessage reply = LlmnrMessage.CreateResponse(request, tentative: true);
            reply.AddAnswer(IPAddress.Parse("192.168.1.77"), 30);
            return reply;
        });

        await using LlmnrServer server = CreateLoopbackServer(handler);

        await using (LlmnrClient strictClient = CreateLoopbackClient(server.LocalEndPoints[0], timeoutMs: 150, ignoreTentative: true))
        {
            DnsMessage? reply = await strictClient.QueryAsync("tentativehost", DnsRecordType.A);
            Assert.IsNull(reply, "RFC 4795 §4.1: tentative responses must be ignored during normal resolution.");
        }

        await using (LlmnrClient permissiveClient = CreateLoopbackClient(server.LocalEndPoints[0], timeoutMs: 400, ignoreTentative: false))
        {
            DnsMessage? reply = await permissiveClient.QueryAsync("tentativehost", DnsRecordType.A);
            Assert.IsNotNull(reply);
            Assert.HasCount(1, reply.Answers);
            Assert.AreEqual("192.168.1.77", ((ARecordData)reply.Answers[0].Data).Address.ToString());
        }
    }

    [TestMethod]
    public async Task TruncatedUdpResponseFallsBackToTcpAndRespectsDisableFlag()
    {
        int tcpHits = 0;
        var handler = new DelegateLlmnrHandler((context, request, _) =>
        {
            DnsMessage reply = LlmnrMessage.CreateResponse(request);
            if (context.Protocol == DnsTransportProtocol.Udp)
            {
                reply.IsTruncated = true;
                return ValueTask.FromResult<DnsMessage?>(reply);
            }
            Interlocked.Increment(ref tcpHits);
            reply.AddAnswer(IPAddress.Parse("192.168.1.88"), 30);
            return ValueTask.FromResult<DnsMessage?>(reply);
        });

        await using LlmnrServer server = CreateLoopbackServer(handler, enableTcp: true);
        Assert.HasCount(1, server.TcpEndPoints);
        Assert.AreEqual(server.LocalEndPoints[0].Port, server.TcpEndPoints[0].Port);

        // With TCP fallback enabled.
        await using (LlmnrClient client = CreateLoopbackClient(server.LocalEndPoints[0], timeoutMs: 1000, enableTcpFallback: true))
        {
            DnsMessage? reply = await client.QueryAsync("bigrecord", DnsRecordType.A);
            Assert.IsNotNull(reply);
            Assert.IsFalse(reply.IsTruncated);
            Assert.AreEqual(1, Volatile.Read(ref tcpHits));
            Assert.HasCount(1, reply.Answers);
            Assert.AreEqual("192.168.1.88", ((ARecordData)reply.Answers[0].Data).Address.ToString());
        }

        // With TCP fallback disabled: returns truncated UDP response directly.
        await using (LlmnrClient noTcpClient = CreateLoopbackClient(server.LocalEndPoints[0], timeoutMs: 1000, enableTcpFallback: false))
        {
            DnsMessage? reply = await noTcpClient.QueryAsync("bigrecord", DnsRecordType.A);
            Assert.IsNotNull(reply);
            Assert.IsTrue(reply.IsTruncated);
            Assert.AreEqual(1, Volatile.Read(ref tcpHits));
        }
    }

    [TestMethod]
    public async Task ClientRetriesOnDroppedFirstAttempt()
    {
        int attempts = 0;
        var handler = new DelegateLlmnrHandler(request =>
        {
            if (Interlocked.Increment(ref attempts) == 1) return null;
            DnsMessage reply = LlmnrMessage.CreateResponse(request);
            reply.AddAnswer(IPAddress.Parse("192.168.1.123"), 30);
            return reply;
        });

        await using LlmnrServer server = CreateLoopbackServer(handler);
        await using LlmnrClient client = CreateLoopbackClient(server.LocalEndPoints[0], timeoutMs: 120, maxAttempts: 2);

        DnsMessage? reply = await client.QueryAsync("flaky", DnsRecordType.A);
        Assert.IsNotNull(reply);
        Assert.AreEqual(2, Volatile.Read(ref attempts));
        Assert.AreEqual("192.168.1.123", ((ARecordData)reply.Answers[0].Data).Address.ToString());
    }

    [TestMethod]
    public async Task QueryAllCollectsResponsesFromMultipleResponders()
    {
        var hosts1 = new LlmnrHostHandler().AddHost("cluster", IPAddress.Parse("192.168.1.91"));
        var hosts2 = new LlmnrHostHandler().AddHost("cluster", IPAddress.Parse("192.168.1.92"));

        await using LlmnrServer server1 = CreateLoopbackServer(hosts1);
        await using LlmnrServer server2 = CreateLoopbackServer(hosts2);
        await using LlmnrClient client = CreateLoopbackClient([server1.LocalEndPoints[0], server2.LocalEndPoints[0]], timeoutMs: 250);

        IReadOnlyList<LlmnrResponse> responses = await client.QueryAllAsync(DnsName.Parse("cluster"), DnsRecordType.A);
        Assert.HasCount(2, responses);
        string[] ips = [.. responses.Select(r => ((ARecordData)r.Message.Answers[0].Data).Address.ToString()).Order(StringComparer.Ordinal)];
        CollectionAssert.AreEqual(new[] { "192.168.1.91", "192.168.1.92" }, ips);
    }

    [TestMethod]
    public async Task ServerDropsInvalidQueriesAndNotifiesPassiveObserverWithoutReplying()
    {
        int observedCount = 0;
        var observedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var hosts = new LlmnrHostHandler().AddHost("obs", IPAddress.Parse("192.168.1.5"));

        await using LlmnrServer server = CreateLoopbackServer(hosts, observer: (_, _) =>
        {
            if (Interlocked.Increment(ref observedCount) == 1) observedTcs.TrySetResult();
        });

        using var sender = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        sender.Bind(new IPEndPoint(IPAddress.Loopback, 0));

        // 1. Short packet (< 12 bytes) -> dropped.
        await sender.SendToAsync(new byte[5], SocketFlags.None, server.LocalEndPoints[0]);

        // 2. Non-compliant query (TC=1) -> dropped.
        byte[] badQuery = new byte[LlmnrMessage.MaxQueryLength];
        int len = LlmnrMessage.WriteQuery(badQuery, 0x1111, DnsName.Parse("obs"), DnsRecordType.A);
        LlmnrHeader.TryRead(badQuery, out LlmnrHeader h);
        h.IsTruncated = true;
        h.Write(badQuery);
        await sender.SendToAsync(badQuery.AsMemory(0, len), SocketFlags.None, server.LocalEndPoints[0]);

        // 3. Response packet (QR=1) -> passed to observer, never answered.
        byte[] responsePacket = new byte[LlmnrMessage.MaxQueryLength];
        int qLen = LlmnrMessage.WriteQuery(responsePacket, 0x2222, DnsName.Parse("obs"), DnsRecordType.A);
        LlmnrHeader.TryRead(responsePacket, out LlmnrHeader rh);
        rh.IsResponse = true;
        rh.Write(responsePacket);
        await sender.SendToAsync(responsePacket.AsMemory(0, qLen), SocketFlags.None, server.LocalEndPoints[0]);

        await observedTcs.Task.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.AreEqual(1, Volatile.Read(ref observedCount));
        Assert.AreEqual(0L, server.RequestsReceived);
        Assert.AreEqual(0L, server.ResponsesSent);
        Assert.IsGreaterThanOrEqualTo(2L, server.PacketsDropped);
    }

    [TestMethod]
    public async Task ServerRecoversFromHandlerExceptionAndPreventsDoubleStart()
    {
        int calls = 0;
        int errors = 0;
        var handler = new DelegateLlmnrHandler(request =>
        {
            if (Interlocked.Increment(ref calls) == 1)
                throw new InvalidOperationException("simulated handler failure");
            DnsMessage reply = LlmnrMessage.CreateResponse(request);
            reply.AddAnswer(IPAddress.Parse("192.168.1.44"), 30);
            return reply;
        });

        await using LlmnrServer server = CreateLoopbackServer(handler, errorHandler: (_, _) => Interlocked.Increment(ref errors));

        bool doubleStartThrew = false;
        try { server.Start(); }
        catch (InvalidOperationException) { doubleStartThrew = true; }
        Assert.IsTrue(doubleStartThrew);

        await using LlmnrClient client = CreateLoopbackClient(server.LocalEndPoints[0], timeoutMs: 120, maxAttempts: 2);
        DnsMessage? reply = await client.QueryAsync("recover", DnsRecordType.A);
        Assert.IsNotNull(reply);
        Assert.AreEqual("192.168.1.44", ((ARecordData)reply.Answers[0].Data).Address.ToString());
        Assert.AreEqual(1, Volatile.Read(ref errors));
        Assert.AreEqual(1L, server.Errors);
    }

    [TestMethod]
    public async Task ClientGuardsDisposedInvalidQueryAndCancellation()
    {
        var hosts = new LlmnrHostHandler();
        await using LlmnrServer server = CreateLoopbackServer(hosts);
        var client = CreateLoopbackClient(server.LocalEndPoints[0], timeoutMs: 5000, maxAttempts: 1);

        // Invalid query buffer throws ArgumentException.
        bool invalidThrew = false;
        try { await client.QueryAsync(new byte[4], new byte[64]); }
        catch (ArgumentException) { invalidThrew = true; }
        Assert.IsTrue(invalidThrew);

        // Cancellation returns promptly without waiting 5 seconds.
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));
        var sw = System.Diagnostics.Stopwatch.StartNew();
        DnsMessage? cancelledReply = await client.QueryAsync("nobody", DnsRecordType.A, cancellationToken: cts.Token);
        sw.Stop();
        Assert.IsNull(cancelledReply);
        Assert.IsLessThan(2000L, sw.ElapsedMilliseconds);

        // Disposed client throws ObjectDisposedException.
        await client.DisposeAsync();
        bool disposedThrew = false;
        try { await client.QueryAsync("nobody", DnsRecordType.A); }
        catch (ObjectDisposedException) { disposedThrew = true; }
        Assert.IsTrue(disposedThrew);
    }

    [TestMethod]
    public async Task ConcurrentBurstQueriesSucceedWithoutErrors()
    {
        var hosts = new LlmnrHostHandler().AddHost("fastbox", IPAddress.Parse("10.0.0.42"));
        await using LlmnrServer server = CreateLoopbackServer(hosts);
        await using LlmnrClient client = CreateLoopbackClient(server.LocalEndPoints[0], timeoutMs: 2000, maxAttempts: 2);

        const int count = 64;
        Task<DnsMessage?>[] tasks = new Task<DnsMessage?>[count];
        for (int i = 0; i < count; i++)
            tasks[i] = client.QueryAsync("fastbox", DnsRecordType.A).AsTask();

        DnsMessage?[] results = await Task.WhenAll(tasks);
        foreach (DnsMessage? reply in results)
        {
            Assert.IsNotNull(reply);
            Assert.HasCount(1, reply.Answers);
            Assert.AreEqual("10.0.0.42", ((ARecordData)reply.Answers[0].Data).Address.ToString());
        }
        Assert.AreEqual(0L, server.Errors);
    }
}
