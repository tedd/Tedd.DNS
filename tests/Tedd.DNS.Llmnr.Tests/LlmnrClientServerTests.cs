using System.Net;

namespace Tedd.DNS.Llmnr.Tests;

[TestClass]
public sealed class LlmnrClientServerTests
{
    private static LlmnrServer CreateLoopbackServer(ILlmnrRequestHandler handler, bool enableTcp = false)
    {
        var options = new LlmnrServerOptions
        {
            JoinMulticast = false,
            EnableTcp = enableTcp,
            ReuseAddress = false,
        };
        options.ListenEndPoints.Add(new IPEndPoint(IPAddress.Loopback, 0));
        var server = new LlmnrServer(handler, options);
        server.Start();
        return server;
    }

    private static LlmnrClient CreateLoopbackClient(IPEndPoint endpoint, int timeoutMs = 400, int maxAttempts = 1, bool ignoreTentative = true)
    {
        var options = new LlmnrClientOptions
        {
            Timeout = TimeSpan.FromMilliseconds(timeoutMs),
            MaxAttempts = maxAttempts,
            IgnoreTentative = ignoreTentative,
        };
        options.TargetEndPoints.Add(endpoint);
        return new LlmnrClient(options);
    }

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
    public async Task TruncatedUdpResponseFallsBackToTcp()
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

        await using LlmnrClient client = CreateLoopbackClient(server.LocalEndPoints[0], timeoutMs: 1000);
        DnsMessage? reply = await client.QueryAsync("bigrecord", DnsRecordType.A);
        Assert.IsNotNull(reply);
        Assert.IsFalse(reply.IsTruncated);
        Assert.AreEqual(1, Volatile.Read(ref tcpHits));
        Assert.HasCount(1, reply.Answers);
        Assert.AreEqual("192.168.1.88", ((ARecordData)reply.Answers[0].Data).Address.ToString());
    }

    [TestMethod]
    public async Task QueryAllCollectsResponses()
    {
        var hosts = new LlmnrHostHandler().AddHost("media", IPAddress.Parse("192.168.1.90"));
        await using LlmnrServer server = CreateLoopbackServer(hosts);
        await using LlmnrClient client = CreateLoopbackClient(server.LocalEndPoints[0], timeoutMs: 200);

        IReadOnlyList<LlmnrResponse> responses = await client.QueryAllAsync(DnsName.Parse("media"), DnsRecordType.A);
        Assert.HasCount(1, responses);
        Assert.IsTrue(responses[0].Header.IsValidResponse);
        Assert.AreEqual("192.168.1.90", ((ARecordData)responses[0].Message.Answers[0].Data).Address.ToString());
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
