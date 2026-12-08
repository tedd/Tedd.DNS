using System.Collections.Concurrent;
using Tedd.DNS.Network.Tests.Infrastructure;

namespace Tedd.DNS.Network.Tests;

[TestClass]
public sealed class ForwardTests
{
    /// <summary>Forwards every request to an upstream client, as a forwarding server does.</summary>
    private sealed class ForwardingHandler(IDnsClient upstream) : IDnsRequestHandler
    {
        public ConcurrentQueue<ushort> SeenIds { get; } = new();

        public async ValueTask<int> HandleAsync(DnsRequestContext context, Memory<byte> request, Memory<byte> response, CancellationToken cancellationToken)
        {
            SeenIds.Enqueue(DnsHeader.ReadId(request.Span));
            try
            {
                return await upstream.ForwardAsync(request, response, cancellationToken).ConfigureAwait(false);
            }
            catch (DnsClientException)
            {
                return DnsResponses.WriteEmpty(request.Span, response.Span, DnsResponseCode.ServerFailure);
            }
        }
    }

    [TestMethod]
    public async Task Forwarder_ReturnsTheUpstreamAnswerWithTheOriginalIdentifier()
    {
        await using TestServer upstream = TestServer.Start();
        await using DnsClient upstreamClient = upstream.CreateClient();
        var handler = new ForwardingHandler(upstreamClient);
        await using TestServer forwarder = TestServer.Start(handler);

        for (int i = 0; i < 8; i++)
        {
            byte[]? datagram = await TestNet.UdpExchangeAsync(forwarder.EndPoint, TestNet.BuildQuery("host.test", DnsRecordType.A, id: 0x4242));
            Assert.IsNotNull(datagram);
            DnsMessage response = DnsMessage.Parse(datagram);
            Assert.AreEqual((ushort)0x4242, response.Id);
            TestNet.AssertHostAnswer(response);
            Assert.IsTrue(response.IsAuthoritative);
        }

        Assert.IsTrue(handler.SeenIds.All(id => id == 0x4242));
        ushort[] upstreamIds = upstream.Zone.Requests.Select(r => r.Id).ToArray();
        Assert.HasCount(8, upstreamIds);
        // The requester's identifier does not go upstream: each forwarded query has a new random identifier.
        Assert.IsGreaterThan(1, upstreamIds.Distinct().Count());
    }

    [TestMethod]
    [DataRow((ushort)4096, 700, 700, DisplayName = "Payload size above the buffer is lowered to the buffer")]
    [DataRow((ushort)600, 4096, 600, DisplayName = "Payload size below the buffer stays")]
    [DataRow((ushort)1232, DnsMessage.MaxLength, 1232, DisplayName = "A full-size buffer changes nothing")]
    public async Task ForwardAsync_LimitsTheEdnsPayloadSizeAndRestoresTheRequest(ushort payloadSize, int bufferLength, int expectedUpstreamLimit)
    {
        await using TestServer upstream = TestServer.Start();
        await using DnsClient client = upstream.CreateClient();
        byte[] original = TestNet.BuildQuery("host.test", DnsRecordType.A, id: 0x7777, udpPayloadSize: payloadSize);
        byte[] request = (byte[])original.Clone();
        byte[] response = new byte[bufferLength];

        int length = await client.ForwardAsync(request, response);

        DnsMessage message = DnsMessage.Parse(response.AsSpan(0, length));
        Assert.AreEqual((ushort)0x7777, message.Id);
        TestNet.AssertHostAnswer(message);
        CollectionAssert.AreEqual(original, request);
        Assert.AreEqual(expectedUpstreamLimit, upstream.Zone.Requests.Single().ResponseBufferLength);
    }

    [TestMethod]
    public async Task ForwardAsync_UpstreamFails_RestoresTheRequestAndThrows()
    {
        using var silent = new BlackHole();
        var options = new DnsClientOptions { Timeout = TimeSpan.FromMilliseconds(100), Attempts = 1 };
        options.Servers.Add(new DnsServerAddress(silent.EndPoint));
        await using var client = new DnsClient(options);
        byte[] original = TestNet.BuildQuery("host.test", DnsRecordType.A, id: 0x7777, udpPayloadSize: 4096);
        byte[] request = (byte[])original.Clone();

        await Assert.ThrowsExactlyAsync<DnsTimeoutException>(async () => await client.ForwardAsync(request, new byte[700]));

        CollectionAssert.AreEqual(original, request);
    }

    [TestMethod]
    public async Task ForwardAsync_RequestShorterThanAHeader_IsRejected()
    {
        await using TestServer upstream = TestServer.Start();
        await using DnsClient client = upstream.CreateClient();

        await Assert.ThrowsExactlyAsync<ArgumentException>(async () => await client.ForwardAsync(new byte[11], new byte[512]));
    }

    [TestMethod]
    public async Task Forwarder_OverTcp_ReturnsTheUpstreamAnswer()
    {
        await using TestServer upstream = TestServer.Start();
        await using DnsClient upstreamClient = upstream.CreateClient();
        await using TestServer forwarder = TestServer.Start(new ForwardingHandler(upstreamClient));
        await using DnsClient client = TestServer.CreateClient(forwarder.TcpAddress);

        DnsMessage response = await client.QueryAsync("www.test", DnsRecordType.A);

        Assert.AreEqual(DnsResponseCode.NoError, response.ResponseCode);
        Assert.HasCount(2, response.Answers);
        Assert.AreEqual(DnsTransportProtocol.Udp, upstream.Zone.Requests.Single().Protocol);
    }

    [TestMethod]
    public async Task Forwarder_LargeAnswer_ReachesTheClientCompleteAfterTruncation()
    {
        await using TestServer upstream = TestServer.Start();
        await using DnsClient upstreamClient = upstream.CreateClient();
        await using TestServer forwarder = TestServer.Start(new ForwardingHandler(upstreamClient));

        // Over UDP the forwarder passes the truncation on, because the complete answer does not fit its UDP response buffer.
        byte[]? datagram = await TestNet.UdpExchangeAsync(forwarder.EndPoint, TestNet.BuildQuery("big.test", DnsRecordType.TXT, id: 0x0102));
        Assert.IsNotNull(datagram);
        Assert.IsLessThanOrEqualTo(1232, datagram.Length);
        DnsMessage truncated = DnsMessage.Parse(datagram);
        Assert.AreEqual((ushort)0x0102, truncated.Id);
        Assert.IsTrue(truncated.IsTruncated);

        // A client then repeats the query over TCP and receives everything.
        await using DnsClient client = forwarder.CreateClient();
        DnsMessage response = await client.QueryAsync("big.test", DnsRecordType.TXT);

        Assert.IsFalse(response.IsTruncated);
        Assert.HasCount(TestZone.BigRecordCount, response.Answers);
    }

    [TestMethod]
    public async Task Forwarder_UpstreamDoesNotAnswer_ReturnsServerFailureWithTheOriginalIdentifier()
    {
        using var silent = new BlackHole();
        var options = new DnsClientOptions { Timeout = TimeSpan.FromMilliseconds(100), Attempts = 1 };
        options.Servers.Add(new DnsServerAddress(silent.EndPoint));
        await using var upstreamClient = new DnsClient(options);
        await using TestServer forwarder = TestServer.Start(new ForwardingHandler(upstreamClient));

        byte[]? datagram = await TestNet.UdpExchangeAsync(forwarder.EndPoint, TestNet.BuildQuery("host.test", DnsRecordType.A, id: 0x0BEE));

        Assert.IsNotNull(datagram);
        DnsMessage response = DnsMessage.Parse(datagram);
        Assert.AreEqual((ushort)0x0BEE, response.Id);
        Assert.AreEqual(DnsResponseCode.ServerFailure, response.ResponseCode);
        Assert.AreEqual(DnsName.Parse("host.test"), response.Questions.Single().Name);
    }

    [TestMethod]
    public async Task Forwarder_WithCache_AnswersRepeatedQueriesWithTheirOwnIdentifiers()
    {
        await using TestServer upstream = TestServer.Start();
        await using var cache = new CachingDnsClient(upstream.CreateClient());
        await using TestServer forwarder = TestServer.Start(new ForwardingHandler(cache));

        for (ushort id = 100; id < 105; id++)
        {
            byte[]? datagram = await TestNet.UdpExchangeAsync(forwarder.EndPoint, TestNet.BuildQuery("host.test", DnsRecordType.A, id));
            Assert.IsNotNull(datagram);
            DnsMessage response = DnsMessage.Parse(datagram);
            Assert.AreEqual(id, response.Id);
            TestNet.AssertHostAnswer(response);
        }

        Assert.AreEqual(1, upstream.Zone.Calls);
        Assert.AreEqual(4, cache.Hits);
    }

    [TestMethod]
    public async Task Forwarder_ConcurrentQueries_AllGetTheirOwnAnswer()
    {
        var upstreamHandler = new FastHandler();
        await using TestServer upstream = TestServer.Start(upstreamHandler);
        await using DnsClient upstreamClient = upstream.CreateClient();
        await using TestServer forwarder = TestServer.Start(new ForwardingHandler(upstreamClient));
        await using DnsClient client = forwarder.CreateClient();

        await Parallel.ForEachAsync(Enumerable.Range(0, 1000), new ParallelOptions { MaxDegreeOfParallelism = 64 }, async (i, cancellationToken) =>
        {
            DnsMessage response = await client.QueryAsync($"q{i}.forward.test", DnsRecordType.A, cancellationToken: cancellationToken);
            Assert.AreEqual(FastHandler.AddressFor(i), TestNet.SingleAddress(response));
        });

        Assert.IsGreaterThanOrEqualTo(1000L, upstreamHandler.Calls);
    }
}
