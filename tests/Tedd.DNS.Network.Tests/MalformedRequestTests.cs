using System.Net;
using System.Net.Sockets;
using Tedd.DNS.Network.Tests.Infrastructure;

namespace Tedd.DNS.Network.Tests;

/// <summary>The response of the object-model handlers to a request that is not a well-formed DNS message.</summary>
[TestClass]
public sealed class MalformedRequestTests
{
    /// <summary>A header that announces one question, and no question.</summary>
    private static readonly byte[] CutRequest = [0x00, 0x2A, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];

    private static DnsMessage? Answer(DnsMessage request)
        => DnsMessage.CreateResponse(request).AddAnswer(IPAddress.Parse("192.0.2.10"), ttl: 0);

    private static DnsServer Start(IDnsRequestHandler handler)
    {
        var server = new DnsServer(handler, DnsListenEndpoint.Parse("127.0.0.1:0"));
        server.Start();
        return server;
    }

    private static async Task AssertAnswersAsync(DnsServer server)
    {
        byte[]? datagram = await TestNet.UdpExchangeAsync(server.LocalEndPoints[0], TestNet.BuildQuery("host.test", DnsRecordType.A, 7));
        Assert.IsNotNull(datagram);
        Assert.HasCount(1, DnsMessage.Parse(datagram).Answers);
        Assert.AreEqual(0, server.Errors);
    }

    private sealed class SilentHandler : DnsMessageHandler
    {
        protected override ValueTask<DnsMessage?> HandleAsync(DnsRequestContext context, DnsMessage request, CancellationToken cancellationToken)
            => ValueTask.FromResult(Answer(request));

        protected override ValueTask<int> HandleMalformedAsync(DnsRequestContext context, Memory<byte> request, Memory<byte> response, CancellationToken cancellationToken)
            => ValueTask.FromResult(0);
    }

    [TestMethod]
    public async Task Default_AnswersFormatError()
    {
        await using DnsServer server = Start(new DelegateDnsHandler(Answer));

        byte[]? datagram = await TestNet.UdpExchangeAsync(server.LocalEndPoints[0], CutRequest);

        Assert.IsNotNull(datagram);
        DnsMessage response = DnsMessage.Parse(datagram);
        Assert.AreEqual((ushort)42, response.Id);
        Assert.AreEqual(DnsResponseCode.FormatError, response.ResponseCode);
        await AssertAnswersAsync(server);
    }

    [TestMethod]
    [DataRow(false, DisplayName = "OnMalformedRequest of DelegateDnsHandler")]
    [DataRow(true, DisplayName = "Override of HandleMalformedAsync")]
    public async Task ZeroLength_SendsNoResponse(bool derived)
    {
        await using DnsServer server = Start(derived ? new SilentHandler() : new DelegateDnsHandler(Answer) { OnMalformedRequest = (_, _, _) => 0 });

        byte[]? datagram = await TestNet.UdpExchangeAsync(server.LocalEndPoints[0], CutRequest, timeoutMilliseconds: 400);

        Assert.IsNull(datagram);
        Assert.AreEqual(1, server.RequestsDropped);
        Assert.AreEqual(0, server.ResponsesSent);
        await AssertAnswersAsync(server);
    }

    [TestMethod]
    public async Task OnMalformedRequest_GetsTheRequest_AndWritesItsOwnResponse()
    {
        byte[]? seen = null;
        IPAddress? remote = null;
        await using DnsServer server = Start(new DelegateDnsHandler(Answer)
        {
            OnMalformedRequest = (context, request, response) =>
            {
                seen = request.ToArray();
                remote = context.RemoteEndPoint.ToIPEndPoint().Address;
                return DnsResponses.WriteEmpty(request.Span, response.Span, DnsResponseCode.Refused);
            }
        });

        byte[]? datagram = await TestNet.UdpExchangeAsync(server.LocalEndPoints[0], CutRequest);

        Assert.IsNotNull(datagram);
        Assert.IsTrue(DnsHeader.TryRead(datagram, out DnsHeader header));
        Assert.AreEqual(DnsResponseCode.Refused, header.ResponseCode);
        CollectionAssert.AreEqual(CutRequest, seen);
        Assert.AreEqual(IPAddress.Loopback, remote);
        await AssertAnswersAsync(server);
    }

    [TestMethod]
    public async Task ZeroLength_OverTcp_KeepsTheConnection()
    {
        await using DnsServer server = Start(new DelegateDnsHandler(Answer) { OnMalformedRequest = (_, _, _) => 0 });
        using var client = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
        await client.ConnectAsync(server.LocalEndPoints[^1]);
        NetworkStream stream = client.GetStream();
        using var timeout = new CancellationTokenSource(10_000);
        byte[] query = TestNet.BuildQuery("host.test", DnsRecordType.A, 7);

        await stream.WriteAsync((byte[])[0, (byte)CutRequest.Length, .. CutRequest, 0, (byte)query.Length, .. query], timeout.Token);

        // The first response on the connection is the one of the second request.
        byte[] prefix = new byte[2];
        await stream.ReadExactlyAsync(prefix, timeout.Token);
        byte[] response = new byte[prefix[0] << 8 | prefix[1]];
        await stream.ReadExactlyAsync(response, timeout.Token);
        Assert.AreEqual((ushort)7, DnsMessage.Parse(response).Id);
        Assert.AreEqual(1, server.RequestsDropped);
    }
}
