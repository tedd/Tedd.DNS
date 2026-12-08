using Tedd.DNS.Network.Tests.Infrastructure;

namespace Tedd.DNS.Network.Tests;

[TestClass]
public sealed class TruncationTests
{
    [TestMethod]
    public async Task LargeResponse_OverUdp_ClientFallsBackToTcpAndReturnsFullAnswer()
    {
        await using TestServer server = TestServer.Start();
        await using DnsClient client = server.CreateClient();

        DnsMessage response = await client.QueryAsync("big.test", DnsRecordType.TXT);

        Assert.IsFalse(response.IsTruncated);
        Assert.HasCount(TestZone.BigRecordCount, response.Answers);
        for (int i = 0; i < TestZone.BigRecordCount; i++)
            Assert.AreEqual(TestZone.BigText(i), ((TextRecordData)response.Answers[i].Data).Text);
        CollectionAssert.AreEqual(new[] { DnsTransportProtocol.Udp, DnsTransportProtocol.Tcp }, server.Zone.Requests.Select(r => r.Protocol).ToArray());
    }

    [TestMethod]
    public async Task LargeResponse_TcpFallbackDisabled_ReturnsTruncatedResponse()
    {
        await using TestServer server = TestServer.Start();
        await using DnsClient client = server.CreateClient(o => o.TcpFallback = false);

        DnsMessage response = await client.QueryAsync("big.test", DnsRecordType.TXT);

        Assert.IsTrue(response.IsTruncated);
        Assert.AreEqual(DnsResponseCode.NoError, response.ResponseCode);
        Assert.IsLessThan(TestZone.BigRecordCount, response.Answers.Count);
        CollectionAssert.AreEqual(new[] { DnsTransportProtocol.Udp }, server.Zone.Requests.Select(r => r.Protocol).ToArray());
    }

    [TestMethod]
    [DataRow(true, (ushort)1232, 1232, DisplayName = "EDNS 1232")]
    [DataRow(true, (ushort)4096, 1232, DisplayName = "EDNS 4096 is limited by the server maximum of 1232")]
    [DataRow(true, (ushort)600, 600, DisplayName = "EDNS 600")]
    [DataRow(true, (ushort)100, 512, DisplayName = "EDNS below 512 is raised to 512")]
    [DataRow(false, (ushort)0, 512, DisplayName = "No EDNS: 512")]
    public async Task LargeResponse_RawUdp_HasTruncationBitAndFitsTheRequestersLimit(bool edns, ushort payloadSize, int expectedLimit)
    {
        await using TestServer server = TestServer.Start();
        byte[] query = TestNet.BuildQuery("big.test", DnsRecordType.TXT, id: 0x0BAD, edns: edns, udpPayloadSize: payloadSize);

        byte[]? datagram = await TestNet.UdpExchangeAsync(server.EndPoint, query);

        Assert.IsNotNull(datagram);
        Assert.IsLessThanOrEqualTo(expectedLimit, datagram.Length);
        DnsMessage response = DnsMessage.Parse(datagram);
        Assert.AreEqual((ushort)0x0BAD, response.Id);
        Assert.IsTrue(response.IsTruncated);
        Assert.IsLessThan(TestZone.BigRecordCount, response.Answers.Count);
        Assert.AreEqual(edns, response.Edns is not null);
        Assert.AreEqual(expectedLimit, server.Zone.Requests.Single().ResponseBufferLength);
    }

    [TestMethod]
    public async Task LargeResponse_ServerAllowsLargeUdp_IsNotTruncated()
    {
        await using TestServer server = TestServer.Start(null, o => o.MaxUdpResponseSize = 4096);
        byte[] query = TestNet.BuildQuery("big.test", DnsRecordType.TXT, id: 9, udpPayloadSize: 4096);

        byte[]? datagram = await TestNet.UdpExchangeAsync(server.EndPoint, query);

        Assert.IsNotNull(datagram);
        DnsMessage response = DnsMessage.Parse(datagram);
        Assert.IsFalse(response.IsTruncated);
        Assert.HasCount(TestZone.BigRecordCount, response.Answers);
    }

    [TestMethod]
    public async Task LargeResponse_TooLargeForCallerBuffer_ReturnsTheTruncatedUdpResponse()
    {
        await using TestServer server = TestServer.Start();
        await using DnsClient client = server.CreateClient();
        byte[] query = TestNet.BuildQuery("big.test", DnsRecordType.TXT, id: 0x7001);
        // Holds the UDP response of at most 1232 octets but not the complete TCP response.
        byte[] buffer = new byte[1500];

        int length = await client.QueryAsync(query, buffer);

        Assert.IsLessThanOrEqualTo(1232, length);
        DnsMessage response = DnsMessage.Parse(buffer.AsSpan(0, length));
        Assert.AreEqual((ushort)0x7001, response.Id);
        Assert.IsTrue(response.IsTruncated);
        CollectionAssert.AreEqual(new[] { DnsTransportProtocol.Udp, DnsTransportProtocol.Tcp }, server.Zone.Requests.Select(r => r.Protocol).ToArray());
    }
}
