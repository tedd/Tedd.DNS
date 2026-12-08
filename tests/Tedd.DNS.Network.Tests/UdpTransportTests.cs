using System.Net;
using System.Net.Sockets;
using Tedd.DNS.Network.Tests.Infrastructure;

namespace Tedd.DNS.Network.Tests;

[TestClass]
public sealed class UdpTransportTests
{
    [TestMethod]
    public async Task Query_OverIPv4_ReturnsAnswer()
    {
        await using TestServer server = TestServer.Start();
        await using DnsClient client = server.CreateClient();

        DnsMessage response = await client.QueryAsync("host.test", DnsRecordType.A);

        TestNet.AssertHostAnswer(response);
        Assert.IsTrue(response.IsAuthoritative);
        Assert.IsFalse(response.IsTruncated);
        Assert.AreEqual(TestZone.DefaultTtl, response.Answers[0].Ttl);
        RequestSnapshot seen = server.Zone.Requests.Single();
        Assert.AreEqual(DnsTransportProtocol.Udp, seen.Protocol);
        Assert.AreEqual(AddressFamily.InterNetwork, seen.Remote.AddressFamily);
    }

    [TestMethod]
    public async Task Query_OverIPv6_ReturnsAnswer()
    {
        TestNet.RequireIPv6Loopback();
        await using TestServer server = TestServer.Start(null, null, new DnsListenEndpoint(IPAddress.IPv6Loopback, 0));
        await using var client = new DnsClient(server.EndPointV6);

        DnsMessage response = await client.QueryAsync("host.test", DnsRecordType.AAAA);

        Assert.AreEqual(DnsResponseCode.NoError, response.ResponseCode);
        Assert.AreEqual(IPAddress.Parse(TestZone.HostAddress6), TestNet.SingleAddress(response, DnsRecordType.AAAA));
        RequestSnapshot seen = server.Zone.Requests.Single();
        Assert.AreEqual(DnsTransportProtocol.Udp, seen.Protocol);
        Assert.AreEqual(IPAddress.IPv6Loopback, seen.Remote.Address);
        Assert.AreEqual(IPAddress.IPv6Loopback, seen.Local.Address);
        Assert.AreEqual(server.PortV6, seen.Local.Port);
    }

    [TestMethod]
    public async Task Query_AllCommonRecordTypes_ReturnExpectedData()
    {
        await using TestServer server = TestServer.Start();
        await using DnsClient client = server.CreateClient();

        DnsMessage aaaa = await client.QueryAsync("host.test", DnsRecordType.AAAA);
        Assert.AreEqual(IPAddress.Parse(TestZone.HostAddress6), TestNet.SingleAddress(aaaa, DnsRecordType.AAAA));

        DnsMessage mx = await client.QueryAsync("host.test", DnsRecordType.MX);
        var mxData = (MxRecordData)mx.Answers.Single().Data;
        Assert.AreEqual((ushort)10, mxData.Preference);
        Assert.AreEqual(DnsName.Parse("mail.test"), mxData.Exchange);

        DnsMessage txt = await client.QueryAsync("host.test", DnsRecordType.TXT);
        Assert.AreEqual("hello world", ((TextRecordData)txt.Answers.Single().Data).Text);

        DnsMessage srv = await client.QueryAsync("_sip._tcp.test", DnsRecordType.SRV);
        var srvData = (SrvRecordData)srv.Answers.Single().Data;
        Assert.AreEqual((ushort)1, srvData.Priority);
        Assert.AreEqual((ushort)2, srvData.Weight);
        Assert.AreEqual((ushort)5060, srvData.Port);
        Assert.AreEqual(DnsName.Parse("sip.test"), srvData.Target);

        DnsMessage cname = await client.QueryAsync("www.test", DnsRecordType.A);
        Assert.HasCount(2, cname.Answers);
        Assert.AreEqual(DnsName.Parse("host.test"), ((NameRecordData)cname.Answers[0].Data).Target);
        Assert.AreEqual(IPAddress.Parse(TestZone.HostAddress), ((ARecordData)cname.Answers[1].Data).Address);

        DnsMessage soa = await client.QueryAsync("test", DnsRecordType.SOA);
        var soaData = (SoaRecordData)soa.Answers.Single().Data;
        Assert.AreEqual(TestZone.SoaSerial, soaData.Serial);
        Assert.AreEqual(DnsName.Parse("ns1.test"), soaData.PrimaryServer);

        DnsMessage ns = await client.QueryAsync("test", DnsRecordType.NS);
        CollectionAssert.AreEquivalent(new[] { "ns1.test", "ns2.test" }, ns.Answers.Select(r => ((NameRecordData)r.Data).Target.ToString()).ToArray());

        string[] names = await client.ResolveReverseAsync(IPAddress.Parse(TestZone.HostAddress));
        CollectionAssert.AreEqual(new[] { "host.test" }, names);
    }

    [TestMethod]
    public async Task Query_UnknownName_ReturnsNameErrorWithSoa()
    {
        await using TestServer server = TestServer.Start();
        await using DnsClient client = server.CreateClient();

        DnsMessage response = await client.QueryAsync("missing.test", DnsRecordType.A);

        Assert.AreEqual(DnsResponseCode.NameError, response.ResponseCode);
        Assert.IsEmpty(response.Answers);
        Assert.AreEqual(DnsRecordType.SOA, response.Authorities.Single().Type);
    }

    [TestMethod]
    public async Task Resolve_ReturnsBothAddressFamilies()
    {
        await using TestServer server = TestServer.Start();
        await using DnsClient client = server.CreateClient();

        IPAddress[] addresses = await client.ResolveAsync("host.test");

        CollectionAssert.AreEquivalent(new[] { IPAddress.Parse(TestZone.HostAddress), IPAddress.Parse(TestZone.HostAddress6) }, addresses);
    }

    [TestMethod]
    public async Task Query_BufferApi_ReturnsResponseWithQueryIdentifier()
    {
        await using TestServer server = TestServer.Start();
        await using var transport = new UdpDnsTransport(server.EndPoint);
        byte[] query = TestNet.BuildQuery("host.test", DnsRecordType.A, id: 0xBEEF);
        byte[] buffer = new byte[4096];

        int length = await transport.QueryAsync(query, buffer);

        DnsMessage response = DnsMessage.Parse(buffer.AsSpan(0, length));
        Assert.AreEqual((ushort)0xBEEF, response.Id);
        TestNet.AssertHostAnswer(response);
    }

    [TestMethod]
    public async Task Query_Leased_ReturnsPooledResponse()
    {
        await using TestServer server = TestServer.Start();
        await using DnsClient client = server.CreateClient();
        byte[] query = TestNet.BuildQuery("host.test", DnsRecordType.A, id: 77);

        using DnsResponseLease lease = await client.QueryLeasedAsync(query);

        Assert.IsGreaterThan(DnsHeader.Size, lease.Length);
        TestNet.AssertHostAnswer(lease.ToMessage());
    }

    [TestMethod]
    public async Task Query_SlowHandler_AnswersOnTheAsynchronousPath()
    {
        await using TestServer server = TestServer.Start();
        await using DnsClient client = server.CreateClient();

        // The slow query is in flight while the fast one is answered: the receive loop must not wait for the handler.
        Task<DnsMessage> slow = client.QueryAsync("slow.test", DnsRecordType.A).AsTask();
        DnsMessage fast = await client.QueryAsync("host.test", DnsRecordType.A);
        DnsMessage slowResponse = await slow;

        TestNet.AssertHostAnswer(fast);
        Assert.AreEqual(IPAddress.Parse("192.0.2.30"), TestNet.SingleAddress(slowResponse));
    }

    [TestMethod]
    public async Task Query_Cancelled_ThrowsOperationCanceled()
    {
        await using TestServer server = TestServer.Start();
        await using DnsClient client = server.CreateClient();
        using var cancellation = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));

        await Assert.ThrowsAsync<OperationCanceledException>(
            async () => await client.QueryAsync("drop.test", DnsRecordType.A, cancellationToken: cancellation.Token));
    }
}
