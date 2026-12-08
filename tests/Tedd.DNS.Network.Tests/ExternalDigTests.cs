using System.Net;
using Tedd.DNS.Network.Tests.Infrastructure;

namespace Tedd.DNS.Network.Tests;

/// <summary>
/// Queries from the dig program against an in-process server on a free loopback port.
/// Every test is inconclusive on a computer without dig, so that a missing program is visible in the result.
/// </summary>
[TestClass]
[TestCategory("External")]
public sealed class ExternalDigTests
{
    private static readonly string? s_dig = ExternalProcess.FindOnPath("dig");

    public TestContext TestContext { get; set; } = null!;

    private static void RequireDig()
    {
        if (s_dig is null) Assert.Inconclusive("dig is not installed");
    }

    private static TestServer StartServer(bool ipv6 = false)
        => TestServer.Start(null, null, new DnsListenEndpoint(ipv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback, 0));

    /// <summary>Runs dig against the server and returns the lines of its standard output that are not empty.</summary>
    private async Task<string[]> DigAsync(TestServer server, params string[] arguments)
    {
        bool ipv6 = server.Server.LocalEndPoints[0].Address.Equals(IPAddress.IPv6Loopback);
        var all = new List<string>();
        if (ipv6) all.Add("-6");
        all.Add(ipv6 ? "@::1" : "@127.0.0.1");
        all.Add("-p");
        all.Add(server.Port.ToString());
        all.AddRange(arguments);
        all.Add("+time=3");
        all.Add("+tries=2");

        ProcessResult result = await ExternalProcess.RunAsync(s_dig!, all);

        TestContext.WriteLine(result.ToString());
        if (result.TimedOut) Assert.Fail($"dig did not end in {ExternalProcess.DefaultTimeout.TotalSeconds} s and was killed.{Environment.NewLine}{result}");
        Assert.AreEqual(0, result.ExitCode, result.ToString());
        Assert.IsEmpty(server.Errors, "The server reported an error for a dig query.");
        return result.StandardOutput.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    }

    private static RequestSnapshot[] RequestsFor(TestServer server, string name, DnsRecordType type)
        => server.Zone.Requests.Where(r => r.Name == name && r.Type == type).ToArray();

    [TestMethod]
    [DataRow("host.test.", "A", "192.0.2.10")]
    [DataRow("host.test.", "AAAA", "2001:db8::10")]
    [DataRow("host.test.", "MX", "10 mail.test.")]
    [DataRow("host.test.", "TXT", "\"hello world\"")]
    [DataRow("_sip._tcp.test.", "SRV", "1 2 5060 sip.test.")]
    [DataRow("www.test.", "CNAME", "host.test.")]
    [DataRow("test.", "SOA", "ns1.test. hostmaster.test. 2026120801 7200 3600 1209600 60")]
    [DataRow("10.2.0.192.in-addr.arpa.", "PTR", "host.test.")]
    public async Task Short_SingleRecord(string name, string type, string expected)
    {
        RequireDig();
        await using TestServer server = StartServer();

        string[] lines = await DigAsync(server, name, type, "+short");

        Assert.HasCount(1, lines);
        Assert.AreEqual(expected, lines[0]);
        RequestSnapshot[] requests = RequestsFor(server, name.TrimEnd('.'), Enum.Parse<DnsRecordType>(type));
        Assert.HasCount(1, requests);
        Assert.AreEqual(DnsTransportProtocol.Udp, requests[0].Protocol);
        Assert.AreEqual(IPAddress.Loopback, requests[0].Local.Address);
    }

    [TestMethod]
    public async Task Short_Ns_BothRecords()
    {
        RequireDig();
        await using TestServer server = StartServer();

        string[] lines = await DigAsync(server, "test.", "NS", "+short");

        CollectionAssert.AreEquivalent(new[] { "ns1.test.", "ns2.test." }, lines);
    }

    [TestMethod]
    public async Task Short_CnameChain_ForTypeA()
    {
        RequireDig();
        await using TestServer server = StartServer();

        string[] lines = await DigAsync(server, "www.test.", "A", "+short");

        CollectionAssert.AreEqual(new[] { "host.test.", TestZone.HostAddress }, lines);
    }

    [TestMethod]
    public async Task ReverseLookup()
    {
        RequireDig();
        await using TestServer server = StartServer();

        string[] lines = await DigAsync(server, "-x", TestZone.HostAddress, "+short");

        CollectionAssert.AreEqual(new[] { "host.test." }, lines);
        Assert.HasCount(1, RequestsFor(server, "10.2.0.192.in-addr.arpa", DnsRecordType.PTR));
    }

    [TestMethod]
    public async Task UnknownName_StatusIsNxDomain()
    {
        RequireDig();
        await using TestServer server = StartServer();

        string[] lines = await DigAsync(server, "missing.test.", "A");

        string header = lines.Single(line => line.Contains("->>HEADER<<-", StringComparison.Ordinal));
        Assert.Contains("status: NXDOMAIN", header);
        // The SOA record of the zone is in the authority section.
        Assert.IsTrue(lines.Any(line => line.Contains("SOA", StringComparison.Ordinal) && line.Contains("2026120801", StringComparison.Ordinal)));
    }

    [TestMethod]
    public async Task Tcp_UsesTcp()
    {
        RequireDig();
        await using TestServer server = StartServer();

        string[] lines = await DigAsync(server, "host.test.", "A", "+tcp", "+short");

        CollectionAssert.AreEqual(new[] { TestZone.HostAddress }, lines);
        RequestSnapshot[] requests = RequestsFor(server, "host.test", DnsRecordType.A);
        Assert.HasCount(1, requests);
        Assert.AreEqual(DnsTransportProtocol.Tcp, requests[0].Protocol);
    }

    [TestMethod]
    public async Task Dnssec_SetsTheDoBit()
    {
        RequireDig();
        await using TestServer server = StartServer();

        string[] lines = await DigAsync(server, "host.test.", "A", "+dnssec", "+short");

        // The zone is not signed: the answer is the address only.
        CollectionAssert.AreEqual(new[] { TestZone.HostAddress }, lines);
        RequestSnapshot[] requests = RequestsFor(server, "host.test", DnsRecordType.A);
        Assert.HasCount(1, requests);
        Assert.IsTrue(requests[0].DnssecOk);
    }

    [TestMethod]
    public async Task WithoutDnssec_TheDoBitIsClear()
    {
        RequireDig();
        await using TestServer server = StartServer();

        await DigAsync(server, "host.test.", "A", "+short");

        Assert.IsFalse(RequestsFor(server, "host.test", DnsRecordType.A).Single().DnssecOk);
    }

    [TestMethod]
    public async Task Bufsize512_LargeAnswer_IsTruncatedAndRepeatedOverTcp()
    {
        RequireDig();
        await using TestServer server = StartServer();

        string[] lines = await DigAsync(server, "big.test.", "TXT", "+bufsize=512", "+short");

        Assert.HasCount(TestZone.BigRecordCount, lines);
        for (int i = 0; i < TestZone.BigRecordCount; i++) CollectionAssert.Contains(lines, $"\"{TestZone.BigText(i)}\"");
        RequestSnapshot[] requests = RequestsFor(server, "big.test", DnsRecordType.TXT);
        Assert.HasCount(2, requests);
        Assert.AreEqual(DnsTransportProtocol.Udp, requests[0].Protocol);
        Assert.AreEqual(512, requests[0].ResponseBufferLength);
        Assert.AreEqual(DnsTransportProtocol.Tcp, requests[1].Protocol);
    }

    [TestMethod]
    public async Task Bufsize512_Ignore_ShowsTheTruncatedResponse()
    {
        RequireDig();
        await using TestServer server = StartServer();

        string[] lines = await DigAsync(server, "big.test.", "TXT", "+bufsize=512", "+ignore");

        string flags = lines.Single(line => line.StartsWith(";; flags:", StringComparison.Ordinal));
        Assert.Contains(" tc", flags);
        RequestSnapshot[] requests = RequestsFor(server, "big.test", DnsRecordType.TXT);
        Assert.HasCount(1, requests);
        Assert.AreEqual(DnsTransportProtocol.Udp, requests[0].Protocol);
    }

    [TestMethod]
    public async Task NoEdns_LargeAnswer_IsRepeatedOverTcp()
    {
        RequireDig();
        await using TestServer server = StartServer();

        string[] lines = await DigAsync(server, "big.test.", "TXT", "+noedns", "+short");

        Assert.HasCount(TestZone.BigRecordCount, lines);
        Assert.AreEqual(512, RequestsFor(server, "big.test", DnsRecordType.TXT)[0].ResponseBufferLength);
    }

    [TestMethod]
    public async Task IPv6_Udp()
    {
        RequireDig();
        TestNet.RequireIPv6Loopback();
        await using TestServer server = StartServer(ipv6: true);

        string[] lines = await DigAsync(server, "host.test.", "AAAA", "+short");

        CollectionAssert.AreEqual(new[] { TestZone.HostAddress6 }, lines);
        RequestSnapshot[] requests = RequestsFor(server, "host.test", DnsRecordType.AAAA);
        Assert.HasCount(1, requests);
        Assert.AreEqual(DnsTransportProtocol.Udp, requests[0].Protocol);
        Assert.AreEqual(IPAddress.IPv6Loopback, requests[0].Local.Address);
    }

    [TestMethod]
    public async Task IPv6_Tcp()
    {
        RequireDig();
        TestNet.RequireIPv6Loopback();
        await using TestServer server = StartServer(ipv6: true);

        string[] lines = await DigAsync(server, "host.test.", "A", "+tcp", "+short");

        CollectionAssert.AreEqual(new[] { TestZone.HostAddress }, lines);
        RequestSnapshot[] requests = RequestsFor(server, "host.test", DnsRecordType.A);
        Assert.HasCount(1, requests);
        Assert.AreEqual(DnsTransportProtocol.Tcp, requests[0].Protocol);
        Assert.AreEqual(IPAddress.IPv6Loopback, requests[0].Local.Address);
    }
}
