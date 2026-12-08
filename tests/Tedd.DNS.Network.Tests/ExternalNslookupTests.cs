using System.Net;
using System.Text.RegularExpressions;
using Tedd.DNS.Network.Tests.Infrastructure;

namespace Tedd.DNS.Network.Tests;

/// <summary>
/// Queries from the nslookup program of the operating system against an in-process server.
/// The Windows nslookup has no working port option, so there the server must have port 53 on the loopback addresses;
/// the tests are inconclusive when that port is not free. Other systems use a free port and the -port option.
/// nslookup sends each query up to three times. With a single attempt, a Windows CI runner once had no answer in 3 s;
/// the cause is not known. The server counters must show a response for each request that the server received.
/// </summary>
[TestClass]
[TestCategory("External")]
[DoNotParallelize]
public sealed class ExternalNslookupTests
{
    private static string? s_nslookup;
    private static TestServer? s_server, s_serverV6;
    private static string? s_unavailable, s_unavailableV6;

    /// <summary>Three attempts of 2 s for the query of the server name and for the query itself, with a margin.</summary>
    private static readonly TimeSpan ProcessLimit = TimeSpan.FromSeconds(30);

    public TestContext TestContext { get; set; } = null!;

    [ClassInitialize]
    public static async Task InitializeAsync(TestContext context)
    {
        s_nslookup = ExternalProcess.FindOnPath("nslookup");
        if (s_nslookup is null)
        {
            s_unavailable = s_unavailableV6 = "nslookup is not installed.";
            return;
        }
        int port = OperatingSystem.IsWindows() ? 53 : 0;
        (s_server, s_unavailable) = await StartAsync(IPAddress.Loopback, port);
        if (s_server is null) s_unavailableV6 = s_unavailable;
        else if (!TestNet.HasIPv6Loopback) s_unavailableV6 = "The operating system has no IPv6 loopback address (::1).";
        else (s_serverV6, s_unavailableV6) = await StartAsync(IPAddress.IPv6Loopback, port);
    }

    /// <summary>Starts a server and verifies with a query that it is this server that answers on the address.</summary>
    private static async Task<(TestServer? Server, string? Unavailable)> StartAsync(IPAddress address, int port)
    {
        TestServer server;
        try
        {
            server = TestServer.Start(null, null, new DnsListenEndpoint(address, port));
        }
        catch (DnsBindException e)
        {
            return (null, $"nslookup needs the in-process server on port {port} of {address}, and the bind failed: {e.Message}");
        }
        var endPoint = new IPEndPoint(address, server.Server.LocalEndPoints[0].Port);
        try
        {
            await using var udp = new UdpDnsTransport(endPoint);
            await using var tcp = new TcpDnsTransport(endPoint);
            TestNet.AssertHostAnswer(await udp.QueryAsync("host.test", DnsRecordType.A));
            TestNet.AssertHostAnswer(await tcp.QueryAsync("host.test", DnsRecordType.A));
            if (server.Zone.CallsFor("host.test") != 2) throw new DnsClientException("Another server answered.");
        }
        catch (DnsClientException e)
        {
            await server.DisposeAsync();
            return (null, $"The in-process server on {endPoint} did not receive its own test queries: {e.Message}");
        }
        return (server, null);
    }

    [ClassCleanup]
    public static async Task CleanupAsync()
    {
        if (s_server is not null) await s_server.DisposeAsync();
        if (s_serverV6 is not null) await s_serverV6.DisposeAsync();
        s_server = s_serverV6 = null;
    }

    private async Task<(string Output, RequestSnapshot[] Requests)> RunAsync(bool ipv6, params string[] options)
    {
        if ((ipv6 ? s_unavailableV6 : s_unavailable) is { } reason) Assert.Inconclusive(reason);
        TestServer server = (ipv6 ? s_serverV6 : s_server)!;
        int port = server.Server.LocalEndPoints[0].Port;
        var arguments = new List<string>();
        // The Windows nslookup ignores -port; the server has port 53 there.
        if (port != 53) arguments.Add($"-port={port}");
        // Windows: -retry is the number of attempts, each of -timeout seconds. BIND: the number of retries.
        arguments.Add("-timeout=2");
        arguments.Add("-retry=3");
        arguments.AddRange(options);
        arguments.Add(ipv6 ? "::1" : "127.0.0.1");
        int before = server.Zone.Requests.Count;
        long droppedBefore = server.Server.RequestsDropped, responsesBefore = server.Server.ResponsesSent, requestsBefore = server.Server.RequestsReceived;
        int errorsBefore = server.Errors.Count;

        ProcessResult result = await ExternalProcess.RunAsync(s_nslookup!, arguments, ProcessLimit);

        TestContext.WriteLine(result.ToString());
        RequestSnapshot[] received = server.Zone.Requests.Skip(before).ToArray();
        // A query that the server received more than once is an attempt that nslookup repeated after a timeout.
        TestContext.WriteLine($"The server received: {(received.Length == 0 ? "nothing" : string.Join(", ", received.Select(r => $"{r.Name} {r.Type} {r.Protocol}")))}; " +
                              $"responses sent: {server.Server.ResponsesSent - responsesBefore}");
        if (result.TimedOut) Assert.Fail($"nslookup did not end in {ProcessLimit.TotalSeconds} s and was killed.{Environment.NewLine}{result}");
        Assert.AreEqual(droppedBefore, server.Server.RequestsDropped, "The server dropped a request.");
        // The counter of responses increases after the send: wait for it.
        await TestNet.WaitUntilAsync(() => server.Server.ResponsesSent - responsesBefore == server.Server.RequestsReceived - requestsBefore,
            "The server did not send a response for each request that it received.", 5000);
        Assert.HasCount(errorsBefore, server.Errors, $"The server reported errors: {string.Join("; ", server.Errors.Skip(errorsBefore).Select(e => $"{e.What}: {e.Exception.Message}"))}");
        return (result.StandardOutput, received);
    }

    /// <summary>The output after the two header lines that name the server.</summary>
    private static string Answer(string output)
    {
        string normalized = output.Replace("\r\n", "\n");
        int blank = normalized.IndexOf("\n\n", StringComparison.Ordinal);
        return blank < 0 ? normalized : normalized[(blank + 2)..];
    }

    private static void AssertAsked(RequestSnapshot[] requests, string name, DnsRecordType type, DnsTransportProtocol protocol, IPAddress local)
    {
        RequestSnapshot? match = requests.FirstOrDefault(r => r.Name == name && r.Type == type);
        Assert.IsNotNull(match, $"The server received no {type} query for {name}. Received: {string.Join(", ", requests.Select(r => $"{r.Name} {r.Type}"))}");
        Assert.AreEqual(protocol, match.Protocol);
        Assert.AreEqual(local, match.Local.Address);
    }

    [TestMethod]
    public async Task TypeA()
    {
        (string output, RequestSnapshot[] requests) = await RunAsync(false, "-type=A", "host.test.");

        Assert.Contains(TestZone.HostAddress, Answer(output));
        AssertAsked(requests, "host.test", DnsRecordType.A, DnsTransportProtocol.Udp, IPAddress.Loopback);
    }

    [TestMethod]
    public async Task ServerNameLookup_IsAnsweredFromThePtrRecord()
    {
        if (!OperatingSystem.IsWindows()) Assert.Inconclusive("Only the Windows nslookup asks for the name of its server.");

        (string output, RequestSnapshot[] requests) = await RunAsync(false, "-type=A", "host.test.");

        // The first query of nslookup is the PTR query for the server address; its answer is the server name in the header.
        Assert.AreEqual("1.0.0.127.in-addr.arpa", requests[0].Name);
        Assert.AreEqual(DnsRecordType.PTR, requests[0].Type);
        Assert.Contains("localhost", output.Replace("\r\n", "\n").Split("\n\n")[0]);
    }

    [TestMethod]
    public async Task TypeAaaa()
    {
        (string output, RequestSnapshot[] requests) = await RunAsync(false, "-type=AAAA", "host.test.");

        Assert.Contains(TestZone.HostAddress6, Answer(output));
        AssertAsked(requests, "host.test", DnsRecordType.AAAA, DnsTransportProtocol.Udp, IPAddress.Loopback);
    }

    [TestMethod]
    public async Task TypeMx()
    {
        (string output, RequestSnapshot[] requests) = await RunAsync(false, "-type=MX", "host.test.");

        // Windows: "MX preference = 10, mail exchanger = mail.test". BIND: "mail exchanger = 10 mail.test."
        Assert.MatchesRegex(new Regex(@"\b10\b\D+mail\.test", RegexOptions.Singleline), Answer(output));
        AssertAsked(requests, "host.test", DnsRecordType.MX, DnsTransportProtocol.Udp, IPAddress.Loopback);
    }

    [TestMethod]
    public async Task TypeTxt()
    {
        (string output, RequestSnapshot[] requests) = await RunAsync(false, "-type=TXT", "host.test.");

        Assert.Contains("\"hello world\"", Answer(output));
        AssertAsked(requests, "host.test", DnsRecordType.TXT, DnsTransportProtocol.Udp, IPAddress.Loopback);
    }

    [TestMethod]
    public async Task TypeSrv()
    {
        (string output, RequestSnapshot[] requests) = await RunAsync(false, "-type=SRV", "_sip._tcp.test.");

        // Priority 1, weight 2, port 5060, target sip.test: in this order in the Windows and in the BIND output.
        Assert.MatchesRegex(new Regex(@"\b1\b\D+\b2\b\D+\b5060\b\D+sip\.test", RegexOptions.Singleline), Answer(output));
        AssertAsked(requests, "_sip._tcp.test", DnsRecordType.SRV, DnsTransportProtocol.Udp, IPAddress.Loopback);
    }

    [TestMethod]
    public async Task TypeCname()
    {
        (string output, RequestSnapshot[] requests) = await RunAsync(false, "-type=CNAME", "www.test.");

        Assert.MatchesRegex(new Regex(@"www\.test\.?\s+canonical name = host\.test", RegexOptions.IgnoreCase), Answer(output));
        AssertAsked(requests, "www.test", DnsRecordType.CNAME, DnsTransportProtocol.Udp, IPAddress.Loopback);
    }

    [TestMethod]
    public async Task TypeSoa()
    {
        (string output, RequestSnapshot[] requests) = await RunAsync(false, "-type=SOA", "test.");

        string answer = Answer(output);
        Assert.Contains("ns1.test", answer);
        Assert.Contains("hostmaster.test", answer);
        // Serial, refresh, retry, expire, and minimum in the order of the record.
        Assert.MatchesRegex(new Regex(@"\b2026120801\b.*\b7200\b.*\b3600\b.*\b1209600\b.*\b60\b", RegexOptions.Singleline), answer);
        AssertAsked(requests, "test", DnsRecordType.SOA, DnsTransportProtocol.Udp, IPAddress.Loopback);
    }

    [TestMethod]
    public async Task TypeNs()
    {
        (string output, RequestSnapshot[] requests) = await RunAsync(false, "-type=NS", "test.");

        string answer = Answer(output);
        Assert.Contains("ns1.test", answer);
        Assert.Contains("ns2.test", answer);
        AssertAsked(requests, "test", DnsRecordType.NS, DnsTransportProtocol.Udp, IPAddress.Loopback);
    }

    [TestMethod]
    public async Task TypePtr()
    {
        (string output, RequestSnapshot[] requests) = await RunAsync(false, "-type=PTR", "10.2.0.192.in-addr.arpa.");

        Assert.MatchesRegex(new Regex(@"10\.2\.0\.192\.in-addr\.arpa\.?\s+name = host\.test", RegexOptions.IgnoreCase), Answer(output));
        AssertAsked(requests, "10.2.0.192.in-addr.arpa", DnsRecordType.PTR, DnsTransportProtocol.Udp, IPAddress.Loopback);
    }

    [TestMethod]
    public async Task VirtualCircuit_UsesTcp()
    {
        (string output, RequestSnapshot[] requests) = await RunAsync(false, "-vc", "-type=A", "host.test.");

        Assert.Contains(TestZone.HostAddress, Answer(output));
        AssertAsked(requests, "host.test", DnsRecordType.A, DnsTransportProtocol.Tcp, IPAddress.Loopback);
    }

    [TestMethod]
    public async Task LargeAnswer_OverTcp_IsComplete()
    {
        (string output, RequestSnapshot[] requests) = await RunAsync(false, "-vc", "-type=TXT", "big.test.");

        string answer = Answer(output);
        for (int i = 0; i < TestZone.BigRecordCount; i++) Assert.Contains(TestZone.BigText(i), answer);
        AssertAsked(requests, "big.test", DnsRecordType.TXT, DnsTransportProtocol.Tcp, IPAddress.Loopback);
    }

    [TestMethod]
    public async Task IPv6Server_TypeA()
    {
        (string output, RequestSnapshot[] requests) = await RunAsync(true, "-type=A", "host.test.");

        Assert.Contains(TestZone.HostAddress, Answer(output));
        AssertAsked(requests, "host.test", DnsRecordType.A, DnsTransportProtocol.Udp, IPAddress.IPv6Loopback);
    }

    [TestMethod]
    public async Task IPv6Server_TypeAaaa_OverTcp()
    {
        (string output, RequestSnapshot[] requests) = await RunAsync(true, "-vc", "-type=AAAA", "host.test.");

        Assert.Contains(TestZone.HostAddress6, Answer(output));
        AssertAsked(requests, "host.test", DnsRecordType.AAAA, DnsTransportProtocol.Tcp, IPAddress.IPv6Loopback);
    }
}
