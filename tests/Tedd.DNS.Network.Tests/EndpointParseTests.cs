using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Tedd.DNS.Network.Tests.Infrastructure;

namespace Tedd.DNS.Network.Tests;

[TestClass]
public sealed class EndpointParseTests
{
    /// <summary>A real interface of this machine that has an address: the loopback interface where there is one.</summary>
    private static NetworkInterface RealInterface()
    {
        NetworkInterface[] all = NetworkInterface.GetAllNetworkInterfaces();
        NetworkInterface? chosen = all.FirstOrDefault(n => n.NetworkInterfaceType == NetworkInterfaceType.Loopback && HasAddress(n))
                                   ?? all.FirstOrDefault(HasAddress);
        if (chosen is null) Assert.Inconclusive("This machine has no network interface with an IP address.");
        return chosen;

        static bool HasAddress(NetworkInterface nic)
            => nic.GetIPProperties().UnicastAddresses.Any(a => a.Address.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6);
    }

    private static IPAddress[] AddressesOf(NetworkInterface nic, AddressFamily family = AddressFamily.Unspecified)
        => nic.GetIPProperties().UnicastAddresses.Select(a => a.Address)
            .Where(a => a.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6 && (family == AddressFamily.Unspecified || a.AddressFamily == family))
            .ToArray();

    // ---- DnsListenEndpoint.Parse ----

    [TestMethod]
    [DataRow("127.0.0.1", "127.0.0.1", 53, DnsListenProtocols.UdpAndTcp)]
    [DataRow("127.0.0.1:5335", "127.0.0.1", 5335, DnsListenProtocols.UdpAndTcp)]
    [DataRow("[::1]:5335", "::1", 5335, DnsListenProtocols.UdpAndTcp)]
    [DataRow("[::1]", "::1", 53, DnsListenProtocols.UdpAndTcp)]
    [DataRow("::1", "::1", 53, DnsListenProtocols.UdpAndTcp)]
    [DataRow("2001:db8::53", "2001:db8::53", 53, DnsListenProtocols.UdpAndTcp)]
    [DataRow("[2001:db8::53]:853", "2001:db8::53", 853, DnsListenProtocols.UdpAndTcp)]
    [DataRow("0.0.0.0:0", "0.0.0.0", 0, DnsListenProtocols.UdpAndTcp)]
    [DataRow("  127.0.0.1:5335  ", "127.0.0.1", 5335, DnsListenProtocols.UdpAndTcp)]
    [DataRow("udp://127.0.0.1", "127.0.0.1", 53, DnsListenProtocols.Udp)]
    [DataRow("udp://127.0.0.1:5335", "127.0.0.1", 5335, DnsListenProtocols.Udp)]
    [DataRow("UDP://[::1]:5335", "::1", 5335, DnsListenProtocols.Udp)]
    [DataRow("tcp://127.0.0.1", "127.0.0.1", 53, DnsListenProtocols.Tcp)]
    [DataRow("tcp://[::1]:5335", "::1", 5335, DnsListenProtocols.Tcp)]
    [DataRow("tcp://::1", "::1", 53, DnsListenProtocols.Tcp)]
    [DataRow("dns://127.0.0.1:5335", "127.0.0.1", 5335, DnsListenProtocols.UdpAndTcp)]
    [DataRow("tls://127.0.0.1", "127.0.0.1", 853, DnsListenProtocols.Tls)]
    [DataRow("tls://127.0.0.1:8853", "127.0.0.1", 8853, DnsListenProtocols.Tls)]
    [DataRow("tls://[::1]", "::1", 853, DnsListenProtocols.Tls)]
    [DataRow("tls://[::1]:8853", "::1", 8853, DnsListenProtocols.Tls)]
    [DataRow("dot://::1", "::1", 853, DnsListenProtocols.Tls)]
    public void ListenEndpoint_Parse_SingleAddressForms(string text, string expectedAddress, int expectedPort, DnsListenProtocols expectedProtocols)
    {
        DnsListenEndpoint endpoint = DnsListenEndpoint.Parse(text, TestCertificate.Instance).Single();

        Assert.AreEqual(IPAddress.Parse(expectedAddress), endpoint.Address);
        Assert.AreEqual(expectedPort, endpoint.Port);
        Assert.AreEqual(expectedProtocols, endpoint.Protocols);
        // The certificate belongs to TLS endpoints only.
        if (expectedProtocols == DnsListenProtocols.Tls) Assert.AreSame(TestCertificate.Instance, endpoint.Certificate);
        else Assert.IsNull(endpoint.Certificate);
    }

    [TestMethod]
    [DataRow("*", 53, DnsListenProtocols.UdpAndTcp)]
    [DataRow("*:5335", 5335, DnsListenProtocols.UdpAndTcp)]
    [DataRow("*:0", 0, DnsListenProtocols.UdpAndTcp)]
    [DataRow("udp://*", 53, DnsListenProtocols.Udp)]
    [DataRow("tcp://*:5335", 5335, DnsListenProtocols.Tcp)]
    [DataRow("tls://*", 853, DnsListenProtocols.Tls)]
    public void ListenEndpoint_Parse_Wildcard(string text, int expectedPort, DnsListenProtocols expectedProtocols)
    {
        DnsListenEndpoint[] endpoints = DnsListenEndpoint.Parse(text, TestCertificate.Instance);

        IPAddress[] expected = Socket.OSSupportsIPv6 ? [IPAddress.Any, IPAddress.IPv6Any] : [IPAddress.Any];
        CollectionAssert.AreEqual(expected, endpoints.Select(e => e.Address).ToArray());
        Assert.IsTrue(endpoints.All(e => e.Port == expectedPort && e.Protocols == expectedProtocols));
        Assert.IsTrue(endpoints.All(e => (e.Certificate is not null) == (expectedProtocols == DnsListenProtocols.Tls)));
    }

    [TestMethod]
    public void ListenEndpoint_Parse_InterfaceForms()
    {
        NetworkInterface nic = RealInterface();
        IPAddress[] addresses = AddressesOf(nic);

        DnsListenEndpoint[] byName = DnsListenEndpoint.Parse("if:" + nic.Name);
        DnsListenEndpoint[] withPort = DnsListenEndpoint.Parse($"if:{nic.Name}:5335");
        DnsListenEndpoint[] udp = DnsListenEndpoint.Parse($"udp://if:{nic.Name}:5335");
        DnsListenEndpoint[] tls = DnsListenEndpoint.Parse($"tls://IF:{nic.Name.ToUpperInvariant()}", TestCertificate.Instance);

        CollectionAssert.AreEquivalent(addresses, byName.Select(e => e.Address).ToArray());
        Assert.IsTrue(byName.All(e => e.Port == 53 && e.Protocols == DnsListenProtocols.UdpAndTcp && e.Certificate is null));
        CollectionAssert.AreEquivalent(addresses, withPort.Select(e => e.Address).ToArray());
        Assert.IsTrue(withPort.All(e => e.Port == 5335 && e.Protocols == DnsListenProtocols.UdpAndTcp));
        CollectionAssert.AreEquivalent(addresses, udp.Select(e => e.Address).ToArray());
        Assert.IsTrue(udp.All(e => e.Port == 5335 && e.Protocols == DnsListenProtocols.Udp));
        CollectionAssert.AreEquivalent(addresses, tls.Select(e => e.Address).ToArray());
        Assert.IsTrue(tls.All(e => e.Port == 853 && e.Protocols == DnsListenProtocols.Tls && ReferenceEquals(e.Certificate, TestCertificate.Instance)));
    }

    [TestMethod]
    [DataRow("http://127.0.0.1")]
    [DataRow("quic://127.0.0.1:853")]
    [DataRow("not-an-address")]
    [DataRow("dns.example.net:53")]
    [DataRow("127.0.0.1:70000")]
    [DataRow("127.0.0.1:port")]
    [DataRow("[::1")]
    [DataRow("udp://")]
    public void ListenEndpoint_Parse_InvalidText_ThrowsFormatException(string text)
    {
        Assert.Throws<FormatException>(() => DnsListenEndpoint.Parse(text));
    }

    [TestMethod]
    public void ListenEndpoint_Parse_EmptyOrUnknownInterface_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => DnsListenEndpoint.Parse(""));
        Assert.Throws<ArgumentException>(() => DnsListenEndpoint.Parse("   "));
        ArgumentException exception = Assert.ThrowsExactly<ArgumentException>(() => DnsListenEndpoint.Parse("if:no-such-interface-7f3a"));
        Assert.Contains("no-such-interface-7f3a", exception.Message);
    }

    [TestMethod]
    public void ListenEndpoint_Constructor_ValidatesThePort()
    {
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new DnsListenEndpoint(IPAddress.Loopback, -1));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new DnsListenEndpoint(IPAddress.Loopback, 65536));
        Assert.AreEqual(53, new DnsListenEndpoint(IPAddress.Loopback).Port);
        Assert.AreEqual(DnsListenProtocols.UdpAndTcp, new DnsListenEndpoint(IPAddress.Loopback).Protocols);
    }

    [TestMethod]
    public void ListenEndpoint_AnyAndLoopback_CoverBothFamilies()
    {
        DnsListenEndpoint[] any = DnsListenEndpoint.Any(5335, DnsListenProtocols.Udp);
        DnsListenEndpoint[] loopback = DnsListenEndpoint.Loopback(5335, DnsListenProtocols.Tcp);

        IPAddress[] expectedAny = Socket.OSSupportsIPv6 ? [IPAddress.Any, IPAddress.IPv6Any] : [IPAddress.Any];
        IPAddress[] expectedLoopback = Socket.OSSupportsIPv6 ? [IPAddress.Loopback, IPAddress.IPv6Loopback] : [IPAddress.Loopback];
        CollectionAssert.AreEqual(expectedAny, any.Select(e => e.Address).ToArray());
        CollectionAssert.AreEqual(expectedLoopback, loopback.Select(e => e.Address).ToArray());
        Assert.IsTrue(any.All(e => e.Port == 5335 && e.Protocols == DnsListenProtocols.Udp));
        Assert.IsTrue(loopback.All(e => e.Port == 5335 && e.Protocols == DnsListenProtocols.Tcp));
    }

    // ---- DnsListenEndpoint.ForInterface ----

    [TestMethod]
    public void ForInterface_FindsTheInterfaceByNameDescriptionAndIdentifier()
    {
        NetworkInterface nic = RealInterface();
        IPAddress[] addresses = AddressesOf(nic);

        foreach (string key in new[] { nic.Name, nic.Name.ToUpperInvariant(), nic.Name.ToLowerInvariant(), nic.Description, nic.Id })
        {
            DnsListenEndpoint[] endpoints = DnsListenEndpoint.ForInterface(key, 5335, DnsListenProtocols.Udp);
            CollectionAssert.AreEquivalent(addresses, endpoints.Select(e => e.Address).ToArray(), $"Lookup by '{key}'.");
            Assert.IsTrue(endpoints.All(e => e.Port == 5335 && e.Protocols == DnsListenProtocols.Udp));
        }
    }

    [TestMethod]
    public void ForInterface_FamilyFilter_LimitsTheAddresses()
    {
        NetworkInterface nic = RealInterface();

        DnsListenEndpoint[] v4 = DnsListenEndpoint.ForInterface(nic.Name, family: AddressFamily.InterNetwork);
        DnsListenEndpoint[] v6 = DnsListenEndpoint.ForInterface(nic.Name, family: AddressFamily.InterNetworkV6);

        CollectionAssert.AreEquivalent(AddressesOf(nic, AddressFamily.InterNetwork), v4.Select(e => e.Address).ToArray());
        CollectionAssert.AreEquivalent(AddressesOf(nic, AddressFamily.InterNetworkV6), v6.Select(e => e.Address).ToArray());
        Assert.IsTrue(v4.All(e => e.Port == 53 && e.Protocols == DnsListenProtocols.UdpAndTcp));
    }

    [TestMethod]
    public void ForInterface_UnknownName_ThrowsAndListsTheAvailableInterfaces()
    {
        ArgumentException exception = Assert.ThrowsExactly<ArgumentException>(() => DnsListenEndpoint.ForInterface("no-such-interface-7f3a"));

        Assert.Contains(RealInterface().Name, exception.Message);
    }

    // ---- DnsServerAddress.Parse ----

    [TestMethod]
    [DataRow("192.0.2.1", "192.0.2.1", 53, DnsTransportProtocol.Udp, null)]
    [DataRow("192.0.2.1:5335", "192.0.2.1", 5335, DnsTransportProtocol.Udp, null)]
    [DataRow("[::1]:5335", "::1", 5335, DnsTransportProtocol.Udp, null)]
    [DataRow("[::1]", "::1", 53, DnsTransportProtocol.Udp, null)]
    [DataRow("::1", "::1", 53, DnsTransportProtocol.Udp, null)]
    [DataRow("2001:db8::53", "2001:db8::53", 53, DnsTransportProtocol.Udp, null)]
    [DataRow(" 192.0.2.1 ", "192.0.2.1", 53, DnsTransportProtocol.Udp, null)]
    [DataRow("udp://192.0.2.1", "192.0.2.1", 53, DnsTransportProtocol.Udp, null)]
    [DataRow("udp://[2001:db8::53]:5335", "2001:db8::53", 5335, DnsTransportProtocol.Udp, null)]
    [DataRow("tcp://192.0.2.1", "192.0.2.1", 53, DnsTransportProtocol.Tcp, null)]
    [DataRow("TCP://192.0.2.1:5335", "192.0.2.1", 5335, DnsTransportProtocol.Tcp, null)]
    [DataRow("tcp://[::1]:5335", "::1", 5335, DnsTransportProtocol.Tcp, null)]
    [DataRow("tls://192.0.2.1", "192.0.2.1", 853, DnsTransportProtocol.Tls, null)]
    [DataRow("tls://192.0.2.1#dns.example.net", "192.0.2.1", 853, DnsTransportProtocol.Tls, "dns.example.net")]
    [DataRow("tls://192.0.2.1:8853#dns.example.net", "192.0.2.1", 8853, DnsTransportProtocol.Tls, "dns.example.net")]
    [DataRow("tls://127.0.0.1:8853#localhost", "127.0.0.1", 8853, DnsTransportProtocol.Tls, "localhost")]
    [DataRow("tls://[2001:db8::53]#dns.example.net", "2001:db8::53", 853, DnsTransportProtocol.Tls, "dns.example.net")]
    [DataRow("tls://[2001:db8::53]:8853#dns.example.net", "2001:db8::53", 8853, DnsTransportProtocol.Tls, "dns.example.net")]
    [DataRow("tls://2001:db8::53#dns.example.net", "2001:db8::53", 853, DnsTransportProtocol.Tls, "dns.example.net")]
    [DataRow("dot://192.0.2.1", "192.0.2.1", 853, DnsTransportProtocol.Tls, null)]
    public void ServerAddress_Parse_AllForms(string text, string expectedAddress, int expectedPort, DnsTransportProtocol expectedProtocol, string? expectedTlsName)
    {
        DnsServerAddress address = DnsServerAddress.Parse(text);

        Assert.AreEqual(new IPEndPoint(IPAddress.Parse(expectedAddress), expectedPort), address.EndPoint);
        Assert.AreEqual(expectedProtocol, address.Protocol);
        Assert.AreEqual(expectedTlsName, address.TlsHostName);
    }

    [TestMethod]
    [DataRow("192.0.2.1", "udp://192.0.2.1:53")]
    [DataRow("tcp://[::1]:5335", "tcp://[::1]:5335")]
    [DataRow("tls://192.0.2.1#dns.example.net", "tls://192.0.2.1:853#dns.example.net")]
    public void ServerAddress_ToString_RoundTrips(string text, string expected)
    {
        DnsServerAddress address = DnsServerAddress.Parse(text);

        Assert.AreEqual(expected, address.ToString());
        Assert.AreEqual(address, DnsServerAddress.Parse(address.ToString()));
    }

    [TestMethod]
    [DataRow("https://192.0.2.1/dns-query")]
    [DataRow("quic://192.0.2.1")]
    [DataRow("dns.example.net")]
    [DataRow("dns.example.net:53")]
    [DataRow("192.0.2.1:70000")]
    [DataRow("192.0.2.1:port")]
    [DataRow("tls://#dns.example.net")]
    public void ServerAddress_Parse_InvalidText_ThrowsFormatException(string text)
    {
        Assert.Throws<FormatException>(() => DnsServerAddress.Parse(text));
    }

    [TestMethod]
    public void ServerAddress_Parse_Empty_ThrowsArgumentException()
    {
        Assert.Throws<ArgumentException>(() => DnsServerAddress.Parse(""));
        Assert.Throws<ArgumentException>(() => DnsServerAddress.Parse("  "));
    }

    [TestMethod]
    public void Client_Constructors_UseTheDefaultPortAndProtocol()
    {
        var fromText = new DnsClient("192.0.2.1", "tcp://192.0.2.2:5335");
        var fromAddresses = new DnsClient(IPAddress.Parse("192.0.2.3"));
        var fromEndPoints = new DnsClient(new IPEndPoint(IPAddress.Parse("192.0.2.4"), 5336));

        CollectionAssert.AreEqual(new[] { "udp://192.0.2.1:53", "tcp://192.0.2.2:5335" }, fromText.Options.Servers.Select(s => s.ToString()).ToArray());
        Assert.AreEqual("udp://192.0.2.3:53", fromAddresses.Options.Servers.Single().ToString());
        Assert.AreEqual("udp://192.0.2.4:5336", fromEndPoints.Options.Servers.Single().ToString());
    }
}
