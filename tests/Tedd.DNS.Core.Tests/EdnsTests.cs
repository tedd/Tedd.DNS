using System.Net;

namespace Tedd.DNS.Core.Tests;

[TestClass]
public sealed class EdnsTests
{
    /// <summary>Sends options through a complete message and returns them as parsed.</summary>
    private static DnsEdns RoundTrip(params EdnsOption[] options)
    {
        DnsMessage message = DnsMessage.CreateQuery("example.com", DnsRecordType.A);
        message.Edns!.Options.AddRange(options);
        byte[] wire = message.ToArray();
        DnsMessage parsed = DnsMessage.Parse(wire);
        Assert.IsNotNull(parsed.Edns);
        Assert.HasCount(options.Length, parsed.Edns.Options);
        for (int i = 0; i < options.Length; i++)
        {
            Assert.AreEqual(options[i].Code, parsed.Edns.Options[i].Code);
            H.AssertBytes(options[i].Data, parsed.Edns.Options[i].Data);
        }
        // The allocation-free view sees the same options.
        Assert.IsTrue(DnsMessageInfo.TryGetEdns(wire, out DnsEdnsView view));
        foreach (EdnsOption option in options)
        {
            Assert.IsTrue(view.TryGetOption(option.Code, out ReadOnlySpan<byte> value), option.Code.ToString());
            if (options.Count(o => o.Code == option.Code) == 1) H.AssertBytes(option.Data, value);
        }
        return parsed.Edns;
    }

    // ---- Client subnet ----

    [TestMethod]
    [DataRow("192.0.2.77", 24, "0001 18 00 C00002", "192.0.2.0")]
    [DataRow("192.0.2.77", 32, "0001 20 00 C000024D", "192.0.2.77")]
    [DataRow("192.0.2.77", 25, "0001 19 00 C0000200", "192.0.2.0")]
    [DataRow("192.0.2.255", 25, "0001 19 00 C0000280", "192.0.2.128")]
    [DataRow("192.0.47.77", 20, "0001 14 00 C00020", "192.0.32.0")]
    [DataRow("192.0.2.77", 16, "0001 10 00 C000", "192.0.0.0")]
    [DataRow("255.255.255.255", 1, "0001 01 00 80", "128.0.0.0")]
    [DataRow("255.255.255.255", 7, "0001 07 00 FE", "254.0.0.0")]
    [DataRow("255.255.255.255", 9, "0001 09 00 FF80", "255.128.0.0")]
    [DataRow("192.0.2.77", 0, "0001 00 00", "0.0.0.0")]
    [DataRow("2001:db8:abcd:1234:5678:9abc:def0:1", 56, "0002 38 00 20010DB8ABCD12", "2001:db8:abcd:1200::")]
    [DataRow("2001:db8:abcd:1234:5678:9abc:def0:1", 48, "0002 30 00 20010DB8ABCD", "2001:db8:abcd::")]
    [DataRow("2001:db8:abcd:1234:5678:9abc:def0:1", 64, "0002 40 00 20010DB8ABCD1234", "2001:db8:abcd:1234::")]
    [DataRow("2001:db8:abcd:1234:5678:9abc:def0:1", 128, "0002 80 00 20010DB8ABCD123456789ABCDEF00001", "2001:db8:abcd:1234:5678:9abc:def0:1")]
    [DataRow("2001:db8:abcd:1234:5678:9abc:def0:1", 127, "0002 7F 00 20010DB8ABCD123456789ABCDEF00000", "2001:db8:abcd:1234:5678:9abc:def0:0")]
    [DataRow("2001:db8:abcd:1234:5678:9abc:def0:1", 33, "0002 21 00 20010DB880", "2001:db8:8000::")]
    [DataRow("2001:db8::", 0, "0002 00 00", "::")]
    public void ClientSubnet_MasksTheAddressToThePrefix(string address, int prefix, string expectedHex, string expectedAddress)
    {
        EdnsOption option = EdnsOption.ClientSubnet(IPAddress.Parse(address), (byte)prefix);
        Assert.AreEqual(EdnsOptionCode.ClientSubnet, option.Code);
        H.AssertBytes(H.Hex(expectedHex), option.Data);

        Assert.IsTrue(option.TryGetClientSubnet(out IPAddress? parsed, out byte source, out byte scope));
        Assert.AreEqual(IPAddress.Parse(expectedAddress), parsed);
        Assert.AreEqual((byte)prefix, source);
        Assert.AreEqual((byte)0, scope);
        Assert.AreEqual($"CLIENT-SUBNET: {IPAddress.Parse(expectedAddress)}/{prefix}/0", option.ToString());

        EdnsOption viaWire = RoundTrip(option).GetOption(EdnsOptionCode.ClientSubnet)!;
        Assert.IsTrue(viaWire.TryGetClientSubnet(out parsed, out source, out _));
        Assert.AreEqual(IPAddress.Parse(expectedAddress), parsed);
        Assert.AreEqual((byte)prefix, source);
    }

    [TestMethod]
    public void ClientSubnet_ScopePrefix()
    {
        EdnsOption option = EdnsOption.ClientSubnet(IPAddress.Parse("198.51.100.1"), 24, 16);
        H.AssertBytes(H.Hex("0001 18 10 C63364"), option.Data);
        Assert.IsTrue(option.TryGetClientSubnet(out IPAddress? address, out byte source, out byte scope));
        Assert.AreEqual(IPAddress.Parse("198.51.100.0"), address);
        Assert.AreEqual((byte)24, source);
        Assert.AreEqual((byte)16, scope);
    }

    [TestMethod]
    public void ClientSubnet_PrefixLongerThanTheAddress_Throws()
    {
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => EdnsOption.ClientSubnet(IPAddress.Parse("192.0.2.1"), 33));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => EdnsOption.ClientSubnet(IPAddress.Parse("2001:db8::1"), 129));
    }

    [TestMethod]
    [DataRow(8, "0001 18 00", true, DisplayName = "IPv4 without address octets")]
    [DataRow(8, "0001 18", false, DisplayName = "shorter than the fixed part")]
    [DataRow(8, "", false, DisplayName = "empty")]
    [DataRow(8, "0003 18 00 C00002", false, DisplayName = "unknown family")]
    [DataRow(8, "0000 00 00", false, DisplayName = "family zero")]
    [DataRow(8, "0001 20 00 C000020100", false, DisplayName = "five octets for IPv4")]
    [DataRow(8, "0002 80 00 20010DB8000000000000000000000000FF 00", false, DisplayName = "eighteen octets for IPv6")]
    [DataRow(10, "0001 18 00 C00002", false, DisplayName = "another option code")]
    public void ClientSubnet_TryGet_Validation(int code, string hex, bool expected)
    {
        var option = new EdnsOption((EdnsOptionCode)code, H.Hex(hex));
        Assert.AreEqual(expected, option.TryGetClientSubnet(out IPAddress? address, out _, out _));
        Assert.AreEqual(expected, address is not null);
        Assert.IsNotNull(option.ToString());
    }

    // ---- Cookie ----

    [TestMethod]
    [DataRow(0)]
    [DataRow(8)]
    [DataRow(16)]
    [DataRow(32)]
    public void Cookie_ClientAndServer(int serverLength)
    {
        byte[] client = [1, 2, 3, 4, 5, 6, 7, 8];
        byte[] server = Enumerable.Range(100, serverLength).Select(i => (byte)i).ToArray();
        EdnsOption option = EdnsOption.Cookie(client, server);
        Assert.AreEqual(EdnsOptionCode.Cookie, option.Code);
        H.AssertBytes(H.Cat(client, server), option.Data);
        EdnsOption parsed = RoundTrip(option).GetOption(EdnsOptionCode.Cookie)!;
        H.AssertBytes(client, parsed.Data.AsSpan(0, 8));
        H.AssertBytes(server, parsed.Data.AsSpan(8));
        Assert.AreEqual("COOKIE: " + Convert.ToHexString(option.Data), option.ToString());
    }

    [TestMethod]
    [DataRow(0, 0)]
    [DataRow(7, 0)]
    [DataRow(9, 0)]
    [DataRow(8, 1)]
    [DataRow(8, 7)]
    [DataRow(8, 33)]
    public void Cookie_InvalidLengths_Throw(int clientLength, int serverLength)
    {
        Assert.ThrowsExactly<ArgumentException>(() => EdnsOption.Cookie(new byte[clientLength], new byte[serverLength]));
    }

    // ---- Padding, NSID, extended error, keepalive ----

    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(128)]
    [DataRow(468)]
    public void Padding_IsZeroOctets(int length)
    {
        EdnsOption option = EdnsOption.Padding(length);
        Assert.AreEqual(EdnsOptionCode.Padding, option.Code);
        Assert.HasCount(length, option.Data);
        Assert.IsTrue(option.Data.All(b => b == 0));
        Assert.HasCount(length, RoundTrip(option).GetOption(EdnsOptionCode.Padding)!.Data);
    }

    [TestMethod]
    public void Padding_MakesTheMessageLonger_ByItsLengthPlusFour()
    {
        DnsMessage message = DnsMessage.CreateQuery("example.com", DnsRecordType.A);
        int before = message.ToArray().Length;
        message.Edns!.Options.Add(EdnsOption.Padding(100));
        Assert.HasCount(before + 104, message.ToArray());
    }

    [TestMethod]
    public void Nsid_RequestAndValue()
    {
        EdnsOption request = EdnsOption.Nsid();
        Assert.AreEqual(EdnsOptionCode.Nsid, request.Code);
        Assert.IsEmpty(request.Data);
        Assert.AreEqual("NSID", request.ToString());
        RoundTrip(request);

        EdnsOption value = EdnsOption.Nsid("ns1.example"u8);
        H.AssertBytes("ns1.example"u8, value.Data);
        H.AssertBytes("ns1.example"u8, RoundTrip(value).GetOption(EdnsOptionCode.Nsid)!.Data);
        Assert.AreEqual("NSID: " + Convert.ToHexString("ns1.example"u8), value.ToString());
    }

    [TestMethod]
    [DataRow(0, null, "0000", "EDE: 0")]
    [DataRow(18, "", "0012", "EDE: 18")]
    [DataRow(6, "signature expired", "0006 7369676E61747572652065787069726564", "EDE: 6 (signature expired)")]
    [DataRow(65535, "é", "FFFF C3A9", "EDE: 65535 (é)")]
    public void ExtendedError(int infoCode, string? text, string expectedHex, string expectedText)
    {
        EdnsOption option = EdnsOption.ExtendedError((ushort)infoCode, text);
        Assert.AreEqual(EdnsOptionCode.ExtendedError, option.Code);
        H.AssertBytes(H.Hex(expectedHex), option.Data);
        Assert.AreEqual(expectedText, option.ToString());

        EdnsOption parsed = RoundTrip(option).GetOption(EdnsOptionCode.ExtendedError)!;
        Assert.IsTrue(parsed.TryGetExtendedError(out ushort code, out string extra));
        Assert.AreEqual((ushort)infoCode, code);
        Assert.AreEqual(text ?? "", extra);
    }

    [TestMethod]
    public void ExtendedError_TryGet_Validation()
    {
        Assert.IsFalse(new EdnsOption(EdnsOptionCode.ExtendedError, [1]).TryGetExtendedError(out _, out string text));
        Assert.AreEqual("", text);
        Assert.IsFalse(new EdnsOption(EdnsOptionCode.ExtendedError, []).TryGetExtendedError(out _, out _));
        Assert.IsFalse(new EdnsOption(EdnsOptionCode.Nsid, [0, 1, 2]).TryGetExtendedError(out _, out _));
        // Invalid UTF-8 does not throw.
        Assert.IsTrue(new EdnsOption(EdnsOptionCode.ExtendedError, [0, 1, 0xFF, 0xC0]).TryGetExtendedError(out ushort code, out text));
        Assert.AreEqual((ushort)1, code);
        Assert.AreEqual(2, text.Length);
    }

    [TestMethod]
    public void TcpKeepalive_WithAndWithoutTimeout()
    {
        EdnsOption request = EdnsOption.TcpKeepalive();
        Assert.AreEqual(EdnsOptionCode.TcpKeepalive, request.Code);
        Assert.IsEmpty(request.Data);
        RoundTrip(request);

        EdnsOption value = EdnsOption.TcpKeepalive(1200);
        H.AssertBytes(H.Hex("04B0"), value.Data);
        H.AssertBytes(H.Hex("04B0"), RoundTrip(value).GetOption(EdnsOptionCode.TcpKeepalive)!.Data);
        H.AssertBytes(H.Hex("0000"), EdnsOption.TcpKeepalive(0).Data);
        H.AssertBytes(H.Hex("FFFF"), EdnsOption.TcpKeepalive(65535).Data);
    }

    // ---- Option container ----

    [TestMethod]
    public void AllOptions_RoundTripTogether_InOrder()
    {
        DnsEdns edns = RoundTrip(
            EdnsOption.ClientSubnet(IPAddress.Parse("203.0.113.9"), 24),
            EdnsOption.Cookie([8, 7, 6, 5, 4, 3, 2, 1]),
            EdnsOption.Nsid(),
            EdnsOption.ExtendedError(15, "blocked"),
            EdnsOption.TcpKeepalive(600),
            new EdnsOption((EdnsOptionCode)65001, [0xAA, 0xBB]),
            new EdnsOption(EdnsOptionCode.KeyTag, H.Hex("4F66")),
            EdnsOption.Padding(31));
        CollectionAssert.AreEqual(new[]
        {
            EdnsOptionCode.ClientSubnet, EdnsOptionCode.Cookie, EdnsOptionCode.Nsid, EdnsOptionCode.ExtendedError,
            EdnsOptionCode.TcpKeepalive, (EdnsOptionCode)65001, EdnsOptionCode.KeyTag, EdnsOptionCode.Padding,
        }, edns.Options.Select(o => o.Code).ToArray());
        Assert.IsNull(edns.GetOption(EdnsOptionCode.Chain));
        Assert.AreSame(edns.Options[1], edns.GetOption(EdnsOptionCode.Cookie));
    }

    [TestMethod]
    public void DuplicateOptions_AreKept_GetOptionReturnsTheFirst()
    {
        DnsEdns edns = RoundTrip(EdnsOption.Nsid("a"u8), EdnsOption.Nsid("b"u8));
        Assert.HasCount(2, edns.Options);
        H.AssertBytes("a"u8, edns.GetOption(EdnsOptionCode.Nsid)!.Data);
    }

    [TestMethod]
    public void Option_NullData_BecomesEmpty()
    {
        var option = new EdnsOption(EdnsOptionCode.Nsid, null!);
        Assert.IsNotNull(option.Data);
        Assert.IsEmpty(option.Data);
    }

    [TestMethod]
    public void Edns_Defaults_And_ToString()
    {
        var edns = new DnsEdns();
        Assert.AreEqual((ushort)1232, edns.UdpPayloadSize);
        Assert.AreEqual((byte)0, edns.Version);
        Assert.IsFalse(edns.DnssecOk);
        Assert.AreEqual((byte)0, edns.ExtendedRCode);
        Assert.IsEmpty(edns.Options);
        Assert.AreEqual("EDNS: version: 0, flags:; udp: 1232", edns.ToString());

        edns.DnssecOk = true;
        edns.Options.Add(EdnsOption.Nsid());
        edns.Options.Add(EdnsOption.ExtendedError(3));
        Assert.AreEqual("EDNS: version: 0, flags: do; udp: 1232; NSID; EDE: 3", edns.ToString());
    }

    [TestMethod]
    public void Edns_FieldsRoundTrip()
    {
        var message = new DnsMessage { Id = 1, Edns = new DnsEdns { UdpPayloadSize = 65535, Version = 7, DnssecOk = true } };
        byte[] wire = message.ToArray();
        H.AssertBytes(H.Hex("00 0029 FFFF 00 07 8000 0000"), wire.AsSpan(12));
        DnsEdns parsed = DnsMessage.Parse(wire).Edns!;
        Assert.AreEqual((ushort)65535, parsed.UdpPayloadSize);
        Assert.AreEqual((byte)7, parsed.Version);
        Assert.IsTrue(parsed.DnssecOk);

        message.Edns = new DnsEdns { UdpPayloadSize = 0, DnssecOk = false };
        parsed = DnsMessage.Parse(message.ToArray()).Edns!;
        Assert.AreEqual((ushort)0, parsed.UdpPayloadSize);
        Assert.IsFalse(parsed.DnssecOk);
    }

    [TestMethod]
    public void EdnsView_ReadsZBits()
    {
        // TTL = extended rcode 0x12, version 0x03, flags 0xC001 (DO and two other bits).
        byte[] message = H.Hex("0001 0000 0000 0000 0000 0001  00 0029 0200 12 03 C001 0000");
        Assert.IsTrue(DnsMessageInfo.TryGetEdns(message, out DnsEdnsView view));
        Assert.AreEqual((ushort)512, view.UdpPayloadSize);
        Assert.AreEqual((byte)0x12, view.ExtendedRCode);
        Assert.AreEqual((byte)0x03, view.Version);
        Assert.AreEqual((ushort)0xC001, view.Flags);
        Assert.IsTrue(view.DnssecOk);
        Assert.AreEqual(0, view.Options.Length);
        Assert.IsFalse(view.TryGetOption(EdnsOptionCode.Nsid, out _));
    }
}
