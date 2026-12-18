using System.Net;
using System.Net.Sockets;

namespace Tedd.DNS.Core.Tests;

[TestClass]
public sealed class NetAddressTests
{
    private static NetAddress A(string text) => NetAddress.Parse(text);

    // ---- Construction and octets ----

    [TestMethod]
    public void Default_IsEmpty()
    {
        NetAddress address = default;
        Assert.IsTrue(address.IsEmpty);
        Assert.IsFalse(address.IsIPv4);
        Assert.IsFalse(address.IsIPv6);
        Assert.AreEqual(AddressFamily.Unspecified, address.AddressFamily);
        Assert.AreEqual(0, address.Length);
        Assert.AreEqual(0u, address.ScopeId);
        Assert.IsFalse(address.IsLoopback);
        Assert.IsFalse(address.IsIPv4MappedToIPv6);
        Assert.AreEqual("", address.ToString());
        Assert.IsEmpty(address.GetAddressBytes());
        Assert.AreEqual(0, address.WriteBytes(new byte[16]));
        Assert.AreEqual(0, address.WriteBytes([]));
        Assert.AreEqual(default, address.Unmap());
    }

    [TestMethod]
    [DataRow("00000000", "0.0.0.0")]
    [DataRow("C0000201", "192.0.2.1")]
    [DataRow("FFFFFFFF", "255.255.255.255")]
    [DataRow("7F000001", "127.0.0.1")]
    [DataRow("01020304", "1.2.3.4")]
    public void FromOctets_IPv4(string hex, string text)
    {
        byte[] bytes = H.Hex(hex);
        var address = new NetAddress(bytes);
        Assert.IsTrue(address.IsIPv4);
        Assert.IsFalse(address.IsIPv6);
        Assert.IsFalse(address.IsEmpty);
        Assert.AreEqual(AddressFamily.InterNetwork, address.AddressFamily);
        Assert.AreEqual(4, address.Length);
        Assert.AreEqual(text, address.ToString());
        H.AssertBytes(bytes, address.GetAddressBytes());
        Assert.AreEqual(IPAddress.Parse(text), address.ToIPAddress());
        Assert.AreEqual(address, new NetAddress(IPAddress.Parse(text)));
        Assert.AreEqual(address, NetAddress.Parse(text));
    }

    [TestMethod]
    [DataRow("00000000000000000000000000000000", "::")]
    [DataRow("00000000000000000000000000000001", "::1")]
    [DataRow("20010DB8000000000000000000000001", "2001:db8::1")]
    [DataRow("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")]
    [DataRow("000102030405060708090A0B0C0D0E0F", "1:203:405:607:809:a0b:c0d:e0f")]
    [DataRow("FE800000000000000000000000000001", "fe80::1")]
    [DataRow("00000000000000000000FFFFC0000201", "::ffff:192.0.2.1")]
    public void FromOctets_IPv6(string hex, string text)
    {
        byte[] bytes = H.Hex(hex);
        var address = new NetAddress(bytes);
        Assert.IsTrue(address.IsIPv6);
        Assert.IsFalse(address.IsIPv4);
        Assert.IsFalse(address.IsEmpty);
        Assert.AreEqual(AddressFamily.InterNetworkV6, address.AddressFamily);
        Assert.AreEqual(16, address.Length);
        Assert.AreEqual(0u, address.ScopeId);
        Assert.AreEqual(text, address.ToString());
        H.AssertBytes(bytes, address.GetAddressBytes());
        Assert.AreEqual(IPAddress.Parse(text), address.ToIPAddress());
        Assert.AreEqual(address, new NetAddress(IPAddress.Parse(text)));
        Assert.AreEqual(address, NetAddress.Parse(text));
    }

    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(3)]
    [DataRow(5)]
    [DataRow(8)]
    [DataRow(15)]
    [DataRow(17)]
    [DataRow(32)]
    public void FromOctets_OtherLengths_Throw(int length)
    {
        Assert.ThrowsExactly<ArgumentException>(() => new NetAddress(new byte[length]));
    }

    [TestMethod]
    public void FromOctets_DoesNotKeepTheBuffer()
    {
        byte[] bytes = H.Hex("C0000201");
        var address = new NetAddress(bytes);
        bytes[0] = 10;
        Assert.AreEqual("192.0.2.1", address.ToString());

        byte[] copy = address.GetAddressBytes();
        copy[3] = 99;
        Assert.AreEqual("192.0.2.1", address.ToString());
    }

    [TestMethod]
    public void ScopeId_IsKeptForIPv6Only()
    {
        var linkLocal = new NetAddress(H.Hex("FE800000000000000000000000000001"), scopeId: 7);
        Assert.AreEqual(7u, linkLocal.ScopeId);
        Assert.AreEqual("fe80::1%7", linkLocal.ToString());
        Assert.AreEqual(7L, linkLocal.ToIPAddress().ScopeId);

        var fromIp = new NetAddress(IPAddress.Parse("fe80::1%7"));
        Assert.AreEqual(linkLocal, fromIp);
        Assert.AreEqual(7u, fromIp.ScopeId);

        // An IPv4 address has no scope.
        var v4 = new NetAddress(H.Hex("C0000201"), scopeId: 7);
        Assert.AreEqual(0u, v4.ScopeId);
        Assert.AreEqual(new NetAddress(H.Hex("C0000201")), v4);
    }

    [TestMethod]
    public void WriteBytes_WritesInNetworkOrder_AndReturnsTheCount()
    {
        byte[] destination = new byte[20];
        destination.AsSpan().Fill(0xEE);
        Assert.AreEqual(4, A("192.0.2.1").WriteBytes(destination));
        H.AssertBytes(H.Hex("C0000201 EEEEEEEE"), destination.AsSpan(0, 8));

        destination.AsSpan().Fill(0xEE);
        Assert.AreEqual(16, A("2001:db8::1").WriteBytes(destination));
        H.AssertBytes(H.Hex("20010DB8000000000000000000000001 EEEEEEEE"), destination);

        // The exact size is enough.
        Assert.AreEqual(4, A("192.0.2.1").WriteBytes(new byte[4]));
        Assert.AreEqual(16, A("2001:db8::1").WriteBytes(new byte[16]));
    }

    [TestMethod]
    public void WriteBytes_DestinationTooSmall_Throws()
    {
        Assert.Throws<ArgumentException>(() => A("192.0.2.1").WriteBytes(new byte[3]));
        Assert.Throws<ArgumentException>(() => A("2001:db8::1").WriteBytes(new byte[15]));
        Assert.Throws<ArgumentException>(() => A("2001:db8::1").WriteBytes(new byte[4]));
    }

    [TestMethod]
    public void EveryOctetPosition_RoundTrips()
    {
        for (int length = 4; length <= 16; length += 12)
        {
            for (int i = 0; i < length; i++)
            {
                for (int bit = 0; bit < 8; bit++)
                {
                    byte[] bytes = new byte[length];
                    bytes[i] = (byte)(1 << bit);
                    var address = new NetAddress(bytes);
                    H.AssertBytes(bytes, address.GetAddressBytes(), $"Length {length}, octet {i}, bit {bit}.");
                    Assert.AreEqual(new IPAddress(bytes), address.ToIPAddress());
                }
            }
        }
    }

    [TestMethod]
    public void RandomAddresses_AgreeWithIPAddress()
    {
        var random = new Random(4711);
        for (int i = 0; i < 2000; i++)
        {
            byte[] bytes = new byte[i % 2 == 0 ? 4 : 16];
            random.NextBytes(bytes);
            var ip = new IPAddress(bytes);
            var address = new NetAddress(bytes);

            Assert.AreEqual(ip, address.ToIPAddress());
            Assert.AreEqual(ip.ToString(), address.ToString());
            Assert.AreEqual(address, new NetAddress(ip));
            Assert.AreEqual(address, (NetAddress)ip);
            Assert.AreEqual(address, NetAddress.Parse(ip.ToString()));
            Assert.AreEqual(ip.IsIPv4MappedToIPv6, address.IsIPv4MappedToIPv6);
            Assert.AreEqual(IPAddress.IsLoopback(ip), address.IsLoopback, ip.ToString());
            H.AssertBytes(ip.GetAddressBytes(), address.GetAddressBytes());
        }
    }

    // ---- Conversion ----

    [TestMethod]
    public void ImplicitConversion_FromIPAddress()
    {
        NetAddress v4 = IPAddress.Parse("192.0.2.1");
        NetAddress v6 = IPAddress.IPv6Loopback;
        Assert.AreEqual(A("192.0.2.1"), v4);
        Assert.AreEqual(A("::1"), v6);
        Assert.IsTrue(v6.IsLoopback);
    }

    [TestMethod]
    public void FromNull_ThrowsArgumentNullException()
    {
        Assert.ThrowsExactly<ArgumentNullException>(() => new NetAddress((IPAddress)null!));
        Assert.ThrowsExactly<ArgumentNullException>(() => { NetAddress a = (IPAddress)null!; });
        Assert.ThrowsExactly<ArgumentNullException>(() => new NetEndPoint((IPEndPoint)null!));
        Assert.ThrowsExactly<ArgumentNullException>(() => { NetEndPoint e = (IPEndPoint)null!; });
        Assert.ThrowsExactly<ArgumentNullException>(() => NetEndPoint.TryFromSocketAddress(null!, out _));
    }

    [TestMethod]
    public void ToIPAddress_OfTheEmptyValue_IsNone()
    {
        Assert.AreEqual(IPAddress.None, default(NetAddress).ToIPAddress());
    }

    [TestMethod]
    [DataRow("192.0.2.1", true)]
    [DataRow("0.0.0.0", true)]
    [DataRow("255.255.255.255", true)]
    [DataRow("::", true)]
    [DataRow("::1", true)]
    [DataRow("2001:db8::ff00:42:8329", true)]
    [DataRow("2001:DB8::1", true)]
    [DataRow("::ffff:192.0.2.1", true)]
    [DataRow("fe80::1%4", true)]
    [DataRow("", false)]
    [DataRow(" ", false)]
    [DataRow("example.com", false)]
    [DataRow("256.0.0.1", false)]
    [DataRow("1.2.3.4.5", false)]
    [DataRow("1.2.3.", false)]
    [DataRow("192.0.2.1:53", false)]
    [DataRow("2001:db8::1::2", false)]
    [DataRow("2001:db8:::1", false)]
    [DataRow("12345::1", false)]
    [DataRow("g::1", false)]
    [DataRow("192.0.2.1/24", false)]
    public void TryParse(string text, bool valid)
    {
        Assert.AreEqual(valid, NetAddress.TryParse(text, out NetAddress address));
        if (valid)
        {
            Assert.IsFalse(address.IsEmpty);
            Assert.AreEqual(IPAddress.Parse(text), address.ToIPAddress());
            Assert.AreEqual(address, NetAddress.Parse(text));
        }
        else
        {
            Assert.IsTrue(address.IsEmpty);
            Assert.AreEqual(default, address);
            Assert.ThrowsExactly<FormatException>(() => NetAddress.Parse(text));
        }
    }

    [TestMethod]
    public void Parse_GivesTheFamilyOfTheText()
    {
        Assert.IsTrue(A("192.0.2.1").IsIPv4);
        Assert.IsTrue(A("::ffff:192.0.2.1").IsIPv6);
        Assert.IsTrue(A("::192.0.2.1").IsIPv6);
        Assert.AreEqual(4u, A("fe80::1%4").ScopeId);
    }

    // ---- IPv4-mapped addresses ----

    [TestMethod]
    [DataRow("::ffff:192.0.2.1", "192.0.2.1")]
    [DataRow("::ffff:0.0.0.0", "0.0.0.0")]
    [DataRow("::ffff:255.255.255.255", "255.255.255.255")]
    [DataRow("::ffff:127.0.0.1", "127.0.0.1")]
    [DataRow("::ffff:10.20.30.40", "10.20.30.40")]
    public void Unmap_MappedAddress_GivesIPv4(string mapped, string expected)
    {
        NetAddress address = A(mapped);
        Assert.IsTrue(address.IsIPv6);
        Assert.IsTrue(address.IsIPv4MappedToIPv6);

        NetAddress unmapped = address.Unmap();
        Assert.IsTrue(unmapped.IsIPv4);
        Assert.IsFalse(unmapped.IsIPv4MappedToIPv6);
        Assert.AreEqual(A(expected), unmapped);
        Assert.AreEqual(expected, unmapped.ToString());
        Assert.AreEqual(A(expected).GetHashCode(), unmapped.GetHashCode());
        Assert.AreEqual(IPAddress.Parse(mapped).MapToIPv4(), unmapped.ToIPAddress());
        Assert.AreEqual(unmapped, unmapped.Unmap());
    }

    [TestMethod]
    [DataRow("192.0.2.1")]
    [DataRow("::")]
    [DataRow("::1")]
    [DataRow("2001:db8::1")]
    [DataRow("::192.0.2.1", DisplayName = "IPv4-compatible, not mapped")]
    [DataRow("::fffe:192.0.2.1")]
    [DataRow("::1:ffff:192.0.2.1")]
    [DataRow("1::ffff:192.0.2.1")]
    [DataRow("0:0:0:0:ffff:0:c000:201")]
    [DataRow("64:ff9b::192.0.2.1", DisplayName = "NAT64 prefix")]
    [DataRow("ffff::192.0.2.1")]
    public void Unmap_OtherAddress_IsUnchanged(string text)
    {
        NetAddress address = A(text);
        Assert.IsFalse(address.IsIPv4MappedToIPv6);
        Assert.AreEqual(address, address.Unmap());
        Assert.AreEqual(address.Length, address.Unmap().Length);
    }

    [TestMethod]
    public void Unmap_DropsTheScope()
    {
        var mapped = new NetAddress(H.Hex("00000000000000000000FFFFC0000201"), scopeId: 9);
        Assert.AreEqual(9u, mapped.ScopeId);
        Assert.AreEqual(A("192.0.2.1"), mapped.Unmap());
        Assert.AreEqual(0u, mapped.Unmap().ScopeId);
    }

    // ---- Loopback ----

    [TestMethod]
    [DataRow("127.0.0.1", true)]
    [DataRow("127.0.0.0", true)]
    [DataRow("127.255.255.255", true)]
    [DataRow("127.1.2.3", true)]
    [DataRow("126.255.255.255", false)]
    [DataRow("128.0.0.1", false)]
    [DataRow("0.0.0.0", false)]
    [DataRow("1.0.0.127", false)]
    [DataRow("10.127.0.1", false)]
    [DataRow("255.255.255.255", false)]
    [DataRow("::1", true)]
    [DataRow("::", false)]
    [DataRow("::2", false)]
    [DataRow("1::1", false)]
    [DataRow("::1:0:0:0:1", false)]
    [DataRow("fe80::1", false)]
    [DataRow("::ffff:127.0.0.1", true)]
    [DataRow("::ffff:127.255.255.255", true)]
    [DataRow("::ffff:126.0.0.1", false)]
    [DataRow("::ffff:128.0.0.1", false)]
    [DataRow("::ffff:1.0.0.127", false)]
    [DataRow("::127.0.0.1", false, DisplayName = "IPv4-compatible 127.0.0.1 is not loopback")]
    public void IsLoopback(string text, bool expected)
    {
        Assert.AreEqual(expected, A(text).IsLoopback);

        // System.Net takes only ::ffff:127.0.0.1 as a mapped loopback address; here all of ::ffff:127.0.0.0/104 is,
        // the same as for the IPv4 address after Unmap.
        IPAddress ip = IPAddress.Parse(text);
        Assert.AreEqual(IPAddress.IsLoopback(ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip), A(text).IsLoopback, "System.Net disagrees.");
        Assert.AreEqual(A(text).IsLoopback, A(text).Unmap().IsLoopback);
    }

    // ---- Subnets ----

    [TestMethod]
    // Prefix 0: every address of the family.
    [DataRow("10.1.2.3", "0.0.0.0", 0, true)]
    [DataRow("255.255.255.255", "0.0.0.0", 0, true)]
    [DataRow("0.0.0.0", "255.255.255.255", 0, true)]
    [DataRow("2001:db8::1", "::", 0, true)]
    [DataRow("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "::", 0, true)]
    // Prefix 1.
    [DataRow("127.255.255.255", "0.0.0.0", 1, true)]
    [DataRow("128.0.0.0", "0.0.0.0", 1, false)]
    [DataRow("128.0.0.0", "128.0.0.0", 1, true)]
    [DataRow("255.255.255.255", "128.0.0.0", 1, true)]
    [DataRow("7fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "::", 1, true)]
    [DataRow("8000::", "::", 1, false)]
    [DataRow("8000::", "ffff::", 1, true)]
    // Prefix 8 and 16.
    [DataRow("10.255.255.255", "10.0.0.0", 8, true)]
    [DataRow("11.0.0.0", "10.0.0.0", 8, false)]
    [DataRow("172.16.255.1", "172.16.0.0", 16, true)]
    [DataRow("172.17.0.1", "172.16.0.0", 16, false)]
    [DataRow("fe80::1", "fe80::", 10, true)]
    [DataRow("febf:ffff::1", "fe80::", 10, true)]
    [DataRow("fec0::1", "fe80::", 10, false)]
    // Prefix 24.
    [DataRow("192.168.1.0", "192.168.1.0", 24, true)]
    [DataRow("192.168.1.255", "192.168.1.0", 24, true)]
    [DataRow("192.168.2.0", "192.168.1.0", 24, false)]
    [DataRow("192.168.0.255", "192.168.1.0", 24, false)]
    [DataRow("193.168.1.1", "192.168.1.0", 24, false)]
    [DataRow("192.168.1.77", "192.168.1.99", 24, true, DisplayName = "/24: host bits of the network are ignored")]
    [DataRow("2001:dbff:ffff::1", "2001:db00::", 24, true)]
    [DataRow("2001:dc00::", "2001:db00::", 24, false)]
    // Prefix 31 and 32.
    [DataRow("192.168.1.1", "192.168.1.0", 31, true)]
    [DataRow("192.168.1.2", "192.168.1.0", 31, false)]
    [DataRow("192.168.1.1", "192.168.1.1", 32, true)]
    [DataRow("192.168.1.0", "192.168.1.1", 32, false)]
    [DataRow("64.168.1.1", "192.168.1.1", 32, false, DisplayName = "/32: the first bit differs")]
    [DataRow("0.0.0.0", "0.0.0.0", 32, true)]
    [DataRow("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", "2001:db8::", 32, true)]
    [DataRow("2001:db9::", "2001:db8::", 32, false)]
    // Prefix 63, 64, 65: the boundary between the two halves of an IPv6 address.
    [DataRow("2001:db8:0:1:ffff:ffff:ffff:ffff", "2001:db8::", 63, true)]
    [DataRow("2001:db8:0:2::", "2001:db8::", 63, false)]
    [DataRow("2001:db8:0:1:ffff:ffff:ffff:ffff", "2001:db8:0:1::", 64, true)]
    [DataRow("2001:db8:0:1::", "2001:db8:0:1::", 64, true)]
    [DataRow("2001:db8:0:2::", "2001:db8:0:1::", 64, false)]
    [DataRow("2001:db8::", "2001:db8:0:1::", 64, false)]
    [DataRow("a001:db8:0:1::", "2001:db8:0:1::", 64, false, DisplayName = "/64: the first bit differs")]
    [DataRow("2001:db8:0:1:7fff:ffff:ffff:ffff", "2001:db8:0:1::", 65, true)]
    [DataRow("2001:db8:0:1:8000::", "2001:db8:0:1::", 65, false)]
    [DataRow("2001:db8:0:1:8000::", "2001:db8:0:1:8000::", 65, true)]
    [DataRow("2001:db8:0:2::", "2001:db8:0:1::", 65, false, DisplayName = "/65: the first half differs")]
    [DataRow("2001:db8:0:1::", "2001:db8:0:1:8000::", 65, false)]
    // Prefix 127 and 128.
    [DataRow("2001:db8::1", "2001:db8::", 127, true)]
    [DataRow("2001:db8::2", "2001:db8::", 127, false)]
    [DataRow("2001:db8::3", "2001:db8::2", 127, true)]
    [DataRow("2001:db9::1", "2001:db8::", 127, false)]
    [DataRow("2001:db8:0:0:8000::1", "2001:db8::", 127, false)]
    [DataRow("::1", "::1", 128, true)]
    [DataRow("::", "::1", 128, false)]
    [DataRow("::2", "::1", 128, false)]
    [DataRow("8000::1", "::1", 128, false)]
    [DataRow("::8000:0:0:1", "::1", 128, false)]
    [DataRow("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 128, true)]
    [DataRow("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 128, false)]
    // Prefix lengths outside the family.
    [DataRow("192.168.1.1", "192.168.1.1", 33, false)]
    [DataRow("192.168.1.1", "192.168.1.1", 64, false)]
    [DataRow("192.168.1.1", "192.168.1.1", 128, false)]
    [DataRow("192.168.1.1", "192.168.1.1", -1, false)]
    [DataRow("::1", "::1", 129, false)]
    [DataRow("::1", "::1", -1, false)]
    [DataRow("::1", "::1", int.MaxValue, false)]
    [DataRow("::1", "::1", int.MinValue, false)]
    // The families must match.
    [DataRow("1.2.3.4", "::", 0, false)]
    [DataRow("::", "0.0.0.0", 0, false)]
    [DataRow("::ffff:192.168.1.1", "192.168.1.0", 24, false, DisplayName = "A mapped address is not in an IPv4 subnet")]
    [DataRow("192.168.1.1", "::ffff:192.168.1.0", 120, false)]
    [DataRow("0.0.0.0", "::", 32, false)]
    public void IsInSubnet(string address, string network, int prefixLength, bool expected)
    {
        Assert.AreEqual(expected, A(address).IsInSubnet(A(network), prefixLength));
    }

    [TestMethod]
    public void IsInSubnet_MappedAddress_MatchesAfterUnmap()
    {
        NetAddress mapped = A("::ffff:192.168.1.77");
        Assert.IsFalse(mapped.IsInSubnet(A("192.168.1.0"), 24));
        Assert.IsTrue(mapped.Unmap().IsInSubnet(A("192.168.1.0"), 24));
        Assert.IsTrue(mapped.IsInSubnet(A("::ffff:192.168.1.0"), 120));
        Assert.IsFalse(mapped.IsInSubnet(A("::ffff:192.168.2.0"), 120));
    }

    [TestMethod]
    public void IsInSubnet_IgnoresTheScope()
    {
        var scoped = new NetAddress(H.Hex("FE800000000000000000000000000001"), scopeId: 3);
        Assert.IsTrue(scoped.IsInSubnet(A("fe80::"), 10));
        Assert.IsTrue(scoped.IsInSubnet(A("fe80::1"), 128));
    }

    [TestMethod]
    public void IsInSubnet_TheEmptyValue_IsInNoSubnet()
    {
        NetAddress empty = default;
        for (int prefix = -1; prefix <= 129; prefix++)
        {
            Assert.IsFalse(empty.IsInSubnet(default, prefix), $"Empty in empty/{prefix}");
            Assert.IsFalse(empty.IsInSubnet(A("0.0.0.0"), prefix), $"Empty in 0.0.0.0/{prefix}");
            Assert.IsFalse(empty.IsInSubnet(A("::"), prefix), $"Empty in ::/{prefix}");
            Assert.IsFalse(A("0.0.0.0").IsInSubnet(default, prefix), $"0.0.0.0 in empty/{prefix}");
            Assert.IsFalse(A("::").IsInSubnet(default, prefix), $":: in empty/{prefix}");
        }
    }

    [TestMethod]
    public void IsInSubnet_EveryPrefixLength_AgreesWithABitwiseComparison()
    {
        var random = new Random(20260);
        for (int i = 0; i < 400; i++)
        {
            int length = i % 2 == 0 ? 4 : 16;
            byte[] network = new byte[length];
            random.NextBytes(network);

            for (int prefix = 0; prefix <= length * 8; prefix++)
            {
                // An address that shares exactly `shared` leading bits with the network.
                int shared = random.Next(0, length * 8 + 1);
                byte[] address = (byte[])network.Clone();
                if (shared < length * 8)
                {
                    address[shared / 8] ^= (byte)(0x80 >> (shared % 8));
                    // Random bits after the first difference.
                    for (int bit = shared + 1; bit < length * 8; bit++)
                        if (random.Next(2) == 0) address[bit / 8] ^= (byte)(0x80 >> (bit % 8));
                }

                bool expected = shared >= prefix;
                Assert.AreEqual(expected, new NetAddress(address).IsInSubnet(new NetAddress(network), prefix),
                    $"{H.Hex(address)} in {H.Hex(network)}/{prefix}, {shared} bits shared.");
                Assert.AreEqual(expected, new NetAddress(network).IsInSubnet(new NetAddress(address), prefix), "The relation is symmetric.");
            }
        }
    }

    [TestMethod]
    public void IsInSubnet_SingleBitDifference_AtEveryPosition()
    {
        foreach (int length in new[] { 4, 16 })
        {
            byte[] network = new byte[length];
            for (int bit = 0; bit < length * 8; bit++)
            {
                byte[] address = new byte[length];
                address[bit / 8] = (byte)(0x80 >> (bit % 8));
                for (int prefix = 0; prefix <= length * 8; prefix++)
                {
                    Assert.AreEqual(prefix <= bit, new NetAddress(address).IsInSubnet(new NetAddress(network), prefix),
                        $"Length {length}, bit {bit}, prefix {prefix}.");
                }
            }
        }
    }

    // ---- Equality ----

    [TestMethod]
    public void Equality_SameOctets()
    {
        NetAddress a = A("192.0.2.1"), b = new(H.Hex("C0000201"));
        Assert.IsTrue(a.Equals(b));
        Assert.IsTrue(a == b);
        Assert.IsFalse(a != b);
        Assert.IsTrue(a.Equals((object)b));
        Assert.AreEqual(a.GetHashCode(), b.GetHashCode());

        NetAddress c = A("2001:db8::1"), d = new(H.Hex("20010DB8000000000000000000000001"));
        Assert.IsTrue(c.Equals(d));
        Assert.IsTrue(c == d);
        Assert.AreEqual(c.GetHashCode(), d.GetHashCode());

        NetAddress e1 = default, e2 = new();
        Assert.IsTrue(e1 == e2);
        Assert.AreEqual(e1.GetHashCode(), e2.GetHashCode());
    }

    [TestMethod]
    [DataRow("192.0.2.1", "192.0.2.2")]
    [DataRow("192.0.2.1", "193.0.2.1")]
    [DataRow("2001:db8::1", "2001:db8::2")]
    [DataRow("2001:db8::1", "2001:db9::1")]
    [DataRow("192.0.2.1", "::ffff:192.0.2.1", DisplayName = "IPv4 and the mapped form")]
    [DataRow("0.0.0.0", "::", DisplayName = "The zero addresses of both families")]
    [DataRow("0.0.0.1", "::1")]
    [DataRow("192.0.2.1", "c000:201::", DisplayName = "Same leading octets, other family")]
    public void Equality_DifferentAddresses(string x, string y)
    {
        NetAddress a = A(x), b = A(y);
        Assert.IsFalse(a.Equals(b));
        Assert.IsFalse(b.Equals(a));
        Assert.IsFalse(a == b);
        Assert.IsTrue(a != b);
        Assert.IsFalse(a.Equals((object)b));
    }

    [TestMethod]
    public void Equality_EmptyValue_DiffersFromTheZeroAddresses()
    {
        NetAddress empty = default;
        Assert.AreNotEqual(empty, A("0.0.0.0"));
        Assert.AreNotEqual(empty, A("::"));
        Assert.IsTrue(empty != A("0.0.0.0"));
        Assert.IsFalse(A("::").Equals(empty));
    }

    [TestMethod]
    public void Equality_IncludesTheScope()
    {
        byte[] bytes = H.Hex("FE800000000000000000000000000001");
        NetAddress one = new(bytes, 1), two = new(bytes, 2), none = new(bytes);
        Assert.AreNotEqual(one, two);
        Assert.AreNotEqual(one, none);
        Assert.AreEqual(one, new NetAddress(bytes, 1));
        Assert.AreEqual(one.GetHashCode(), new NetAddress(bytes, 1).GetHashCode());
    }

    [TestMethod]
    public void Equality_OtherObjects()
    {
        NetAddress a = A("192.0.2.1");
        Assert.IsFalse(a.Equals((object?)null));
        Assert.IsFalse(a.Equals("192.0.2.1"));
        Assert.IsFalse(a.Equals((object)IPAddress.Parse("192.0.2.1")));
        // Without the cast the IPAddress converts implicitly, and the addresses are compared.
        Assert.IsTrue(a.Equals(IPAddress.Parse("192.0.2.1")));
        Assert.IsTrue(a == IPAddress.Parse("192.0.2.1"));
        Assert.IsFalse(a == IPAddress.Parse("192.0.2.2"));
    }

    [TestMethod]
    public void UsableAsADictionaryKey()
    {
        var random = new Random(8);
        var map = new Dictionary<NetAddress, int>();
        var keys = new List<byte[]>();
        for (int i = 0; i < 500; i++)
        {
            byte[] bytes = new byte[i % 2 == 0 ? 4 : 16];
            random.NextBytes(bytes);
            keys.Add(bytes);
            map[new NetAddress(bytes)] = i;
        }
        Assert.HasCount(500, map);
        for (int i = 0; i < keys.Count; i++) Assert.AreEqual(i, map[new NetAddress(keys[i])]);
        Assert.IsFalse(map.ContainsKey(default));
    }

    // ---- NetEndPoint ----

    [TestMethod]
    public void EndPoint_Default()
    {
        NetEndPoint endPoint = default;
        Assert.IsTrue(endPoint.Address.IsEmpty);
        Assert.AreEqual((ushort)0, endPoint.Port);
        Assert.AreEqual(":0", endPoint.ToString());
        Assert.AreEqual(default, endPoint);
    }

    [TestMethod]
    [DataRow("192.0.2.1", 53, "192.0.2.1:53")]
    [DataRow("0.0.0.0", 0, "0.0.0.0:0")]
    [DataRow("255.255.255.255", 65535, "255.255.255.255:65535")]
    [DataRow("2001:db8::1", 853, "[2001:db8::1]:853")]
    [DataRow("::", 0, "[::]:0")]
    [DataRow("::1", 65535, "[::1]:65535")]
    [DataRow("::ffff:192.0.2.1", 5353, "[::ffff:192.0.2.1]:5353")]
    public void EndPoint_Construct(string address, int port, string text)
    {
        var endPoint = new NetEndPoint(A(address), (ushort)port);
        Assert.AreEqual(A(address), endPoint.Address);
        Assert.AreEqual((ushort)port, endPoint.Port);
        Assert.AreEqual(text, endPoint.ToString());

        var ip = new IPEndPoint(IPAddress.Parse(address), port);
        Assert.AreEqual(endPoint, new NetEndPoint(ip));
        Assert.AreEqual(endPoint, (NetEndPoint)ip);
        Assert.AreEqual(ip, endPoint.ToIPEndPoint());
        Assert.AreEqual(ip.ToString(), endPoint.ToString());
    }

    [TestMethod]
    public void EndPoint_Equality()
    {
        var a = new NetEndPoint(A("192.0.2.1"), 53);
        var same = new NetEndPoint(new NetAddress(H.Hex("C0000201")), 53);
        var otherPort = new NetEndPoint(A("192.0.2.1"), 54);
        var otherAddress = new NetEndPoint(A("192.0.2.2"), 53);
        var mapped = new NetEndPoint(A("::ffff:192.0.2.1"), 53);

        Assert.IsTrue(a.Equals(same));
        Assert.IsTrue(a == same);
        Assert.IsFalse(a != same);
        Assert.IsTrue(a.Equals((object)same));
        Assert.AreEqual(a.GetHashCode(), same.GetHashCode());

        foreach (NetEndPoint other in new[] { otherPort, otherAddress, mapped, default })
        {
            Assert.IsFalse(a.Equals(other));
            Assert.IsFalse(a == other);
            Assert.IsTrue(a != other);
            Assert.IsFalse(a.Equals((object)other));
        }
        Assert.IsFalse(a.Equals((object?)null));
        Assert.IsFalse(a.Equals((object)new IPEndPoint(IPAddress.Parse("192.0.2.1"), 53)));
        Assert.AreEqual(new NetEndPoint(mapped.Address.Unmap(), mapped.Port), a);

        var set = new HashSet<NetEndPoint> { a, same, otherPort, otherAddress, mapped };
        Assert.HasCount(4, set);
    }

    [TestMethod]
    [DataRow("192.0.2.1", 53)]
    [DataRow("0.0.0.0", 0)]
    [DataRow("127.0.0.1", 65535)]
    [DataRow("255.255.255.255", 1)]
    [DataRow("10.20.30.40", 0x1234)]
    [DataRow("1.2.3.4", 256, DisplayName = "IPv4, port 256: the port is in network order")]
    public void TryFromSocketAddress_IPv4(string address, int port)
    {
        SocketAddress socketAddress = new IPEndPoint(IPAddress.Parse(address), port).Serialize();
        Assert.AreEqual(AddressFamily.InterNetwork, socketAddress.Family);

        Assert.IsTrue(NetEndPoint.TryFromSocketAddress(socketAddress, out NetEndPoint endPoint));
        Assert.IsTrue(endPoint.Address.IsIPv4);
        Assert.AreEqual(A(address), endPoint.Address);
        Assert.AreEqual((ushort)port, endPoint.Port);
        Assert.AreEqual(new IPEndPoint(IPAddress.Parse(address), port), endPoint.ToIPEndPoint());
    }

    [TestMethod]
    [DataRow("2001:db8::1", 53)]
    [DataRow("::", 0)]
    [DataRow("::1", 65535)]
    [DataRow("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 1)]
    [DataRow("1:203:405:607:809:a0b:c0d:e0f", 0x1234)]
    [DataRow("::ffff:192.0.2.1", 5353)]
    [DataRow("fe80::1%5", 546, DisplayName = "IPv6 with a scope")]
    [DataRow("fe80::1%16909060", 547, DisplayName = "IPv6 with a scope that uses all four octets")]
    public void TryFromSocketAddress_IPv6(string address, int port)
    {
        IPAddress ip = IPAddress.Parse(address);
        SocketAddress socketAddress = new IPEndPoint(ip, port).Serialize();
        Assert.AreEqual(AddressFamily.InterNetworkV6, socketAddress.Family);

        Assert.IsTrue(NetEndPoint.TryFromSocketAddress(socketAddress, out NetEndPoint endPoint));
        Assert.IsTrue(endPoint.Address.IsIPv6);
        Assert.AreEqual(new NetAddress(ip), endPoint.Address);
        Assert.AreEqual((uint)ip.ScopeId, endPoint.Address.ScopeId);
        Assert.AreEqual((ushort)port, endPoint.Port);
        Assert.AreEqual(new IPEndPoint(ip, port), endPoint.ToIPEndPoint());
        H.AssertBytes(ip.GetAddressBytes(), endPoint.Address.GetAddressBytes());
    }

    [TestMethod]
    public void TryFromSocketAddress_RandomEndPoints_AgreeWithIPEndPoint()
    {
        var random = new Random(31337);
        for (int i = 0; i < 1000; i++)
        {
            byte[] bytes = new byte[i % 2 == 0 ? 4 : 16];
            random.NextBytes(bytes);
            IPAddress ip = bytes.Length == 16 && i % 4 == 1 ? new IPAddress(bytes, random.Next(1, 1 << 20)) : new IPAddress(bytes);
            var expected = new IPEndPoint(ip, random.Next(0, 65536));

            Assert.IsTrue(NetEndPoint.TryFromSocketAddress(expected.Serialize(), out NetEndPoint endPoint), expected.ToString());
            Assert.AreEqual(expected, endPoint.ToIPEndPoint());
            Assert.AreEqual(new NetEndPoint(expected), endPoint);
        }
    }

    [TestMethod]
    public void TryFromSocketAddress_OtherFamilyOrShortBuffer_IsRejected()
    {
        Assert.IsFalse(NetEndPoint.TryFromSocketAddress(new SocketAddress(AddressFamily.Unix, 32), out NetEndPoint endPoint));
        Assert.AreEqual(default, endPoint);
        Assert.IsFalse(NetEndPoint.TryFromSocketAddress(new SocketAddress(AddressFamily.Unspecified, 32), out _));
        // Unix has no socket address for this family: the constructor throws PlatformNotSupportedException there.
        if (OperatingSystem.IsWindows())
            Assert.IsFalse(NetEndPoint.TryFromSocketAddress(new SocketAddress(AddressFamily.AppleTalk, 16), out _));

        // The family is right, but the buffer does not hold the address.
        foreach (int size in new[] { 2, 4, 7 })
        {
            Assert.IsFalse(NetEndPoint.TryFromSocketAddress(new SocketAddress(AddressFamily.InterNetwork, size), out endPoint), $"IPv4 size {size}");
            Assert.AreEqual(default, endPoint);
        }
        foreach (int size in new[] { 2, 8, 16, 24, 27 })
        {
            Assert.IsFalse(NetEndPoint.TryFromSocketAddress(new SocketAddress(AddressFamily.InterNetworkV6, size), out endPoint), $"IPv6 size {size}");
            Assert.AreEqual(default, endPoint);
        }

        // The smallest buffers that do.
        Assert.IsTrue(NetEndPoint.TryFromSocketAddress(new SocketAddress(AddressFamily.InterNetwork, 8), out endPoint));
        Assert.AreEqual(new NetEndPoint(A("0.0.0.0"), 0), endPoint);
        Assert.IsTrue(NetEndPoint.TryFromSocketAddress(new SocketAddress(AddressFamily.InterNetworkV6, 28), out endPoint));
        Assert.AreEqual(new NetEndPoint(A("::"), 0), endPoint);
    }

    [TestMethod]
    public void TryFromSocketAddress_ReadsTheBufferOfARealSocket()
    {
        using var receiver = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        receiver.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        using var sender = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        sender.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        sender.SendTo([1, 2, 3], receiver.LocalEndPoint!);

        var from = new SocketAddress(AddressFamily.InterNetwork);
        byte[] buffer = new byte[16];
        receiver.ReceiveTimeout = 10_000;
        int received = receiver.ReceiveFrom(buffer, SocketFlags.None, from);

        Assert.AreEqual(3, received);
        Assert.IsTrue(NetEndPoint.TryFromSocketAddress(from, out NetEndPoint endPoint));
        Assert.AreEqual(new NetEndPoint((IPEndPoint)sender.LocalEndPoint!), endPoint);
        Assert.IsTrue(endPoint.Address.IsLoopback);
    }

    [TestMethod]
    public void TryFormat_MatchesIPAddressToString_ForIPv4IPv6AndEdgeCases()
    {
        string[] samples =
        [
            "0.0.0.0",
            "127.0.0.1",
            "192.168.1.42",
            "255.255.255.255",
            "::",
            "::1",
            "2001:db8::1",
            "fe80::1%12",
            "::ffff:192.0.2.128",
            "2001:db8:0:1:1:1:1:1",
            "2001:db8::1:0:0:1",
            "2001:db8:0:0:1::1",
            "0:0:1:0:0:0:1:0",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "1:203:405:607:809:a0b:c0d:e0f",
        ];

        Span<char> buf = stackalloc char[64];
        foreach (string sample in samples)
        {
            NetAddress addr = NetAddress.Parse(sample);
            string expected = addr.ToIPAddress().ToString();
            Assert.IsTrue(addr.TryFormat(buf, out int written), $"TryFormat failed for {sample}");
            Assert.AreEqual(expected, new string(buf[..written]), $"Mismatch for {sample}");
            Assert.AreEqual(expected, addr.ToString(), $"ToString mismatch for {sample}");

            // Buffer one char too short must fail cleanly.
            if (written > 0)
            {
                Assert.IsFalse(addr.TryFormat(buf[..(written - 1)], out int tooShort), $"Expected false for short buffer on {sample}");
                Assert.AreEqual(0, tooShort);
            }
        }

        // Empty NetAddress formats as empty string.
        NetAddress empty = default;
        Assert.IsTrue(empty.TryFormat(buf, out int emptyWritten));
        Assert.AreEqual(0, emptyWritten);
        Assert.IsTrue(empty.TryFormat([], out emptyWritten));
        Assert.AreEqual(0, emptyWritten);
    }

    [TestMethod]
    public void CompareTo_IsTotalAndConsistentWithEquals()
    {
        NetAddress[] ordered =
        [
            default,
            NetAddress.Parse("0.0.0.0"),
            NetAddress.Parse("10.0.0.1"),
            NetAddress.Parse("192.168.1.1"),
            NetAddress.Parse("255.255.255.255"),
            NetAddress.Parse("::"),
            NetAddress.Parse("::1"),
            NetAddress.Parse("2001:db8::1"),
            NetAddress.Parse("fe80::1%1"),
            NetAddress.Parse("fe80::1%2"),
        ];

        for (int i = 0; i < ordered.Length; i++)
        {
            Assert.AreEqual(0, ordered[i].CompareTo(ordered[i]));
            for (int j = i + 1; j < ordered.Length; j++)
            {
                Assert.IsLessThan(0, ordered[i].CompareTo(ordered[j]), $"{ordered[i]} < {ordered[j]}");
                Assert.IsGreaterThan(0, ordered[j].CompareTo(ordered[i]), $"{ordered[j]} > {ordered[i]}");
            }
        }
    }
}
