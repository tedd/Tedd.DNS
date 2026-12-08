using System.Net;
using System.Text;

namespace Tedd.DNS.Core.Tests;

/// <summary>Constructors and named properties of the record data classes.</summary>
[TestClass]
public sealed class TypedRecordDataTests
{
    [TestMethod]
    public void A_And_Aaaa()
    {
        var a = new ARecordData(IPAddress.Parse("192.0.2.1"));
        Assert.AreEqual(DnsRecordType.A, a.Type);
        Assert.AreEqual(IPAddress.Parse("192.0.2.1"), a.Address);
        Assert.AreEqual("192.0.2.1", a.ToString());
        H.AssertBytes(H.Hex("C0000201"), a.ToArray());
        Assert.ThrowsExactly<ArgumentException>(() => new ARecordData(IPAddress.IPv6Loopback));
        Assert.ThrowsExactly<ArgumentNullException>(() => new ARecordData(null!));

        var aaaa = new AaaaRecordData(IPAddress.Parse("2001:db8::1"));
        Assert.AreEqual(DnsRecordType.AAAA, aaaa.Type);
        Assert.AreEqual("2001:db8::1", aaaa.ToString());
        H.AssertBytes(H.Hex("20010DB8000000000000000000000001"), aaaa.ToArray());
        Assert.ThrowsExactly<ArgumentException>(() => new AaaaRecordData(IPAddress.Loopback));
        Assert.ThrowsExactly<ArgumentNullException>(() => new AaaaRecordData(null!));
    }

    [TestMethod]
    public void Aaaa_DropsTheScope()
    {
        var scoped = new AaaaRecordData(IPAddress.Parse("fe80::1%5"));
        Assert.AreEqual(0, scoped.Address.ScopeId);
        Assert.AreEqual("fe80::1", scoped.ToString());
        Assert.AreEqual(new AaaaRecordData(IPAddress.Parse("fe80::1")), scoped);
    }

    [TestMethod]
    public void NameRecordData_ForEachNameType()
    {
        foreach (DnsRecordType type in new[] { DnsRecordType.NS, DnsRecordType.CNAME, DnsRecordType.PTR, DnsRecordType.DNAME, DnsRecordType.MB, DnsRecordType.MD,
                     DnsRecordType.MF, DnsRecordType.MG, DnsRecordType.MR, DnsRecordType.NSAPPTR })
        {
            var data = new NameRecordData(type, "Target.Example.com");
            Assert.AreEqual(type, data.Type);
            Assert.AreEqual(DnsName.Parse("target.example.com"), data.Target);
            Assert.AreEqual("Target.Example.com.", data.ToString());
            H.AssertBytes(H.Wire("Target.Example.com"), data.ToArray());
            Assert.AreEqual(new NameRecordData(type, "TARGET.example.COM"), data);
            Assert.AreEqual(new NameRecordData(type, "TARGET.example.COM").GetHashCode(), data.GetHashCode());
        }
        Assert.AreNotEqual<DnsRecordData>(new NameRecordData(DnsRecordType.NS, "a.example"), new NameRecordData(DnsRecordType.CNAME, "a.example"));
        Assert.AreNotEqual<DnsRecordData>(new NameRecordData(DnsRecordType.NS, "a.example"), new NameRecordData(DnsRecordType.NS, "b.example"));
    }

    [TestMethod]
    public void Soa_Mx_Srv()
    {
        var soa = new SoaRecordData("ns1.example.com", "hostmaster.example.com", 2024010101, 7200, 3600, 1209600, 300);
        Assert.AreEqual(DnsRecordType.SOA, soa.Type);
        Assert.AreEqual(DnsName.Parse("ns1.example.com"), soa.PrimaryServer);
        Assert.AreEqual(DnsName.Parse("hostmaster.example.com"), soa.ResponsibleMailbox);
        Assert.AreEqual(2024010101u, soa.Serial);
        Assert.AreEqual(7200u, soa.Refresh);
        Assert.AreEqual(3600u, soa.Retry);
        Assert.AreEqual(1209600u, soa.Expire);
        Assert.AreEqual(300u, soa.Minimum);
        Assert.AreEqual("ns1.example.com. hostmaster.example.com. 2024010101 7200 3600 1209600 300", soa.ToString());
        H.AssertBytes(H.Cat(H.Wire("ns1.example.com"), H.Wire("hostmaster.example.com"), H.Hex("78A3F175 00001C20 00000E10 00127500 0000012C")), soa.ToArray());

        var mx = new MxRecordData(10, "mail.example.com");
        Assert.AreEqual(DnsRecordType.MX, mx.Type);
        Assert.AreEqual((ushort)10, mx.Preference);
        Assert.AreEqual(DnsName.Parse("mail.example.com"), mx.Exchange);
        Assert.AreEqual(new MxRecordData(10, "MAIL.EXAMPLE.COM"), mx);
        Assert.AreEqual(new MxRecordData(10, "MAIL.EXAMPLE.COM").GetHashCode(), mx.GetHashCode());
        Assert.AreNotEqual<DnsRecordData>(new MxRecordData(11, "mail.example.com"), mx);

        var srv = new SrvRecordData(1, 2, 443, "svc.example.com");
        Assert.AreEqual(DnsRecordType.SRV, srv.Type);
        Assert.AreEqual((ushort)1, srv.Priority);
        Assert.AreEqual((ushort)2, srv.Weight);
        Assert.AreEqual((ushort)443, srv.Port);
        Assert.AreEqual(DnsName.Parse("svc.example.com"), srv.Target);
        Assert.AreEqual("1 2 443 svc.example.com.", srv.ToString());
    }

    // ---- TXT ----

    [TestMethod]
    [DataRow(0, new[] { 0 })]
    [DataRow(1, new[] { 1 })]
    [DataRow(255, new[] { 255 })]
    [DataRow(256, new[] { 255, 1 })]
    [DataRow(510, new[] { 255, 255 })]
    [DataRow(511, new[] { 255, 255, 1 })]
    [DataRow(600, new[] { 255, 255, 90 })]
    [DataRow(4000, new[] { 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 175 })]
    public void Text_LongerThan255Octets_IsSplit(int length, int[] expected)
    {
        var sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) sb.Append((char)('a' + i % 26));
        string text = sb.ToString();

        var data = new TextRecordData(text);
        Assert.AreEqual(DnsRecordType.TXT, data.Type);
        CollectionAssert.AreEqual(expected, data.Strings.Select(s => s.Length).ToArray());
        Assert.AreEqual(text, data.Text);
        byte[] wire = data.ToArray();
        Assert.HasCount(length + expected.Length, wire);

        TextRecordData read = Assert.IsInstanceOfType<TextRecordData>(DnsRecordData.Read(DnsRecordType.TXT, wire));
        Assert.AreEqual(text, read.Text);
        CollectionAssert.AreEqual(expected, read.Strings.Select(s => s.Length).ToArray());

        // One long quoted string in a zone file is split in the same way.
        TextRecordData parsed = Assert.IsInstanceOfType<TextRecordData>(DnsRecordData.Parse(DnsRecordType.TXT, "\"" + text + "\""));
        CollectionAssert.AreEqual(expected, parsed.Strings.Select(s => s.Length).ToArray());
        Assert.AreEqual(data, parsed);
        Assert.AreEqual(data, DnsRecordData.Parse(DnsRecordType.TXT, data.ToString()));
    }

    [TestMethod]
    public void Text_SplitInsideAMultiByteCharacter_StillDecodes()
    {
        // 200 two-octet characters: the split at 255 octets is in the middle of a character.
        string text = new string('é', 200);
        var data = new TextRecordData(text);
        CollectionAssert.AreEqual(new[] { 255, 145 }, data.Strings.Select(s => s.Length).ToArray());
        Assert.AreEqual(text, data.Text);
        TextRecordData read = Assert.IsInstanceOfType<TextRecordData>(DnsRecordData.Read(DnsRecordType.TXT, data.ToArray()));
        Assert.AreEqual(text, read.Text);
        TextRecordData parsed = Assert.IsInstanceOfType<TextRecordData>(DnsRecordData.Parse(DnsRecordType.TXT, read.ToString()));
        Assert.AreEqual(text, parsed.Text);
    }

    [TestMethod]
    public void Text_Constructors()
    {
        var two = new TextRecordData("first", "second");
        Assert.HasCount(2, two.Strings);
        Assert.AreEqual("firstsecond", two.Text);
        Assert.AreEqual("\"first\" \"second\"", two.ToString());
        H.AssertBytes(H.Cat([5], "first"u8.ToArray(), [6], "second"u8.ToArray()), two.ToArray());

        var spf = new TextRecordData("v=spf1 -all", DnsRecordType.SPF);
        Assert.AreEqual(DnsRecordType.SPF, spf.Type);
        Assert.AreEqual("v=spf1 -all", spf.Text);
        Assert.AreNotEqual<DnsRecordData>(new TextRecordData("v=spf1 -all"), spf);

        var raw = new TextRecordData(DnsRecordType.TXT, new[] { new byte[] { 0, 255 }, Array.Empty<byte>() });
        Assert.AreEqual("\"\\000\\255\" \"\"", raw.ToString());
        H.AssertBytes(H.Hex("0200FF00"), raw.ToArray());

        Assert.ThrowsExactly<ArgumentException>(() => new TextRecordData(DnsRecordType.TXT, Array.Empty<byte[]>()));
        Assert.ThrowsExactly<ArgumentException>(() => new TextRecordData(DnsRecordType.TXT, new[] { new byte[256] }));
        Assert.ThrowsExactly<ArgumentNullException>(() => new TextRecordData(DnsRecordType.TXT, null!));
        Assert.HasCount(1, new TextRecordData(DnsRecordType.TXT, new[] { new byte[255] }).Strings);
    }

    [TestMethod]
    public void Text_SplitStrings_KeepTheirBoundaries()
    {
        // "ab" "c" and "a" "bc" are the same text but different record data.
        var x = new TextRecordData("ab", "c");
        var y = new TextRecordData("a", "bc");
        Assert.AreEqual(x.Text, y.Text);
        Assert.AreNotEqual<DnsRecordData>(x, y);
    }

    // ---- LOC ----

    [TestMethod]
    public void Loc_FromDegrees()
    {
        var loc = new LocRecordData(42.365, -71.105, -24);
        Assert.AreEqual(DnsRecordType.LOC, loc.Type);
        Assert.AreEqual((byte)0, loc.Version);
        Assert.AreEqual((byte)0x12, loc.Size);
        Assert.AreEqual((byte)0x16, loc.HorizontalPrecision);
        Assert.AreEqual((byte)0x13, loc.VerticalPrecision);
        Assert.AreEqual(0x89172DD0u, loc.Latitude);
        Assert.AreEqual(0x70BE15F0u, loc.Longitude);
        Assert.AreEqual(0x00988D20u, loc.Altitude);
        Assert.AreEqual(42.365, loc.LatitudeDegrees, 1e-9);
        Assert.AreEqual(-71.105, loc.LongitudeDegrees, 1e-9);
        Assert.AreEqual(-24.0, loc.AltitudeMetres, 1e-9);
        Assert.AreEqual("42 21 54.000 N 71 6 18.000 W -24.00m 1.00m 10000.00m 10.00m", loc.ToString());
        Assert.AreEqual(DnsRecordData.Parse(DnsRecordType.LOC, "42 21 54 N 71 06 18 W -24m"), loc);
    }

    [TestMethod]
    [DataRow(1.0, (byte)0x12)]
    [DataRow(0.0, (byte)0x00)]
    [DataRow(0.01, (byte)0x10)]
    [DataRow(0.09, (byte)0x90)]
    [DataRow(0.1, (byte)0x11)]
    [DataRow(10.0, (byte)0x13)]
    [DataRow(30.0, (byte)0x33)]
    [DataRow(200.0, (byte)0x24)]
    [DataRow(2000.0, (byte)0x25)]
    [DataRow(10000.0, (byte)0x16)]
    [DataRow(90000000.0, (byte)0x99)]
    public void Loc_SizeEncoding(double metres, byte expected)
    {
        var loc = new LocRecordData(0, 0, 0, sizeMetres: metres, horizontalPrecisionMetres: metres, verticalPrecisionMetres: metres);
        Assert.AreEqual(expected, loc.Size);
        Assert.AreEqual(expected, loc.HorizontalPrecision);
        Assert.AreEqual(expected, loc.VerticalPrecision);
    }

    [TestMethod]
    public void Loc_RawConstructor_AndExtremes()
    {
        var loc = new LocRecordData(0x12, 0x16, 0x13, 0x80000000, 0x80000000, 10_000_000);
        Assert.AreEqual(0.0, loc.LatitudeDegrees);
        Assert.AreEqual(0.0, loc.LongitudeDegrees);
        Assert.AreEqual(0.0, loc.AltitudeMetres);
        H.AssertBytes(H.Hex("00121613 80000000 80000000 00989680"), loc.ToArray());

        var south = new LocRecordData(-90, -180, -100000);
        Assert.AreEqual(-90.0, south.LatitudeDegrees, 1e-9);
        Assert.AreEqual(-180.0, south.LongitudeDegrees, 1e-9);
        Assert.AreEqual(0u, south.Altitude);
        Assert.AreEqual(-100000.0, south.AltitudeMetres, 1e-9);
        Assert.AreEqual(south, DnsRecordData.Parse(DnsRecordType.LOC, south.ToString()));

        var high = new LocRecordData(0x12, 0x16, 0x13, 0x80000000, 0x80000000, uint.MaxValue);
        Assert.AreEqual(42849672.95, high.AltitudeMetres, 1e-6);
        Assert.AreEqual(high, DnsRecordData.Parse(DnsRecordType.LOC, high.ToString()));
    }

    [TestMethod]
    [DataRow("00 12 16 13 80000000 80000000 00989680", true, DisplayName = "LOC: the defaults at 0 0")]
    [DataRow("00 00 00 00 80000000 80000000 00989680", true, DisplayName = "LOC: sizes of zero")]
    [DataRow("00 99 99 99 80000000 80000000 00989680", true, DisplayName = "LOC: the largest sizes")]
    [DataRow("00 10 90 19 80000000 80000000 00989680", true, DisplayName = "LOC: the smallest and other sizes")]
    [DataRow("00 12 16 13 934FD900 80000000 00989680", true, DisplayName = "LOC: the north pole")]
    [DataRow("00 12 16 13 6CB02700 80000000 00989680", true, DisplayName = "LOC: the south pole")]
    [DataRow("00 12 16 13 80000000 A69FB200 00989680", true, DisplayName = "LOC: 180 degrees east")]
    [DataRow("00 12 16 13 80000000 59604E00 00989680", true, DisplayName = "LOC: 180 degrees west")]
    [DataRow("00 12 16 13 80000000 80000000 00000000", true, DisplayName = "LOC: the lowest altitude")]
    [DataRow("00 12 16 13 80000000 80000000 FFFFFFFF", true, DisplayName = "LOC: the highest altitude")]
    [DataRow("00 A2 16 13 80000000 80000000 00989680", false, DisplayName = "LOC: size with base 10")]
    [DataRow("00 F2 16 13 80000000 80000000 00989680", false, DisplayName = "LOC: size with base 15")]
    [DataRow("00 1A 16 13 80000000 80000000 00989680", false, DisplayName = "LOC: size with exponent 10")]
    [DataRow("00 12 1F 13 80000000 80000000 00989680", false, DisplayName = "LOC: horizontal precision with exponent 15")]
    [DataRow("00 12 16 B3 80000000 80000000 00989680", false, DisplayName = "LOC: vertical precision with base 11")]
    [DataRow("00 02 16 13 80000000 80000000 00989680", false, DisplayName = "LOC: size with base 0 and an exponent")]
    [DataRow("00 12 09 13 80000000 80000000 00989680", false, DisplayName = "LOC: horizontal precision with base 0 and an exponent")]
    [DataRow("00 FF FF FF 80000000 80000000 00989680", false, DisplayName = "LOC: sizes of FF")]
    [DataRow("00 12 16 13 934FD901 80000000 00989680", false, DisplayName = "LOC: beyond the north pole")]
    [DataRow("00 12 16 13 6CB026FF 80000000 00989680", false, DisplayName = "LOC: beyond the south pole")]
    [DataRow("00 12 16 13 80000000 A69FB201 00989680", false, DisplayName = "LOC: beyond 180 degrees east")]
    [DataRow("00 12 16 13 80000000 59604DFF 00989680", false, DisplayName = "LOC: beyond 180 degrees west")]
    [DataRow("00 12 16 13 00000000 80000000 00989680", false, DisplayName = "LOC: latitude 0")]
    [DataRow("00 12 16 13 FFFFFFFF 80000000 00989680", false, DisplayName = "LOC: latitude FFFFFFFF")]
    [DataRow("00 12 16 13 80000000 00000000 00989680", false, DisplayName = "LOC: longitude 0")]
    [DataRow("00 12 16 13 80000000 FFFFFFFF 00989680", false, DisplayName = "LOC: longitude FFFFFFFF")]
    public void Loc_ValuesOutsideRfc1876_AreMalformedData(string hex, bool valid)
    {
        byte[] wire = H.Hex(hex);
        DnsRecordData data = DnsRecordData.Read(DnsRecordType.LOC, wire);
        H.AssertBytes(wire, data.ToArray());
        if (valid)
        {
            LocRecordData loc = Assert.IsInstanceOfType<LocRecordData>(data);
            // The text form gives the same data.
            H.AssertBytes(wire, DnsRecordData.Parse(DnsRecordType.LOC, loc.ToString()).ToArray(), loc.ToString());
            Assert.IsTrue(Math.Abs(loc.LatitudeDegrees) <= 90 && Math.Abs(loc.LongitudeDegrees) <= 180);
        }
        else
        {
            Assert.IsTrue(Assert.IsInstanceOfType<UnknownRecordData>(data).IsMalformed);
        }
    }

    [TestMethod]
    public void Loc_Constructors_RejectValuesOutsideRfc1876()
    {
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new LocRecordData(0xA2, 0x16, 0x13, 0x80000000, 0x80000000, 0));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new LocRecordData(0x12, 0x1A, 0x13, 0x80000000, 0x80000000, 0));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new LocRecordData(0x12, 0x16, 0x03, 0x80000000, 0x80000000, 0));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new LocRecordData(0x12, 0x16, 0x13, 0x934FD901, 0x80000000, 0));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new LocRecordData(0x12, 0x16, 0x13, 0x80000000, 0x59604DFF, 0));

        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new LocRecordData(90.001, 0, 0));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new LocRecordData(-90.001, 0, 0));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new LocRecordData(0, 180.001, 0));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new LocRecordData(0, -180.001, 0));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new LocRecordData(double.NaN, 0, 0));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new LocRecordData(0, double.PositiveInfinity, 0));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new LocRecordData(1e300, 0, 0));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new LocRecordData(0, 0, -100000.01));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new LocRecordData(0, 0, 42849672.96));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new LocRecordData(0, 0, double.NaN));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new LocRecordData(0, 0, 0, sizeMetres: -1));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new LocRecordData(0, 0, 0, horizontalPrecisionMetres: 90000000.01));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new LocRecordData(0, 0, 0, verticalPrecisionMetres: double.NaN));

        // The limits themselves are valid.
        Assert.AreEqual(0x934FD900u, new LocRecordData(90, 180, 42849672.95, 90000000, 0, 0.01).Latitude);
        Assert.AreEqual(0x59604E00u, new LocRecordData(-90, -180, -100000).Longitude);
    }

    [TestMethod]
    [DataRow("90 0 0.001 N 0 E 0m", DisplayName = "LOC text: beyond the north pole")]
    [DataRow("91 N 0 E 0m", DisplayName = "LOC text: 91 degrees north")]
    [DataRow("0 N 180 0 0.001 W 0m", DisplayName = "LOC text: beyond 180 degrees west")]
    [DataRow("0 N 181 E 0m", DisplayName = "LOC text: 181 degrees east")]
    [DataRow("4294967296 N 0 E 0m", DisplayName = "LOC text: degrees that do not fit 32 bits")]
    [DataRow("99999999999999999999999999999999999999 N 0 E 0m", DisplayName = "LOC text: a very large number of degrees")]
    [DataRow("10 60 N 0 E 0m", DisplayName = "LOC text: 60 minutes")]
    [DataRow("10 59 60 N 0 E 0m", DisplayName = "LOC text: 60 seconds")]
    [DataRow("10 0 0 N 20 0 60.000 E 0m", DisplayName = "LOC text: 60 seconds of longitude")]
    [DataRow("N 0 E 0m", DisplayName = "LOC text: no degrees of latitude")]
    [DataRow("0 N E 0m", DisplayName = "LOC text: no degrees of longitude")]
    [DataRow("0 N 0 E -100000.01m", DisplayName = "LOC text: altitude below the base")]
    [DataRow("0 N 0 E 42849672.96m", DisplayName = "LOC text: altitude above the top")]
    [DataRow("0 N 0 E 0m -1m", DisplayName = "LOC text: negative size")]
    [DataRow("0 N 0 E 0m 90000001m", DisplayName = "LOC text: size above 90000000 m")]
    [DataRow("0 N 0 E 0m 1m 100000000m", DisplayName = "LOC text: horizontal precision above 90000000 m")]
    [DataRow("0 N 0 E 0m 1m 1m 999999999999m", DisplayName = "LOC text: vertical precision above 90000000 m")]
    public void Loc_TextOutsideRfc1876_ThrowsDnsFormatException(string text)
    {
        Assert.ThrowsExactly<DnsFormatException>(() => DnsRecordData.Parse(DnsRecordType.LOC, text));
    }

    [TestMethod]
    [DataRow("90 N 180 E 42849672.95m 90000000m 90000000m 90000000m", "00 99 99 99 934FD900 A69FB200 FFFFFFFF")]
    [DataRow("90 S 180 W -100000m 0m 0m 0m", "00 00 00 00 6CB02700 59604E00 00000000")]
    [DataRow("89 59 59.999 N 179 59 59.999 E 0m", "00 12 16 13 934FD8FF A69FB1FF 00989680")]
    [DataRow("0 0 0.001 S 0 0 0.001 W 0.01m 0.01m 0.09m 0.5m", "00 10 90 51 7FFFFFFF 7FFFFFFF 00989681")]
    public void Loc_TextAtTheLimits(string text, string hex)
    {
        DnsRecordData data = DnsRecordData.Parse(DnsRecordType.LOC, text);
        H.AssertBytes(H.Hex(hex), data.ToArray());
        H.AssertBytes(H.Hex(hex), DnsRecordData.Parse(DnsRecordType.LOC, data.ToString()).ToArray());
    }

    // ---- APL, IPSECKEY, AMTRELAY, HIP ----

    [TestMethod]
    public void Apl_Items()
    {
        AplRecordData apl = Assert.IsInstanceOfType<AplRecordData>(DnsRecordData.Parse(DnsRecordType.APL, "1:192.168.32.0/21 !1:192.168.38.0/28 2:2001:db8::/32"));
        Assert.AreEqual(DnsRecordType.APL, apl.Type);
        Assert.HasCount(3, apl.Items);
        Assert.AreEqual((ushort)1, apl.Items[0].AddressFamily);
        Assert.AreEqual((byte)21, apl.Items[0].PrefixLength);
        Assert.IsFalse(apl.Items[0].Negation);
        H.AssertBytes(H.Hex("C0A820"), apl.Items[0].AddressPart);
        Assert.IsTrue(apl.Items[1].Negation);
        Assert.AreEqual("!1:192.168.38.0/28", apl.Items[1].ToString());
        Assert.AreEqual((ushort)2, apl.Items[2].AddressFamily);
        H.AssertBytes(H.Hex("20010DB8"), apl.Items[2].AddressPart);
        Assert.AreEqual("2:2001:db8::/32", apl.Items[2].ToString());

        var built = new AplRecordData([new AplItem(1, 21, false, [192, 168, 32]), new AplItem(1, 28, true, [192, 168, 38]), new AplItem(2, 32, false, [0x20, 0x01, 0x0D, 0xB8])]);
        Assert.AreEqual(apl, built);
        Assert.AreEqual(apl.ToString(), built.ToString());
    }

    [TestMethod]
    public void Apl_Empty_And_UnknownFamily()
    {
        // RFC 3123: an APL record can be empty.
        var empty = new AplRecordData([]);
        Assert.AreEqual("", empty.ToString());
        Assert.IsEmpty(empty.ToArray());
        Assert.IsEmpty(Assert.IsInstanceOfType<AplRecordData>(DnsRecordData.Parse(DnsRecordType.APL, "")).Items);

        // A family other than 1 and 2 is shown as hex.
        AplRecordData unknown = Assert.IsInstanceOfType<AplRecordData>(DnsRecordData.Read(DnsRecordType.APL, H.Hex("0003 10 82 AABB")));
        Assert.AreEqual("!3:AABB/16", unknown.ToString());
        Assert.AreEqual(unknown, DnsRecordData.Parse(DnsRecordType.APL, unknown.ToString()));
    }

    [TestMethod]
    [DataRow("0001 15 04 C0A82000", DisplayName = "APL: IPv4 with one trailing zero octet")]
    [DataRow("0001 00 04 00000000", DisplayName = "APL: IPv4 of only zero octets")]
    [DataRow("0002 20 05 20010DB800", DisplayName = "APL: IPv6 with a trailing zero octet")]
    [DataRow("0001 15 83 C0A800", DisplayName = "APL: negated, with a trailing zero octet")]
    [DataRow("0001 15 03 C0A820 0001 15 04 C0A82000", DisplayName = "APL: the second item has a trailing zero octet")]
    [DataRow("0003 08 02 0A00", DisplayName = "APL: unknown family with a trailing zero octet")]
    public void Apl_TrailingZeroOctetsOnTheWire_AreMalformedData(string hex)
    {
        // RFC 3123 section 4.1: the sender must not include trailing zero octets, so that there is one wire form (DNSSEC
        // signs it). The data is kept octet for octet as malformed data; as an APL item it would be written differently.
        UnknownRecordData unknown = Assert.IsInstanceOfType<UnknownRecordData>(DnsRecordData.Read(DnsRecordType.APL, H.Hex(hex)));
        Assert.IsTrue(unknown.IsMalformed);
        H.AssertBytes(H.Hex(hex), unknown.ToArray());
    }

    [TestMethod]
    public void Apl_ZeroOctetsInsideTheAddress_AreKept()
    {
        AplRecordData apl = Assert.IsInstanceOfType<AplRecordData>(DnsRecordData.Read(DnsRecordType.APL, H.Hex("0001 20 04 0A000001 0002 30 06 20010DB80001")));
        Assert.AreEqual("1:10.0.0.1/32 2:2001:db8:1::/48", apl.ToString());
        H.AssertBytes(H.Hex("0001 20 04 0A000001 0002 30 06 20010DB80001"), DnsRecordData.Parse(DnsRecordType.APL, apl.ToString()).ToArray());
    }

    [TestMethod]
    public void IpsecKey_GatewayTypes()
    {
        byte[] key = [1, 2, 3];
        var none = new IpsecKeyRecordData(10, 2, null, key);
        Assert.AreEqual(DnsRecordType.IPSECKEY, none.Type);
        Assert.AreEqual((byte)10, none.Precedence);
        Assert.AreEqual((byte)2, none.Algorithm);
        Assert.AreEqual((byte)0, none.GatewayType);
        Assert.IsNull(none.Gateway);
        H.AssertBytes(key, none.PublicKey);
        H.AssertBytes(H.Hex("0A0002" + "010203"), none.ToArray());
        Assert.AreEqual("10 0 2 . AQID", none.ToString());

        var v4 = new IpsecKeyRecordData(10, 2, IPAddress.Parse("192.0.2.38"), key);
        Assert.AreEqual((byte)1, v4.GatewayType);
        H.AssertBytes(H.Hex("0A0102" + "C0000226" + "010203"), v4.ToArray());

        var v6 = new IpsecKeyRecordData(10, 2, IPAddress.Parse("2001:db8::1"), key);
        Assert.AreEqual((byte)2, v6.GatewayType);
        H.AssertBytes(H.Hex("0A0202" + "20010DB8000000000000000000000001" + "010203"), v6.ToArray());

        var name = new IpsecKeyRecordData(10, 2, DnsName.Parse("gw.example.com"), key);
        Assert.AreEqual((byte)3, name.GatewayType);
        Assert.AreEqual(DnsName.Parse("gw.example.com"), name.Gateway);
        H.AssertBytes(H.Cat(H.Hex("0A0302"), H.Wire("gw.example.com"), key), name.ToArray());

        Assert.ThrowsExactly<ArgumentException>(() => new IpsecKeyRecordData(10, 2, "gw.example.com", key));
    }

    [TestMethod]
    public void AmtRelay_RelayTypes()
    {
        var none = new AmtRelayRecordData(10, false, null);
        Assert.AreEqual(DnsRecordType.AMTRELAY, none.Type);
        Assert.AreEqual((byte)0, none.RelayType);
        Assert.IsFalse(none.DiscoveryOptional);
        Assert.IsNull(none.Relay);
        H.AssertBytes(H.Hex("0A00"), none.ToArray());

        var v4 = new AmtRelayRecordData(10, true, IPAddress.Parse("203.0.113.15"));
        Assert.AreEqual((byte)1, v4.RelayType);
        Assert.IsTrue(v4.DiscoveryOptional);
        Assert.AreEqual((byte)10, v4.Precedence);
        H.AssertBytes(H.Hex("0A81CB00710F"), v4.ToArray());
        Assert.AreEqual("10 1 1 203.0.113.15", v4.ToString());

        var v6 = new AmtRelayRecordData(0, false, IPAddress.Parse("2001:db8::15"));
        Assert.AreEqual((byte)2, v6.RelayType);

        var name = new AmtRelayRecordData(128, true, DnsName.Parse("amtrelays.example.com"));
        Assert.AreEqual((byte)3, name.RelayType);
        Assert.AreEqual("128 1 3 amtrelays.example.com.", name.ToString());
        Assert.ThrowsExactly<ArgumentException>(() => new AmtRelayRecordData(1, false, 42));
    }

    [TestMethod]
    public void Hip_Properties()
    {
        byte[] hit = H.Hex("200100107B1A74DF365639CC39F1D578");
        byte[] key = [1, 2, 3, 4, 5];
        var hip = new HipRecordData(2, hit, key, [DnsName.Parse("rvs1.example.com"), DnsName.Parse("rvs2.example.com")]);
        Assert.AreEqual(DnsRecordType.HIP, hip.Type);
        Assert.AreEqual((byte)2, hip.PublicKeyAlgorithm);
        H.AssertBytes(hit, hip.Hit);
        H.AssertBytes(key, hip.PublicKey);
        Assert.HasCount(2, hip.RendezvousServers);
        H.AssertBytes(H.Cat(H.Hex("10 02 0005"), hit, key, H.Wire("rvs1.example.com"), H.Wire("rvs2.example.com")), hip.ToArray());
        Assert.AreEqual("2 200100107B1A74DF365639CC39F1D578 AQIDBAU= rvs1.example.com. rvs2.example.com.", hip.ToString());
        Assert.ThrowsExactly<ArgumentException>(() => new HipRecordData(2, new byte[256], key, []));
    }

    // ---- DNSSEC types ----

    [TestMethod]
    public void Ds_Properties()
    {
        byte[] digest = H.Hex("2BB183AF5F22588179A53B0A98631FAD1A292118");
        var ds = new DsRecordData(60485, DnssecAlgorithm.RsaSha1, DnssecDigestType.Sha1, digest);
        Assert.AreEqual(DnsRecordType.DS, ds.Type);
        Assert.AreEqual((ushort)60485, ds.KeyTag);
        Assert.AreEqual(DnssecAlgorithm.RsaSha1, ds.Algorithm);
        Assert.AreEqual(DnssecDigestType.Sha1, ds.DigestType);
        H.AssertBytes(digest, ds.Digest);
        Assert.AreEqual("60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118", ds.ToString());
        Assert.AreEqual(ds, DnsRecordData.Parse(DnsRecordType.DS, ds.ToString()));
        Assert.IsInstanceOfType<DsRecordData>(DnsRecordData.Parse(DnsRecordType.DS, ds.ToString()));

        foreach (DnsRecordType type in new[] { DnsRecordType.CDS, DnsRecordType.DLV, DnsRecordType.TA })
        {
            var other = new DsRecordData(60485, DnssecAlgorithm.RsaSha1, DnssecDigestType.Sha1, digest, type);
            Assert.AreEqual(type, other.Type);
            Assert.AreNotEqual<DnsRecordData>(ds, other);
            H.AssertBytes(ds.ToArray(), other.ToArray());
            Assert.IsInstanceOfType<DsRecordData>(DnsRecordData.Read(type, other.ToArray()));
        }
        Assert.ThrowsExactly<ArgumentException>(() => new DsRecordData(1, DnssecAlgorithm.RsaSha1, DnssecDigestType.Sha1, digest, DnsRecordType.A));
        Assert.ThrowsExactly<ArgumentException>(() => new DsRecordData(1, DnssecAlgorithm.RsaSha1, DnssecDigestType.Sha1, digest, DnsRecordType.RRSIG));
    }

    [TestMethod]
    [DataRow((ushort)256, true, false, false)]
    [DataRow((ushort)257, true, true, false)]
    [DataRow((ushort)0, false, false, false)]
    [DataRow((ushort)1, false, true, false)]
    [DataRow((ushort)384, true, false, true)]
    [DataRow((ushort)385, true, true, true)]
    [DataRow((ushort)128, false, false, true)]
    [DataRow((ushort)0xFFFF, true, true, true)]
    public void DnsKey_Flags(ushort flags, bool zoneKey, bool sep, bool revoked)
    {
        var key = new DnsKeyRecordData(flags, DnssecAlgorithm.EcdsaP256Sha256, new byte[64]);
        Assert.AreEqual(flags, key.Flags);
        Assert.AreEqual(zoneKey, key.IsZoneKey);
        Assert.AreEqual(sep, key.IsSecureEntryPoint);
        Assert.AreEqual(revoked, key.IsRevoked);
        Assert.AreEqual((byte)3, key.Protocol);
        Assert.AreEqual(DnssecAlgorithm.EcdsaP256Sha256, key.Algorithm);
        Assert.HasCount(64, key.PublicKey);
        Assert.AreEqual(Dnssec.ComputeKeyTag(key.ToArray()), key.KeyTag);
    }

    [TestMethod]
    public void DnsKey_Properties_AndRelatedTypes()
    {
        DnsKeyRecordData key = Assert.IsInstanceOfType<DnsKeyRecordData>(DnsRecordData.Parse(DnsRecordType.DNSKEY, "256 3 5 " + RecordDataTests.Rfc4034Key));
        Assert.AreEqual(DnsRecordType.DNSKEY, key.Type);
        Assert.AreEqual((ushort)256, key.Flags);
        Assert.AreEqual((byte)3, key.Protocol);
        Assert.AreEqual(DnssecAlgorithm.RsaSha1, key.Algorithm);
        H.AssertBytes(Convert.FromBase64String(RecordDataTests.Rfc4034Key), key.PublicKey);
        Assert.AreEqual((ushort)2642, key.KeyTag);
        Assert.AreEqual((ushort)2642, key.KeyTag, "The cached value.");

        var cdnskey = new DnsKeyRecordData(257, DnssecAlgorithm.RsaSha256, [1, 2, 3], protocol: 3, type: DnsRecordType.CDNSKEY);
        Assert.AreEqual(DnsRecordType.CDNSKEY, cdnskey.Type);
        Assert.AreEqual("257 3 8 AQID", cdnskey.ToString());
        var keyRecord = new DnsKeyRecordData(512, DnssecAlgorithm.RsaMd5, [1, 2, 3], protocol: 255, type: DnsRecordType.KEY);
        Assert.AreEqual((byte)255, keyRecord.Protocol);
        Assert.AreEqual("512 255 1 AQID", keyRecord.ToString());
    }

    [TestMethod]
    public void Rrsig_Properties()
    {
        RrsigRecordData rrsig = Assert.IsInstanceOfType<RrsigRecordData>(DnsRecordData.Parse(DnsRecordType.RRSIG,
            "A 5 3 86400 20030322173103 20030220173103 2642 example.com. " + RecordDataTests.Rfc4034Signature));
        Assert.AreEqual(DnsRecordType.RRSIG, rrsig.Type);
        Assert.AreEqual(DnsRecordType.A, rrsig.TypeCovered);
        Assert.AreEqual(DnssecAlgorithm.RsaSha1, rrsig.Algorithm);
        Assert.AreEqual((byte)3, rrsig.Labels);
        Assert.AreEqual(86400u, rrsig.OriginalTtl);
        Assert.AreEqual(1048354263u, rrsig.Expiration);
        Assert.AreEqual(1045762263u, rrsig.Inception);
        Assert.AreEqual((ushort)2642, rrsig.KeyTag);
        Assert.AreEqual(DnsName.Parse("example.com"), rrsig.SignerName);
        Assert.HasCount(128, rrsig.Signature);

        byte[] wire = rrsig.ToArray();
        H.AssertBytes(H.Hex("0001 05 03 00015180 3E7C9DD7 3E5510D7 0A52"), wire.AsSpan(0, 18));
        H.AssertBytes(H.Wire("example.com"), wire.AsSpan(18, 13));
        Assert.HasCount(18 + 13 + 128, wire);

        var built = new RrsigRecordData(DnsRecordType.A, DnssecAlgorithm.RsaSha1, 3, 86400, 1048354263, 1045762263, 2642, "example.com",
            Convert.FromBase64String(RecordDataTests.Rfc4034Signature));
        Assert.AreEqual(rrsig, built);
        Assert.AreEqual(rrsig.ToString(), built.ToString());
    }

    [TestMethod]
    [DataRow("19700101000000", 0u)]
    [DataRow("19700101000001", 1u)]
    [DataRow("20030322173103", 1048354263u)]
    [DataRow("20380119031407", 2147483647u)]
    [DataRow("20380119031408", 2147483648u)]
    [DataRow("21060207062815", 4294967295u)]
    [DataRow("0", 0u)]
    [DataRow("1048354263", 1048354263u)]
    [DataRow("4294967295", 4294967295u)]
    public void Rrsig_Timestamps(string text, uint expected)
    {
        RrsigRecordData rrsig = Assert.IsInstanceOfType<RrsigRecordData>(DnsRecordData.Parse(DnsRecordType.RRSIG, $"A 13 2 60 {text} {text} 1 example.com. AQID"));
        Assert.AreEqual(expected, rrsig.Expiration);
        Assert.AreEqual(expected, rrsig.Inception);
        string date = DateTimeOffset.FromUnixTimeSeconds(expected).ToString("yyyyMMddHHmmss", System.Globalization.CultureInfo.InvariantCulture);
        Assert.AreEqual($"A 13 2 60 {date} {date} 1 example.com. AQID", rrsig.ToString());
    }

    [TestMethod]
    [DataRow("20031322173103", DisplayName = "month 13")]
    [DataRow("20030230173103", DisplayName = "30 February")]
    [DataRow("20030322250000", DisplayName = "hour 25")]
    [DataRow("4294967296", DisplayName = "above 32 bits")]
    [DataRow("2003-03-22", DisplayName = "punctuation")]
    public void Rrsig_InvalidTimestamp_Throws(string text)
    {
        Assert.ThrowsExactly<DnsFormatException>(() => DnsRecordData.Parse(DnsRecordType.RRSIG, $"A 13 2 60 {text} 20030220173103 1 example.com. AQID"));
    }

    [TestMethod]
    public void Nsec_Properties()
    {
        var nsec = new NsecRecordData("host.example.com", DnsRecordType.A, DnsRecordType.MX, DnsRecordType.RRSIG, DnsRecordType.NSEC, (DnsRecordType)1234);
        Assert.AreEqual(DnsRecordType.NSEC, nsec.Type);
        Assert.AreEqual(DnsName.Parse("host.example.com"), nsec.NextDomain);
        CollectionAssert.AreEqual(new[] { DnsRecordType.A, DnsRecordType.MX, DnsRecordType.RRSIG, DnsRecordType.NSEC, (DnsRecordType)1234 }, nsec.Types);
        Assert.AreEqual("host.example.com. A MX RRSIG NSEC TYPE1234", nsec.ToString());
        // RFC 4034 section 4.3.
        H.AssertBytes(H.Cat(H.Wire("host.example.com"), H.Hex("00 06 40 01 00 00 00 03"), H.Hex("04 1B"), new byte[26], [0x20]), nsec.ToArray());

        NsecRecordData read = Assert.IsInstanceOfType<NsecRecordData>(DnsRecordData.Read(DnsRecordType.NSEC, nsec.ToArray()));
        CollectionAssert.AreEqual(nsec.Types, read.Types);
        Assert.AreEqual(nsec, read);
    }

    [TestMethod]
    public void Nsec_NextDomain_IsNotCompressed_AndKeepsItsCase()
    {
        var message = new DnsMessage { Id = 1, IsResponse = true };
        message.Questions.Add(new DnsQuestion("example.com", DnsRecordType.NSEC));
        message.Answers.Add(new DnsRecord("example.com", 60, new NsecRecordData("Host.Example.COM", DnsRecordType.A)));
        List<M.RecordInfo> records = M.Records(message.ToArray());
        Assert.AreEqual(H.Hex(H.Cat(H.Wire("Host.Example.COM"), H.Hex("000140"))), records[0].DataHex);
    }

    [TestMethod]
    public void Nsec3_Properties()
    {
        Nsec3RecordData nsec3 = Assert.IsInstanceOfType<Nsec3RecordData>(DnsRecordData.Parse(DnsRecordType.NSEC3,
            "1 1 12 aabbccdd 2t7b4g4vsa5smi47k61mv5bv1a22bojr MX DNSKEY NS SOA NSEC3PARAM RRSIG"));
        Assert.AreEqual(DnsRecordType.NSEC3, nsec3.Type);
        Assert.AreEqual((byte)1, nsec3.HashAlgorithm);
        Assert.AreEqual((byte)1, nsec3.Flags);
        Assert.IsTrue(nsec3.OptOut);
        Assert.AreEqual((ushort)12, nsec3.Iterations);
        H.AssertBytes(H.Hex("AABBCCDD"), nsec3.Salt);
        Assert.HasCount(20, nsec3.NextHashedOwner);
        // RFC 5155 appendix A: this is the hash of ns1.example.
        H.AssertBytes(Dnssec.ComputeNsec3Hash("ns1.example", nsec3.Salt, nsec3.Iterations), nsec3.NextHashedOwner);
        Assert.HasCount(6, nsec3.Types);

        byte[] wire = nsec3.ToArray();
        H.AssertBytes(H.Hex("01 01 000C 04 AABBCCDD 14"), wire.AsSpan(0, 10));
        H.AssertBytes(nsec3.NextHashedOwner, wire.AsSpan(10, 20));
        H.AssertBytes(H.Hex("00 07 22 01 00 00 00 02 90"), wire.AsSpan(30));

        var built = new Nsec3RecordData(1, 0, 0, [], nsec3.NextHashedOwner, DnsRecordType.A);
        Assert.IsFalse(built.OptOut);
        Assert.IsEmpty(built.Salt);
        Assert.AreEqual("1 0 0 - 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR A", built.ToString());
        Assert.AreEqual(built, DnsRecordData.Parse(DnsRecordType.NSEC3, built.ToString()));
        Assert.ThrowsExactly<ArgumentException>(() => new Nsec3RecordData(1, 0, 0, new byte[256], nsec3.NextHashedOwner));
    }

    [TestMethod]
    public void Nsec3Param_Properties()
    {
        var param = new Nsec3ParamRecordData(1, 0, 12, H.Hex("AABBCCDD"));
        Assert.AreEqual(DnsRecordType.NSEC3PARAM, param.Type);
        Assert.AreEqual((byte)1, param.HashAlgorithm);
        Assert.AreEqual((byte)0, param.Flags);
        Assert.AreEqual((ushort)12, param.Iterations);
        H.AssertBytes(H.Hex("AABBCCDD"), param.Salt);
        Assert.AreEqual("1 0 12 AABBCCDD", param.ToString());
        Assert.AreEqual("1 0 0 -", new Nsec3ParamRecordData(1, 0, 0, []).ToString());
        Assert.IsInstanceOfType<Nsec3ParamRecordData>(DnsRecordData.Read(DnsRecordType.NSEC3PARAM, param.ToArray()));
    }

    // ---- Other typed classes ----

    [TestMethod]
    public void Tlsa_Sshfp_Properties()
    {
        byte[] digest = H.Hex("D2ABDE240D7CD3EE6B4B28C54DF034B97983A1D16E8A410E4561CB106618E971");
        var tlsa = new TlsaRecordData(3, 1, 1, digest);
        Assert.AreEqual(DnsRecordType.TLSA, tlsa.Type);
        Assert.AreEqual((byte)3, tlsa.CertificateUsage);
        Assert.AreEqual((byte)1, tlsa.Selector);
        Assert.AreEqual((byte)1, tlsa.MatchingType);
        H.AssertBytes(digest, tlsa.CertificateData);
        Assert.AreEqual("3 1 1 D2ABDE240D7CD3EE6B4B28C54DF034B97983A1D16E8A410E4561CB106618E971", tlsa.ToString());
        Assert.AreEqual(DnsRecordType.SMIMEA, new TlsaRecordData(3, 1, 1, digest, DnsRecordType.SMIMEA).Type);
        Assert.IsInstanceOfType<TlsaRecordData>(DnsRecordData.Read(DnsRecordType.SMIMEA, tlsa.ToArray()));

        byte[] fingerprint = H.Hex("123456789ABCDEF67890123456789ABCDEF67890");
        var sshfp = new SshfpRecordData(2, 1, fingerprint);
        Assert.AreEqual(DnsRecordType.SSHFP, sshfp.Type);
        Assert.AreEqual((byte)2, sshfp.Algorithm);
        Assert.AreEqual((byte)1, sshfp.FingerprintType);
        H.AssertBytes(fingerprint, sshfp.Fingerprint);
        Assert.AreEqual("2 1 123456789ABCDEF67890123456789ABCDEF67890", sshfp.ToString());
    }

    [TestMethod]
    [DataRow("00 00 6361", DisplayName = "CAA: an empty tag")]
    [DataRow("00 00", DisplayName = "CAA: an empty tag and an empty value")]
    [DataRow("00 05 6973 2D 7565 6361", DisplayName = "CAA: a hyphen in the tag")]
    [DataRow("00 05 6973 20 7565 6361", DisplayName = "CAA: a space in the tag")]
    [DataRow("00 05 6973 00 7565 6361", DisplayName = "CAA: a zero octet in the tag")]
    [DataRow("00 05 6973 E6 7565 6361", DisplayName = "CAA: an octet above 127 in the tag")]
    [DataRow("00 01 22 6361", DisplayName = "CAA: a quotation mark as the tag")]
    [DataRow("00 01 5C 6361", DisplayName = "CAA: a backslash as the tag")]
    [DataRow("00 01 3B 6361", DisplayName = "CAA: a semicolon as the tag")]
    public void Caa_TagThatIsNotLettersAndDigits_IsMalformedData(string hex)
    {
        // RFC 8659 section 4.1: a tag is one or more letters and digits. Other tags have no presentation format.
        UnknownRecordData unknown = Assert.IsInstanceOfType<UnknownRecordData>(DnsRecordData.Read(DnsRecordType.CAA, H.Hex(hex)));
        Assert.IsTrue(unknown.IsMalformed);
        H.AssertBytes(H.Hex(hex), unknown.ToArray());
    }

    [TestMethod]
    public void Caa_TagRules_ForTextAndConstructor()
    {
        Assert.ThrowsExactly<DnsFormatException>(() => DnsRecordData.Parse(DnsRecordType.CAA, "0 is-sue \"ca.example\""));
        Assert.ThrowsExactly<DnsFormatException>(() => DnsRecordData.Parse(DnsRecordType.CAA, "0 \"\" \"ca.example\""));
        Assert.ThrowsExactly<DnsFormatException>(() => DnsRecordData.Parse(DnsRecordType.CAA, "0 \"is sue\" \"ca.example\""));
        Assert.ThrowsExactly<ArgumentException>(() => new CaaRecordData(0, "", "ca.example"));
        Assert.ThrowsExactly<ArgumentException>(() => new CaaRecordData(0, "issue wild", "ca.example"));
        Assert.ThrowsExactly<ArgumentException>(() => new CaaRecordData(0, "issæ", "ca.example"));

        // Letters in both cases and digits are valid; the value can be empty and can hold any octet.
        CaaRecordData caa = Assert.IsInstanceOfType<CaaRecordData>(DnsRecordData.Read(DnsRecordType.CAA, H.Hex("80 09 497373756557694C44 00FF22")));
        Assert.AreEqual("IssueWiLD", caa.Tag);
        Assert.AreEqual(@"128 IssueWiLD ""\000\255\""""", caa.ToString());
        H.AssertBytes(caa.ToArray(), DnsRecordData.Parse(DnsRecordType.CAA, caa.ToString()).ToArray());
        CaaRecordData empty = Assert.IsInstanceOfType<CaaRecordData>(DnsRecordData.Read(DnsRecordType.CAA, H.Hex("00 01 61")));
        Assert.AreEqual("0 a \"\"", empty.ToString());
        H.AssertBytes(empty.ToArray(), DnsRecordData.Parse(DnsRecordType.CAA, empty.ToString()).ToArray());
        Assert.AreEqual("0 a1B2 \"x\"", new CaaRecordData(0, "a1B2", "x").ToString());
    }

    [TestMethod]
    [DataRow("01 00 0000 00 00", DisplayName = "NSEC3: no salt and an empty hash")]
    [DataRow("01 00 0000 02 AABB 00", DisplayName = "NSEC3: an empty hash")]
    [DataRow("01 00 0000 00 00 0001 40", DisplayName = "NSEC3: an empty hash and a type bit map")]
    public void Nsec3_EmptyNextHashedOwner_IsMalformedData(string hex)
    {
        // RFC 5155 section 3.2: the hash length is 1 to 255. Base32hex has no text for zero octets.
        UnknownRecordData unknown = Assert.IsInstanceOfType<UnknownRecordData>(DnsRecordData.Read(DnsRecordType.NSEC3, H.Hex(hex)));
        Assert.IsTrue(unknown.IsMalformed);
        H.AssertBytes(H.Hex(hex), unknown.ToArray());
        Assert.ThrowsExactly<ArgumentException>(() => new Nsec3RecordData(1, 0, 0, [], []));

        // One octet is the shortest hash.
        Nsec3RecordData shortest = Assert.IsInstanceOfType<Nsec3RecordData>(DnsRecordData.Read(DnsRecordType.NSEC3, H.Hex("01 00 0000 00 01 FF")));
        Assert.AreEqual("1 0 0 - VS", shortest.ToString());
        H.AssertBytes(shortest.ToArray(), DnsRecordData.Parse(DnsRecordType.NSEC3, shortest.ToString()).ToArray());
    }

    [TestMethod]
    public void Caa_Properties()
    {
        var caa = new CaaRecordData(0, "issue", "ca1.example.net; account=230123");
        Assert.AreEqual(DnsRecordType.CAA, caa.Type);
        Assert.AreEqual((byte)0, caa.Flags);
        Assert.IsFalse(caa.IsCritical);
        Assert.AreEqual("issue", caa.Tag);
        Assert.AreEqual("ca1.example.net; account=230123", caa.Value);
        Assert.AreEqual("0 issue \"ca1.example.net; account=230123\"", caa.ToString());
        Assert.AreEqual(caa, DnsRecordData.Parse(DnsRecordType.CAA, caa.ToString()));

        var critical = new CaaRecordData(128, "tbs", "Unknown");
        Assert.IsTrue(critical.IsCritical);
        H.AssertBytes(H.Cat([0x80, 3], "tbs"u8.ToArray(), "Unknown"u8.ToArray()), critical.ToArray());

        CaaRecordData quoted = Assert.IsInstanceOfType<CaaRecordData>(DnsRecordData.Parse(DnsRecordType.CAA, "0 iodef \"say \\\"hi\\\"\""));
        Assert.AreEqual("say \"hi\"", quoted.Value);
        Assert.AreEqual("0 iodef \"say \\\"hi\\\"\"", quoted.ToString());
    }

    [TestMethod]
    public void Naptr_Properties()
    {
        // RFC 3403 section 6.1. The backslashes of the regular expression are doubled in presentation format.
        NaptrRecordData naptr = Assert.IsInstanceOfType<NaptrRecordData>(DnsRecordData.Parse(DnsRecordType.NAPTR,
            @"100 10 """" """" ""!^urn:cid:.+@([^\\.]+\\.)(.*)$!\\2!i"" ."));
        Assert.AreEqual(DnsRecordType.NAPTR, naptr.Type);
        Assert.AreEqual((ushort)100, naptr.Order);
        Assert.AreEqual((ushort)10, naptr.Preference);
        Assert.AreEqual("", naptr.Flags);
        Assert.AreEqual("", naptr.Services);
        Assert.AreEqual(@"!^urn:cid:.+@([^\.]+\.)(.*)$!\2!i", naptr.Regexp);
        Assert.AreEqual(DnsName.Root, naptr.Replacement);
        Assert.AreEqual(@"100 10 """" """" ""!^urn:cid:.+@([^\\.]+\\.)(.*)$!\\2!i"" .", naptr.ToString());

        var built = new NaptrRecordData(100, 50, "s", "http+N2L+N2C+N2R", "", "www.example.com");
        Assert.AreEqual("s", built.Flags);
        Assert.AreEqual("http+N2L+N2C+N2R", built.Services);
        Assert.AreEqual("", built.Regexp);
        Assert.AreEqual(DnsName.Parse("www.example.com"), built.Replacement);
        Assert.AreEqual("100 50 \"s\" \"http+N2L+N2C+N2R\" \"\" www.example.com.", built.ToString());
        Assert.AreEqual(built, DnsRecordData.Parse(DnsRecordType.NAPTR, built.ToString()));
        Assert.AreEqual(new NaptrRecordData(100, 10, "", "", @"!^urn:cid:.+@([^\.]+\.)(.*)$!\2!i", DnsName.Root), naptr);
    }

    [TestMethod]
    public void Uri_Hinfo_Tsig_Properties()
    {
        var uri = new UriRecordData(10, 1, "ftp://ftp1.example.com/public");
        Assert.AreEqual(DnsRecordType.URI, uri.Type);
        Assert.AreEqual((ushort)10, uri.Priority);
        Assert.AreEqual((ushort)1, uri.Weight);
        Assert.AreEqual("ftp://ftp1.example.com/public", uri.Target);
        Assert.AreEqual("10 1 \"ftp://ftp1.example.com/public\"", uri.ToString());

        var hinfo = new HinfoRecordData("RFC8482", "");
        Assert.AreEqual(DnsRecordType.HINFO, hinfo.Type);
        Assert.AreEqual("RFC8482", hinfo.Cpu);
        Assert.AreEqual("", hinfo.Os);
        H.AssertBytes(H.Cat([7], "RFC8482"u8.ToArray(), [0]), hinfo.ToArray());
        Assert.ThrowsExactly<ArgumentException>(() => new HinfoRecordData(new string('x', 256), ""));

        var tsig = new TsigRecordData("hmac-sha256", 1700000000, 300, [1, 2, 3, 4], 0x1234, 16, [9, 9]);
        Assert.AreEqual(DnsRecordType.TSIG, tsig.Type);
        Assert.AreEqual(DnsName.Parse("hmac-sha256"), tsig.Algorithm);
        Assert.AreEqual(1700000000ul, tsig.TimeSigned);
        Assert.AreEqual((ushort)300, tsig.Fudge);
        H.AssertBytes(H.Hex("01020304"), tsig.Mac);
        Assert.AreEqual((ushort)0x1234, tsig.OriginalId);
        Assert.AreEqual((ushort)16, tsig.Error);
        H.AssertBytes(H.Hex("0909"), tsig.OtherData);
        H.AssertBytes(H.Cat(H.Wire("hmac-sha256"), H.Hex("00006553F100 012C 0004 01020304 1234 0010 0002 0909")), tsig.ToArray());
        TsigRecordData read = Assert.IsInstanceOfType<TsigRecordData>(DnsRecordData.Read(DnsRecordType.TSIG, tsig.ToArray()));
        Assert.AreEqual(tsig, read);
        Assert.AreEqual("hmac-sha256. 1700000000 300 AQIDBA== 4660 16 CQk=", read.ToString());
    }

    // ---- StructuredRecordData and DnsRecordSchema ----

    [TestMethod]
    public void Structured_Create_AndFieldAccess()
    {
        StructuredRecordData kx = StructuredRecordData.Create(DnsRecordType.KX, (ushort)10, DnsName.Parse("kx.example.com"));
        Assert.AreEqual(DnsRecordType.KX, kx.Type);
        Assert.AreEqual(DnsRecordType.KX, kx.Schema.Type);
        Assert.HasCount(2, kx.Values);
        Assert.AreEqual((ushort)10, kx[0]);
        Assert.AreEqual(DnsName.Parse("kx.example.com"), kx[1]);
        Assert.AreEqual((ushort)10, kx["Preference"]);
        Assert.AreEqual((ushort)10, kx["preference"]);
        Assert.AreEqual((ushort)10, kx.Get<ushort>(0));
        Assert.AreEqual(DnsName.Parse("kx.example.com"), kx.Get<DnsName>("Exchanger"));
        Assert.AreEqual("10 kx.example.com.", kx.ToString());
        H.AssertBytes(H.Cat(H.Hex("000A"), H.Wire("kx.example.com")), kx.ToArray());

        Assert.ThrowsExactly<KeyNotFoundException>(() => _ = kx["NoSuchField"]);
        Assert.ThrowsExactly<InvalidCastException>(() => kx.Get<uint>(0));
    }

    [TestMethod]
    public void Structured_Create_ReturnsTheTypedClass()
    {
        Assert.IsInstanceOfType<DsRecordData>(StructuredRecordData.Create(DnsRecordType.DS, (ushort)1, (byte)8, (byte)2, new byte[32]));
        Assert.IsInstanceOfType<CaaRecordData>(StructuredRecordData.Create(DnsRecordType.CAA, (byte)0, "issue"u8.ToArray(), "ca.example"u8.ToArray()));
        Assert.IsInstanceOfType<HinfoRecordData>(StructuredRecordData.Create(DnsRecordType.HINFO, "a"u8.ToArray(), "b"u8.ToArray()));
        Assert.IsInstanceOfType<NsecRecordData>(StructuredRecordData.Create(DnsRecordType.NSEC, DnsName.Root, new[] { DnsRecordType.A }));
        Assert.AreEqual(typeof(StructuredRecordData), StructuredRecordData.Create(DnsRecordType.EUI48, new byte[6]).GetType());
    }

    [TestMethod]
    public void Structured_Create_ValidatesCountAndKinds()
    {
        Assert.ThrowsExactly<ArgumentException>(() => StructuredRecordData.Create(DnsRecordType.A, IPAddress.Loopback));
        Assert.ThrowsExactly<ArgumentException>(() => StructuredRecordData.Create(DnsRecordType.KX, (ushort)10));
        Assert.ThrowsExactly<ArgumentException>(() => StructuredRecordData.Create(DnsRecordType.KX, (ushort)10, DnsName.Root, 1));
        Assert.ThrowsExactly<ArgumentException>(() => StructuredRecordData.Create(DnsRecordType.KX, 10, DnsName.Root));
        Assert.ThrowsExactly<ArgumentException>(() => StructuredRecordData.Create(DnsRecordType.KX, (ushort)10, "kx.example.com"));
        Assert.ThrowsExactly<ArgumentException>(() => StructuredRecordData.Create(DnsRecordType.EUI48, new byte[5]));
        Assert.ThrowsExactly<ArgumentException>(() => StructuredRecordData.Create(DnsRecordType.EUI64, new byte[9]));
        Assert.ThrowsExactly<ArgumentException>(() => StructuredRecordData.Create(DnsRecordType.L32, (ushort)1, IPAddress.IPv6Loopback));
        Assert.ThrowsExactly<ArgumentException>(() => StructuredRecordData.Create(DnsRecordType.X25, new byte[256]));
        Assert.ThrowsExactly<ArgumentException>(() => StructuredRecordData.Create(DnsRecordType.ISDN, [Array.Empty<byte[]>()]));
        Assert.ThrowsExactly<ArgumentException>(() => StructuredRecordData.Create(DnsRecordType.ISDN, [new[] { new byte[256] }]));
        Assert.ThrowsExactly<ArgumentException>(() => StructuredRecordData.Create(DnsRecordType.NSEC3PARAM, (byte)1, (byte)0, (ushort)0, new byte[256]));
        Assert.ThrowsExactly<ArgumentException>(() => StructuredRecordData.Create(DnsRecordType.IPN, 5u));
    }

    [TestMethod]
    public void Schema_Lookup()
    {
        Assert.IsTrue(DnsRecordSchema.TryGet(DnsRecordType.DS, out DnsRecordSchema? ds));
        Assert.AreEqual(DnsRecordType.DS, ds.Type);
        Assert.HasCount(4, ds.Fields);
        Assert.AreEqual(("KeyTag", DnsFieldKind.UInt16), ds.Fields[0]);
        Assert.AreEqual(("Digest", DnsFieldKind.Hex), ds.Fields[3]);
        Assert.AreEqual(0, ds.IndexOf("KeyTag"));
        Assert.AreEqual(3, ds.IndexOf("digest"));
        Assert.AreEqual(-1, ds.IndexOf("nothing"));

        Assert.IsFalse(DnsRecordSchema.TryGet(DnsRecordType.A, out _));
        Assert.IsFalse(DnsRecordSchema.TryGet(DnsRecordType.OPT, out _));
        Assert.IsFalse(DnsRecordSchema.TryGet((DnsRecordType)65280, out _));
        Assert.Contains(DnsRecordType.TSIG, DnsRecordSchema.Types);
        Assert.DoesNotContain(DnsRecordType.TXT, DnsRecordSchema.Types);
    }

    [TestMethod]
    public void Schema_EveryType_HasUniqueFieldNames_AndRoundTripsItsOwnValues()
    {
        foreach (DnsRecordType type in DnsRecordSchema.Types)
        {
            Assert.IsTrue(DnsRecordSchema.TryGet(type, out DnsRecordSchema? schema));
            Assert.AreEqual(type, schema.Type);
            Assert.IsGreaterThan(0, schema.Fields.Count);
            Assert.HasCount(schema.Fields.Count, schema.Fields.Select(f => f.Name.ToLowerInvariant()).Distinct().ToList(), type.ToMnemonic());
            for (int i = 0; i < schema.Fields.Count; i++) Assert.AreEqual(i, schema.IndexOf(schema.Fields[i].Name));
        }
    }

    [TestMethod]
    public void ToArray_DataOf65535Octets_IsTheLimit()
    {
        Assert.HasCount(65535, new UnknownRecordData((DnsRecordType)65280, new byte[65535]).ToArray());
        Assert.ThrowsExactly<InvalidOperationException>(() => new UnknownRecordData((DnsRecordType)65280, new byte[65536]).ToArray());
    }

    [TestMethod]
    public void Equality_AcrossClasses()
    {
        DnsRecordData a = new ARecordData(IPAddress.Parse("192.0.2.1"));
        DnsRecordData unknownA = new UnknownRecordData(DnsRecordType.A, [192, 0, 2, 1]);
        // The same type and the same octets: the same record data.
        Assert.AreEqual(a, unknownA);
        Assert.AreEqual(a.GetHashCode(), unknownA.GetHashCode());
        Assert.AreNotEqual(a, new UnknownRecordData(DnsRecordType.NULL, [192, 0, 2, 1]));
        Assert.IsFalse(a.Equals(null));
        Assert.IsTrue(a.Equals((object)a));
    }
}

/// <summary>The NSEC and NSEC3 type bit map (RFC 4034 section 4.1.2).</summary>
[TestClass]
public sealed class DnsTypeBitmapTests
{
    private static byte[] Encode(params DnsRecordType[] types)
    {
        byte[] buffer = new byte[9000];
        var writer = new DnsWireWriter(buffer, compress: false);
        DnsTypeBitmap.Write(types, ref writer);
        Assert.IsFalse(writer.Overflowed);
        return writer.WrittenSpan.ToArray();
    }

    [TestMethod]
    public void Write_Rfc4034Example()
    {
        byte[] bitmap = Encode(DnsRecordType.A, DnsRecordType.MX, DnsRecordType.RRSIG, DnsRecordType.NSEC, (DnsRecordType)1234);
        H.AssertBytes(H.Cat(H.Hex("00 06 40 01 00 00 00 03"), H.Hex("04 1B"), new byte[26], [0x20]), bitmap);
        CollectionAssert.AreEqual(new[] { DnsRecordType.A, DnsRecordType.MX, DnsRecordType.RRSIG, DnsRecordType.NSEC, (DnsRecordType)1234 }, DnsTypeBitmap.Read(bitmap));
    }

    [TestMethod]
    public void Write_Empty_WritesNothing()
    {
        Assert.IsEmpty(Encode());
        Assert.IsEmpty(DnsTypeBitmap.Read([]));
    }

    [TestMethod]
    public void Write_SortsAndRemovesDuplicates()
    {
        byte[] sorted = Encode(DnsRecordType.A, DnsRecordType.NS, DnsRecordType.CAA, DnsRecordType.TA);
        byte[] shuffled = Encode(DnsRecordType.TA, DnsRecordType.CAA, DnsRecordType.A, DnsRecordType.NS, DnsRecordType.A, DnsRecordType.TA, DnsRecordType.CAA);
        H.AssertBytes(sorted, shuffled);
        // A = 1, NS = 2 in window 0; CAA = 257 in window 1; TA = 32768 in window 128.
        H.AssertBytes(H.Hex("00 01 60" + "01 01 40" + "80 01 80"), sorted);
    }

    [TestMethod]
    [DataRow(0, "00 01 80")]
    [DataRow(1, "00 01 40")]
    [DataRow(7, "00 01 01")]
    [DataRow(8, "00 02 00 80")]
    [DataRow(255, "00 20 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000001")]
    [DataRow(256, "01 01 80")]
    [DataRow(257, "01 01 40")]
    [DataRow(32768, "80 01 80")]
    [DataRow(65280, "FF 01 80")]
    [DataRow(65535, "FF 20 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000001")]
    public void Write_SingleType(int type, string expectedHex)
    {
        byte[] bitmap = Encode((DnsRecordType)type);
        H.AssertBytes(H.Hex(expectedHex), bitmap);
        CollectionAssert.AreEqual(new[] { (DnsRecordType)type }, DnsTypeBitmap.Read(bitmap));
        Assert.IsTrue(DnsTypeBitmap.Contains(bitmap, (DnsRecordType)type));
        Assert.IsFalse(DnsTypeBitmap.Contains(bitmap, (DnsRecordType)(type ^ 1)));
        Assert.IsFalse(DnsTypeBitmap.Contains(bitmap, (DnsRecordType)(type ^ 0x100)));
        Assert.IsFalse(DnsTypeBitmap.Contains(bitmap, (DnsRecordType)(type ^ 0x80)));
    }

    [TestMethod]
    public void EveryTypeNumber_RoundTripsAlone()
    {
        byte[] buffer = new byte[64];
        for (int type = 0; type <= 65535; type++)
        {
            var writer = new DnsWireWriter(buffer, compress: false);
            DnsTypeBitmap.Write([(DnsRecordType)type], ref writer);
            ReadOnlySpan<byte> bitmap = writer.WrittenSpan;
            Assert.AreEqual(type >> 8, bitmap[0]);
            Assert.AreEqual(((type & 0xFF) >> 3) + 1, bitmap[1]);
            Assert.AreEqual(2 + bitmap[1], bitmap.Length);
            DnsRecordType[] read = DnsTypeBitmap.Read(bitmap);
            Assert.HasCount(1, read);
            Assert.AreEqual((DnsRecordType)type, read[0]);
            Assert.IsTrue(DnsTypeBitmap.Contains(bitmap, (DnsRecordType)type));
        }
    }

    [TestMethod]
    public void AllTypesOfAllWindows_RoundTrip()
    {
        var all = new DnsRecordType[65536];
        for (int i = 0; i < all.Length; i++) all[i] = (DnsRecordType)(65535 - i);
        byte[] bitmap = Encode(all);
        Assert.HasCount(256 * 34, bitmap);
        DnsRecordType[] read = DnsTypeBitmap.Read(bitmap);
        Assert.HasCount(65536, read);
        for (int i = 0; i < read.Length; i++) Assert.AreEqual((DnsRecordType)i, read[i]);
    }

    [TestMethod]
    public void RandomSets_RoundTrip_AndContainsAgreesWithRead()
    {
        var random = new Random(20260101);
        for (int round = 0; round < 300; round++)
        {
            int count = random.Next(1, round % 10 == 0 ? 400 : 20);
            var set = new HashSet<ushort>();
            for (int i = 0; i < count; i++)
                set.Add((ushort)(random.Next(4) == 0 ? random.Next(65536) : random.Next(300)));
            DnsRecordType[] types = set.Select(t => (DnsRecordType)t).ToArray();
            random.Shuffle(types);
            byte[] bitmap = Encode(types);

            ushort[] expected = set.Order().ToArray();
            CollectionAssert.AreEqual(expected, DnsTypeBitmap.Read(bitmap).Select(t => (ushort)t).ToArray(), $"round {round}");
            foreach (ushort t in expected) Assert.IsTrue(DnsTypeBitmap.Contains(bitmap, (DnsRecordType)t), $"round {round}, type {t}");
            for (int i = 0; i < 200; i++)
            {
                ushort t = (ushort)random.Next(65536);
                Assert.AreEqual(set.Contains(t), DnsTypeBitmap.Contains(bitmap, (DnsRecordType)t), $"round {round}, type {t}");
            }
        }
    }

    [TestMethod]
    [DataRow("00", DisplayName = "window number only")]
    [DataRow("0000", DisplayName = "window of length 0")]
    [DataRow("000140" + "0100", DisplayName = "second window of length 0")]
    [DataRow("0001", DisplayName = "window without its octet")]
    [DataRow("000240", DisplayName = "window one octet short")]
    [DataRow("0021" + "000000000000000000000000000000000000000000000000000000000000000001", DisplayName = "window of 33 octets")]
    [DataRow("00FF" + "40", DisplayName = "window of 255 octets, one present")]
    [DataRow("010140" + "000140", DisplayName = "windows in descending order")]
    [DataRow("000140" + "000140", DisplayName = "the same window twice")]
    [DataRow("000140" + "01", DisplayName = "second window header cut")]
    [DataRow("000140" + "050140" + "040140", DisplayName = "third window out of order")]
    public void Read_InvalidBitmap_Throws(string hex)
    {
        byte[] bitmap = H.Hex(hex);
        Assert.ThrowsExactly<DnsFormatException>(() => DnsTypeBitmap.Read(bitmap));
    }

    [TestMethod]
    public void Read_AcceptsTrailingZeroOctetsInAWindow()
    {
        // RFC 4034 forbids trailing zero octets for senders; a receiver can read them.
        CollectionAssert.AreEqual(new[] { DnsRecordType.A }, DnsTypeBitmap.Read(H.Hex("0003400000")));
        Assert.IsEmpty(DnsTypeBitmap.Read(H.Hex("000100")));
    }

    [TestMethod]
    public void Contains_FindsTypesInLaterWindows()
    {
        byte[] bitmap = Encode(DnsRecordType.A, DnsRecordType.AAAA, DnsRecordType.RRSIG, DnsRecordType.CAA, DnsRecordType.TA, (DnsRecordType)65535);
        foreach (DnsRecordType present in new[] { DnsRecordType.A, DnsRecordType.AAAA, DnsRecordType.RRSIG, DnsRecordType.CAA, DnsRecordType.TA, (DnsRecordType)65535 })
            Assert.IsTrue(DnsTypeBitmap.Contains(bitmap, present), present.ToMnemonic());
        foreach (DnsRecordType absent in new[] { DnsRecordType.None, DnsRecordType.NS, DnsRecordType.MX, DnsRecordType.NSEC, DnsRecordType.URI, DnsRecordType.DLV,
                     (DnsRecordType)65534, (DnsRecordType)512, DnsRecordType.ANY })
            Assert.IsFalse(DnsTypeBitmap.Contains(bitmap, absent), absent.ToMnemonic());
    }

    [TestMethod]
    public void Contains_InvalidOrCutBitmap_IsFalse_AndNeverThrows()
    {
        Assert.IsFalse(DnsTypeBitmap.Contains([], DnsRecordType.A));
        Assert.IsFalse(DnsTypeBitmap.Contains([0], DnsRecordType.A));
        Assert.IsFalse(DnsTypeBitmap.Contains(H.Hex("0001"), DnsRecordType.A));
        Assert.IsFalse(DnsTypeBitmap.Contains(H.Hex("0000"), DnsRecordType.A));
        Assert.IsFalse(DnsTypeBitmap.Contains(H.Hex("0005 40"), DnsRecordType.A));
        Assert.IsFalse(DnsTypeBitmap.Contains(H.Hex("0101 40 00"), DnsRecordType.A));
        Assert.IsFalse(DnsTypeBitmap.Contains(H.Hex("0001 40"), DnsRecordType.TXT), "The bit is beyond the window length.");

        var random = new Random(77);
        byte[] buffer = new byte[40];
        for (int i = 0; i < 20000; i++)
        {
            int length = random.Next(buffer.Length + 1);
            random.NextBytes(buffer.AsSpan(0, length));
            if (random.Next(2) == 0 && length > 1) buffer[1] = (byte)random.Next(40);
            _ = DnsTypeBitmap.Contains(buffer.AsSpan(0, length), (DnsRecordType)random.Next(65536));
            try
            {
                _ = DnsTypeBitmap.Read(buffer.AsSpan(0, length));
            }
            catch (DnsFormatException)
            {
                // The only exception a malformed bit map may give.
            }
        }
    }
}
