using System.Net;
using System.Text;

namespace Tedd.DNS.Core.Tests;

/// <summary>SVCB and HTTPS (RFC 9460), with the test vectors of appendix D.</summary>
[TestClass]
public sealed class SvcbRecordTests
{
    private const string Foo = "03666F6F076578616D706C6503636F6D00";       // foo.example.com.
    private const string FooOrg = "03666F6F076578616D706C65036F726700";    // foo.example.org.
    private const string Example = "076578616D706C6503636F6D00";           // example.com.

    private static SvcbRecordData Parse(string text, DnsRecordType type = DnsRecordType.SVCB)
        => Assert.IsInstanceOfType<SvcbRecordData>(DnsRecordData.Parse(type, text));

    private static SvcbRecordData Read(string hex, DnsRecordType type = DnsRecordType.SVCB)
        => Assert.IsInstanceOfType<SvcbRecordData>(DnsRecordData.Read(type, H.Hex(hex)));

    [TestMethod]
    [DataRow(DnsRecordType.HTTPS, "0 foo.example.com.", "0000" + Foo, DisplayName = "D.1 AliasMode")]
    [DataRow(DnsRecordType.SVCB, "1 .", "0001" + "00", DisplayName = "D.2 figure 3: target is the owner")]
    [DataRow(DnsRecordType.SVCB, "16 foo.example.com. port=53", "0010" + Foo + "0003" + "0002" + "0035", DisplayName = "D.2 figure 4: port")]
    [DataRow(DnsRecordType.SVCB, "1 foo.example.com. key667=hello", "0001" + Foo + "029B" + "0005" + "68656C6C6F", DisplayName = "D.2 figure 5: unregistered key")]
    [DataRow(DnsRecordType.SVCB, @"1 foo.example.com. key667=""hello\210qoo""", "0001" + Foo + "029B" + "0009" + "68656C6C6FD2716F6F",
        DisplayName = "D.2 figure 6: unregistered key with a decimal escape")]
    [DataRow(DnsRecordType.SVCB, @"1 foo.example.com. ( ipv6hint=""2001:db8::1,2001:db8::53:1"" )",
        "0001" + Foo + "0006" + "0020" + "20010DB8000000000000000000000001" + "20010DB8000000000000000000530001", DisplayName = "D.2 figure 7: IPv6 hints")]
    [DataRow(DnsRecordType.SVCB, @"1 example.com. ( ipv6hint=""2001:db8:122:344::192.0.2.33"" )",
        "0001" + Example + "0006" + "0010" + "20010DB80122034400000000C0000221", DisplayName = "D.2 figure 8: IPv6 hint with embedded IPv4")]
    [DataRow(DnsRecordType.SVCB, "16 foo.example.org. ( alpn=h2,h3-19 mandatory=ipv4hint,alpn ipv4hint=192.0.2.1 )",
        "0010" + FooOrg + "0000" + "0004" + "00010004" + "0001" + "0009" + "026832" + "0568332D3139" + "0004" + "0004" + "C0000201",
        DisplayName = "D.2 figure 9: keys sorted, mandatory sorted")]
    [DataRow(DnsRecordType.SVCB, @"16 foo.example.org. alpn=""f\\\\oo\\,bar,h2""", "0010" + FooOrg + "0001" + "000C" + "08665C6F6F2C626172" + "026832",
        DisplayName = "D.2 figure 10: ALPN with an escaped comma and backslash, quoted")]
    [DataRow(DnsRecordType.SVCB, @"16 foo.example.org. alpn=f\\\092oo\092,bar,h2", "0010" + FooOrg + "0001" + "000C" + "08665C6F6F2C626172" + "026832",
        DisplayName = "D.2 figure 10: ALPN with an escaped comma and backslash, unquoted")]
    public void Rfc9460_AppendixD_Vector(DnsRecordType type, string text, string wireHex)
    {
        byte[] wire = H.Hex(wireHex);
        SvcbRecordData parsed = Parse(text, type);
        Assert.AreEqual(type, parsed.Type);
        H.AssertBytes(wire, parsed.ToArray(), "Presentation to wire.");

        SvcbRecordData read = Assert.IsInstanceOfType<SvcbRecordData>(DnsRecordData.Read(type, wire));
        Assert.AreEqual(parsed, read);
        string canonical = read.ToString();
        Assert.AreEqual(parsed.ToString(), canonical);
        SvcbRecordData again = Parse(canonical, type);
        H.AssertBytes(wire, again.ToArray(), $"Wire to presentation '{canonical}' and back.");
        Assert.AreEqual(canonical, again.ToString());

        // The complete record line, as the appendix writes it.
        DnsRecord line = DnsRecord.Parse($"example.com. {type.ToMnemonic()} {text}");
        H.AssertBytes(wire, line.Data.ToArray());
        DnsRecord generic = DnsRecord.Parse($"example.com. {type.ToMnemonic()} \\# {wire.Length} {wireHex}");
        Assert.AreEqual(line.Data, generic.Data);
        Assert.IsInstanceOfType<SvcbRecordData>(generic.Data);
    }

    [TestMethod]
    public void Rfc9460_AppendixD_PresentationFromWire()
    {
        Assert.AreEqual("0 foo.example.com.", Read("0000" + Foo).ToString());
        Assert.AreEqual("1 .", Read("000100").ToString());
        Assert.AreEqual("16 foo.example.com. port=53", Read("0010" + Foo + "000300020035").ToString());
        Assert.AreEqual(@"1 foo.example.com. key667=""hello""", Read("0001" + Foo + "029B000568656C6C6F").ToString());
        Assert.AreEqual(@"1 foo.example.com. key667=""hello\210qoo""", Read("0001" + Foo + "029B000968656C6C6FD2716F6F").ToString());
        Assert.AreEqual("1 foo.example.com. ipv6hint=2001:db8::1,2001:db8::53:1",
            Read("0001" + Foo + "0006002020010DB800000000000000000000000120010DB8000000000000000000530001").ToString());
        Assert.AreEqual(@"16 foo.example.org. mandatory=alpn,ipv4hint alpn=""h2,h3-19"" ipv4hint=192.0.2.1",
            Read("0010" + FooOrg + "0000000400010004" + "000100090268320568332D3139" + "00040004C0000201").ToString());
        // The presentation form that the RFC itself uses for this value.
        Assert.AreEqual(@"16 foo.example.org. alpn=""f\\\\oo\\,bar,h2""", Read("0010" + FooOrg + "0001000C08665C6F6F2C626172026832").ToString());
    }

    [TestMethod]
    [DataRow("1 foo.example.com. ( key123=abc key123=def )", DisplayName = "D.3: the same key twice")]
    [DataRow("1 foo.example.com. mandatory", DisplayName = "D.3: mandatory without a value")]
    [DataRow("1 foo.example.com. alpn", DisplayName = "D.3: alpn without a value")]
    [DataRow("1 foo.example.com. port", DisplayName = "D.3: port without a value")]
    [DataRow("1 foo.example.com. ipv4hint", DisplayName = "D.3: ipv4hint without a value")]
    [DataRow("1 foo.example.com. ipv6hint", DisplayName = "D.3: ipv6hint without a value")]
    [DataRow("1 foo.example.com. no-default-alpn=abc", DisplayName = "D.3: no-default-alpn with a value")]
    [DataRow("1 foo.example.com. mandatory=key123", DisplayName = "D.3: mandatory key that the record does not have")]
    [DataRow("1 foo.example.com. mandatory=mandatory", DisplayName = "D.3: mandatory lists itself")]
    [DataRow("1 foo.example.com. ( mandatory=key123,key123 key123=abc )", DisplayName = "D.3: mandatory names a key twice")]
    [DataRow("1 foo.example.com. mandatory=", DisplayName = "mandatory with an empty value")]
    [DataRow("1 foo.example.com. alpn=", DisplayName = "alpn with an empty value")]
    [DataRow("1 foo.example.com. alpn=\"\"", DisplayName = "alpn with an empty quoted value")]
    [DataRow("1 foo.example.com. alpn=h2,,h3", DisplayName = "alpn with an empty identifier in the middle")]
    [DataRow("1 foo.example.com. alpn=h2,", DisplayName = "alpn with an empty identifier at the end")]
    [DataRow("1 foo.example.com. alpn=,h2", DisplayName = "alpn with an empty identifier at the start")]
    [DataRow(@"1 foo.example.com. alpn=""h2\\""", DisplayName = "alpn with a backslash at the end of the list")]
    [DataRow(@"1 foo.example.com. alpn=""h\\2""", DisplayName = "alpn with an escape that the list does not define")]
    [DataRow("1 foo.example.com. port=", DisplayName = "port with an empty value")]
    [DataRow("1 foo.example.com. port=65536", DisplayName = "port above 16 bits")]
    [DataRow("1 foo.example.com. port=http", DisplayName = "port that is not a number")]
    [DataRow("1 foo.example.com. port=-1", DisplayName = "negative port")]
    [DataRow("1 foo.example.com. port=53 port=54", DisplayName = "port twice")]
    [DataRow("1 foo.example.com. ipv4hint=2001:db8::1", DisplayName = "IPv6 address in ipv4hint")]
    [DataRow("1 foo.example.com. ipv6hint=192.0.2.1", DisplayName = "IPv4 address in ipv6hint")]
    [DataRow("1 foo.example.com. ipv4hint=192.0.2", DisplayName = "ipv4hint with three numbers")]
    [DataRow("1 foo.example.com. ipv6hint=[2001:db8::1]", DisplayName = "ipv6hint with brackets")]
    [DataRow("1 foo.example.com. ech=***", DisplayName = "ech that is not base64")]
    [DataRow("1 foo.example.com. unknownkey=1", DisplayName = "unknown key name")]
    [DataRow("1 foo.example.com. key65536=1", DisplayName = "key number above 16 bits")]
    [DataRow("1 foo.example.com. key=1", DisplayName = "key without a number")]
    [DataRow("1 foo.example.com. =1", DisplayName = "value without a key")]
    [DataRow("1 foo.example.com. mandatory=unknownkey", DisplayName = "mandatory with an unknown key name")]
    [DataRow("1", DisplayName = "no target")]
    [DataRow("", DisplayName = "empty")]
    [DataRow("65536 .", DisplayName = "priority above 16 bits")]
    [DataRow("one .", DisplayName = "priority that is not a number")]
    [DataRow("1 foo..example.", DisplayName = "target with an empty label")]
    public void Parse_InvalidText_Throws(string text)
    {
        Assert.ThrowsExactly<DnsFormatException>(() => DnsRecordData.Parse(DnsRecordType.SVCB, text));
        Assert.ThrowsExactly<DnsFormatException>(() => DnsRecordData.Parse(DnsRecordType.HTTPS, text));
    }

    [TestMethod]
    public void Parse_AlpnIdentifierOf256Octets_Throws()
    {
        Assert.ThrowsExactly<DnsFormatException>(() => DnsRecordData.Parse(DnsRecordType.HTTPS, "1 . alpn=" + new string('a', 256)));
        SvcbRecordData ok = Parse("1 . alpn=" + new string('a', 255), DnsRecordType.HTTPS);
        Assert.HasCount(1, ok.Alpn);
        Assert.AreEqual(255, ok.Alpn[0].Length);
    }

    [TestMethod]
    public void Properties_OfAServiceModeRecord()
    {
        SvcbRecordData data = Parse(
            @"1 svc.example.net. alpn=""h2,h3"" no-default-alpn port=8443 ipv4hint=192.0.2.1,192.0.2.2 ipv6hint=2001:db8::1,2001:db8::2 ech=""AQIDBA=="" key65000=""opaque""",
            DnsRecordType.HTTPS);
        Assert.AreEqual(DnsRecordType.HTTPS, data.Type);
        Assert.AreEqual((ushort)1, data.Priority);
        Assert.AreEqual(DnsName.Parse("svc.example.net"), data.Target);
        CollectionAssert.AreEqual(new[] { "h2", "h3" }, data.Alpn.ToArray());
        Assert.AreEqual((ushort)8443, data.Port);
        CollectionAssert.AreEqual(new[] { IPAddress.Parse("192.0.2.1"), IPAddress.Parse("192.0.2.2") }, data.IPv4Hints.ToArray());
        CollectionAssert.AreEqual(new[] { IPAddress.Parse("2001:db8::1"), IPAddress.Parse("2001:db8::2") }, data.IPv6Hints.ToArray());
        CollectionAssert.AreEqual(
            new[] { SvcParamKey.Alpn, SvcParamKey.NoDefaultAlpn, SvcParamKey.Port, SvcParamKey.IPv4Hint, SvcParamKey.Ech, SvcParamKey.IPv6Hint, (SvcParamKey)65000 },
            data.Parameters.Keys.ToArray());
        H.AssertBytes(H.Hex("026832026833"), data.Parameters[SvcParamKey.Alpn]);
        Assert.IsEmpty(data.Parameters[SvcParamKey.NoDefaultAlpn]);
        H.AssertBytes(H.Hex("20FB"), data.Parameters[SvcParamKey.Port]);
        H.AssertBytes(H.Hex("C0000201C0000202"), data.Parameters[SvcParamKey.IPv4Hint]);
        H.AssertBytes(H.Hex("01020304"), data.Parameters[SvcParamKey.Ech]);
        H.AssertBytes("opaque"u8, data.Parameters[(SvcParamKey)65000]);
        Assert.AreEqual(
            @"1 svc.example.net. alpn=""h2,h3"" no-default-alpn port=8443 ipv4hint=192.0.2.1,192.0.2.2 ech=""AQIDBA=="" ipv6hint=2001:db8::1,2001:db8::2 key65000=""opaque""",
            data.ToString());
    }

    [TestMethod]
    public void Properties_OfAnAliasModeRecord_AreEmpty()
    {
        SvcbRecordData data = Parse("0 pool.svc.example.");
        Assert.AreEqual((ushort)0, data.Priority);
        Assert.AreEqual(DnsName.Parse("pool.svc.example"), data.Target);
        Assert.IsEmpty(data.Parameters);
        Assert.IsEmpty(data.Alpn);
        Assert.IsNull(data.Port);
        Assert.IsEmpty(data.IPv4Hints);
        Assert.IsEmpty(data.IPv6Hints);
    }

    [TestMethod]
    public void Parse_KeysInAnyOrder_AreSortedOnTheWire()
    {
        SvcbRecordData a = Parse("1 . port=443 alpn=h2 key700=x ipv4hint=192.0.2.1");
        SvcbRecordData b = Parse("1 . ipv4hint=192.0.2.1 key700=x alpn=h2 port=443");
        Assert.AreEqual(a, b);
        H.AssertBytes(a.ToArray(), b.ToArray());
        Assert.AreEqual(@"1 . alpn=""h2"" port=443 ipv4hint=192.0.2.1 key700=""x""", a.ToString());
        H.AssertBytes(H.Hex("0001" + "00" + "00010003026832" + "0003000201BB" + "00040004C0000201" + "02BC000178"), a.ToArray());
    }

    [TestMethod]
    public void Parse_KeyNames_AreCaseInsensitive_AndAllRegisteredNamesAreKnown()
    {
        SvcbRecordData data = Parse(
            @"1 . MANDATORY=ALPN Alpn=h2 No-Default-Alpn PORT=1 IPv4Hint=192.0.2.1 ECH=AQID IPv6Hint=::1 DohPath=/dns-query{?dns} OHTTP Tls-Supported-Groups=""\000\029"" KEY10=x");
        CollectionAssert.AreEqual(Enumerable.Range(0, 11).Select(i => (SvcParamKey)i).ToArray(), data.Parameters.Keys.ToArray());
        Assert.AreEqual(
            @"1 . mandatory=alpn alpn=""h2"" no-default-alpn port=1 ipv4hint=192.0.2.1 ech=""AQID"" ipv6hint=::1 dohpath=""/dns-query{?dns}"" ohttp tls-supported-groups=""\000\029"" key10=""x""",
            data.ToString());
        Assert.AreEqual(data, Parse(data.ToString()));
    }

    [TestMethod]
    public void UnregisteredKey_WithoutValue_AndWithEmptyValue_AreTheSame()
    {
        SvcbRecordData a = Parse("1 . key667");
        SvcbRecordData b = Parse("1 . key667=");
        SvcbRecordData c = Parse("1 . key667=\"\"");
        H.AssertBytes(H.Hex("000100" + "029B0000"), a.ToArray());
        Assert.AreEqual(a, b);
        Assert.AreEqual(a, c);
        Assert.AreEqual("1 . key667", a.ToString());
    }

    [TestMethod]
    public void Alpn_IdentifiersWithSpecialOctets_RoundTripThroughPresentation()
    {
        byte[][] ids =
        [
            "h2"u8.ToArray(), "a,b"u8.ToArray(), "c\\d"u8.ToArray(), "e\"f"u8.ToArray(), "g h"u8.ToArray(), [0x00, 0xFF, 0x7F], Encoding.UTF8.GetBytes("é"),
            ",,"u8.ToArray(), "\\\\"u8.ToArray(), ";("u8.ToArray(),
        ];
        var value = new List<byte>();
        foreach (byte[] id in ids)
        {
            value.Add((byte)id.Length);
            value.AddRange(id);
        }
        var data = new SvcbRecordData(DnsRecordType.HTTPS, 1, DnsName.Root, [new(SvcParamKey.Alpn, value.ToArray())]);
        string text = data.ToString();
        SvcbRecordData parsed = Parse(text, DnsRecordType.HTTPS);
        H.AssertBytes(value.ToArray(), parsed.Parameters[SvcParamKey.Alpn], text);
        Assert.AreEqual(text, parsed.ToString());
        Assert.HasCount(ids.Length, parsed.Alpn);
        Assert.AreEqual("a,b", parsed.Alpn[1]);
        Assert.AreEqual("c\\d", parsed.Alpn[2]);
        Assert.AreEqual("e\"f", parsed.Alpn[3]);

        // And inside a complete record line.
        DnsRecord record = DnsRecord.Parse(new DnsRecord("example.com", 60, data).ToString());
        Assert.AreEqual(data, record.Data);
    }

    [TestMethod]
    public void Constructor_SortsParameters_AndRejectsDuplicates()
    {
        var data = new SvcbRecordData(DnsRecordType.SVCB, 2, "svc.example.com",
        [
            new(SvcParamKey.Port, [0x01, 0xBB]),
            new(SvcParamKey.Alpn, [2, (byte)'h', (byte)'3']),
        ]);
        CollectionAssert.AreEqual(new[] { SvcParamKey.Alpn, SvcParamKey.Port }, data.Parameters.Keys.ToArray());
        Assert.AreEqual(@"2 svc.example.com. alpn=""h3"" port=443", data.ToString());
        Assert.AreEqual((ushort)443, data.Port);

        Assert.ThrowsExactly<ArgumentException>(() => new SvcbRecordData(DnsRecordType.SVCB, 1, DnsName.Root,
            [new(SvcParamKey.Port, [0, 53]), new(SvcParamKey.Port, [0, 54])]));
        Assert.IsEmpty(new SvcbRecordData(DnsRecordType.SVCB, 0, DnsName.Root).Parameters);
        Assert.IsEmpty(new SvcbRecordData(DnsRecordType.SVCB, 0, DnsName.Root, null).Parameters);
    }

    [TestMethod]
    [DataRow(SvcParamKey.Port, "01", DisplayName = "port of 1 octet")]
    [DataRow(SvcParamKey.Port, "", DisplayName = "empty port")]
    [DataRow(SvcParamKey.Alpn, "", DisplayName = "empty alpn")]
    [DataRow(SvcParamKey.Alpn, "00", DisplayName = "alpn with an empty identifier")]
    [DataRow(SvcParamKey.Alpn, "0368", DisplayName = "alpn identifier longer than the value")]
    [DataRow(SvcParamKey.NoDefaultAlpn, "00", DisplayName = "no-default-alpn with a value")]
    [DataRow(SvcParamKey.IPv4Hint, "C00002", DisplayName = "ipv4hint of 3 octets")]
    [DataRow(SvcParamKey.IPv4Hint, "", DisplayName = "empty ipv4hint")]
    [DataRow(SvcParamKey.IPv6Hint, "C0000201", DisplayName = "ipv6hint of 4 octets")]
    [DataRow(SvcParamKey.Mandatory, "", DisplayName = "empty mandatory")]
    [DataRow(SvcParamKey.Mandatory, "0000", DisplayName = "mandatory lists itself")]
    [DataRow(SvcParamKey.Mandatory, "0003", DisplayName = "mandatory key that the record does not have")]
    [DataRow(SvcParamKey.Mandatory, "00", DisplayName = "mandatory of 1 octet")]
    public void Constructor_ValueInTheWrongFormat_Throws(SvcParamKey key, string valueHex)
    {
        Assert.ThrowsExactly<ArgumentException>(() => new SvcbRecordData(DnsRecordType.HTTPS, 1, DnsName.Root, [new(key, H.Hex(valueHex))]));
    }

    [TestMethod]
    public void Constructor_NullValue_Throws()
    {
        Assert.ThrowsExactly<ArgumentException>(() => new SvcbRecordData(DnsRecordType.HTTPS, 1, DnsName.Root, [new(SvcParamKey.Ohttp, null!)]));
    }

    [TestMethod]
    public void UnregisteredKeys_AcceptAnyValue()
    {
        byte[] value = new byte[300];
        new Random(5).NextBytes(value);
        var data = new SvcbRecordData(DnsRecordType.SVCB, 1, DnsName.Root, [new((SvcParamKey)65534, value), new(SvcParamKey.DohPath, []), new(SvcParamKey.Ech, [])]);
        SvcbRecordData read = Assert.IsInstanceOfType<SvcbRecordData>(DnsRecordData.Read(DnsRecordType.SVCB, data.ToArray()));
        H.AssertBytes(value, read.Parameters[(SvcParamKey)65534]);
        SvcbRecordData parsed = Parse(read.ToString());
        Assert.AreEqual(data, parsed);
        H.AssertBytes(data.ToArray(), parsed.ToArray());
    }

    [TestMethod]
    public void Target_IsNeverCompressed_AndACompressedTargetIsStillRead()
    {
        // Sender side: the target shares a suffix with the owner but is written in full.
        var message = new DnsMessage { Id = 1, IsResponse = true };
        message.Questions.Add(new DnsQuestion("example.com", DnsRecordType.HTTPS));
        message.Answers.Add(DnsRecord.Parse("example.com. 300 IN HTTPS 1 svc.example.com. alpn=h2"));
        byte[] wire = message.ToArray();
        List<M.RecordInfo> records = M.Records(wire);
        Assert.AreEqual("0001" + "03737663076578616D706C6503636F6D00" + "00010003026832", records[0].DataHex);

        // Receiver side: a pointer in the target is tolerated.
        byte[] hostile = M.Build((ref DnsMessageWriter w) =>
        {
            Assert.IsTrue(w.TryAddQuestion(H.Wire("example.com"), DnsRecordType.HTTPS));
            Assert.IsTrue(w.TryAddRecord(DnsSection.Answer, H.Wire("example.com"), DnsRecordType.HTTPS, DnsClass.IN, 300, H.Hex("0001" + "03737663C00C" + "00010003026832")));
        });
        DnsMessage parsed = DnsMessage.Parse(hostile);
        SvcbRecordData data = Assert.IsInstanceOfType<SvcbRecordData>(parsed.Answers[0].Data);
        Assert.AreEqual(DnsName.Parse("svc.example.com"), data.Target);
        Assert.AreEqual("1 svc.example.com. alpn=\"h2\"", data.ToString());
        // Written again, the target is in full.
        Assert.AreEqual("0001" + "03737663076578616D706C6503636F6D00" + "00010003026832", M.Records(parsed.ToArray())[0].DataHex);
    }

    [TestMethod]
    public void Equality_IgnoresTheCaseOfTheTarget_ButNotTheType()
    {
        Assert.AreEqual(Parse("1 SVC.Example.COM. port=1"), Parse("1 svc.example.com. port=1"));
        Assert.AreNotEqual<DnsRecordData>(Parse("1 svc.example.com. port=1"), Parse("1 svc.example.com. port=1", DnsRecordType.HTTPS));
        Assert.AreNotEqual<DnsRecordData>(Parse("1 svc.example.com. port=1"), Parse("2 svc.example.com. port=1"));
        Assert.AreNotEqual<DnsRecordData>(Parse("1 svc.example.com. port=1"), Parse("1 svc.example.com. port=2"));
    }
}
