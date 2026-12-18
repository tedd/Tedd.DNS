namespace Tedd.DNS.ZoneFiles.Tests;

/// <summary>The zone file parser: the master file format of RFC 1035 section 5 with the additions of BIND.</summary>
[TestClass]
public sealed class DnsZoneFileTests
{
    private static string Line(DnsRecord record) => $"{record.Name.ToString(true)} {record.Ttl} {record.Class.ToMnemonic()} {record.Type.ToMnemonic()} {record.Data}";

    private static string[] Lines(DnsZoneFile file) => [.. file.Records.Select(Line)];

    private static void AssertNoErrors(DnsZoneFile file) => Assert.IsTrue(file.Success, string.Join("; ", file.Errors));

    [TestMethod]
    public void AZoneFileInTheStyleOfBindIsParsed()
    {
        const string text = """
            ; The zone example.com, as a BIND server has it.
            $ORIGIN example.com.
            $TTL 1h
            @       IN  SOA   ns1 hostmaster.example.com. (
                              2026120801 ; serial
                              1d         ; refresh
                              2h         ; retry
                              4w         ; expire
                              300 )      ; minimum
                    IN  NS    ns1
                    IN  NS    ns2.example.net.
                    IN  MX    10 mail
                    300 IN TXT "v=spf1 mx -all" "second; (string)"
            ns1     IN  A     192.0.2.1
            mail    600 IN A  192.0.2.25
                    IN  AAAA  2001:db8::25
            www     CNAME     @
            _sip._tcp IN SRV  0 5 5060 sip
            *.apps  A         192.0.2.80   ; a wildcard
            sub     IN NS     ns.sub
            ns.sub  IN A      192.0.2.53
            """;
        DnsZoneFile file = DnsZoneFile.Parse(text);
        AssertNoErrors(file);
        CollectionAssert.AreEqual(new[]
        {
            "example.com. 3600 IN SOA ns1.example.com. hostmaster.example.com. 2026120801 86400 7200 2419200 300",
            "example.com. 3600 IN NS ns1.example.com.",
            "example.com. 3600 IN NS ns2.example.net.",
            "example.com. 3600 IN MX 10 mail.example.com.",
            "example.com. 300 IN TXT \"v=spf1 mx -all\" \"second; (string)\"",
            "ns1.example.com. 3600 IN A 192.0.2.1",
            "mail.example.com. 600 IN A 192.0.2.25",
            "mail.example.com. 3600 IN AAAA 2001:db8::25",
            "www.example.com. 3600 IN CNAME example.com.",
            "_sip._tcp.example.com. 3600 IN SRV 0 5 5060 sip.example.com.",
            "*.apps.example.com. 3600 IN A 192.0.2.80",
            "sub.example.com. 3600 IN NS ns.sub.example.com.",
            "ns.sub.example.com. 3600 IN A 192.0.2.53",
        }, Lines(file));
        Assert.IsTrue(file.Origin.IsRoot, "The origin at the start is the one that the caller gave.");
        Assert.AreEqual(DnsName.Parse("example.com"), file.Soa!.Name);
        Assert.IsTrue(file.Records[10].Name.IsWildcard);
    }

    [TestMethod]
    public void TheOriginOfTheCallerCompletesRelativeNames()
    {
        const string text = "@ 60 IN SOA ns hostmaster 1 60 60 60 60\nwww 60 IN A 192.0.2.1\nmail.example.org. 60 IN MX 5 mx\n";
        DnsZoneFile file = DnsZoneFile.Parse(text, DnsName.Parse("Example.ORG"));
        AssertNoErrors(file);
        Assert.AreEqual(DnsName.Parse("example.org"), file.Origin);
        CollectionAssert.AreEqual(new[]
        {
            "Example.ORG. 60 IN SOA ns.Example.ORG. hostmaster.Example.ORG. 1 60 60 60 60",
            "www.Example.ORG. 60 IN A 192.0.2.1",
            "mail.example.org. 60 IN MX 5 mx.Example.ORG.",
        }, Lines(file));

        // Without an origin, a relative name is relative to the root, as for a line without a zone file.
        Assert.AreEqual("www. 60 IN A 192.0.2.1", Line(DnsZoneFile.Parse("www 60 IN A 192.0.2.1").Records[0]));
    }

    [TestMethod]
    public void OriginDirectivesChangeTheOriginAndCanBeRelative()
    {
        const string text = """
            $ORIGIN example.com.
            a 60 A 192.0.2.1
            $ORIGIN sub
            a 60 A 192.0.2.2
            @ 60 MX 1 mx
            $ORIGIN other.test.
            a 60 CNAME a.example.com.
            """;
        DnsZoneFile file = DnsZoneFile.Parse(text);
        AssertNoErrors(file);
        CollectionAssert.AreEqual(new[]
        {
            "a.example.com. 60 IN A 192.0.2.1",
            "a.sub.example.com. 60 IN A 192.0.2.2",
            "sub.example.com. 60 IN MX 1 mx.sub.example.com.",
            "a.other.test. 60 IN CNAME a.example.com.",
        }, Lines(file));
    }

    [TestMethod]
    public void ARecordWithoutATtlGetsItFromTheDirectiveThenTheRecordBeforeThenTheSoaRecord()
    {
        // No $TTL: the SOA record has its own minimum, and the records after it have the last TTL that a record gave.
        DnsZoneFile file = DnsZoneFile.Parse("@ SOA ns hm 1 60 60 60 120\na A 192.0.2.1\nb 900 A 192.0.2.2\nc A 192.0.2.3\n", DnsName.Parse("example.com"));
        AssertNoErrors(file);
        CollectionAssert.AreEqual(new uint[] { 120, 120, 900, 900 }, file.Records.Select(r => r.Ttl).ToArray());

        // $TTL wins over the TTL of the record before, and a later $TTL replaces the earlier one.
        file = DnsZoneFile.Parse("$TTL 2h\na 30 A 192.0.2.1\nb A 192.0.2.2\n$TTL 1d\nc A 192.0.2.3\nd 1w2d3h4m5s A 192.0.2.4\n", DnsName.Parse("example.com"));
        AssertNoErrors(file);
        CollectionAssert.AreEqual(new uint[] { 30, 7200, 86400, 788645 }, file.Records.Select(r => r.Ttl).ToArray());

        // Nothing in the file gives a TTL: the value of the caller.
        Assert.AreEqual(77u, DnsZoneFile.Parse("a A 192.0.2.1\n", DnsName.Parse("example.com"), defaultTtl: 77).Records[0].Ttl);
        Assert.AreEqual(3600u, DnsZoneFile.Parse("a A 192.0.2.1\n", DnsName.Parse("example.com")).Records[0].Ttl);
    }

    [TestMethod]
    [DataRow("0", 0u)]
    [DataRow("3600", 3600u)]
    [DataRow("1s", 1u)]
    [DataRow("2m", 120u)]
    [DataRow("1h", 3600u)]
    [DataRow("1H30M", 5400u)]
    [DataRow("1d", 86400u)]
    [DataRow("2W", 1209600u)]
    [DataRow("1w2d3h4m5s", 788645u)]
    [DataRow("1h30", 3630u)]
    [DataRow("4294967295", 4294967295u)]
    public void TimesWithUnitsAreParsed(string text, uint expected)
    {
        Assert.IsTrue(DnsMnemonics.TryParseTtl(text, out uint seconds), text);
        Assert.AreEqual(expected, seconds, text);
    }

    [TestMethod]
    [DataRow("")]
    [DataRow("h")]
    [DataRow("1x")]
    [DataRow("1hh")]
    [DataRow("-1")]
    [DataRow("1.5h")]
    [DataRow("4294967296")]
    [DataRow("7102w")]
    [DataRow("IN")]
    public void TextThatIsNotATimeIsRefused(string text) => Assert.IsFalse(DnsMnemonics.TryParseTtl(text, out _), text);

    [TestMethod]
    public void TheClassAndTheTtlCanHaveEachOrder()
    {
        DnsZoneFile file = DnsZoneFile.Parse("a IN 60 A 192.0.2.1\nb 60 IN A 192.0.2.2\nc CH 60 TXT \"chaos\"\nd 60 TXT \"same class\"\ne IN TXT \"back\"\nf TYPE65280 \\# 2 ABCD\n", DnsName.Parse("example.com"));
        AssertNoErrors(file);
        CollectionAssert.AreEqual(new[]
        {
            "a.example.com. 60 IN A 192.0.2.1",
            "b.example.com. 60 IN A 192.0.2.2",
            "c.example.com. 60 CH TXT \"chaos\"",
            "d.example.com. 60 CH TXT \"same class\"",
            "e.example.com. 60 IN TXT \"back\"",
            "f.example.com. 60 IN TYPE65280 \\# 2 ABCD",
        }, Lines(file));
    }

    [TestMethod]
    public void ParenthesesCommentsQuotationMarksAndLineEndsAreRead()
    {
        // Windows line ends, a byte order mark, tabs, a comment with a parenthesis, and a ";" and a ")" inside quotation marks.
        string text = "﻿$ORIGIN example.com.\r\n\r\n; only a comment (with a parenthesis\r\n\t; a comment after white space\r\n"
            + "@\t60\tIN\tSOA\tns\thm\t(\r\n\t\t1 ; serial (one)\r\n\t\t60 60\r\n\r\n\t\t60 60 ) ; end\r\n"
            + "txt 60 TXT ( \"a;b\" \"c)d\"\r\n  \"e\\\"f\" ) ; three strings\r\n"
            + "esc\\.dot 60 A 192.0.2.1\r\n"
            + "last 60 A 192.0.2.2";
        DnsZoneFile file = DnsZoneFile.Parse(text);
        AssertNoErrors(file);
        CollectionAssert.AreEqual(new[]
        {
            "example.com. 60 IN SOA ns.example.com. hm.example.com. 1 60 60 60 60",
            "txt.example.com. 60 IN TXT \"a;b\" \"c)d\" \"e\\\"f\"",
            "esc\\.dot.example.com. 60 IN A 192.0.2.1",
            "last.example.com. 60 IN A 192.0.2.2",
        }, Lines(file));
        Assert.AreEqual(3, file.Records[2].Name.LabelCount, "An escaped period is a part of the label.");
    }

    [TestMethod]
    public void AnEntryWithAnErrorIsReportedWithItsLineAndTheOthersAreParsed()
    {
        const string text = """
            $ORIGIN example.com.
            good1 60 A 192.0.2.1
            bad1 60 A not-an-address
            bad2 60 NOTATYPE data
            $INCLUDE other.zone
            $UNKNOWN value
            multi 60 TXT ( "one"
                "two" "three" extra-is-fine )
            bad3 60 MX ( 10
                         mail
                         unexpected )
            bad4 60 A
            good2 60 A 192.0.2.2
            $TTL soon
            $ORIGIN
            bad5 60 AAAA 192.0.2.1
            )
            bad6 60 TXT "not closed
            good3 60 A 192.0.2.3
            """;
        DnsZoneFile file = DnsZoneFile.Parse(text);
        Assert.IsFalse(file.Success);
        CollectionAssert.AreEqual(new[] { 3, 4, 5, 6, 9, 12, 14, 15, 16, 17, 18 }, file.Errors.Select(e => e.Line).ToArray(), string.Join("; ", file.Errors));
        CollectionAssert.AreEqual(new[] { "good1.example.com.", "multi.example.com.", "good2.example.com.", "good3.example.com." }, file.Records.Select(r => r.Name.ToString(true)).ToArray());
        Assert.Contains("not-an-address", file.Errors[0].Message);
        Assert.Contains("NOTATYPE", file.Errors[1].Message);
        Assert.Contains("$INCLUDE", file.Errors[2].Message);
        Assert.Contains("$UNKNOWN", file.Errors[3].Message);
        Assert.Contains("unexpected", file.Errors[4].Message);
        Assert.AreEqual("Line 3: " + file.Errors[0].Message, file.Errors[0].ToString());
    }

    [TestMethod]
    public void StructureErrorsAreReported()
    {
        DnsZoneFile open = DnsZoneFile.Parse("a 60 A 192.0.2.1\nb 60 TXT ( \"one\"\n \"two\"\n");
        Assert.HasCount(1, open.Errors);
        Assert.AreEqual(2, open.Errors[0].Line, "The entry with the open parenthesis starts in line 2.");
        Assert.HasCount(1, open.Records);

        DnsZoneFile quote = DnsZoneFile.Parse("a 60 TXT \"open");
        Assert.AreEqual(1, quote.Errors.Single().Line);

        DnsZoneFile noOwner = DnsZoneFile.Parse("  60 A 192.0.2.1\nb 60 A 192.0.2.2\n");
        Assert.AreEqual(1, noOwner.Errors.Single().Line);
        Assert.HasCount(1, noOwner.Records);

        DnsZoneFile longName = DnsZoneFile.Parse($"{new string('a', 60)}.{new string('b', 60)} 60 A 192.0.2.1\n", DnsName.Parse($"{new string('c', 63)}.{new string('d', 63)}.example"));
        Assert.HasCount(1, longName.Errors, "A relative name with the origin can be longer than a domain name.");

        // Text that is not a zone file does not give an endless list.
        DnsZoneFile noise = DnsZoneFile.Parse(string.Concat(Enumerable.Repeat("<html> not a zone file\n", 5000)));
        Assert.HasCount(DnsZoneFile.MaxErrors + 1, noise.Errors);
        Assert.IsEmpty(noise.Records);

        Assert.IsTrue(DnsZoneFile.Parse("").Success);
        Assert.IsEmpty(DnsZoneFile.Parse("\n\n ; nothing\n").Records);
        Assert.ThrowsExactly<ArgumentNullException>(() => DnsZoneFile.Parse(null!));
    }

    [TestMethod]
    public void GenerateMakesOneRecordForEachNumber()
    {
        const string text = """
            $ORIGIN 2.0.192.in-addr.arpa.
            $TTL 300
            $GENERATE 1-3 $ PTR host-$.example.com.
            $GENERATE 10-20/5 ${0,3} IN PTR h${-10,2,x}.example.com.
            $ORIGIN example.com.
            $GENERATE 254-255 dhcp-${0,0,X} 60 A 192.0.2.$
            $GENERATE 7-7 cost TXT "\$$ each"
            """;
        DnsZoneFile file = DnsZoneFile.Parse(text);
        AssertNoErrors(file);
        CollectionAssert.AreEqual(new[]
        {
            "1.2.0.192.in-addr.arpa. 300 IN PTR host-1.example.com.",
            "2.2.0.192.in-addr.arpa. 300 IN PTR host-2.example.com.",
            "3.2.0.192.in-addr.arpa. 300 IN PTR host-3.example.com.",
            "010.2.0.192.in-addr.arpa. 300 IN PTR h00.example.com.",
            "015.2.0.192.in-addr.arpa. 300 IN PTR h05.example.com.",
            "020.2.0.192.in-addr.arpa. 300 IN PTR h0a.example.com.",
            "dhcp-FE.example.com. 60 IN A 192.0.2.254",
            "dhcp-FF.example.com. 60 IN A 192.0.2.255",
            "cost.example.com. 300 IN TXT \"$7 each\"",
        }, Lines(file));

        foreach (string bad in new[]
        {
            "$GENERATE 1-3 $ PTR", "$GENERATE 3-1 $ A 192.0.2.$", "$GENERATE x-3 $ A 192.0.2.$", "$GENERATE 1-3/0 $ A 192.0.2.$", "$GENERATE 1 $ A 192.0.2.$",
            "$GENERATE 0-70000 h$ A 192.0.2.1", "$GENERATE 1-3 h${0,2,z} A 192.0.2.1", "$GENERATE 1-3 h${0 A 192.0.2.1", "$GENERATE 1-300 h$ A 192.0.2.$", "$GENERATE 0-2 h${-1} A 192.0.2.1",
        })
        {
            DnsZoneFile result = DnsZoneFile.Parse(bad, DnsName.Parse("example.com"));
            Assert.HasCount(1, result.Errors, bad);
            Assert.IsEmpty(result.Records, "A directive with an error makes no records: " + bad);
        }
        Assert.HasCount(DnsZoneFile.MaxGenerate, DnsZoneFile.Parse($"$GENERATE 1-{DnsZoneFile.MaxGenerate} h$ 60 A 192.0.2.1", DnsName.Parse("example.com")).Records);
    }

    [TestMethod]
    public void NamesAreParsedWithAnOrigin()
    {
        DnsName origin = DnsName.Parse("example.com");
        Assert.AreEqual("example.com.", DnsName.Parse("@", origin).ToString(true));
        Assert.AreEqual("www.example.com.", DnsName.Parse("www", origin).ToString(true));
        Assert.AreEqual("a.b.example.com.", DnsName.Parse("a.b", origin).ToString(true));
        Assert.AreEqual("www.example.net.", DnsName.Parse("www.example.net.", origin).ToString(true));
        Assert.AreEqual(".", DnsName.Parse(".", origin).ToString(true));
        Assert.AreEqual("a\\..example.com.", DnsName.Parse("a\\.", origin).ToString(true), "An escaped period at the end does not make the name complete.");
        Assert.AreEqual("a\\\\.", DnsName.Parse("a\\\\.", origin).ToString(true), "An escaped backslash before the period does.");
        Assert.AreEqual("www.", DnsName.Parse("www", DnsName.Root).ToString(true));
        Assert.AreEqual("*.example.com.", DnsName.Parse("*", origin).ToString(true));
        Assert.IsFalse(DnsName.TryParse("", origin, out _));
        Assert.IsFalse(DnsName.TryParse("a..b", origin, out _));
        Assert.IsFalse(DnsName.TryParse(new string('a', 64), origin, out _));
        Assert.IsTrue(DnsName.TryParse($"{new string('a', 63)}.{new string('b', 63)}.{new string('c', 63)}.{new string('d', 49)}", origin, out DnsName longest));
        Assert.AreEqual(DnsName.MaxWireLength, longest.WireLength);
        Assert.IsFalse(DnsName.TryParse($"{new string('a', 63)}.{new string('b', 63)}.{new string('c', 63)}.{new string('d', 50)}", origin, out _));
        Assert.ThrowsExactly<DnsFormatException>(() => DnsName.Parse("a..b", origin));
    }

    [TestMethod]
    public void RecordDataIsParsedWithAnOrigin()
    {
        DnsName origin = DnsName.Parse("example.com");
        Assert.AreEqual("10 mail.example.com.", DnsRecordData.Parse(DnsRecordType.MX, "10 mail", origin).ToString());
        Assert.AreEqual("10 example.com.", DnsRecordData.Parse(DnsRecordType.MX, "10 @", origin).ToString());
        Assert.AreEqual("10 mail.example.net.", DnsRecordData.Parse(DnsRecordType.MX, "10 mail.example.net.", origin).ToString());
        Assert.AreEqual("ns.example.com. hm.example.com. 7 3600 600 604800 60", DnsRecordData.Parse(DnsRecordType.SOA, "ns hm 7 1h 10m 1w 60", origin).ToString());
        Assert.AreEqual("0 0 443 web.example.com.", DnsRecordData.Parse(DnsRecordType.SRV, "0 0 443 web", origin).ToString());
        Assert.AreEqual("1 web.example.com. alpn=\"h2\"", DnsRecordData.Parse(DnsRecordType.HTTPS, "1 web alpn=h2", origin).ToString());
        Assert.AreEqual("10 3 0 gw.example.com.", DnsRecordData.Parse(DnsRecordType.IPSECKEY, "10 3 0 gw", origin).ToString());
        Assert.AreEqual("10 0 3 relay.example.com.", DnsRecordData.Parse(DnsRecordType.AMTRELAY, "10 0 3 relay", origin).ToString());
        Assert.AreEqual("mbox.example.com. txt.example.com.", DnsRecordData.Parse(DnsRecordType.RP, "mbox txt", origin).ToString());

        // Without an origin each name is complete, as before.
        Assert.AreEqual("10 mail.", DnsRecordData.Parse(DnsRecordType.MX, "10 mail").ToString());
        Assert.AreEqual("ns. hm. 7 3600 600 604800 60", DnsRecordData.Parse(DnsRecordType.SOA, "ns hm 7 1h 10m 1w 60", DnsName.Root).ToString());
        Assert.ThrowsExactly<DnsFormatException>(() => DnsRecordData.Parse(DnsRecordType.SOA, "ns hm 7 1h 10m 1w 60"), "The units belong to a zone file only.");
        Assert.ThrowsExactly<DnsFormatException>(() => DnsRecordData.Parse(DnsRecordType.SOA, "ns hm 1h 60 60 60 60", origin), "The serial number has no unit.");
        Assert.AreEqual("mail. 3600 IN MX 10 mx.", Line(DnsRecord.Parse("mail IN MX 10 mx")));
    }

    [TestMethod]
    public void ParseZone_WithoutOrigin_DiscoversOriginFromSoaAndParsesAllRecords()
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine("$ORIGIN probe.example.");
        sb.AppendLine("$TTL 300");
        sb.AppendLine("@ IN SOA ns1.probe.example. admin.probe.example. 1 3600 600 86400 60");
        sb.AppendLine("@ IN NS ns1.probe.example.");
        for (int i = 0; i < 500; i++)
            sb.AppendLine($"h{i} IN A 192.0.2.{i % 250 + 1}");

        DnsZoneFile zone = DnsZoneFile.ParseZone(sb.ToString());
        AssertNoErrors(zone);
        Assert.AreEqual(DnsName.Parse("probe.example"), zone.Origin);
        Assert.AreEqual(DnsZoneNameSource.File, zone.NameSource);
        Assert.HasCount(502, zone.Records);
        Assert.AreEqual("h499.probe.example.", zone.Records[^1].Name.ToString(true));

        // Zone without SOA or origin still fails cleanly.
        DnsZoneFile missingSoa = DnsZoneFile.ParseZone("www IN A 192.0.2.1\n");
        Assert.IsFalse(missingSoa.Success);
    }
}
