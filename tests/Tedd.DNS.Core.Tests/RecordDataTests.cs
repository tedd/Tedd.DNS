using System.Text;

namespace Tedd.DNS.Core.Tests;

/// <summary>
/// Presentation and wire format of every record type the library has a format for.
/// The examples come from the RFC that defines each type where the RFC has one.
/// </summary>
[TestClass]
public sealed class RecordDataTests
{
    private sealed record Example(DnsRecordType Type, string Text, string? Canonical = null, string? Wire = null);

    /// <summary>Writes a presentation example with apostrophes in place of quotation marks.</summary>
    private static string Q(string text) => text.Replace('\'', '"');

    // RFC 4034 section 2.3: the example.com zone key. Its key tag, 2642, is the one the RRSIG of section 3.3 names.
    internal const string Rfc4034Key =
        "AQPSKmynfzW4kyBv015MUG2DeIQ3Cbl+BBZH4b/0PY1kxkmvHjcZc8nokfzj31GajIQKY+5CptLr3buXA10hWqTkF7H6RfoRqXQeogmMHfpftf6zMv1LyBUgia7za6ZEzOJBOztyvhjL742iU/TpPSEDhm2SNKLijfUppn1UaNvv4w==";

    // RFC 4034 section 3.3.
    internal const string Rfc4034Signature =
        "oJB1W6WNGv+ldvQ3WDG0MQkg5IEhjRip8WTrPYGv07h108dUKGMeDPKijVCHX3DDKdfb+v6oB9wfuh3DTJXUAfI/M0zmO/zz8bW0Rznl8O3tGNazPwQKkRN20XPXV6nwwfoXmJQbsLNrLfkGJ5D6fwFm8nN+6pBzeDQfsS3Ap3o=";

    // RFC 4025 section 3.2.
    private const string IpsecKey = "AQNRU3mG7TVTO2BkR47usntb102uFJtugbo6BSGvgqt4AQ==";

    // RFC 8005 section 6.
    private const string HipKey =
        "AwEAAbdxyhNuSutc5EMzxTs9LBPCIkOFH8cIvM4p9+LrV4e19WzK00+CI6zBCQTdtWsuxKbWIy87UOoJTwkUs7lBu+Upr1gsNrut79ryra+bSRGQb1slImA8YVJyuIDsj7kwzG7jnERNqnWxZ48AWkskmdHaVDP4BcelrTI3rMXdXF5D";

    private const string Sha384 = "FEBE3D4CE2EC2FFA4BA99D46CD69D6D29711E55217057BEE7EB1A7B641A47BA7FED2DD5B97AE499FAFA4F22C6BD647DE";
    private const string Sha256 = "D2ABDE240D7CD3EE6B4B28C54DF034B97983A1D16E8A410E4561CB106618E971";
    private const string Sha512 = "92003BA34942DC74152E2F2C408D29ECA5A520E7F2E06BB944F4DCA346BAF63C1B177615D466F6C4B71C216A50292BD58C9EBDD2F74E38FE51FFD48C43326CBC";
    private const string Sixteen = "AQIDBAUGBwgJCgsMDQ4PEA==";

    private static readonly Example[] s_examples =
    [
        // ---- RFC 1035 ----
        new(DnsRecordType.A, "192.0.2.1", "192.0.2.1", "C0000201"),
        new(DnsRecordType.A, "255.255.255.255", "255.255.255.255", "FFFFFFFF"),
        new(DnsRecordType.A, "0.0.0.0", "0.0.0.0", "00000000"),
        new(DnsRecordType.AAAA, "2001:0DB8:0:0:0:0:0:1", "2001:db8::1", "20010DB8000000000000000000000001"),
        new(DnsRecordType.AAAA, "::", "::", "00000000000000000000000000000000"),
        new(DnsRecordType.AAAA, "::ffff:192.0.2.1", null, "00000000000000000000FFFFC0000201"),
        new(DnsRecordType.AAAA, "fe80::1ff:fe23:4567:890a", "fe80::1ff:fe23:4567:890a"),
        new(DnsRecordType.NS, "ns1.example.com.", "ns1.example.com.", "036E7331076578616D706C6503636F6D00"),
        new(DnsRecordType.NS, "ns1.example.com", "ns1.example.com."),
        new(DnsRecordType.NS, ".", ".", "00"),
        new(DnsRecordType.CNAME, "host.example.com.", "host.example.com."),
        new(DnsRecordType.PTR, "host.example.com.", "host.example.com."),
        new(DnsRecordType.DNAME, "example.net.", "example.net.", "076578616D706C65036E657400"),
        new(DnsRecordType.MD, "mail.example.com."),
        new(DnsRecordType.MF, "mail.example.com."),
        new(DnsRecordType.MB, "mailbox.example.com."),
        new(DnsRecordType.MG, "group.example.com."),
        new(DnsRecordType.MR, "renamed.example.com."),
        new(DnsRecordType.NSAPPTR, "foo.nsap.example.com."),
        new(DnsRecordType.SOA, "ns1.example.com. hostmaster.example.com. 2024010101 7200 3600 1209600 3600",
            "ns1.example.com. hostmaster.example.com. 2024010101 7200 3600 1209600 3600"),
        new(DnsRecordType.SOA, "ns1.example.com. hostmaster.example.com. (\n    2024010101 ; serial\n    7200       ; refresh\n    3600 1209600 3600 )",
            "ns1.example.com. hostmaster.example.com. 2024010101 7200 3600 1209600 3600"),
        new(DnsRecordType.SOA, ". . 0 0 0 0 0", ". . 0 0 0 0 0", "0000" + "00000000" + "00000000" + "00000000" + "00000000" + "00000000"),
        new(DnsRecordType.SOA, "a.root-servers.net. nstld.verisign-grs.com. 4294967295 1800 900 604800 86400"),
        new(DnsRecordType.MX, "10 mail.example.com.", "10 mail.example.com.", "000A046D61696C076578616D706C6503636F6D00"),
        new(DnsRecordType.MX, "0 .", "0 .", "000000"),
        new(DnsRecordType.MX, "65535 mail.example.com."),
        new(DnsRecordType.TXT, Q("'v=spf1 include:_spf.example.com ~all'"), Q("'v=spf1 include:_spf.example.com ~all'")),
        new(DnsRecordType.TXT, Q("'first' 'second string'"), Q("'first' 'second string'"), "056669727374" + "0D7365636F6E6420737472696E67"),
        new(DnsRecordType.TXT, "unquoted", Q("'unquoted'"), "08756E71756F746564"),
        new(DnsRecordType.TXT, Q(@"'quote \' backslash \\ tab \009 high \255'"), Q(@"'quote \' backslash \\ tab \009 high \255'")),
        new(DnsRecordType.TXT, Q("''"), Q("''"), "00"),
        new(DnsRecordType.TXT, Q("'bl\u00E5b\u00E6r'"), Q(@"'bl\195\165b\195\166r'"), "08626CC3A562C3A672"),
        new(DnsRecordType.TXT, Q("'semi;colon' 'paren(theses)'"), Q("'semi;colon' 'paren(theses)'")),

        // ---- Text types ----
        new(DnsRecordType.SPF, Q("'v=spf1 +mx a:colo.example.com/28 -all'")),
        new(DnsRecordType.AVC, Q("'app-name:WOLFGANG|app-class:OAM'")),
        new(DnsRecordType.NINFO, Q("'status: testing' 'contact: noc@example.com'")),
        new(DnsRecordType.RESINFO, Q("'qnamemin' 'exterr=15-17' 'infourl=https://resolver.example.com/guide'")),
        new(DnsRecordType.WALLET, Q("'BTC' 'bc1qexampleexampleexample'")),
        new(DnsRecordType.CLA, Q("'TCP-v4-v6'")),

        // ---- RFC 2782 ----
        new(DnsRecordType.SRV, "0 5 5060 sipserver.example.com.", "0 5 5060 sipserver.example.com.",
            "0000" + "0005" + "13C4" + "09736970736572766572076578616D706C6503636F6D00"),
        new(DnsRecordType.SRV, "0 0 0 .", "0 0 0 .", "00000000000000"),
        new(DnsRecordType.SRV, "65535 65535 65535 old-slow-box.example.com."),

        // ---- RFC 1876 ----
        new(DnsRecordType.LOC, "42 21 54 N 71 06 18 W -24m 30m", "42 21 54.000 N 71 6 18.000 W -24.00m 30.00m 10000.00m 10.00m",
            "00331613" + "89172DD0" + "70BE15F0" + "00988D20"),
        new(DnsRecordType.LOC, "42 21 43.952 N 71 5 6.344 W -24m 1m 200m", "42 21 43.952 N 71 5 6.344 W -24.00m 1.00m 200.00m 10.00m"),
        new(DnsRecordType.LOC, "52 14 05 N 00 08 50 E 10m", "52 14 5.000 N 0 8 50.000 E 10.00m 1.00m 10000.00m 10.00m"),
        new(DnsRecordType.LOC, "32 7 19 S 116 2 25 E 10m", "32 7 19.000 S 116 2 25.000 E 10.00m 1.00m 10000.00m 10.00m"),
        new(DnsRecordType.LOC, "42 21 28.764 N 71 00 51.617 W -44m 2000m", "42 21 28.764 N 71 0 51.617 W -44.00m 2000.00m 10000.00m 10.00m"),
        new(DnsRecordType.LOC, "0 N 0 E 0m", "0 0 0.000 N 0 0 0.000 E 0.00m 1.00m 10000.00m 10.00m", "00121613" + "80000000" + "80000000" + "00989680"),
        new(DnsRecordType.LOC, "90 S 180 W 8848.86m 90000000m 90000000m 90000000m", "90 0 0.000 S 180 0 0.000 W 8848.86m 90000000.00m 90000000.00m 90000000.00m"),

        // ---- RFC 3123 ----
        new(DnsRecordType.APL, "1:192.168.32.0/21 !1:192.168.38.0/28", "1:192.168.32.0/21 !1:192.168.38.0/28",
            "0001" + "15" + "03" + "C0A820" + "0001" + "1C" + "83" + "C0A826"),
        new(DnsRecordType.APL, "1:192.168.42.0/26 1:192.168.42.64/26 !1:192.168.42.128/25"),
        new(DnsRecordType.APL, "1:127.0.0.1/32 1:172.16.64.0/22"),
        new(DnsRecordType.APL, "1:224.0.0.0/4 2:FF00:0:0:0:0:0:0:0/8", "1:224.0.0.0/4 2:ff00::/8", "0001" + "04" + "01" + "E0" + "0002" + "08" + "01" + "FF"),
        new(DnsRecordType.APL, "1:0.0.0.0/0", "1:0.0.0.0/0", "00010000"),
        new(DnsRecordType.APL, "!2:2001:db8::/32 2:::/0", "!2:2001:db8::/32 2:::/0", "0002" + "20" + "84" + "20010DB8" + "0002" + "00" + "00"),

        // ---- RFC 4025 ----
        new(DnsRecordType.IPSECKEY, "10 1 2 192.0.2.38 " + IpsecKey, "10 1 2 192.0.2.38 " + IpsecKey),
        new(DnsRecordType.IPSECKEY, "10 0 2 . " + IpsecKey, "10 0 2 . " + IpsecKey),
        new(DnsRecordType.IPSECKEY, "10 1 2 192.0.2.3 " + IpsecKey),
        new(DnsRecordType.IPSECKEY, "10 3 2 mygateway.example.com. " + IpsecKey, "10 3 2 mygateway.example.com. " + IpsecKey),
        new(DnsRecordType.IPSECKEY, "10 2 2 2001:0DB8:0:8002::2000:1 " + IpsecKey, "10 2 2 2001:db8:0:8002::2000:1 " + IpsecKey),
        new(DnsRecordType.IPSECKEY, "10 0 0 .", "10 0 0 .", "0A0000"),

        // ---- RFC 8777 ----
        new(DnsRecordType.AMTRELAY, "10 0 1 203.0.113.15", "10 0 1 203.0.113.15", "0A01CB00710F"),
        new(DnsRecordType.AMTRELAY, "10 0 2 2001:db8::15", "10 0 2 2001:db8::15", "0A02" + "20010DB8000000000000000000000015"),
        new(DnsRecordType.AMTRELAY, "128 1 3 amtrelays.example.com.", "128 1 3 amtrelays.example.com.",
            "8083" + "09616D7472656C617973076578616D706C6503636F6D00"),
        new(DnsRecordType.AMTRELAY, "10 0 0 .", "10 0 0 .", "0A00"),
        new(DnsRecordType.AMTRELAY, "0 1 0 .", "0 1 0 .", "0080"),

        // ---- RFC 8005 ----
        new(DnsRecordType.HIP, "2 200100107B1A74DF365639CC39F1D578 " + HipKey, "2 200100107B1A74DF365639CC39F1D578 " + HipKey),
        new(DnsRecordType.HIP, "2 200100107b1a74df365639cc39f1d578 " + HipKey + " rvs1.example.com. rvs2.example.com.",
            "2 200100107B1A74DF365639CC39F1D578 " + HipKey + " rvs1.example.com. rvs2.example.com."),

        // ---- RFC 9460 (more in SvcbRecordTests) ----
        new(DnsRecordType.SVCB, "0 foo.example.com.", "0 foo.example.com.", "0000" + "03666F6F076578616D706C6503636F6D00"),
        new(DnsRecordType.SVCB, "1 . alpn=h2,h3 port=8443", Q("1 . alpn='h2,h3' port=8443")),
        new(DnsRecordType.HTTPS, "1 . alpn=h3", Q("1 . alpn='h3'"), "0001" + "00" + "0001" + "0003" + "026833"),
        new(DnsRecordType.HTTPS, Q("1 svc.example.net. alpn='h2,h3' ipv4hint=192.0.2.1,192.0.2.2 ipv6hint=2001:db8::1 port=443 no-default-alpn"),
            Q("1 svc.example.net. alpn='h2,h3' no-default-alpn port=443 ipv4hint=192.0.2.1,192.0.2.2 ipv6hint=2001:db8::1")),

        // ---- Early types with a field schema ----
        new(DnsRecordType.NULL, "DEADBEEF", "DEADBEEF", "DEADBEEF"),
        new(DnsRecordType.WKS, "10.0.0.1 6 00000140", "10.0.0.1 6 00000140", "0A000001" + "06" + "00000140"),
        new(DnsRecordType.HINFO, Q("'INTEL-386' 'Windows'"), Q("'INTEL-386' 'Windows'"), "09494E54454C2D333836" + "0757696E646F7773"),
        new(DnsRecordType.HINFO, Q("RFC8482 ''"), Q("'RFC8482' ''"), "0752464338343832" + "00"),
        new(DnsRecordType.MINFO, "admin.example.com. errors.example.com.", "admin.example.com. errors.example.com."),
        new(DnsRecordType.RP, "louie.trantor.umd.edu. lam1.people.umd.edu.", "louie.trantor.umd.edu. lam1.people.umd.edu."),
        new(DnsRecordType.RP, ". .", ". .", "0000"),
        new(DnsRecordType.AFSDB, "1 afsdb.example.com.", "1 afsdb.example.com."),
        new(DnsRecordType.X25, "311061700956", Q("'311061700956'"), "0C333131303631373030393536"),
        new(DnsRecordType.ISDN, Q("'150862028003217' '004'"), Q("'150862028003217' '004'")),
        new(DnsRecordType.ISDN, Q("'150862028003217'"), Q("'150862028003217'")),
        new(DnsRecordType.RT, "2 relay.prime.com.", "2 relay.prime.com."),
        new(DnsRecordType.NSAP, "0x47.0005.80.005a00.0000.0001.e133.ffffff000161.00", "47000580005A0000000001E133FFFFFF00016100",
            "47000580005A0000000001E133FFFFFF00016100"),
        new(DnsRecordType.PX, "10 net2.it. PRMD-net2.ADMD-p400.C-it.", "10 net2.it. PRMD-net2.ADMD-p400.C-it."),
        new(DnsRecordType.GPOS, "-32.6882 116.8652 10.0", Q("'-32.6882' '116.8652' '10.0'")),
        new(DnsRecordType.NXT, "medium.foo.tld. 4000000A", "medium.foo.tld. 4000000A"),
        new(DnsRecordType.EID, "E32C6F78163A9348", "E32C6F78163A9348"),
        new(DnsRecordType.NIMLOC, "32251a030067", "32251A030067"),
        new(DnsRecordType.ATMA, "0047000580FFE1000000F21A26D8", "0047000580FFE1000000F21A26D8"),
        new(DnsRecordType.NAPTR, Q(@"100 10 '' '' '!^urn:cid:.+@([^\\.]+\\.)(.*)$!\\2!i' ."), Q(@"100 10 '' '' '!^urn:cid:.+@([^\\.]+\\.)(.*)$!\\2!i' .")),
        new(DnsRecordType.NAPTR, Q("100 50 'a' 'z3950+N2L+N2C' '' cidserver.example.com."), Q("100 50 'a' 'z3950+N2L+N2C' '' cidserver.example.com.")),
        new(DnsRecordType.NAPTR, Q("100 50 's' 'http+N2L+N2C+N2R' '' www.example.com."), null,
            "0064" + "0032" + "0173" + "10687474702B4E324C2B4E32432B4E3252" + "00" + "03777777076578616D706C6503636F6D00"),
        new(DnsRecordType.NAPTR, Q("100 10 u E2U+sip '!^.*$!sip:info@example.com!' ."), Q("100 10 'u' 'E2U+sip' '!^.*$!sip:info@example.com!' .")),
        new(DnsRecordType.KX, "10 kx-host.example.com.", "10 kx-host.example.com."),
        new(DnsRecordType.CERT, "1 12345 8 " + Sixteen, "1 12345 8 " + Sixteen, "0001" + "3039" + "08" + "0102030405060708090A0B0C0D0E0F10"),
        new(DnsRecordType.A6, "0020010DB8000000000000000000000001", "0020010DB8000000000000000000000001"),
        new(DnsRecordType.SINK, "0102AABB", "0102AABB"),
        new(DnsRecordType.UINFO, "48656C6C6F", "48656C6C6F"),
        new(DnsRecordType.UID, "000003E8", "000003E8"),
        new(DnsRecordType.GID, "00000064", "00000064"),
        new(DnsRecordType.UNSPEC, "00FF00FF", "00FF00FF"),

        // ---- DNSSEC: RFC 4034, RFC 5155, RFC 7344, RFC 7477, RFC 8976 ----
        new(DnsRecordType.DS, "60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118", "60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118",
            "EC45" + "05" + "01" + "2BB183AF5F22588179A53B0A98631FAD1A292118"),
        new(DnsRecordType.DS, "60485 5 1 ( 2BB183AF5F22588179A53B0A\n 98631FAD1A292118 )", "60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118"),
        new(DnsRecordType.DS, "20326 8 2 e06d44b80b8f1d39a95c0b0d7c65d08458e880409bbc683457104237c7f8ec8d",
            "20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"),
        new(DnsRecordType.CDS, "0 0 0 00", "0 0 0 00", "0000000000"),
        new(DnsRecordType.CDS, "60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118"),
        new(DnsRecordType.DLV, "60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118"),
        new(DnsRecordType.TA, "60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118"),
        new(DnsRecordType.DNSKEY, "256 3 5 " + Rfc4034Key, "256 3 5 " + Rfc4034Key),
        new(DnsRecordType.DNSKEY, "256 3 5 ( AQPSKmynfzW4kyBv015MUG2DeIQ3\n Cbl+BBZH4b/0PY1kxkmvHjcZc8no\n kfzj31GajIQKY+5CptLr3buXA10h\n WqTkF7H6RfoRqXQeogmMHfpftf6z\n Mv1LyBUgia7za6ZEzOJBOztyvhjL\n 742iU/TpPSEDhm2SNKLijfUppn1U\n aNvv4w== )",
            "256 3 5 " + Rfc4034Key),
        new(DnsRecordType.CDNSKEY, "0 3 0 AA==", "0 3 0 AA==", "0000030000"),
        new(DnsRecordType.CDNSKEY, "257 3 13 " + Sixteen),
        new(DnsRecordType.KEY, "512 255 1 " + Sixteen, "512 255 1 " + Sixteen),
        new(DnsRecordType.RKEY, "0 255 1 " + Sixteen),
        new(DnsRecordType.RRSIG, "A 5 3 86400 20030322173103 20030220173103 2642 example.com. " + Rfc4034Signature,
            "A 5 3 86400 20030322173103 20030220173103 2642 example.com. " + Rfc4034Signature),
        new(DnsRecordType.RRSIG, "TYPE65280 13 2 3600 1048354263 1045762263 65535 example.com. " + Sixteen,
            "TYPE65280 13 2 3600 20030322173103 20030220173103 65535 example.com. " + Sixteen),
        new(DnsRecordType.SIG, "TYPE0 8 0 0 20300101000000 20200101000000 12345 signer.example.com. " + Sixteen,
            "TYPE0 8 0 0 20300101000000 20200101000000 12345 signer.example.com. " + Sixteen),
        new(DnsRecordType.NSEC, "host.example.com. A MX RRSIG NSEC TYPE1234", "host.example.com. A MX RRSIG NSEC TYPE1234",
            "04686F7374076578616D706C6503636F6D00" + "0006400100000003" + "041B000000000000000000000000000000000000000000000000000020"),
        new(DnsRecordType.NSEC, "host.example.com.", "host.example.com.", "04686F7374076578616D706C6503636F6D00"),
        new(DnsRecordType.NSEC, "a.example.com. NSEC RRSIG CAA A", "a.example.com. A RRSIG NSEC CAA"),
        new(DnsRecordType.NSEC3, "1 1 12 aabbccdd 2t7b4g4vsa5smi47k61mv5bv1a22bojr MX DNSKEY NS SOA NSEC3PARAM RRSIG",
            "1 1 12 AABBCCDD 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR NS SOA MX RRSIG DNSKEY NSEC3PARAM"),
        new(DnsRecordType.NSEC3, "1 0 0 - 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR", "1 0 0 - 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR"),
        new(DnsRecordType.NSEC3PARAM, "1 0 12 aabbccdd", "1 0 12 AABBCCDD", "0100000C04AABBCCDD"),
        new(DnsRecordType.NSEC3PARAM, "1 0 0 -", "1 0 0 -", "0100000000"),
        new(DnsRecordType.CSYNC, "66 3 A NS AAAA", "66 3 A NS AAAA", "00000042" + "0003" + "000460000008"),
        new(DnsRecordType.ZONEMD, "2018031900 1 1 " + Sha384, "2018031900 1 1 " + Sha384, "7848B91C" + "01" + "01" + Sha384),
        new(DnsRecordType.DSYNC, "CDS 1 5359 cds-scanner.example.net.", "CDS 1 5359 cds-scanner.example.net."),

        // ---- Security and identity: RFC 4255, RFC 6698, RFC 8162, RFC 4701, RFC 7929, RFC 8659, RFC 7553 ----
        new(DnsRecordType.SSHFP, "2 1 123456789abcdef67890123456789abcdef67890", "2 1 123456789ABCDEF67890123456789ABCDEF67890",
            "0201" + "123456789ABCDEF67890123456789ABCDEF67890"),
        new(DnsRecordType.TLSA, "0 0 1 " + Sha256.ToLowerInvariant(), "0 0 1 " + Sha256, "000001" + Sha256),
        new(DnsRecordType.TLSA, "1 1 2 " + Sha512, "1 1 2 " + Sha512),
        new(DnsRecordType.SMIMEA, "3 0 1 " + Sha256, "3 0 1 " + Sha256),
        new(DnsRecordType.DHCID, "AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA=", "AAIBY2/AuCccgoJbsaxcQc9TUapptP69lOjxfNuVAA2kjEA="),
        new(DnsRecordType.OPENPGPKEY, "AQIDBAUG BwgJCgsM DQ4PEA==", Sixteen, "0102030405060708090A0B0C0D0E0F10"),
        new(DnsRecordType.TALINK, "h0.example.com. h2.example.com.", "h0.example.com. h2.example.com."),
        new(DnsRecordType.CAA, Q("0 issue 'ca1.example.net'"), Q("0 issue 'ca1.example.net'"), "00" + "056973737565" + "6361312E6578616D706C652E6E6574"),
        new(DnsRecordType.CAA, Q("0 iodef 'mailto:security@example.com'"), Q("0 iodef 'mailto:security@example.com'")),
        new(DnsRecordType.CAA, Q("128 tbs 'Unknown'"), Q("128 tbs 'Unknown'"), "80" + "03746273" + "556E6B6E6F776E"),
        new(DnsRecordType.CAA, Q("0 issue 'ca1.example.net; account=230123'"), Q("0 issue 'ca1.example.net; account=230123'")),
        new(DnsRecordType.CAA, Q("0 issue ';'"), Q("0 issue ';'"), "00" + "056973737565" + "3B"),
        new(DnsRecordType.CAA, Q("0 issuewild ''"), Q("0 issuewild ''")),
        new(DnsRecordType.URI, Q("10 1 'ftp://ftp1.example.com/public'"), Q("10 1 'ftp://ftp1.example.com/public'"),
            "000A" + "0001" + "6674703A2F2F667470312E6578616D706C652E636F6D2F7075626C6963"),
        new(DnsRecordType.DOA, Q("0 1 2 '' aHR0cHM6Ly93d3cuaXNvYy5vcmcv"), Q("0 1 2 '' aHR0cHM6Ly93d3cuaXNvYy5vcmcv")),
        new(DnsRecordType.DOA, Q("1234567890 1234567890 1 'image/gif' " + Sixteen), Q("1234567890 1234567890 1 'image/gif' " + Sixteen)),

        // ---- RFC 6742, RFC 7043, RFC 9713 ----
        new(DnsRecordType.NID, "10 0014:4fff:ff20:ee64", "10 14:4fff:ff20:ee64", "000A" + "00144FFFFF20EE64"),
        new(DnsRecordType.L32, "10 10.1.2.0", "10 10.1.2.0", "000A" + "0A010200"),
        new(DnsRecordType.L64, "10 2001:0DB8:1140:1000", "10 2001:db8:1140:1000", "000A" + "20010DB811401000"),
        new(DnsRecordType.LP, "10 l64-subnet1.example.com.", "10 l64-subnet1.example.com."),
        new(DnsRecordType.EUI48, "00-00-5e-00-53-2a", "00-00-5e-00-53-2a", "00005E00532A"),
        new(DnsRecordType.EUI48, "00-00-5E-00-53-2A", "00-00-5e-00-53-2a"),
        new(DnsRecordType.EUI64, "00-00-5e-ef-10-00-00-2a", "00-00-5e-ef-10-00-00-2a", "00005EEF1000002A"),
        new(DnsRecordType.IPN, "9913", "9913", "00000000000026B9"),
        new(DnsRecordType.IPN, "18446744073709551615", "18446744073709551615", "FFFFFFFFFFFFFFFF"),

        // ---- RFC 2930, RFC 8945 ----
        new(DnsRecordType.TKEY, "gss-tsig. 1700000000 1700086400 3 0 DEADBEEF -", "gss-tsig. 1700000000 1700086400 3 0 DEADBEEF -",
            "086773732D7473696700" + "6553F100" + "65554280" + "0003" + "0000" + "0004DEADBEEF" + "0000"),
        new(DnsRecordType.TSIG, "hmac-sha256. 1700000000 300 " + Sixteen + " 4660 0 -", "hmac-sha256. 1700000000 300 " + Sixteen + " 4660 0 -",
            "0B686D61632D73686132353600" + "00006553F100" + "012C" + "0010" + "0102030405060708090A0B0C0D0E0F10" + "1234" + "0000" + "0000"),
        new(DnsRecordType.TSIG, "hmac-sha256. 281474976710655 300 - 4660 18 AAECAwQF", "hmac-sha256. 281474976710655 300 - 4660 18 AAECAwQF"),
    ];

    public static IEnumerable<object?[]> Examples => s_examples.Select(e => new object?[] { e.Type, e.Text, e.Canonical, e.Wire });

    /// <summary>The types whose RDATA <c>DnsRecordData.Read</c> decodes without a field schema.</summary>
    private static readonly DnsRecordType[] s_codedTypes =
    [
        DnsRecordType.A, DnsRecordType.AAAA, DnsRecordType.NS, DnsRecordType.CNAME, DnsRecordType.PTR, DnsRecordType.DNAME, DnsRecordType.MD,
        DnsRecordType.MF, DnsRecordType.MB, DnsRecordType.MG, DnsRecordType.MR, DnsRecordType.NSAPPTR, DnsRecordType.SOA, DnsRecordType.MX,
        DnsRecordType.SRV, DnsRecordType.TXT, DnsRecordType.SPF, DnsRecordType.AVC, DnsRecordType.NINFO, DnsRecordType.RESINFO, DnsRecordType.WALLET,
        DnsRecordType.CLA, DnsRecordType.LOC, DnsRecordType.APL, DnsRecordType.IPSECKEY, DnsRecordType.AMTRELAY, DnsRecordType.HIP,
        DnsRecordType.SVCB, DnsRecordType.HTTPS,
    ];

    /// <summary>The types of RFC 1035 whose RDATA names a sender may compress (RFC 3597 section 4).</summary>
    private static readonly HashSet<DnsRecordType> s_compressible =
    [
        DnsRecordType.NS, DnsRecordType.MD, DnsRecordType.MF, DnsRecordType.CNAME, DnsRecordType.SOA, DnsRecordType.MB, DnsRecordType.MG,
        DnsRecordType.MR, DnsRecordType.PTR, DnsRecordType.MINFO, DnsRecordType.MX,
    ];

    [TestMethod]
    public void Examples_CoverEveryTypeWithAFormat()
    {
        var covered = s_examples.Select(e => e.Type).ToHashSet();
        var expected = s_codedTypes.Concat(DnsRecordSchema.Types).ToHashSet();
        var missing = expected.Where(t => !covered.Contains(t)).Select(t => t.ToMnemonic()).Order().ToList();
        Assert.IsEmpty(missing, "Types without an example: " + string.Join(", ", missing));
        var extra = covered.Where(t => !expected.Contains(t)).Select(t => t.ToMnemonic()).ToList();
        Assert.IsEmpty(extra, "Examples for types without a format: " + string.Join(", ", extra));
        Assert.IsGreaterThan(80, expected.Count);
    }

    [TestMethod]
    public void EveryCodedType_IsNotASchemaType()
    {
        foreach (DnsRecordType type in s_codedTypes)
            Assert.IsFalse(DnsRecordSchema.TryGet(type, out _), type.ToMnemonic());
    }

    [TestMethod]
    [DynamicData(nameof(Examples))]
    public void Presentation_Wire_Presentation_IsStable(DnsRecordType type, string text, string? canonical, string? wire)
    {
        DnsRecordData first = DnsRecordData.Parse(type, text);
        Assert.AreEqual(type, first.Type);
        Assert.IsNotInstanceOfType<UnknownRecordData>(first);
        byte[] firstWire = first.ToArray();
        if (wire is not null) H.AssertBytes(H.Hex(wire), firstWire, "Wire format.");

        DnsRecordData second = DnsRecordData.Read(type, firstWire);
        Assert.AreEqual(first.GetType(), second.GetType());
        Assert.AreEqual(type, second.Type);
        string secondText = second.ToString();
        if (canonical is not null) Assert.AreEqual(canonical, secondText);

        DnsRecordData third = DnsRecordData.Parse(type, secondText);
        Assert.AreEqual(first.GetType(), third.GetType());
        Assert.AreEqual(secondText, third.ToString());
        H.AssertBytes(firstWire, third.ToArray(), "Wire format after the second parse.");
        H.AssertBytes(firstWire, second.ToArray(), "Wire format after the read.");

        Assert.AreEqual(first, second);
        Assert.AreEqual(first, third);
        Assert.AreEqual(first.GetHashCode(), second.GetHashCode());
        Assert.AreEqual(first.GetHashCode(), third.GetHashCode());
    }

    [TestMethod]
    [DynamicData(nameof(Examples))]
    public void GenericForm_GivesTheSameTypedData(DnsRecordType type, string text, string? canonical, string? wire)
    {
        DnsRecordData expected = DnsRecordData.Parse(type, text);
        byte[] data = expected.ToArray();
        string generic = data.Length == 0 ? "\\# 0" : $"\\# {data.Length} {Convert.ToHexString(data)}";

        DnsRecordData actual = DnsRecordData.Parse(type, generic);
        Assert.AreEqual(expected.GetType(), actual.GetType());
        // The text of data that came from the wire is the canonical one: type lists are sorted, hex is in upper case.
        Assert.AreEqual(DnsRecordData.Read(type, data).ToString(), actual.ToString());
        Assert.AreEqual(expected, actual);
        H.AssertBytes(data, actual.ToArray());

        // A complete record line in both forms.
        DnsRecord line = DnsRecord.Parse($"host.example.com. 300 IN {type.ToMnemonic()} {text}");
        DnsRecord genericLine = DnsRecord.Parse($"host.example.com. 300 IN TYPE{(ushort)type} {generic}");
        Assert.AreEqual(type, line.Type);
        Assert.AreEqual(type, genericLine.Type);
        Assert.AreEqual(expected, line.Data);
        Assert.AreEqual(expected, genericLine.Data);
        Assert.AreEqual(line.ToString(), DnsRecord.Parse(line.ToString()).ToString());
    }

    [TestMethod]
    [DynamicData(nameof(Examples))]
    public void RoundTrip_ThroughAMessage(DnsRecordType type, string text, string? canonical, string? wire)
    {
        DnsRecordData data = DnsRecordData.Parse(type, text);
        byte[] uncompressed = data.ToArray();
        string canonicalText = DnsRecordData.Read(type, uncompressed).ToString();
        var message = new DnsMessage { Id = 0x5151, IsResponse = true, IsAuthoritative = true };
        message.Questions.Add(new DnsQuestion("host.example.com", type));
        message.Answers.Add(new DnsRecord("example.com", 86400, new NameRecordData(DnsRecordType.NS, "ns1.example.com")));
        message.Answers.Add(new DnsRecord("host.example.com", 300, data));
        message.Authorities.Add(new DnsRecord("example.net", 60, data));
        message.Additionals.Add(new DnsRecord("mail.example.com", 0, data, DnsClass.CH));

        byte[] plain = message.ToArray(compress: false);
        byte[] packed = message.ToArray(compress: true);
        Assert.IsLessThan(plain.Length, packed.Length);

        foreach (byte[] bytes in new[] { plain, packed })
        {
            DnsMessage parsed = DnsMessage.Parse(bytes);
            DnsMessageTests.AssertEquivalent(message, parsed);
            foreach (DnsRecord record in new[] { parsed.Answers[1], parsed.Authorities[0], parsed.Additionals[0] })
            {
                Assert.AreEqual(data.GetType(), record.Data.GetType());
                Assert.AreEqual(canonicalText, record.Data.ToString());
            }
        }

        // The reader sees the RDATA as it is in the message.
        Assert.IsTrue(DnsMessageReader.TryCreate(packed, out DnsMessageReader reader));
        int seen = 0;
        while (reader.TryReadRecord(out DnsRecordView view))
        {
            if (seen++ == 0) continue;
            Assert.AreEqual(type, view.Type);
            if (s_compressible.Contains(type)) Assert.IsLessThanOrEqualTo(uncompressed.Length, view.DataLength);
            else H.AssertBytes(uncompressed, view.Data, $"The RDATA of {type.ToMnemonic()} must not be compressed (RFC 3597 section 4).");
            DnsRecord record = view.ToRecord();
            Assert.AreEqual(data, record.Data);
            Assert.AreEqual(data.GetType(), record.Data.GetType());
        }
        Assert.IsFalse(reader.IsMalformed);
        Assert.AreEqual(4, seen);

        // A copy into a message with another layout decodes to the same data.
        byte[] buffer = new byte[8192];
        foreach (bool compress in new[] { true, false })
        {
            var writer = new DnsMessageWriter(buffer, 9, 0x8400, compress);
            Assert.IsTrue(writer.TryAddQuestion(H.Wire("an.other.question.example.com"), DnsRecordType.ANY));
            Assert.IsTrue(DnsMessageReader.TryCreate(packed, out reader));
            while (reader.TryReadRecord(out DnsRecordView view)) Assert.IsTrue(writer.TryCopyRecord(view));
            DnsMessage copy = DnsMessage.Parse(buffer.AsSpan(0, writer.Complete()));
            Assert.HasCount(2, copy.Answers);
            Assert.HasCount(1, copy.Authorities);
            Assert.HasCount(1, copy.Additionals);
            foreach (DnsRecord record in new[] { copy.Answers[1], copy.Authorities[0], copy.Additionals[0] })
            {
                Assert.AreEqual(data, record.Data, $"compress={compress}");
                Assert.AreEqual(data.GetType(), record.Data.GetType());
                H.AssertBytes(uncompressed, record.Data.ToArray(), $"compress={compress}");
            }
            Assert.AreEqual(DnsName.Parse("mail.example.com"), copy.Additionals[0].Name);
            Assert.AreEqual(DnsClass.CH, copy.Additionals[0].Class);
        }
    }

    // ---- RFC 3597: unknown types and the generic form ----

    [TestMethod]
    public void UnknownType_GenericForm_RoundTrips()
    {
        var type = (DnsRecordType)65280;
        DnsRecordData data = DnsRecordData.Parse(type, "\\# 4 0A000001");
        UnknownRecordData unknown = Assert.IsInstanceOfType<UnknownRecordData>(data);
        Assert.AreEqual(type, unknown.Type);
        Assert.IsFalse(unknown.IsMalformed);
        H.AssertBytes(H.Hex("0A000001"), unknown.Data);
        Assert.AreEqual("\\# 4 0A000001", unknown.ToString());
        H.AssertBytes(H.Hex("0A000001"), unknown.ToArray());

        DnsRecordData read = DnsRecordData.Read(type, H.Hex("0A000001"));
        Assert.AreEqual(data, read);
        Assert.IsFalse(Assert.IsInstanceOfType<UnknownRecordData>(read).IsMalformed);
    }

    [TestMethod]
    public void UnknownType_RecordLine_AndMessage_RoundTrip()
    {
        DnsRecord record = DnsRecord.Parse("a.example. 3600 CLASS32 TYPE65280 \\# 4 0A000001");
        Assert.AreEqual((DnsRecordType)65280, record.Type);
        Assert.AreEqual((DnsClass)32, record.Class);
        Assert.AreEqual("a.example.\t3600\tCLASS32\tTYPE65280\t\\# 4 0A000001", record.ToString());
        Assert.AreEqual(record.ToString(), DnsRecord.Parse(record.ToString()).ToString());

        var message = new DnsMessage { Id = 1, IsResponse = true };
        message.Questions.Add(new DnsQuestion("a.example", (DnsRecordType)65280, (DnsClass)32));
        message.Answers.Add(record);
        message.Answers.Add(DnsRecord.Parse("a.example. 3600 IN TYPE731 \\# 6 abcd ( ef 01 23 45 )"));
        message.Answers.Add(DnsRecord.Parse("e.example. 3600 IN TYPE62347 \\# 0"));
        foreach (bool compress in new[] { true, false })
        {
            DnsMessage parsed = H.RoundTrip(message, compress);
            DnsMessageTests.AssertEquivalent(message, parsed);
            Assert.AreEqual("\\# 6 ABCDEF012345", parsed.Answers[1].Data.ToString());
            Assert.AreEqual("\\# 0", parsed.Answers[2].Data.ToString());
            Assert.IsEmpty(Assert.IsInstanceOfType<UnknownRecordData>(parsed.Answers[2].Data).Data);
        }
    }

    [TestMethod]
    public void GenericForm_ForAKnownType_GivesTypedData()
    {
        // RFC 3597 section 5: the generic form is valid for known types as well.
        ARecordData a = Assert.IsInstanceOfType<ARecordData>(DnsRecordData.Parse(DnsRecordType.A, "\\# 4 0A000001"));
        Assert.AreEqual("10.0.0.1", a.ToString());
        MxRecordData mx = Assert.IsInstanceOfType<MxRecordData>(DnsRecordData.Parse(DnsRecordType.MX, "\\# 7 000A 03 6d7861 00"));
        Assert.AreEqual("10 mxa.", mx.ToString());
        TextRecordData txt = Assert.IsInstanceOfType<TextRecordData>(DnsRecordData.Parse(DnsRecordType.TXT, "\\# 6 ( 05 68656C6C6F )"));
        Assert.AreEqual("hello", txt.Text);
    }

    [TestMethod]
    public void GenericForm_WithDataThatDoesNotMatchTheType_IsKeptAsMalformed()
    {
        UnknownRecordData data = Assert.IsInstanceOfType<UnknownRecordData>(DnsRecordData.Parse(DnsRecordType.A, "\\# 3 0A0000"));
        Assert.IsTrue(data.IsMalformed);
        Assert.AreEqual(DnsRecordType.A, data.Type);
        Assert.AreEqual("\\# 3 0A0000", data.ToString());
    }

    [TestMethod]
    [DataRow("\\# 4 0A0000", DisplayName = "length larger than the data")]
    [DataRow("\\# 2 0A000001", DisplayName = "length smaller than the data")]
    [DataRow("\\# 4", DisplayName = "no data")]
    [DataRow("\\# 1 0", DisplayName = "odd number of hex digits")]
    [DataRow("\\# 1 0G", DisplayName = "not hex")]
    [DataRow("\\# x 00", DisplayName = "length is not a number")]
    [DataRow("\\# -1 00", DisplayName = "negative length")]
    [DataRow("\\# 65536 00", DisplayName = "length above 65535")]
    [DataRow("\\#", DisplayName = "marker only")]
    [DataRow("1 2 3", DisplayName = "an unknown type has no presentation format")]
    [DataRow("", DisplayName = "empty")]
    public void UnknownType_InvalidText_Throws(string text)
    {
        Assert.ThrowsExactly<DnsFormatException>(() => DnsRecordData.Parse((DnsRecordType)65280, text));
    }

    [TestMethod]
    public void QuotedMarker_IsNotTheGenericForm()
    {
        // "\#" in quotation marks is text, not the RFC 3597 marker.
        TextRecordData txt = Assert.IsInstanceOfType<TextRecordData>(DnsRecordData.Parse(DnsRecordType.TXT, "\"\\#\" \"4\" \"0A000001\""));
        Assert.HasCount(3, txt.Strings);
        Assert.AreEqual("#40A000001", txt.Text);
    }

    [TestMethod]
    public void UnknownRecordData_Constructor_AndEquality()
    {
        var a = new UnknownRecordData((DnsRecordType)4711, [1, 2, 3]);
        var b = new UnknownRecordData((DnsRecordType)4711, [1, 2, 3], isMalformed: true);
        var c = new UnknownRecordData((DnsRecordType)4712, [1, 2, 3]);
        var d = new UnknownRecordData((DnsRecordType)4711, [1, 2, 4]);
        Assert.AreEqual(a, b);
        Assert.AreEqual(a.GetHashCode(), b.GetHashCode());
        Assert.AreNotEqual<DnsRecordData>(a, c);
        Assert.AreNotEqual<DnsRecordData>(a, d);
        Assert.IsFalse(a.Equals((DnsRecordData?)null));
        Assert.IsFalse(a.Equals("text"));
        Assert.AreEqual("\\# 3 010203", a.ToString());
        Assert.IsEmpty(new UnknownRecordData(DnsRecordType.A, null!).Data);
        Assert.AreEqual("\\# 0", new UnknownRecordData(DnsRecordType.A, []).ToString());
    }

    // ---- RDATA that does not match the format of its type ----

    [TestMethod]
    [DataRow(DnsRecordType.A, "C00002", DisplayName = "A: 3 octets")]
    [DataRow(DnsRecordType.A, "C000020100", DisplayName = "A: 5 octets")]
    [DataRow(DnsRecordType.AAAA, "20010DB80000000000000000000000", DisplayName = "AAAA: 15 octets")]
    [DataRow(DnsRecordType.AAAA, "20010DB800000000000000000000000100", DisplayName = "AAAA: 17 octets")]
    [DataRow(DnsRecordType.AAAA, "C0000201", DisplayName = "AAAA: 4 octets")]
    [DataRow(DnsRecordType.NS, "03777777", DisplayName = "NS: name without end")]
    [DataRow(DnsRecordType.NS, "0377777700FF", DisplayName = "NS: octet after the name")]
    [DataRow(DnsRecordType.NS, "FFFF", DisplayName = "NS: pointer outside the data")]
    [DataRow(DnsRecordType.NS, "4003777777", DisplayName = "NS: reserved label type")]
    [DataRow(DnsRecordType.CNAME, "FF", DisplayName = "CNAME: half a pointer")]
    [DataRow(DnsRecordType.PTR, "0461626300", DisplayName = "PTR: label longer than the data")]
    [DataRow(DnsRecordType.DNAME, "01", DisplayName = "DNAME: label without content")]
    [DataRow(DnsRecordType.SOA, "0000", DisplayName = "SOA: names only")]
    [DataRow(DnsRecordType.SOA, "000000000001000000020000000300000004000000", DisplayName = "SOA: one octet short")]
    [DataRow(DnsRecordType.SOA, "00000000000100000002000000030000000400000005FF", DisplayName = "SOA: one octet too many")]
    [DataRow(DnsRecordType.MX, "00", DisplayName = "MX: one octet")]
    [DataRow(DnsRecordType.MX, "000A", DisplayName = "MX: no exchange")]
    [DataRow(DnsRecordType.MX, "000A0000", DisplayName = "MX: octet after the exchange")]
    [DataRow(DnsRecordType.SRV, "0001000200", DisplayName = "SRV: 5 octets")]
    [DataRow(DnsRecordType.SRV, "000100020003", DisplayName = "SRV: no target")]
    [DataRow(DnsRecordType.TXT, "056869", DisplayName = "TXT: string longer than the data")]
    [DataRow(DnsRecordType.TXT, "0268690A", DisplayName = "TXT: second string longer than the data")]
    [DataRow(DnsRecordType.SPF, "FF", DisplayName = "SPF: length octet only")]
    [DataRow(DnsRecordType.LOC, "01121613800000008000000000989680", DisplayName = "LOC: version 1")]
    [DataRow(DnsRecordType.LOC, "001216138000000080000000009896", DisplayName = "LOC: 15 octets")]
    [DataRow(DnsRecordType.LOC, "0012161380000000800000000098968000", DisplayName = "LOC: 17 octets")]
    [DataRow(DnsRecordType.APL, "000115", DisplayName = "APL: 3 octets")]
    [DataRow(DnsRecordType.APL, "00011504C0A820", DisplayName = "APL: address part longer than the data")]
    [DataRow(DnsRecordType.APL, "00011505C0A8200000", DisplayName = "APL: IPv4 address part of 5 octets")]
    [DataRow(DnsRecordType.APL, "00012100", DisplayName = "APL: IPv4 prefix 33")]
    [DataRow(DnsRecordType.APL, "00028100", DisplayName = "APL: IPv6 prefix 129")]
    [DataRow(DnsRecordType.IPSECKEY, "0A0402C0000201", DisplayName = "IPSECKEY: gateway type 4")]
    [DataRow(DnsRecordType.IPSECKEY, "0A0102C000", DisplayName = "IPSECKEY: IPv4 gateway of 2 octets")]
    [DataRow(DnsRecordType.IPSECKEY, "0A0202C0000201", DisplayName = "IPSECKEY: IPv6 gateway of 4 octets")]
    [DataRow(DnsRecordType.IPSECKEY, "0A0302036D7867", DisplayName = "IPSECKEY: gateway name without end")]
    [DataRow(DnsRecordType.IPSECKEY, "0A00", DisplayName = "IPSECKEY: 2 octets")]
    [DataRow(DnsRecordType.AMTRELAY, "0A", DisplayName = "AMTRELAY: 1 octet")]
    [DataRow(DnsRecordType.AMTRELAY, "0A04", DisplayName = "AMTRELAY: relay type 4")]
    [DataRow(DnsRecordType.AMTRELAY, "0A01CB0071", DisplayName = "AMTRELAY: IPv4 relay of 3 octets")]
    [DataRow(DnsRecordType.AMTRELAY, "0A01CB00710F00", DisplayName = "AMTRELAY: octet after the relay")]
    [DataRow(DnsRecordType.AMTRELAY, "0A00FF", DisplayName = "AMTRELAY: data after no relay")]
    [DataRow(DnsRecordType.HIP, "100200002001", DisplayName = "HIP: HIT longer than the data")]
    [DataRow(DnsRecordType.HIP, "02020004200100", DisplayName = "HIP: key longer than the data")]
    [DataRow(DnsRecordType.HIP, "020200012001AA03727673", DisplayName = "HIP: server name without end")]
    [DataRow(DnsRecordType.SVCB, "00", DisplayName = "SVCB: 1 octet")]
    [DataRow(DnsRecordType.SVCB, "0001", DisplayName = "SVCB: no target")]
    [DataRow(DnsRecordType.SVCB, "00010000030002", DisplayName = "SVCB: value longer than the data")]
    [DataRow(DnsRecordType.SVCB, "000100000300", DisplayName = "SVCB: half a value length")]
    [DataRow(DnsRecordType.SVCB, "0001000003000201BB00010003026832", DisplayName = "SVCB: keys in descending order")]
    [DataRow(DnsRecordType.SVCB, "0001000003000201BB0003000201BB", DisplayName = "SVCB: the same key twice")]
    [DataRow(DnsRecordType.HTTPS, "00010000030001BB", DisplayName = "HTTPS: port of 1 octet")]
    [DataRow(DnsRecordType.HTTPS, "000100000300030001BB", DisplayName = "HTTPS: port of 3 octets")]
    [DataRow(DnsRecordType.HTTPS, "0001000001000100", DisplayName = "HTTPS: empty ALPN identifier")]
    [DataRow(DnsRecordType.HTTPS, "00010000010000", DisplayName = "HTTPS: empty ALPN list")]
    [DataRow(DnsRecordType.HTTPS, "00010000010003056832", DisplayName = "HTTPS: ALPN identifier longer than the value")]
    [DataRow(DnsRecordType.HTTPS, "0001000002000101", DisplayName = "HTTPS: no-default-alpn with a value")]
    [DataRow(DnsRecordType.HTTPS, "00010000040003C00002", DisplayName = "HTTPS: ipv4hint of 3 octets")]
    [DataRow(DnsRecordType.HTTPS, "00010000040000", DisplayName = "HTTPS: empty ipv4hint")]
    [DataRow(DnsRecordType.HTTPS, "00010000060004C0000201", DisplayName = "HTTPS: ipv6hint of 4 octets")]
    [DataRow(DnsRecordType.HTTPS, "000100000000020003", DisplayName = "HTTPS: mandatory key that the record does not have")]
    [DataRow(DnsRecordType.HTTPS, "0001000000000200000003000201BB", DisplayName = "HTTPS: mandatory lists itself")]
    [DataRow(DnsRecordType.HTTPS, "000100000000040003000100010003026832" + "0003000201BB", DisplayName = "HTTPS: mandatory in descending order")]
    [DataRow(DnsRecordType.HTTPS, "0001000000000400030003" + "0003000201BB", DisplayName = "HTTPS: mandatory names a key twice")]
    [DataRow(DnsRecordType.HTTPS, "00010000000001" + "03" + "0003000201BB", DisplayName = "HTTPS: mandatory of 1 octet")]
    [DataRow(DnsRecordType.HTTPS, "0001000000000000030002" + "01BB", DisplayName = "HTTPS: empty mandatory")]
    [DataRow(DnsRecordType.HINFO, "03414243", DisplayName = "HINFO: one string")]
    [DataRow(DnsRecordType.HINFO, "034142430158FF", DisplayName = "HINFO: octet after the strings")]
    [DataRow(DnsRecordType.MINFO, "00", DisplayName = "MINFO: one name")]
    [DataRow(DnsRecordType.RP, "0000FF", DisplayName = "RP: octet after the names")]
    [DataRow(DnsRecordType.AFSDB, "0001", DisplayName = "AFSDB: no host")]
    [DataRow(DnsRecordType.X25, "0531", DisplayName = "X25: string longer than the data")]
    [DataRow(DnsRecordType.ISDN, "0331", DisplayName = "ISDN: string longer than the data")]
    [DataRow(DnsRecordType.RT, "00", DisplayName = "RT: 1 octet")]
    [DataRow(DnsRecordType.PX, "000A00", DisplayName = "PX: one name")]
    [DataRow(DnsRecordType.GPOS, "01310131", DisplayName = "GPOS: two strings")]
    [DataRow(DnsRecordType.NAPTR, "00640032017300", DisplayName = "NAPTR: no regexp")]
    [DataRow(DnsRecordType.NAPTR, "0064003201730000", DisplayName = "NAPTR: no replacement")]
    [DataRow(DnsRecordType.NAPTR, "0064", DisplayName = "NAPTR: order only")]
    [DataRow(DnsRecordType.KX, "000A", DisplayName = "KX: no exchanger")]
    [DataRow(DnsRecordType.CERT, "00013039", DisplayName = "CERT: 4 octets")]
    [DataRow(DnsRecordType.WKS, "0A0000", DisplayName = "WKS: 3 octets")]
    [DataRow(DnsRecordType.DS, "EC4505", DisplayName = "DS: 3 octets")]
    [DataRow(DnsRecordType.CDS, "EC", DisplayName = "CDS: 1 octet")]
    [DataRow(DnsRecordType.DNSKEY, "010003", DisplayName = "DNSKEY: 3 octets")]
    [DataRow(DnsRecordType.CDNSKEY, "01", DisplayName = "CDNSKEY: 1 octet")]
    [DataRow(DnsRecordType.RRSIG, "0001050300015180", DisplayName = "RRSIG: 8 octets")]
    [DataRow(DnsRecordType.RRSIG, "00010503000151803E7C9DD73E5510D70A52", DisplayName = "RRSIG: no signer")]
    [DataRow(DnsRecordType.RRSIG, "00010503000151803E7C9DD73E5510D70A5207657861", DisplayName = "RRSIG: signer without end")]
    [DataRow(DnsRecordType.NSEC, "0461", DisplayName = "NSEC: name without end")]
    [DataRow(DnsRecordType.NSEC, "000000", DisplayName = "NSEC: window of length 0")]
    [DataRow(DnsRecordType.NSEC, "000001", DisplayName = "NSEC: window longer than the data")]
    [DataRow(DnsRecordType.NSEC, "0000", DisplayName = "NSEC: half a window header")]
    [DataRow(DnsRecordType.NSEC, "00010140000140", DisplayName = "NSEC: windows in descending order")]
    [DataRow(DnsRecordType.NSEC, "00000140000140", DisplayName = "NSEC: the same window twice")]
    [DataRow(DnsRecordType.NSEC, "000021" + "000000000000000000000000000000000000000000000000000000000000000001", DisplayName = "NSEC: window of 33 octets")]
    [DataRow(DnsRecordType.NSEC3, "0101000C04AABB", DisplayName = "NSEC3: salt longer than the data")]
    [DataRow(DnsRecordType.NSEC3, "0101000C0014AABB", DisplayName = "NSEC3: hash longer than the data")]
    [DataRow(DnsRecordType.NSEC3, "0101000C00", DisplayName = "NSEC3: no hash")]
    [DataRow(DnsRecordType.NSEC3, "0101000C0001AA0000", DisplayName = "NSEC3: window of length 0")]
    [DataRow(DnsRecordType.NSEC3PARAM, "0100000C04AABB", DisplayName = "NSEC3PARAM: salt longer than the data")]
    [DataRow(DnsRecordType.NSEC3PARAM, "0100000C01AABB", DisplayName = "NSEC3PARAM: octet after the salt")]
    [DataRow(DnsRecordType.CSYNC, "0000004200", DisplayName = "CSYNC: 5 octets")]
    [DataRow(DnsRecordType.ZONEMD, "7848B78C01", DisplayName = "ZONEMD: 5 octets")]
    [DataRow(DnsRecordType.DSYNC, "003B0114EF", DisplayName = "DSYNC: no target")]
    [DataRow(DnsRecordType.SSHFP, "02", DisplayName = "SSHFP: 1 octet")]
    [DataRow(DnsRecordType.TLSA, "0000", DisplayName = "TLSA: 2 octets")]
    [DataRow(DnsRecordType.SMIMEA, "03", DisplayName = "SMIMEA: 1 octet")]
    [DataRow(DnsRecordType.TALINK, "00", DisplayName = "TALINK: one name")]
    [DataRow(DnsRecordType.CAA, "00", DisplayName = "CAA: flags only")]
    [DataRow(DnsRecordType.CAA, "000A6973", DisplayName = "CAA: tag longer than the data")]
    [DataRow(DnsRecordType.URI, "000A00", DisplayName = "URI: 3 octets")]
    [DataRow(DnsRecordType.DOA, "000000000000000101", DisplayName = "DOA: no media type")]
    [DataRow(DnsRecordType.NID, "000A00144FFFFF20EE", DisplayName = "NID: 9 octets")]
    [DataRow(DnsRecordType.NID, "000A00144FFFFF20EE6400", DisplayName = "NID: 11 octets")]
    [DataRow(DnsRecordType.L32, "000A0A0102", DisplayName = "L32: 5 octets")]
    [DataRow(DnsRecordType.L64, "000A20010DB8114010", DisplayName = "L64: 9 octets")]
    [DataRow(DnsRecordType.LP, "000A", DisplayName = "LP: no name")]
    [DataRow(DnsRecordType.EUI48, "00005E0053", DisplayName = "EUI48: 5 octets")]
    [DataRow(DnsRecordType.EUI48, "00005E00532A00", DisplayName = "EUI48: 7 octets")]
    [DataRow(DnsRecordType.EUI64, "00005EEF100000", DisplayName = "EUI64: 7 octets")]
    [DataRow(DnsRecordType.EUI64, "00005EEF1000002A00", DisplayName = "EUI64: 9 octets")]
    [DataRow(DnsRecordType.IPN, "00000000000026", DisplayName = "IPN: 7 octets")]
    [DataRow(DnsRecordType.TKEY, "00" + "00000000" + "00000000" + "0003" + "0000" + "0004DEAD", DisplayName = "TKEY: key longer than the data")]
    [DataRow(DnsRecordType.TSIG, "00" + "00006553F100" + "012C" + "0010" + "0102", DisplayName = "TSIG: MAC longer than the data")]
    [DataRow(DnsRecordType.TSIG, "00" + "00006553F100" + "012C" + "0000" + "1234" + "0000" + "0000" + "FF", DisplayName = "TSIG: octet after the other data")]
    public void Read_DataThatDoesNotMatchTheType_IsUnknownAndMalformed(DnsRecordType type, string hex)
    {
        byte[] data = H.Hex(hex);
        DnsRecordData read = DnsRecordData.Read(type, data);
        UnknownRecordData unknown = Assert.IsInstanceOfType<UnknownRecordData>(read);
        Assert.IsTrue(unknown.IsMalformed);
        Assert.AreEqual(type, unknown.Type);
        H.AssertBytes(data, unknown.Data);
        H.AssertBytes(data, unknown.ToArray());
        Assert.AreEqual($"\\# {data.Length} {Convert.ToHexString(data)}", unknown.ToString());

        // The octets survive a message and the text form.
        var message = new DnsMessage { Id = 3, IsResponse = true };
        message.Answers.Add(new DnsRecord("example.com", 5, read));
        DnsMessage parsed = H.RoundTrip(message);
        UnknownRecordData again = Assert.IsInstanceOfType<UnknownRecordData>(parsed.Answers[0].Data);
        Assert.IsTrue(again.IsMalformed);
        Assert.AreEqual(type, again.Type);
        H.AssertBytes(data, again.Data);
        Assert.AreEqual(read, DnsRecord.Parse(parsed.Answers[0].ToString()).Data);
    }

    [TestMethod]
    public void Read_EmptyData_IsUnknownButNotMalformed()
    {
        // Empty RDATA is what RFC 2136 prerequisites and deletions carry for every type.
        foreach (DnsRecordType type in new[] { DnsRecordType.A, DnsRecordType.NS, DnsRecordType.TXT, DnsRecordType.DS, DnsRecordType.SVCB, (DnsRecordType)65280 })
        {
            UnknownRecordData unknown = Assert.IsInstanceOfType<UnknownRecordData>(DnsRecordData.Read(type, []));
            Assert.IsFalse(unknown.IsMalformed, type.ToMnemonic());
            Assert.IsEmpty(unknown.Data);
            Assert.AreEqual("\\# 0", unknown.ToString());
            Assert.AreEqual(type, unknown.Type);
        }
    }

    [TestMethod]
    public void Read_LengthBeyondTheReader_Throws()
    {
        Assert.ThrowsExactly<DnsFormatException>(() =>
        {
            var reader = new DnsWireReader(H.Hex("C0000201"));
            DnsRecordData.Read(DnsRecordType.A, ref reader, 5);
        });
        Assert.ThrowsExactly<DnsFormatException>(() =>
        {
            var reader = new DnsWireReader(H.Hex("C0000201"));
            DnsRecordData.Read(DnsRecordType.A, ref reader, -1);
        });
    }

    [TestMethod]
    public void Read_AdvancesTheReaderByTheLength_AlsoForMalformedData()
    {
        byte[] bytes = H.Hex("C0000201" + "AABBCC" + "C0000202");
        var reader = new DnsWireReader(bytes);
        Assert.AreEqual("192.0.2.1", DnsRecordData.Read(DnsRecordType.A, ref reader, 4).ToString());
        Assert.AreEqual(4, reader.Position);
        Assert.IsTrue(Assert.IsInstanceOfType<UnknownRecordData>(DnsRecordData.Read(DnsRecordType.A, ref reader, 3)).IsMalformed);
        Assert.AreEqual(7, reader.Position);
        Assert.AreEqual("192.0.2.2", DnsRecordData.Read(DnsRecordType.A, ref reader, 4).ToString());
        Assert.AreEqual(0, reader.Remaining);
    }

    [TestMethod]
    public void Read_NameThatRunsPastTheRecordData_IsMalformed()
    {
        // The name of the NS record continues into the octets after the RDATA.
        byte[] bytes = H.Hex("03777777" + "076578616D706C6500");
        var reader = new DnsWireReader(bytes);
        UnknownRecordData unknown = Assert.IsInstanceOfType<UnknownRecordData>(DnsRecordData.Read(DnsRecordType.NS, ref reader, 4));
        Assert.IsTrue(unknown.IsMalformed);
        H.AssertBytes(H.Hex("03777777"), unknown.Data);
        Assert.AreEqual(4, reader.Position);
    }

    // ---- Presentation format errors ----

    [TestMethod]
    [DataRow(DnsRecordType.A, "", DisplayName = "A: empty")]
    [DataRow(DnsRecordType.A, "192.0.2", DisplayName = "A: three numbers")]
    [DataRow(DnsRecordType.A, "192.0.2.1.5", DisplayName = "A: five numbers")]
    [DataRow(DnsRecordType.A, "192.0.2.256", DisplayName = "A: number above 255")]
    [DataRow(DnsRecordType.A, "1", DisplayName = "A: one number")]
    [DataRow(DnsRecordType.A, "3232235777", DisplayName = "A: one 32-bit number")]
    [DataRow(DnsRecordType.A, "0x7f.0.0.1", DisplayName = "A: hexadecimal")]
    [DataRow(DnsRecordType.A, "010.0.0.1", DisplayName = "A: leading zero, octal to some parsers")]
    [DataRow(DnsRecordType.A, "192.0.2.", DisplayName = "A: trailing dot")]
    [DataRow(DnsRecordType.A, ".192.0.2.1", DisplayName = "A: leading dot")]
    [DataRow(DnsRecordType.A, "192..2.1", DisplayName = "A: empty number")]
    [DataRow(DnsRecordType.A, "192.0.2.1 192.0.2.2", DisplayName = "A: two addresses")]
    [DataRow(DnsRecordType.A, "2001:db8::1", DisplayName = "A: IPv6 address")]
    [DataRow(DnsRecordType.A, "host.example.com.", DisplayName = "A: name")]
    [DataRow(DnsRecordType.A, "192.0.2.1:53", DisplayName = "A: port")]
    [DataRow(DnsRecordType.A, "-1.0.0.1", DisplayName = "A: sign")]
    [DataRow(DnsRecordType.AAAA, "192.0.2.1", DisplayName = "AAAA: IPv4 address")]
    [DataRow(DnsRecordType.AAAA, "[2001:db8::1]", DisplayName = "AAAA: brackets")]
    [DataRow(DnsRecordType.AAAA, "[2001:db8::1]:53", DisplayName = "AAAA: brackets and port")]
    [DataRow(DnsRecordType.AAAA, "fe80::1%eth0", DisplayName = "AAAA: scope name")]
    [DataRow(DnsRecordType.AAAA, "fe80::1%3", DisplayName = "AAAA: scope number")]
    [DataRow(DnsRecordType.AAAA, "2001:db8::/32", DisplayName = "AAAA: prefix length")]
    [DataRow(DnsRecordType.AAAA, "2001:db8::1::2", DisplayName = "AAAA: two compressions")]
    [DataRow(DnsRecordType.AAAA, "2001:db8:0:0:0:0:0:0:1", DisplayName = "AAAA: nine groups")]
    [DataRow(DnsRecordType.AAAA, "2001:db8::g", DisplayName = "AAAA: not hex")]
    [DataRow(DnsRecordType.AAAA, "1", DisplayName = "AAAA: a number")]
    [DataRow(DnsRecordType.AAAA, "", DisplayName = "AAAA: empty")]
    [DataRow(DnsRecordType.NS, "", DisplayName = "NS: empty")]
    [DataRow(DnsRecordType.NS, "a..example.", DisplayName = "NS: empty label")]
    [DataRow(DnsRecordType.NS, "ns1.example. ns2.example.", DisplayName = "NS: two names")]
    [DataRow(DnsRecordType.SOA, "ns. host. 1 2 3 4", DisplayName = "SOA: six fields")]
    [DataRow(DnsRecordType.SOA, "ns. host. 1 2 3 4 5 6", DisplayName = "SOA: eight fields")]
    [DataRow(DnsRecordType.SOA, "ns. host. 4294967296 2 3 4 5", DisplayName = "SOA: serial above 32 bits")]
    [DataRow(DnsRecordType.SOA, "ns. host. -1 2 3 4 5", DisplayName = "SOA: negative serial")]
    [DataRow(DnsRecordType.SOA, "ns. host. 1 2h 3 4 5", DisplayName = "SOA: time unit")]
    [DataRow(DnsRecordType.MX, "mail.example.com.", DisplayName = "MX: no preference")]
    [DataRow(DnsRecordType.MX, "10", DisplayName = "MX: no exchange")]
    [DataRow(DnsRecordType.MX, "65536 mail.example.com.", DisplayName = "MX: preference above 16 bits")]
    [DataRow(DnsRecordType.MX, "+10 mail.example.com.", DisplayName = "MX: sign")]
    [DataRow(DnsRecordType.MX, "1e1 mail.example.com.", DisplayName = "MX: exponent")]
    [DataRow(DnsRecordType.SRV, "0 5 5060", DisplayName = "SRV: no target")]
    [DataRow(DnsRecordType.SRV, "0 5 65536 sip.example.com.", DisplayName = "SRV: port above 16 bits")]
    [DataRow(DnsRecordType.TXT, "", DisplayName = "TXT: no string")]
    [DataRow(DnsRecordType.TXT, "\"unterminated", DisplayName = "TXT: quotation mark without end")]
    [DataRow(DnsRecordType.TXT, "\"\\256\"", DisplayName = "TXT: escape above 255")]
    [DataRow(DnsRecordType.LOC, "42 21 54 N", DisplayName = "LOC: latitude only")]
    [DataRow(DnsRecordType.LOC, "42 21 54 N 71 06 18 W", DisplayName = "LOC: no altitude")]
    [DataRow(DnsRecordType.LOC, "42 21 54 1 N 71 06 18 W 0m", DisplayName = "LOC: four numbers in an angle")]
    [DataRow(DnsRecordType.LOC, "42 21 54 X 71 06 18 W 0m", DisplayName = "LOC: unknown hemisphere")]
    [DataRow(DnsRecordType.LOC, "42 21 54 N 71 06 18 W 0m 1m 2m 3m 4m", DisplayName = "LOC: five lengths")]
    [DataRow(DnsRecordType.APL, "192.168.32.0/21", DisplayName = "APL: no family")]
    [DataRow(DnsRecordType.APL, "1:192.168.32.0", DisplayName = "APL: no prefix")]
    [DataRow(DnsRecordType.APL, "1:192.168.32.0/33", DisplayName = "APL: IPv4 prefix 33")]
    [DataRow(DnsRecordType.APL, "2:2001:db8::/129", DisplayName = "APL: IPv6 prefix 129")]
    [DataRow(DnsRecordType.APL, "1:2001:db8::/32", DisplayName = "APL: IPv6 address in family 1")]
    [DataRow(DnsRecordType.APL, "2:192.0.2.0/24", DisplayName = "APL: IPv4 address in family 2")]
    [DataRow(DnsRecordType.APL, "1:192.168.32/21", DisplayName = "APL: three numbers")]
    [DataRow(DnsRecordType.APL, "x:192.168.32.0/21", DisplayName = "APL: family is not a number")]
    [DataRow(DnsRecordType.APL, "1:192.168.32.0/256", DisplayName = "APL: prefix above 8 bits")]
    [DataRow(DnsRecordType.IPSECKEY, "10 1 2 2001:db8::1 AQID", DisplayName = "IPSECKEY: IPv6 address with gateway type 1")]
    [DataRow(DnsRecordType.IPSECKEY, "10 2 2 192.0.2.38 AQID", DisplayName = "IPSECKEY: IPv4 address with gateway type 2")]
    [DataRow(DnsRecordType.IPSECKEY, "10 4 2 . AQID", DisplayName = "IPSECKEY: gateway type 4")]
    [DataRow(DnsRecordType.IPSECKEY, "10 1 2 192.0.2.38 ***", DisplayName = "IPSECKEY: key is not base64")]
    [DataRow(DnsRecordType.IPSECKEY, "10 1 2", DisplayName = "IPSECKEY: no gateway")]
    [DataRow(DnsRecordType.IPSECKEY, "256 1 2 192.0.2.38 AQID", DisplayName = "IPSECKEY: precedence above 8 bits")]
    [DataRow(DnsRecordType.AMTRELAY, "10 2 1 203.0.113.15", DisplayName = "AMTRELAY: discovery bit 2")]
    [DataRow(DnsRecordType.AMTRELAY, "10 0 4 .", DisplayName = "AMTRELAY: relay type 4")]
    [DataRow(DnsRecordType.AMTRELAY, "10 0 1 2001:db8::15", DisplayName = "AMTRELAY: IPv6 address with relay type 1")]
    [DataRow(DnsRecordType.AMTRELAY, "10 0 2 203.0.113.15", DisplayName = "AMTRELAY: IPv4 address with relay type 2")]
    [DataRow(DnsRecordType.AMTRELAY, "10 0 1", DisplayName = "AMTRELAY: no relay")]
    [DataRow(DnsRecordType.AMTRELAY, "10 0 1 203.0.113.15 extra", DisplayName = "AMTRELAY: text after the relay")]
    [DataRow(DnsRecordType.HIP, "2 20010010 ***", DisplayName = "HIP: key is not base64")]
    [DataRow(DnsRecordType.HIP, "2 2001001 AQID", DisplayName = "HIP: odd number of hex digits")]
    [DataRow(DnsRecordType.HIP, "2 20010010", DisplayName = "HIP: no key")]
    [DataRow(DnsRecordType.HINFO, "\"INTEL-386\"", DisplayName = "HINFO: one string")]
    [DataRow(DnsRecordType.HINFO, "a b c", DisplayName = "HINFO: three strings")]
    [DataRow(DnsRecordType.DS, "60485 5 1 2BB183A", DisplayName = "DS: odd number of hex digits")]
    [DataRow(DnsRecordType.DS, "60485 5 1 XYZ1", DisplayName = "DS: not hex")]
    [DataRow(DnsRecordType.DS, "65536 5 1 00", DisplayName = "DS: key tag above 16 bits")]
    [DataRow(DnsRecordType.DS, "60485 256 1 00", DisplayName = "DS: algorithm above 8 bits")]
    [DataRow(DnsRecordType.DS, "60485 5", DisplayName = "DS: no digest type")]
    [DataRow(DnsRecordType.DNSKEY, "256 3 5 not*base64", DisplayName = "DNSKEY: key is not base64")]
    [DataRow(DnsRecordType.DNSKEY, "256 3", DisplayName = "DNSKEY: no algorithm")]
    [DataRow(DnsRecordType.RRSIG, "NOTATYPE 5 3 86400 20030322173103 20030220173103 2642 example.com. AQID", DisplayName = "RRSIG: unknown type covered")]
    [DataRow(DnsRecordType.RRSIG, "A 5 3 86400 2003032217310 x 2642 example.com. AQID", DisplayName = "RRSIG: time is not a number")]
    [DataRow(DnsRecordType.RRSIG, "A 5 3 86400 20030322173103 20030220173103 2642", DisplayName = "RRSIG: no signer")]
    [DataRow(DnsRecordType.NSEC, "host.example.com. A NOTATYPE", DisplayName = "NSEC: unknown type")]
    [DataRow(DnsRecordType.NSEC, "", DisplayName = "NSEC: empty")]
    [DataRow(DnsRecordType.NSEC3, "1 1 12 aabbccdd 2t7b4g4vsa5smi47k61mv5bv1a22bojw", DisplayName = "NSEC3: not base32hex")]
    [DataRow(DnsRecordType.NSEC3, "1 1 12 aabbccd 2t7b4g4vsa5smi47k61mv5bv1a22bojr", DisplayName = "NSEC3: odd salt")]
    [DataRow(DnsRecordType.NSEC3, "1 1 65536 - 2t7b4g4vsa5smi47k61mv5bv1a22bojr", DisplayName = "NSEC3: iterations above 16 bits")]
    [DataRow(DnsRecordType.NSEC3PARAM, "1 0 12", DisplayName = "NSEC3PARAM: no salt")]
    [DataRow(DnsRecordType.TLSA, "0 0 1 zz", DisplayName = "TLSA: not hex")]
    [DataRow(DnsRecordType.CAA, "0 issue", DisplayName = "CAA: no value")]
    [DataRow(DnsRecordType.CAA, "256 issue \"ca.example.net\"", DisplayName = "CAA: flags above 8 bits")]
    [DataRow(DnsRecordType.CAA, "0 issue \"a\" \"b\"", DisplayName = "CAA: two values")]
    [DataRow(DnsRecordType.URI, "10 1", DisplayName = "URI: no target")]
    [DataRow(DnsRecordType.NAPTR, "100 10 \"\" \"\" \"\"", DisplayName = "NAPTR: no replacement")]
    [DataRow(DnsRecordType.NID, "10 0014:4fff:ff20", DisplayName = "NID: three groups")]
    [DataRow(DnsRecordType.NID, "10 0014:4fff:ff20:ee64:1", DisplayName = "NID: five groups")]
    [DataRow(DnsRecordType.NID, "10 0014:4fff:ff20:1ee64", DisplayName = "NID: group above 16 bits")]
    [DataRow(DnsRecordType.NID, "10 0014:4fff:ff20:zz", DisplayName = "NID: not hex")]
    [DataRow(DnsRecordType.L32, "10 10.1.2", DisplayName = "L32: three numbers")]
    [DataRow(DnsRecordType.L32, "10 2001:db8::1", DisplayName = "L32: IPv6 address")]
    [DataRow(DnsRecordType.EUI48, "00-00-5e-00-53", DisplayName = "EUI48: five octets")]
    [DataRow(DnsRecordType.EUI48, "00-00-5e-00-53-2a-00", DisplayName = "EUI48: seven octets")]
    [DataRow(DnsRecordType.EUI48, "00-00-5e-00-53-zz", DisplayName = "EUI48: not hex")]
    [DataRow(DnsRecordType.EUI64, "00-00-5e-ef-10-00-00", DisplayName = "EUI64: seven octets")]
    [DataRow(DnsRecordType.IPN, "18446744073709551616", DisplayName = "IPN: above 64 bits")]
    [DataRow(DnsRecordType.IPN, "0x10", DisplayName = "IPN: hexadecimal")]
    [DataRow(DnsRecordType.TSIG, "hmac-sha256. 281474976710656 300 - 4660 0 -", DisplayName = "TSIG: time above 48 bits")]
    [DataRow(DnsRecordType.TKEY, "gss-tsig. 1 2 3 0 XYZ -", DisplayName = "TKEY: key is not hex")]
    [DataRow(DnsRecordType.WKS, "10.0.0 6 00", DisplayName = "WKS: three numbers")]
    [DataRow(DnsRecordType.DSYNC, "NOTATYPE 1 5359 scanner.example.net.", DisplayName = "DSYNC: unknown type")]
    [DataRow(DnsRecordType.OPT, "1 2 3", DisplayName = "OPT: no presentation format")]
    public void Parse_InvalidText_ThrowsDnsFormatException(DnsRecordType type, string text)
    {
        Assert.ThrowsExactly<DnsFormatException>(() => DnsRecordData.Parse(type, text));
    }

    // ---- Tokens ----

    [TestMethod]
    public void Tokenize_SplitsOnWhiteSpace_AndKeepsQuotedText()
    {
        List<PresentationToken> tokens = PresentationToken.Tokenize("  10\tmail.example.com.  \"two words\"  \"\"  key=\"a b\" ");
        Assert.HasCount(5, tokens);
        Assert.AreEqual("10", tokens[0].Text);
        Assert.IsFalse(tokens[0].Quoted);
        Assert.AreEqual("mail.example.com.", tokens[1].Text);
        Assert.AreEqual("two words", tokens[2].Text);
        Assert.IsTrue(tokens[2].Quoted);
        Assert.AreEqual("", tokens[3].Text);
        Assert.IsTrue(tokens[3].Quoted);
        Assert.AreEqual("key=a b", tokens[4].Text);
        Assert.IsFalse(tokens[4].Quoted);
    }

    [TestMethod]
    public void Tokenize_IgnoresParenthesesAndComments()
    {
        List<PresentationToken> tokens = PresentationToken.Tokenize("a ( b ; comment with \"quote\n c ) d ; the end");
        CollectionAssert.AreEqual(new[] { "a", "b", "c", "d" }, tokens.Select(t => t.Text).ToArray());
    }

    [TestMethod]
    public void Tokenize_KeepsEscapes_AndSpecialCharactersInsideQuotationMarks()
    {
        List<PresentationToken> tokens = PresentationToken.Tokenize("\"a;b(c)\" \"say \\\"hi\\\"\" x\\;y \\032z a\\ b");
        Assert.HasCount(5, tokens);
        Assert.AreEqual("a;b(c)", tokens[0].Text);
        Assert.AreEqual("say \\\"hi\\\"", tokens[1].Text);
        H.AssertBytes("say \"hi\""u8, tokens[1].GetBytes());
        Assert.AreEqual("x\\;y", tokens[2].Text);
        H.AssertBytes("x;y"u8, tokens[2].GetBytes());
        H.AssertBytes(" z"u8, tokens[3].GetBytes());
        H.AssertBytes("a b"u8, tokens[4].GetBytes());
    }

    [TestMethod]
    public void Tokenize_Empty_GivesNoTokens()
    {
        Assert.IsEmpty(PresentationToken.Tokenize(""));
        Assert.IsEmpty(PresentationToken.Tokenize("  \t\r\n ( ) ; only a comment"));
    }

    [TestMethod]
    public void Tokenize_UnterminatedQuotationMark_Throws()
    {
        Assert.ThrowsExactly<DnsFormatException>(() => PresentationToken.Tokenize("\"abc"));
        Assert.ThrowsExactly<DnsFormatException>(() => PresentationToken.Tokenize("key=\"abc"));
        Assert.ThrowsExactly<DnsFormatException>(() => PresentationToken.Tokenize("\"abc\\\""));
    }

    [TestMethod]
    public void Quote_And_Unescape_AreInverse_ForEveryOctet()
    {
        byte[] all = new byte[256];
        for (int i = 0; i < 256; i++) all[i] = (byte)i;
        string quoted = PresentationText.Quote(all);
        Assert.StartsWith("\"\\000\\001", quoted);
        Assert.EndsWith("\\254\\255\"", quoted);
        Assert.Contains(" !\\\"#", quoted);
        Assert.Contains("[\\\\]", quoted);
        H.AssertBytes(all, PresentationText.Unescape(quoted[1..^1]));
        // Through the tokenizer as well.
        List<PresentationToken> tokens = PresentationToken.Tokenize(quoted);
        Assert.HasCount(1, tokens);
        H.AssertBytes(all, tokens[0].GetBytes());
        Assert.AreEqual("\"\"", PresentationText.Quote([]));
    }

    [TestMethod]
    public void Unescape_DecodesEscapes_AndEncodesUnicodeAsUtf8()
    {
        H.AssertBytes("plain"u8, PresentationText.Unescape("plain"));
        H.AssertBytes(H.Hex("41 00 FF 42"), PresentationText.Unescape("\\065\\000\\255B"));
        H.AssertBytes("a.b\\c"u8, PresentationText.Unescape("a\\.b\\\\c"));
        H.AssertBytes(Encoding.UTF8.GetBytes("\u00E6\u00F8\u00E5 \u20AC \U0001F600"), PresentationText.Unescape("\u00E6\u00F8\u00E5 \u20AC \U0001F600"));
        H.AssertBytes("12"u8, PresentationText.Unescape("\\12"));
        Assert.IsEmpty(PresentationText.Unescape(""));
        Assert.ThrowsExactly<DnsFormatException>(() => PresentationText.Unescape("\\256"));
        Assert.ThrowsExactly<DnsFormatException>(() => PresentationText.Unescape("\\999"));
    }

    [TestMethod]
    public void RecordData_EqualsAndHashCode_SmallAndLargePayloads()
    {
        // Small RDATA (stackalloc path) including case-insensitive domain names.
        var c1 = new NameRecordData(DnsRecordType.CNAME, DnsName.Parse("Host.Example.COM."));
        var c2 = new NameRecordData(DnsRecordType.CNAME, DnsName.Parse("host.example.com."));
        var c3 = new NameRecordData(DnsRecordType.CNAME, DnsName.Parse("other.example.com."));
        Assert.AreEqual(c1, c2);
        Assert.AreEqual(c1.GetHashCode(), c2.GetHashCode());
        Assert.AreNotEqual(c1, c3);

        // Large RDATA (> 512 bytes, ArrayPool fallback path).
        byte[] largeA = new byte[2048];
        byte[] largeB = new byte[2048];
        byte[] largeC = new byte[2048];
        for (int i = 0; i < largeA.Length; i++)
        {
            largeA[i] = largeB[i] = largeC[i] = (byte)(i * 13 + 5);
        }
        largeC[2000] ^= 0xFF;

        var u1 = new UnknownRecordData((DnsRecordType)65280, largeA);
        var u2 = new UnknownRecordData((DnsRecordType)65280, largeB);
        var u3 = new UnknownRecordData((DnsRecordType)65280, largeC);
        Assert.AreEqual(u1, u2);
        Assert.AreEqual(u1.GetHashCode(), u2.GetHashCode());
        Assert.AreNotEqual(u1, u3);
    }
}
