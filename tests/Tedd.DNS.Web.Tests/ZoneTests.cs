namespace Tedd.DNS.Web.Tests;

/// <summary>The zones of the web interface: the check of a zone file, the runtime store, and the built-in script "zones".</summary>
[TestClass]
public sealed class ZoneTests
{
    private const string Upstream = "10.5.5.5";

    private const string ExampleZone = """
        $ORIGIN example.test.
        $TTL 300
        @         IN SOA   ns1 hostmaster 2026120801 1h 15m 1w 60
                  IN NS    ns1
                  IN MX    10 mail
        ns1       IN A     192.0.2.1
        mail      IN A     192.0.2.25
        www       IN A     192.0.2.10
                  IN AAAA  2001:db8::10
        alias     IN CNAME www
        out       IN CNAME www.example.org.
        *.apps    IN A     192.0.2.80
        deep.a.b  IN TXT   "deep"
        sub       IN NS    ns.sub
        ns.sub    IN A     192.0.2.53
        """;

    private static async Task<LocalZone> AddZoneAsync(WebTestHost host, string text, string? name = null)
    {
        ZoneCheck check = DnsData.CheckZone(name, text);
        Assert.IsTrue(check.IsValid, string.Join("; ", check.Errors));
        var zone = new LocalZone { Name = check.Name, Text = text };
        await host.Data.Zones.SaveAsync(zone);
        await host.Data.RebuildRuntimeAsync();
        return zone;
    }

    [TestMethod]
    public async Task AZoneThatIsInTheStoreAtStartupIsAnswered()
    {
        // The zone is stored before the DNS server starts: the script reads it in its startup, not after a change of the store.
        await using WebTestHost host = await WebTestHost.StartAsync(async h =>
        {
            await h.Data.Zones.SaveAsync(new LocalZone { Name = "example.test", Text = ExampleZone });
            await h.Data.RebuildRuntimeAsync();
        });
        Assert.AreEqual(ExampleZone, await host.Io.GetValueAsync(DnsData.ZonesStore, "example.test"));

        DnsMessage? answer = await host.AskAsync("www.example.test");
        Assert.IsTrue(answer!.IsAuthoritative);
        Assert.AreEqual("192.0.2.10", ((ARecordData)answer.Answers.Single().Data).Address.ToString());
        Assert.AreEqual(300u, answer.Answers[0].Ttl);
        Assert.AreEqual("2001:db8::10", await host.AddressAsync("WWW.Example.TEST", DnsRecordType.AAAA), "The match ignores case.");
        Assert.AreEqual(DnsResponseCode.NameError, (await host.AskAsync("absent.example.test"))!.ResponseCode);
        Assert.AreEqual(0, host.UpstreamRequests);
    }

    [TestMethod]
    public async Task AZoneAnswersItsNamesAsTheAuthority()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        Assert.AreEqual(Upstream, await host.AddressAsync("www.example.test"), "Without the zone the name goes upstream.");
        await AddZoneAsync(host, ExampleZone);
        int upstream = host.UpstreamRequests;

        // Records of the name, with names that the zone file gives relative to the origin.
        Assert.AreEqual("192.0.2.10", await host.AddressAsync("www.example.test"));
        Assert.AreEqual("10 mail.example.test.", await host.AddressAsync("example.test", DnsRecordType.MX));
        Assert.AreEqual("ns1.example.test.", await host.AddressAsync("example.test", DnsRecordType.NS));
        DnsMessage? soa = await host.AskAsync("example.test", DnsRecordType.SOA);
        Assert.AreEqual("ns1.example.test. hostmaster.example.test. 2026120801 3600 900 604800 60", soa!.Answers.Single().Data.ToString());
        Assert.HasCount(2, (await host.AskAsync("www.example.test", DnsRecordType.ANY))!.Answers);

        // The name exists, but not with this type: no data, with the SOA record and the TTL for such an answer.
        DnsMessage? noData = await host.AskAsync("www.example.test", DnsRecordType.MX);
        Assert.AreEqual(DnsResponseCode.NoError, noData!.ResponseCode);
        Assert.IsEmpty(noData.Answers);
        Assert.IsTrue(noData.IsAuthoritative);
        Assert.AreEqual(DnsRecordType.SOA, noData.Authorities.Single().Type);
        Assert.AreEqual(60u, noData.Authorities[0].Ttl, "The smaller one of the TTL and the minimum field of the SOA record.");

        // The zone does not have the name: it does not exist, and the upstream servers are not asked.
        DnsMessage? absent = await host.AskAsync("nothere.example.test");
        Assert.AreEqual(DnsResponseCode.NameError, absent!.ResponseCode);
        Assert.IsTrue(absent.IsAuthoritative);
        Assert.AreEqual(DnsRecordType.SOA, absent.Authorities.Single().Type);
        Assert.AreEqual(DnsResponseCode.NameError, (await host.AskAsync("a.www.example.test", DnsRecordType.AAAA))!.ResponseCode);

        // A name between two names of the zone exists without records.
        foreach (string between in new[] { "b.example.test", "a.b.example.test", "apps.example.test" })
        {
            DnsMessage? empty = await host.AskAsync(between);
            Assert.AreEqual(DnsResponseCode.NoError, empty!.ResponseCode, between);
            Assert.IsEmpty(empty.Answers, between);
            Assert.HasCount(1, empty.Authorities, between);
        }
        Assert.AreEqual("\"deep\"", await host.AddressAsync("deep.a.b.example.test", DnsRecordType.TXT));

        // A wildcard record answers each name below it that the zone does not have, with the name of the question.
        DnsMessage? wild = await host.AskAsync("Shop.apps.example.test");
        Assert.AreEqual("192.0.2.80", ((ARecordData)wild!.Answers.Single().Data).Address.ToString());
        Assert.AreEqual(DnsName.Parse("shop.apps.example.test"), wild.Answers[0].Name);
        Assert.AreEqual("192.0.2.80", await host.AddressAsync("a.b.apps.example.test"));
        Assert.IsEmpty((await host.AskAsync("shop.apps.example.test", DnsRecordType.AAAA))!.Answers);
        Assert.AreEqual(DnsResponseCode.NameError, (await host.AskAsync("x.b.example.test"))!.ResponseCode, "The wildcard is not below this name.");

        // A CNAME record is followed in the zone.
        DnsMessage? alias = await host.AskAsync("alias.example.test");
        Assert.HasCount(2, alias!.Answers);
        Assert.AreEqual(DnsRecordType.CNAME, alias.Answers[0].Type);
        Assert.AreEqual("192.0.2.10", ((ARecordData)alias.Answers[1].Data).Address.ToString());
        Assert.AreEqual("www.example.test.", await host.AddressAsync("alias.example.test", DnsRecordType.CNAME));
        Assert.AreEqual(upstream, host.UpstreamRequests, "No request of the zone went upstream.");

        // A CNAME record to a name in no zone is completed upstream.
        DnsMessage? outside = await host.AskAsync("out.example.test");
        Assert.AreEqual(DnsRecordType.CNAME, outside!.Answers[0].Type);
        Assert.AreEqual(Upstream, ((ARecordData)outside.Answers[^1].Data).Address.ToString());
        Assert.IsFalse(outside.IsAuthoritative);
        Assert.AreEqual(upstream + 1, host.UpstreamRequests);

        // A delegation: a referral to the name servers with their addresses, for the delegated name and all names below it.
        foreach (string delegated in new[] { "sub.example.test", "host.sub.example.test", "ns.sub.example.test", "a.b.sub.example.test" })
        {
            DnsMessage? referral = await host.AskAsync(delegated);
            Assert.AreEqual(DnsResponseCode.NoError, referral!.ResponseCode, delegated);
            Assert.IsFalse(referral.IsAuthoritative, delegated);
            Assert.IsEmpty(referral.Answers, delegated);
            Assert.AreEqual("ns.sub.example.test.", referral.Authorities.Single().Data.ToString(), delegated);
            Assert.AreEqual("192.0.2.53", ((ARecordData)referral.Additionals.Single().Data).Address.ToString(), delegated);
        }
        DnsMessage? ds = await host.AskAsync("sub.example.test", DnsRecordType.DS);
        Assert.IsTrue(ds!.IsAuthoritative, "The DS record of a delegation is data of the zone above it.");
        Assert.AreEqual(DnsRecordType.SOA, ds.Authorities.Single().Type);

        // Names that are not in the zone go upstream as before.
        Assert.AreEqual(upstream + 1, host.UpstreamRequests);
        Assert.AreEqual(Upstream, await host.AddressAsync("www.example.org"));
        Assert.AreEqual(Upstream, await host.AddressAsync("test"));
        Assert.AreEqual(Upstream, await host.AddressAsync("notexample.test"));
        Assert.AreEqual(upstream + 4, host.UpstreamRequests);
    }

    [TestMethod]
    public async Task TheZoneWithTheLongestNameAnswersAndAnAliasCrossesZones()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        await AddZoneAsync(host, "@ 60 IN SOA ns hostmaster 1 60 60 60 60\nwww 60 IN A 192.0.2.1\nlab 60 IN A 192.0.2.2\nto-lab 60 IN CNAME host.lab\n", "example.test");
        await AddZoneAsync(host, "$ORIGIN lab.example.test.\n@ 60 IN SOA ns hostmaster 5 60 60 60 60\nhost 60 IN A 192.0.2.99\n");

        Assert.AreEqual("192.0.2.1", await host.AddressAsync("www.example.test"));
        Assert.AreEqual("192.0.2.99", await host.AddressAsync("host.lab.example.test"));
        // The name "lab" has an A record in the upper zone, but the zone lab.example.test is the authority for it.
        DnsMessage? lab = await host.AskAsync("lab.example.test");
        Assert.IsEmpty(lab!.Answers);
        Assert.AreEqual(5u, ((SoaRecordData)lab.Authorities.Single().Data).Serial);
        Assert.AreEqual(DnsResponseCode.NameError, (await host.AskAsync("other.lab.example.test"))!.ResponseCode);

        DnsMessage? alias = await host.AskAsync("to-lab.example.test");
        Assert.HasCount(2, alias!.Answers);
        Assert.AreEqual("192.0.2.99", ((ARecordData)alias.Answers[1].Data).Address.ToString());
        Assert.AreEqual(0, host.UpstreamRequests);
    }

    [TestMethod]
    public async Task AChangedDisabledOrDeletedZoneTakesEffectAtOnce()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        LocalZone zone = await AddZoneAsync(host, "@ 60 IN SOA ns hostmaster 1 60 60 60 60\nwww 60 IN A 192.0.2.1\n", "Example.TEST.");
        Assert.AreEqual("example.test", zone.Name);
        Assert.AreEqual("192.0.2.1", await host.AddressAsync("www.example.test"));

        zone.Text = "@ 60 IN SOA ns hostmaster 2 60 60 60 60\nwww 60 IN A 192.0.2.2\nnew 60 IN A 192.0.2.3\n";
        await host.Data.Zones.SaveAsync(zone);
        await host.Data.RebuildRuntimeAsync();
        Assert.AreEqual("192.0.2.2", await host.AddressAsync("www.example.test"));
        Assert.AreEqual("192.0.2.3", await host.AddressAsync("new.example.test"));

        zone.Enabled = false;
        await host.Data.Zones.SaveAsync(zone);
        await host.Data.RebuildRuntimeAsync();
        Assert.AreEqual(Upstream, await host.AddressAsync("www.example.test"), "A zone that is off is not served.");
        Assert.IsEmpty(await host.Io.GetKeyValuesAsync(DnsData.ZonesStore));

        zone.Enabled = true;
        await host.Data.Zones.SaveAsync(zone);
        await host.Data.RebuildRuntimeAsync();
        Assert.AreEqual("192.0.2.2", await host.AddressAsync("www.example.test"));

        await host.Data.Zones.DeleteAsync(zone.Id);
        await host.Data.RebuildRuntimeAsync();
        Assert.AreEqual(Upstream, await host.AddressAsync("www.example.test"), "A deleted zone is not served.");
        Assert.AreEqual(Upstream, await host.AddressAsync("absent.example.test"));
        Assert.IsEmpty(await host.Io.GetKeyValuesAsync(DnsData.ZonesStore));
    }

    [TestMethod]
    public async Task AZoneFileWithAnErrorIsNotServed()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        // The page does not store these files. A backup file or another program can.
        await host.Data.Zones.SaveAsync(new LocalZone { Name = "broken.test", Text = "@ 60 IN SOA ns hostmaster 1 60 60 60 60\nwww 60 IN A 192.0.2.1\nbad 60 IN A not-an-address\n" });
        await host.Data.Zones.SaveAsync(new LocalZone { Name = "nosoa.test", Text = "www 60 IN A 192.0.2.2\n" });
        await host.Data.Zones.SaveAsync(new LocalZone { Name = "not a name", Text = "@ 60 IN SOA ns hostmaster 1 60 60 60 60\n" });
        await host.Data.Zones.SaveAsync(new LocalZone { Name = "good.test", Text = "@ 60 IN SOA ns hostmaster 1 60 60 60 60\nwww 60 IN A 192.0.2.3\n" });
        await host.Data.RebuildRuntimeAsync();

        // A zone with a part of its records would answer "no such name" for the others: the server loads all of a zone or nothing.
        Assert.AreEqual(Upstream, await host.AddressAsync("www.broken.test"));
        Assert.AreEqual(Upstream, await host.AddressAsync("www.nosoa.test"));
        Assert.AreEqual("192.0.2.3", await host.AddressAsync("www.good.test"), "The other zones are served.");
        Assert.IsTrue(host.Server.GetScriptStatus().Single(s => s.Name == "builtin.zones").Loaded);

        ZoneCheck broken = DnsData.CheckZone("broken.test", "@ 60 IN SOA ns hostmaster 1 60 60 60 60\nwww 60 IN A 192.0.2.1\nbad 60 IN A not-an-address\n");
        Assert.IsFalse(broken.IsValid);
        Assert.AreEqual(3, broken.Errors.Single().Line);
    }

    [TestMethod]
    public async Task ALocalRecordWinsOverAZoneAndAZoneWinsOverBlocking()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        await AddZoneAsync(host, ExampleZone);
        await host.Data.Records.SaveAsync(new LocalRecord { Name = "www.example.test", Type = "A", Value = "192.168.1.1" });
        await host.AddRuleAsync("mail.example.test");
        await host.AddRuleAsync(DnsData.SubdomainExpression("example.test"), DomainKind.Deny, DomainMatch.Regex);

        Assert.AreEqual("192.168.1.1", await host.AddressAsync("www.example.test"));
        Assert.AreEqual("192.0.2.25", await host.AddressAsync("mail.example.test"));
        Assert.AreEqual(DnsResponseCode.NameError, (await host.AskAsync("absent.example.test"))!.ResponseCode);

        // The query log has the answers of a zone as local answers.
        await host.Log.RefreshAsync(flush: true);
        List<QueryEntry> entries = host.Log.Query(UserScope.For(new ApplicationUser { Role = AppRoles.Admin }, null), new QueryFilter(Domain: "example.test"), 0, 10, out int total);
        Assert.AreEqual(3, total);
        Assert.IsTrue(entries.All(e => e.Status == DnsQueryStatus.Local));
        Assert.AreEqual(DnsResponseCode.NameError, entries[0].ResponseCode);
    }

    [TestMethod]
    public void AZoneFileIsCheckedAndItsNameIsFound()
    {
        // The name of the form.
        ZoneCheck named = DnsData.CheckZone(" Example.TEST. ", "@ 60 IN SOA ns hostmaster 7 60 60 60 60\nwww 60 IN A 192.0.2.1\n");
        Assert.IsTrue(named.IsValid, string.Join("; ", named.Errors));
        Assert.AreEqual("example.test", named.Name);
        Assert.AreEqual(7u, named.Serial);
        Assert.HasCount(2, named.Records);
        Assert.IsEmpty(named.Warnings);

        // No name in the form: the $ORIGIN line before the SOA record gives it.
        ZoneCheck fromOrigin = DnsData.CheckZone("", ExampleZone);
        Assert.IsTrue(fromOrigin.IsValid, string.Join("; ", fromOrigin.Errors));
        Assert.AreEqual("example.test", fromOrigin.Name);
        Assert.HasCount(13, fromOrigin.Records);
        Assert.AreEqual(2026120801u, fromOrigin.Serial);

        // No name in the form and no $ORIGIN line: the complete name of the SOA record is the origin of the relative names.
        ZoneCheck fromSoa = DnsData.CheckZone(null, "Example.Test. 60 IN SOA ns hostmaster 1 60 60 60 60\nwww 60 IN A 192.0.2.1\n");
        Assert.IsTrue(fromSoa.IsValid, string.Join("; ", fromSoa.Errors));
        Assert.AreEqual("example.test", fromSoa.Name);
        Assert.AreEqual(DnsName.Parse("www.example.test"), fromSoa.Records[1].Name);

        // The file does not give the name.
        foreach (string text in new[] { "@ 60 IN SOA ns hostmaster 1 60 60 60 60\n", "www.example.test. 60 IN A 192.0.2.1\n" })
        {
            ZoneCheck unnamed = DnsData.CheckZone("", text);
            Assert.IsFalse(unnamed.IsValid, text);
            Assert.AreEqual("", unnamed.Name, text);
        }

        // Errors that are not in one line.
        Assert.Contains("no SOA record", DnsData.CheckZone("example.test", "www 60 IN A 192.0.2.1\n").Errors.Single().Message);
        Assert.Contains("2 SOA records", DnsData.CheckZone("example.test", "@ 60 IN SOA ns hm 1 60 60 60 60\n@ 60 IN SOA ns hm 2 60 60 60 60\n").Errors.Single().Message);
        Assert.Contains("no SOA record", DnsData.CheckZone("other.test", "$ORIGIN example.test.\n@ 60 IN SOA ns hm 1 60 60 60 60\n").Errors.Single().Message, "The SOA record is for another name.");
        Assert.IsFalse(DnsData.CheckZone("example.test", "").IsValid);
        Assert.IsFalse(DnsData.CheckZone("example.test", " \n\t\n").IsValid);
        Assert.IsFalse(DnsData.CheckZone("example.test", "@ 60 IN SOA ns hm 1 60 60 60 60\n\0").IsValid, "Not all storage modules can hold the character 0.");
        Assert.IsFalse(DnsData.CheckZone("example.test", new string(';', DnsData.MaxZoneLength + 1)).IsValid);
        foreach (string bad in new[] { "bad name", "*.example.test", ".", "a..b" })
            Assert.IsFalse(DnsData.CheckZone(bad, "@ 60 IN SOA ns hm 1 60 60 60 60\n").IsValid, bad);

        // An error in a line: the missing SOA record is then not a second error.
        ZoneCheck broken = DnsData.CheckZone("example.test", "@ 60 IN SOA ns hm serial 60 60 60 60\nwww 60 IN A 192.0.2.1\n$INCLUDE more.zone\n");
        CollectionAssert.AreEqual(new[] { 1, 3 }, broken.Errors.Select(e => e.Line).ToArray());

        // What the server ignores is a warning.
        ZoneCheck warned = DnsData.CheckZone("example.test", """
            @ 60 IN SOA ns hm 1 60 60 60 60
            www 60 IN A 192.0.2.1
            www 60 IN CNAME other
            host.example.org. 60 IN A 192.0.2.2
            chaos 60 CH TXT "ignored"
            """);
        Assert.IsTrue(warned.IsValid);
        Assert.HasCount(3, warned.Warnings);
        Assert.HasCount(3, warned.Records, "The records of the zone, without the record of another zone and of another class.");

        Assert.AreEqual("example.com", DnsData.NormalizeZoneName("Example.COM."));
        Assert.AreEqual("1.168.192.in-addr.arpa", DnsData.NormalizeZoneName("1.168.192.in-addr.arpa"));
        Assert.AreEqual("xn--bcher-kva.example", DnsData.NormalizeZoneName("Bücher.example"));
        Assert.AreEqual("lan", DnsData.NormalizeZoneName("lan"));
        foreach (string bad in new[] { "", ".", "*.example.com", "two words", "a..b" }) Assert.IsNull(DnsData.NormalizeZoneName(bad), bad);
    }

    [TestMethod]
    public async Task LargeZone_WildcardsCnameLoopsDelegationsAndEdns_WorkCorrectly()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        var sb = new System.Text.StringBuilder();
        sb.AppendLine("$ORIGIN big.test.");
        sb.AppendLine("$TTL 300");
        sb.AppendLine("@ IN SOA ns1 admin 1 3600 600 86400 120");
        sb.AppendLine("@ IN NS ns1");
        sb.AppendLine("ns1 IN A 192.0.2.1");
        sb.AppendLine("loop1 IN CNAME loop2");
        sb.AppendLine("loop2 IN CNAME loop1");
        sb.AppendLine("del1 IN NS ns.del1");
        sb.AppendLine("ns.del1 IN A 192.0.2.11");
        sb.AppendLine("ns.del1 IN AAAA 2001:db8::11");
        sb.AppendLine("sub.del1 IN NS ns.sub.del1");
        sb.AppendLine("ns.sub.del1 IN A 192.0.2.12");
        sb.AppendLine("*.wild IN A 192.0.2.90");
        sb.AppendLine("exact.wild IN A 192.0.2.91");
        for (int i = 0; i < 2_000; i++)
            sb.AppendLine($"host{i} IN A 10.{(i >> 8) & 0xFF}.{i & 0xFF}.1");

        await AddZoneAsync(host, sb.ToString());

        // Spot check start, middle, end of 2,000 hosts.
        Assert.AreEqual("10.0.0.1", await host.AddressAsync("host0.big.test"));
        Assert.AreEqual("10.3.232.1", await host.AddressAsync("host1000.big.test"));
        Assert.AreEqual("10.7.207.1", await host.AddressAsync("HOST1999.BIG.TEST"));

        // Exact record shadows wildcard; other labels under wild match wildcard.
        Assert.AreEqual("192.0.2.91", await host.AddressAsync("exact.wild.big.test"));
        Assert.AreEqual("192.0.2.90", await host.AddressAsync("other.wild.big.test"));

        // Nested delegation: nearest-to-apex cut (del1) wins, with both A and AAAA glue.
        DnsMessage? referral = await host.AskAsync("x.sub.del1.big.test");
        Assert.IsFalse(referral!.IsAuthoritative);
        Assert.AreEqual("ns.del1.big.test.", referral.Authorities.Single().Data.ToString());
        Assert.HasCount(2, referral.Additionals);

        // CNAME loop terminates at 8 hops without throwing or going upstream.
        DnsMessage? loop = await host.AskAsync("loop1.big.test");
        Assert.AreEqual(DnsResponseCode.NoError, loop!.ResponseCode);
        Assert.HasCount(8, loop.Answers);
        Assert.AreEqual(0, host.UpstreamRequests);

        // EDNS0 DO bit is echoed on synchronous zone answers.
        DnsMessage ednsQuery = DnsMessage.CreateQuery("host42.big.test", DnsRecordType.A, dnssecOk: true);
        byte[] respBuf = new byte[4096];
        int len = await host.Server.HandleAsync(
            DnsRequestContext.Create(WebTestHost.DefaultClient, new NetEndPoint(System.Net.IPAddress.Loopback, 53), DnsTransportProtocol.Udp),
            ednsQuery.ToArray(), respBuf, CancellationToken.None);
        DnsMessage ednsResp = DnsMessage.Parse(respBuf.AsSpan(0, len));
        Assert.IsNotNull(ednsResp.Edns);
        Assert.IsTrue(ednsResp.Edns.DnssecOk);
        Assert.AreEqual("10.0.42.1", ((ARecordData)ednsResp.Answers.Single().Data).Address.ToString());
    }
}
