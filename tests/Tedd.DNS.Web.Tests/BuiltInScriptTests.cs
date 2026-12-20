using System.Globalization;

namespace Tedd.DNS.Web.Tests;

/// <summary>The built-in scripts of the web interface, with the runtime stores that <see cref="DnsData"/> writes for them.</summary>
[TestClass]
public sealed class BuiltInScriptTests
{
    private const string Upstream = "10.5.5.5";

    [TestMethod]
    public void EachBuiltInScriptCompilesWithoutMessages()
    {
        Assert.HasCount(7, BuiltInScripts.All);
        foreach (DnsScriptSource script in BuiltInScripts.All)
        {
            ScriptCompilation result = ScriptCompiler.Compile(script.Name, script.Code);
            Assert.IsTrue(result.Success, $"{script.Name}: {string.Join("; ", result.Diagnostics)}");
            Assert.IsEmpty(result.Diagnostics, $"{script.Name}: {string.Join("; ", result.Diagnostics)}");
            Assert.IsTrue(script.ReadOnly);
            Assert.IsTrue(BuiltInScripts.IsBuiltIn(script.Name));
        }
        CollectionAssert.AreEqual(new[] { "builtin.ratelimit", "builtin.local", "builtin.discovery", "builtin.zones", "builtin.blocking", "builtin.forward", "builtin.log" }, BuiltInScripts.All.Select(s => s.Name).ToArray());
    }

    [TestMethod]
    public void TheScriptTemplateCompiles()
    {
        ScriptCompilation result = ScriptCompiler.Compile("template", ScriptService.Template);
        Assert.IsTrue(result.Success, string.Join("; ", result.Diagnostics));
    }

    [TestMethod]
    public async Task ANameWithoutARuleGoesUpstream()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        Assert.AreEqual(Upstream, await host.AddressAsync("www.example.org"));
        Assert.AreEqual(1, host.UpstreamRequests);
    }

    [TestMethod]
    public async Task ExactDenyRuleBlocksOnlyThatName()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        await host.AddRuleAsync("Ads.Example.com.");
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("ads.example.com"));
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("ADS.example.COM"), "The match ignores case.");
        Assert.AreEqual("::", await host.AddressAsync("ads.example.com", DnsRecordType.AAAA));
        DnsMessage? mx = await host.AskAsync("ads.example.com", DnsRecordType.MX);
        Assert.AreEqual(DnsResponseCode.NoError, mx!.ResponseCode);
        Assert.IsEmpty(mx.Answers);
        Assert.AreEqual(Upstream, await host.AddressAsync("sub.ads.example.com"), "An exact rule does not match subdomains.");
        Assert.AreEqual(Upstream, await host.AddressAsync("example.com"));
        Assert.AreEqual(2, host.UpstreamRequests);
    }

    [TestMethod]
    public async Task RegexRuleAndSubdomainExpressionBlock()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        await host.AddRuleAsync(@"^track(er)?\d*\.", DomainKind.Deny, DomainMatch.Regex);
        await host.AddRuleAsync(DnsData.SubdomainExpression("Doubleclick.net."), DomainKind.Deny, DomainMatch.Regex);
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("tracker12.example.org"));
        Assert.AreEqual(Upstream, await host.AddressAsync("notrack.example.org"));
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("doubleclick.net"));
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("a.b.doubleclick.net"));
        Assert.AreEqual(Upstream, await host.AddressAsync("notdoubleclick.net"));
    }

    [TestMethod]
    public async Task SubscribedListBlocksDomainAndSubdomainsAndAllowRuleWins()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        var list = new SubscribedList { Address = "memory", Kind = ListKind.Block };
        await host.Data.Lists.SaveAsync(list);
        await host.Io.ReplaceListAsync(list.StoreName, ["ads.example.net", "metrics.example"]);
        await host.Data.RebuildRuntimeAsync();

        Assert.AreEqual("0.0.0.0", await host.AddressAsync("ads.example.net"));
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("cdn.ads.example.net"), "A list entry covers its subdomains.");
        Assert.AreEqual(Upstream, await host.AddressAsync("example.net"));

        await host.AddRuleAsync("cdn.ads.example.net", DomainKind.Allow);
        Assert.AreEqual(Upstream, await host.AddressAsync("cdn.ads.example.net"), "An allow rule wins over a list.");
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("ads.example.net"));

        // A list that is turned off has no effect, and its domains leave the store.
        list.Enabled = false;
        await host.Data.Lists.SaveAsync(list);
        await host.Data.RebuildRuntimeAsync();
        Assert.AreEqual(Upstream, await host.AddressAsync("ads.example.net"));
        Assert.DoesNotContain(list.StoreName, await host.Io.GetListStoresAsync());
    }

    [TestMethod]
    public async Task GroupsSelectTheRulesOfAClient()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        var kids = new DnsGroup { Name = "Kids" };
        var open = new DnsGroup { Name = "Open" };
        await host.Data.Groups.SaveAsync(kids);
        await host.Data.Groups.SaveAsync(open);
        await host.Data.Clients.SaveAsync(new DnsClientEntry { Address = "192.168.1.50", GroupIds = [kids.Id] });
        await host.Data.Clients.SaveAsync(new DnsClientEntry { Address = "192.168.2.0/24", GroupIds = [open.Id] });
        await host.Data.Clients.SaveAsync(new DnsClientEntry { Address = "192.168.2.77", GroupIds = [DnsGroup.DefaultId, kids.Id] });
        await host.Data.Clients.SaveAsync(new DnsClientEntry { Address = "fd00::/64", GroupIds = [] });
        await host.AddRuleAsync("games.example", DomainKind.Deny, DomainMatch.Exact, kids.Id);
        await host.AddRuleAsync("ads.example");

        // A client that is not listed is in the default group.
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("ads.example", client: "10.0.0.1"));
        Assert.AreEqual(Upstream, await host.AddressAsync("games.example", client: "10.0.0.1"));
        // The client of the group "Kids" has only the rules of that group.
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("games.example", client: "192.168.1.50"));
        Assert.AreEqual(Upstream, await host.AddressAsync("ads.example", client: "192.168.1.50"));
        // A network, and a host inside it with its own entry: the host entry wins.
        Assert.AreEqual(Upstream, await host.AddressAsync("ads.example", client: "192.168.2.5"));
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("ads.example", client: "192.168.2.77"));
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("games.example", client: "192.168.2.77"));
        // A client without a group has no rules.
        Assert.AreEqual(Upstream, await host.AddressAsync("ads.example", client: "fd00::5"));

        // A group that is turned off gives its clients no rules.
        kids.Enabled = false;
        await host.Data.Groups.SaveAsync(kids);
        await host.Data.RebuildRuntimeAsync();
        Assert.AreEqual(Upstream, await host.AddressAsync("games.example", client: "192.168.1.50"));

        // A deleted group leaves no list behind.
        await host.Data.Groups.DeleteAsync(kids.Id);
        await host.Data.RebuildRuntimeAsync();
        Assert.IsFalse((await host.Io.GetListStoresAsync()).Any(s => s.StartsWith($"rt.g.{kids.Id}.", StringComparison.Ordinal)));
    }

    [TestMethod]
    public async Task BlockingModesGiveTheConfiguredAnswer()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        await host.AddRuleAsync("ads.example");

        await host.Settings.SetAsync(UiConfigKeys.BlockingMode, "nxdomain");
        await host.Host.NotifyChangedAsync();
        Assert.AreEqual(DnsResponseCode.NameError, (await host.AskAsync("ads.example"))!.ResponseCode);

        await host.Settings.SetAsync(UiConfigKeys.BlockingMode, "nodata");
        await host.Host.NotifyChangedAsync();
        DnsMessage? empty = await host.AskAsync("ads.example");
        Assert.AreEqual(DnsResponseCode.NoError, empty!.ResponseCode);
        Assert.IsEmpty(empty.Answers);

        await host.Settings.SetAsync(UiConfigKeys.BlockingMode, "ip");
        await host.Settings.SetAsync(UiConfigKeys.BlockingIPv4, "192.168.1.2");
        await host.Settings.SetAsync(UiConfigKeys.BlockingIPv6, "fd00::2");
        await host.Host.NotifyChangedAsync();
        Assert.AreEqual("192.168.1.2", await host.AddressAsync("ads.example"));
        Assert.AreEqual("fd00::2", await host.AddressAsync("ads.example", DnsRecordType.AAAA));
    }

    [TestMethod]
    [DataRow("2419200", 2_419_200u, DisplayName = "4 weeks")]
    [DataRow("2147483647", 2_147_483_647u, DisplayName = "the largest TTL of the protocol")]
    public async Task BlockingTtlHasNoLimitBelowTheProtocolMaximum(string stored, uint expected)
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        await host.AddRuleAsync("ads.example");
        await host.Settings.SetAsync(UiConfigKeys.BlockingTtl, stored);
        await host.Host.NotifyChangedAsync();
        DnsMessage? blocked = await host.AskAsync("ads.example");
        Assert.AreEqual("0.0.0.0", ((ARecordData)blocked!.Answers[0].Data).Address.ToString());
        Assert.AreEqual(expected, blocked.Answers[0].Ttl, "The blocked answer has the TTL of the setting, not a smaller limit.");
    }

    [TestMethod]
    [DataRow("2419200", 2_419_200u, DisplayName = "4 weeks")]
    [DataRow("2147483647", 2_147_483_647u, DisplayName = "the largest TTL of the protocol")]
    public async Task DiscoveryTtlHasNoLimitBelowTheProtocolMaximum(string stored, uint expected)
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        var src = new NetEndPoint(System.Net.IPAddress.Parse("192.168.1.50"), 5353);
        await host.Settings.SetAsync(DnsConfigKeys.DiscoveryTtl, stored);
        await host.Host.NotifyChangedAsync();
        await host.Server.DispatchDiscoveryAsync(new DnsDiscoveryEvent(DnsDiscoveryProtocol.Mdns, "nas.local", System.Net.IPAddress.Parse("192.168.1.50"), 120, src));

        DnsMessage? forward = await host.AskAsync("nas.home.lan");
        Assert.AreEqual(expected, forward!.Answers[0].Ttl, "The forward answer has the TTL of the setting, not a smaller limit.");
        DnsMessage? reverse = await host.AskAsync(DnsData.ReverseName(System.Net.IPAddress.Parse("192.168.1.50")), DnsRecordType.PTR);
        Assert.AreEqual(expected, reverse!.Answers[0].Ttl, "The reverse answer has the TTL of the setting, not a smaller limit.");
    }

    [TestMethod]
    public async Task BlockingCanBeTurnedOffAndResumesAfterTheTime()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        await host.AddRuleAsync("ads.example");
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("ads.example"));

        await host.Settings.SetBlockingAsync(false);
        await host.Host.NotifyChangedAsync();
        Assert.IsFalse(host.Settings.IsBlockingActive);
        Assert.AreEqual(Upstream, await host.AddressAsync("ads.example"));

        await host.Settings.SetBlockingAsync(true);
        await host.Host.NotifyChangedAsync();
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("ads.example"));

        // Off for some seconds: the script turns blocking on again by itself, with no configuration change.
        await host.Settings.SetBlockingAsync(false, TimeSpan.FromSeconds(6));
        await host.Host.NotifyChangedAsync();
        Assert.IsNotNull(host.Settings.BlockingResumesAt);
        Assert.AreEqual(Upstream, await host.AddressAsync("ads.example"));
        long end = Environment.TickCount64 + 30_000;
        while (await host.AddressAsync("ads.example") != "0.0.0.0")
        {
            Assert.IsLessThan(end, Environment.TickCount64, "Blocking did not resume.");
            await Task.Delay(100);
        }
        Assert.IsTrue(host.Settings.IsBlockingActive);
    }

    [TestMethod]
    public async Task LocalRecordsAnswerBeforeBlockingAndFollowAliases()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        await host.Data.Records.SaveAsync(new LocalRecord { Name = "nas.home.lan", Type = "A", Value = "192.168.1.10", Ttl = 60 });
        await host.Data.Records.SaveAsync(new LocalRecord { Name = "nas.home.lan", Type = "AAAA", Value = "fd00::10" });
        await host.Data.Records.SaveAsync(new LocalRecord { Name = "files.home.lan", Type = "CNAME", Value = "nas.home.lan." });
        await host.Data.Records.SaveAsync(new LocalRecord { Name = "www.home.lan", Type = "CNAME", Value = "outside.example.org." });
        await host.Data.Records.SaveAsync(new LocalRecord { Name = "home.lan", Type = "TXT", Value = "\"hello world\"" });
        await host.Data.Records.SaveAsync(new LocalRecord { Name = "bad.home.lan", Type = "A", Value = "not an address" });
        await host.Data.RebuildRuntimeAsync();
        await host.AddRuleAsync("nas.home.lan");

        Assert.AreEqual("192.168.1.10", await host.AddressAsync("NAS.home.lan"), "A local record wins over a deny rule.");
        Assert.AreEqual("fd00::10", await host.AddressAsync("nas.home.lan", DnsRecordType.AAAA));
        DnsMessage? alias = await host.AskAsync("files.home.lan");
        Assert.HasCount(2, alias!.Answers);
        Assert.AreEqual(DnsRecordType.CNAME, alias.Answers[0].Type);
        Assert.AreEqual("192.168.1.10", ((ARecordData)alias.Answers[1].Data).Address.ToString());
        DnsMessage? outside = await host.AskAsync("www.home.lan");
        Assert.AreEqual(Upstream, ((ARecordData)outside!.Answers[^1].Data).Address.ToString(), "An alias to a name that is not local is completed upstream.");
        DnsMessage? text = await host.AskAsync("home.lan", DnsRecordType.TXT);
        Assert.HasCount(1, text!.Answers);
        // The name exists, but not with this type: no records, and no request upstream.
        int before = host.UpstreamRequests;
        DnsMessage? none = await host.AskAsync("home.lan", DnsRecordType.MX);
        Assert.AreEqual(DnsResponseCode.NoError, none!.ResponseCode);
        Assert.IsEmpty(none.Answers);
        Assert.AreEqual(before, host.UpstreamRequests);
        Assert.AreEqual(Upstream, await host.AddressAsync("bad.home.lan"), "A record that is not valid is not stored for the script.");
        Assert.IsNotNull(DnsData.ValidateRecord(new LocalRecord { Name = "bad.home.lan", Type = "A", Value = "not an address" }));
    }

    [TestMethod]
    public async Task ConditionalForwardingSelectsTheServerByDomain()
    {
        var lan = new DnsServer(new DelegateDnsHandler(request =>
        {
            DnsMessage response = DnsMessage.CreateResponse(request);
            response.AddAnswer(System.Net.IPAddress.Parse("192.168.1.99"), 60);
            return response;
        }), new DnsListenEndpoint(System.Net.IPAddress.Loopback, 0, DnsListenProtocols.Udp));
        lan.Start();
        await using (lan)
        {
            await using WebTestHost host = await WebTestHost.StartAsync();
            await host.Settings.SetAsync(UiConfigKeys.ConditionalForwarding, $"# the router\nhome.lan = {lan.LocalEndPoints[0]}\nnot a rule\n");
            await host.Host.NotifyChangedAsync();
            Assert.AreEqual("192.168.1.99", await host.AddressAsync("printer.home.lan"));
            Assert.AreEqual("192.168.1.99", await host.AddressAsync("home.lan"));
            Assert.AreEqual(Upstream, await host.AddressAsync("nothome.lan"));
            Assert.AreEqual(Upstream, await host.AddressAsync("www.example.org"));
        }
    }

    [TestMethod]
    public async Task RateLimitRefusesAClientAboveTheCount()
    {
        await using WebTestHost host = await WebTestHost.StartAsync((UiConfigKeys.RateLimitCount, "3"), (UiConfigKeys.RateLimitSeconds, "3600"));
        for (int i = 0; i < 3; i++) Assert.AreEqual(DnsResponseCode.NoError, (await host.AskAsync($"n{i}.example.org", client: "10.1.1.1"))!.ResponseCode);
        Assert.AreEqual(DnsResponseCode.Refused, (await host.AskAsync("n4.example.org", client: "10.1.1.1"))!.ResponseCode);
        Assert.AreEqual(DnsResponseCode.NoError, (await host.AskAsync("n5.example.org", client: "10.1.1.2"))!.ResponseCode, "Each client has its own count.");

        await host.Settings.SetAsync(UiConfigKeys.RateLimitCount, 0);
        await host.Host.NotifyChangedAsync();
        Assert.AreEqual(DnsResponseCode.NoError, (await host.AskAsync("n6.example.org", client: "10.1.1.1"))!.ResponseCode);
    }

    [TestMethod]
    public async Task TheServerStartsAndAnswersWithEachIntervalAndCountAtTheLargestNumber()
    {
        const string largest = "2147483647";
        await using WebTestHost host = await WebTestHost.StartAsync(
            (UiConfigKeys.RateLimitCount, "3"), (UiConfigKeys.RateLimitSeconds, largest),
            (DnsConfigKeys.SyncSeconds, largest), (DnsConfigKeys.CacheShareWriteSeconds, largest), (DnsConfigKeys.LogFlushSeconds, largest),
            (DnsConfigKeys.DiscoveryBrowseSeconds, largest), (DnsConfigKeys.CacheKeepFreshCount, largest), (DnsConfigKeys.CacheMaxEntries, largest));
        // The rate limit window of 68 years counts as a window of an hour does.
        for (int i = 0; i < 3; i++) Assert.AreEqual(DnsResponseCode.NoError, (await host.AskAsync($"n{i}.example.org", client: "10.1.1.1"))!.ResponseCode);
        Assert.AreEqual(DnsResponseCode.Refused, (await host.AskAsync("n4.example.org", client: "10.1.1.1"))!.ResponseCode);
        Assert.AreEqual(Upstream, await host.AddressAsync("n5.example.org", client: "10.1.1.2"));
        Assert.AreEqual(0, host.Server.GetStatistics().ScriptErrors);

        // With the largest count no client is refused.
        await host.Settings.SetAsync(UiConfigKeys.RateLimitCount, largest);
        await host.Host.NotifyChangedAsync();
        Assert.AreEqual(DnsResponseCode.NoError, (await host.AskAsync("n6.example.org", client: "10.1.1.1"))!.ResponseCode);
    }

    [TestMethod]
    public async Task RateLimitTracksManyClientsIndependentlyAndSupportsIPv6()
    {
        await using WebTestHost host = await WebTestHost.StartAsync((UiConfigKeys.RateLimitCount, "2"), (UiConfigKeys.RateLimitSeconds, "3600"));
        for (int i = 1; i <= 100; i++)
        {
            string v4 = $"10.20.{i / 250}.{i % 250 + 1}";
            string v6 = $"fd00:20::{i:x}";
            Assert.AreEqual(DnsResponseCode.NoError, (await host.AskAsync("a.example.org", client: v4))!.ResponseCode);
            Assert.AreEqual(DnsResponseCode.NoError, (await host.AskAsync("b.example.org", client: v4))!.ResponseCode);
            Assert.AreEqual(DnsResponseCode.Refused, (await host.AskAsync("c.example.org", client: v4))!.ResponseCode);

            Assert.AreEqual(DnsResponseCode.NoError, (await host.AskAsync("a.example.org", client: v6))!.ResponseCode);
            Assert.AreEqual(DnsResponseCode.NoError, (await host.AskAsync("b.example.org", client: v6))!.ResponseCode);
            Assert.AreEqual(DnsResponseCode.Refused, (await host.AskAsync("c.example.org", client: v6))!.ResponseCode);
        }
    }

    [TestMethod]
    public async Task RateLimitResetsCountInNextWindow()
    {
        await using WebTestHost host = await WebTestHost.StartAsync((UiConfigKeys.RateLimitCount, "2"), (UiConfigKeys.RateLimitSeconds, "1"));
        // Align to a fresh 1-second window so the first 3 requests fall in the same window.
        long startWindow = Environment.TickCount64 / 1000;
        while (Environment.TickCount64 / 1000 == startWindow) await Task.Delay(10);

        Assert.AreEqual(DnsResponseCode.NoError, (await host.AskAsync("w1.example.org", client: "10.9.9.1"))!.ResponseCode);
        Assert.AreEqual(DnsResponseCode.NoError, (await host.AskAsync("w2.example.org", client: "10.9.9.1"))!.ResponseCode);
        Assert.AreEqual(DnsResponseCode.Refused, (await host.AskAsync("w3.example.org", client: "10.9.9.1"))!.ResponseCode);

        await Task.Delay(1100);
        Assert.AreEqual(DnsResponseCode.NoError, (await host.AskAsync("w4.example.org", client: "10.9.9.1"))!.ResponseCode);
        Assert.AreEqual(DnsResponseCode.NoError, (await host.AskAsync("w5.example.org", client: "10.9.9.1"))!.ResponseCode);
        Assert.AreEqual(DnsResponseCode.Refused, (await host.AskAsync("w6.example.org", client: "10.9.9.1"))!.ResponseCode);
    }

    [TestMethod]
    public async Task RateLimitStartsANewCountAfterANewWindowLength()
    {
        await using WebTestHost host = await WebTestHost.StartAsync((UiConfigKeys.RateLimitCount, "2"), (UiConfigKeys.RateLimitSeconds, "3600"));
        for (int client = 1; client <= 50; client++)
        {
            Assert.AreEqual(DnsResponseCode.NoError, (await host.AskAsync("a.example.org", client: $"10.30.0.{client}"))!.ResponseCode);
            Assert.AreEqual(DnsResponseCode.NoError, (await host.AskAsync("b.example.org", client: $"10.30.0.{client}"))!.ResponseCode);
            Assert.AreEqual(DnsResponseCode.Refused, (await host.AskAsync("c.example.org", client: $"10.30.0.{client}"))!.ResponseCode);
        }

        // A longer window: the counters of the old windows are gone, and the limit applies to the new windows.
        await host.Settings.SetAsync(UiConfigKeys.RateLimitSeconds, 86_400);
        await host.Host.NotifyChangedAsync();
        for (int client = 1; client <= 50; client++)
        {
            Assert.AreEqual(DnsResponseCode.NoError, (await host.AskAsync("d.example.org", client: $"10.30.0.{client}"))!.ResponseCode);
            Assert.AreEqual(DnsResponseCode.NoError, (await host.AskAsync("e.example.org", client: $"10.30.0.{client}"))!.ResponseCode);
            Assert.AreEqual(DnsResponseCode.Refused, (await host.AskAsync("f.example.org", client: $"10.30.0.{client}"))!.ResponseCode);
        }

        // A change of another setting keeps the counters.
        await host.Settings.SetAsync(UiConfigKeys.RateLimitCount, 3);
        await host.Host.NotifyChangedAsync();
        Assert.AreEqual(DnsResponseCode.Refused, (await host.AskAsync("g.example.org", client: "10.30.0.1"))!.ResponseCode, "Three requests are counted, and this is the fourth.");
        Assert.AreEqual(DnsResponseCode.NoError, (await host.AskAsync("g.example.org", client: "10.30.0.99"))!.ResponseCode);
    }

    [TestMethod]
    public async Task RateLimitIsExactUnderConcurrentRequestsFromSameClient()
    {
        await using WebTestHost host = await WebTestHost.StartAsync((UiConfigKeys.RateLimitCount, "5"), (UiConfigKeys.RateLimitSeconds, "3600"));
        Task<DnsMessage?>[] tasks = Enumerable.Range(0, 20)
            .Select(i => host.AskAsync($"c{i}.example.org", client: "10.8.8.8"))
            .ToArray();
        DnsMessage?[] results = await Task.WhenAll(tasks);

        int allowed = results.Count(r => r?.ResponseCode == DnsResponseCode.NoError);
        int refused = results.Count(r => r?.ResponseCode == DnsResponseCode.Refused);
        Assert.AreEqual(5, allowed);
        Assert.AreEqual(15, refused);
    }

    [TestMethod]
    public async Task RateLimitHandlesFloodOfUniqueClientsWithoutFailing()
    {
        await using WebTestHost host = await WebTestHost.StartAsync((UiConfigKeys.RateLimitCount, "2"), (UiConfigKeys.RateLimitSeconds, "3600"));
        for (int i = 0; i < 2_000; i++)
        {
            string ip = $"10.{(i >> 8) & 0xFF}.{i & 0xFF}.1";
            Assert.AreEqual(DnsResponseCode.NoError, (await host.AskAsync("flood.example.org", client: ip))!.ResponseCode);
        }

        Assert.AreEqual(DnsResponseCode.NoError, (await host.AskAsync("a.example.org", client: "10.200.0.1"))!.ResponseCode);
        Assert.AreEqual(DnsResponseCode.NoError, (await host.AskAsync("b.example.org", client: "10.200.0.1"))!.ResponseCode);
        Assert.AreEqual(DnsResponseCode.Refused, (await host.AskAsync("c.example.org", client: "10.200.0.1"))!.ResponseCode);
    }

    [TestMethod]
    public async Task QueryLogIndexShowsTheRequestsWithStatusAndScope()
    {
        await using WebTestHost host = await WebTestHost.StartAsync((UiConfigKeys.RateLimitCount, "100"));
        await host.Data.Records.SaveAsync(new LocalRecord { Name = "nas.home.lan", Type = "A", Value = "192.168.1.10" });
        await host.AddRuleAsync("ads.example");
        await host.AddRuleAsync(@"^tracker\.", DomainKind.Deny, DomainMatch.Regex);
        var list = new SubscribedList { Address = "memory", Kind = ListKind.Block };
        await host.Data.Lists.SaveAsync(list);
        await host.Io.ReplaceListAsync(list.StoreName, ["listed.example"]);
        await host.Data.RebuildRuntimeAsync();

        // The log time has a resolution of one millisecond; the pauses give each request a different time.
        await host.AskAsync("www.example.org", client: "192.168.1.20");
        await Task.Delay(20);
        await host.AskAsync("www.example.org", DnsRecordType.AAAA, client: "192.168.1.20");
        await Task.Delay(20);
        await host.AskAsync("ads.example", client: "192.168.1.20");
        await Task.Delay(20);
        await host.AskAsync("tracker.example", client: "192.168.1.21");
        await Task.Delay(20);
        await host.AskAsync("x.listed.example", client: "192.168.1.21");
        await Task.Delay(20);
        await host.AskAsync("nas.home.lan", client: "fd00::21");

        await host.Log.RefreshAsync(flush: true);
        Assert.AreEqual(6, host.Log.Count);
        UserScope all = UserScope.For(new ApplicationUser { Role = AppRoles.Admin }, null);
        List<QueryEntry> entries = host.Log.Query(all, new QueryFilter(), 0, 100, out int total);
        Assert.AreEqual(6, total);
        Assert.AreEqual("nas.home.lan", entries[0].Domain, "The newest record is first.");
        CollectionAssert.AreEqual(
            new[] { DnsQueryStatus.Local, DnsQueryStatus.BlockedList, DnsQueryStatus.BlockedRegex, DnsQueryStatus.BlockedExact, DnsQueryStatus.Forwarded, DnsQueryStatus.Forwarded },
            entries.Select(e => e.Status).ToArray());
        Assert.AreEqual("fd00::21", entries[0].Client.ToString());
        Assert.AreEqual(DnsRecordType.AAAA, entries[4].Type);
        Assert.AreEqual(DnsResponseCode.NoError, entries[5].ResponseCode);

        // Filters and pages.
        Assert.HasCount(2, host.Log.Query(all, new QueryFilter(Domain: "WWW.example"), 0, 100, out _));
        Assert.HasCount(3, host.Log.Query(all, new QueryFilter(Status: [DnsQueryStatus.BlockedExact, DnsQueryStatus.BlockedList, DnsQueryStatus.BlockedRegex]), 0, 100, out _));
        Assert.HasCount(2, host.Log.Query(all, new QueryFilter(Client: "192.168.1.21"), 0, 100, out _));
        Assert.HasCount(5, host.Log.Query(all, new QueryFilter(Client: "192.168.1."), 0, 100, out _), "Text that is not a full address is the start of an address.");
        Assert.IsEmpty(host.Log.Query(all, new QueryFilter(Client: "192.168.1.2"), 0, 100, out _), "A full address selects that client only, not 192.168.1.20.");
        Assert.HasCount(1, host.Log.Query(all, new QueryFilter(Client: "FD00:0::21"), 0, 100, out _));
        Assert.HasCount(1, host.Log.Query(all, new QueryFilter(Type: DnsRecordType.AAAA), 0, 100, out _));
        List<QueryEntry> page = host.Log.Query(all, new QueryFilter(), 2, 2, out total);
        Assert.AreEqual(6, total);
        CollectionAssert.AreEqual(new[] { "tracker.example", "ads.example" }, page.Select(e => e.Domain).ToArray());
        Assert.IsEmpty(host.Log.Query(all, new QueryFilter(To: DateTimeOffset.UtcNow.AddHours(-1)), 0, 100, out _));

        // The dashboard.
        DashboardData dashboard = host.Log.GetDashboard(all);
        Assert.AreEqual(6, dashboard.Total);
        Assert.AreEqual(3, dashboard.Blocked);
        Assert.AreEqual(2, dashboard.Forwarded);
        Assert.AreEqual(1, dashboard.Local);
        Assert.AreEqual(50.0, dashboard.BlockedPercent);
        Assert.AreEqual(5, dashboard.UniqueDomains);
        Assert.AreEqual(3, dashboard.UniqueClients);
        Assert.HasCount(144, dashboard.Timeline);
        Assert.AreEqual(3, dashboard.Timeline.Sum(b => b.Blocked));
        Assert.AreEqual(3, dashboard.Timeline.Sum(b => b.Permitted));
        Assert.AreEqual(new NameCount("www.example.org", 2), dashboard.TopPermitted[0]);
        Assert.HasCount(3, dashboard.TopBlocked);
        Assert.AreEqual(new NameCount("192.168.1.20", 3), dashboard.TopClients[0]);

        // The clients.
        List<ClientActivity> clients = host.Log.GetClients(all);
        CollectionAssert.AreEqual(new[] { "192.168.1.20", "192.168.1.21", "fd00::21" }, clients.Select(c => c.Client.ToString()).ToArray());
        Assert.AreEqual((3L, 1L), (clients[0].Queries, clients[0].Blocked));
        Assert.AreEqual((2L, 2L), (clients[1].Queries, clients[1].Blocked));
        Assert.IsLessThan(TimeSpan.FromMinutes(1), DateTimeOffset.UtcNow - clients[2].LastSeen);

        // A restricted user sees only the own addresses; the address of the browser can count as one.
        var user = new ApplicationUser { Role = AppRoles.User, RestrictToOwnData = true, OwnAddresses = ["192.168.1.21"], IncludeBrowserAddress = false };
        UserScope own = UserScope.For(user, "fd00::21");
        Assert.HasCount(2, host.Log.Query(own, new QueryFilter(), 0, 100, out total));
        Assert.AreEqual(2, total);
        Assert.AreEqual(2, host.Log.GetDashboard(own).Total);
        Assert.AreEqual("192.168.1.21", host.Log.GetClients(own).Single().Client.ToString());
        user.IncludeBrowserAddress = true;
        Assert.HasCount(3, host.Log.Query(UserScope.For(user, "fd00::21"), new QueryFilter(), 0, 100, out _));
        user.OwnAddresses = ["192.168.1.0/24"];
        Assert.HasCount(5, host.Log.Query(UserScope.For(user, null), new QueryFilter(), 0, 100, out _));
        Assert.IsEmpty(host.Log.Query(UserScope.None, new QueryFilter(), 0, 100, out _));

        // A second read adds nothing, and new requests arrive one time.
        await Task.Delay(1100);
        await host.Log.RefreshAsync(flush: true);
        Assert.AreEqual(6, host.Log.Count);
        await host.AskAsync("later.example.org");
        await host.Log.RefreshAsync(flush: false);
        await host.Server.FlushLogAsync();
        await host.Log.RefreshAsync(flush: false);
        await host.Log.RefreshAsync(flush: false);
        Assert.AreEqual(7, host.Log.Count);
        Assert.AreEqual("later.example.org", host.Log.Query(all, new QueryFilter(), 0, 1, out _)[0].Domain);
    }

    [TestMethod]
    public async Task QueryLogIndexPutsBlocksThatAreNotInTimeOrderIntoTimeOrder()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        long now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        UserScope all = UserScope.For(new ApplicationUser { Role = AppRoles.Admin }, null);

        // Two blocks as two buffer stripes write them: each in time order, but the times of the two interleave.
        await AppendAsync(now - 5000, ("a1.example", now - 9000), ("a2.example", now - 7000), ("a3.example", now - 5000));
        await AppendAsync(now - 4999, ("b1.example", now - 8000), ("b2.example", now - 6000), ("b3.example", now - 5000));
        await host.Log.RefreshAsync();
        CollectionAssert.AreEqual(new[] { "b3.example", "a3.example", "b2.example", "a2.example", "b1.example", "a1.example" }, Names(),
            "Newest first; records of the same millisecond stay in the order of arrival.");

        // A block of another node arrives later with older records: they go to their place in time.
        await AppendAsync(now - 4000, ("c1.example", now - 8500), ("c2.example", now - 5500), ("c3.example", now - 4000));
        await host.Log.RefreshAsync();
        CollectionAssert.AreEqual(new[] { "c3.example", "b3.example", "a3.example", "c2.example", "b2.example", "a2.example", "b1.example", "c1.example", "a1.example" }, Names());
        Assert.AreEqual(now - 8500, host.Log.Query(all, new QueryFilter(Domain: "c1.example"), 0, 1, out _)[0].UnixMilliseconds);

        string[] Names() => host.Log.Query(all, new QueryFilter(), 0, 100, out _).Select(e => e.Domain).ToArray();

        async Task AppendAsync(long writtenAt, params (string Name, long Time)[] records)
        {
            byte[] buffer = new byte[4096];
            int length = 0;
            foreach ((string name, long time) in records)
            {
                int written = DnsQueryLogFormat.Write(buffer.AsSpan(length), time, 0, NetAddress.Parse("192.0.2.1"), DnsTransportProtocol.Udp, DnsQueryStatus.Forwarded, 0,
                    DnsRecordType.A, DnsName.Parse(name).Wire, default);
                Assert.AreNotEqual(0, written);
                length += written;
            }
            await host.Io.AppendQueryLogAsync(writtenAt, records.Length, buffer.AsMemory(0, length).ToArray());
        }
    }

    [TestMethod]
    public async Task BuiltInScriptsAreReadOnlyCanBeTurnedOffAndCloned()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        await host.AddRuleAsync("ads.example");
        List<ScriptInfo> scripts = await host.Scripts.GetAllAsync();
        Assert.HasCount(7, scripts);
        Assert.IsTrue(scripts.All(s => s.IsBuiltIn && s.Status is { Loaded: true }));

        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => host.Scripts.SaveAsync("builtin.blocking", "// changed", true, 20));
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => host.Scripts.DeleteAsync("builtin.blocking"));
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => host.Scripts.SaveAsync("builtin.new", "// new", true, 20));
        Assert.IsNotNull(ScriptService.ValidateName("has space"));
        Assert.IsNull(ScriptService.ValidateName("my-script.v2"));

        // Off: the name is not blocked any more. The state survives the next start of the web interface.
        await host.Scripts.SetEnabledAsync("builtin.blocking", false);
        Assert.AreEqual(Upstream, await host.AddressAsync("ads.example"));
        Assert.AreEqual(0, await BuiltInScripts.InstallAsync(host.Io));
        Assert.IsFalse((await host.Scripts.GetAsync("builtin.blocking"))!.Source.Enabled);

        // A clone is a user script: off at first, and free to change.
        DnsScriptSource clone = await host.Scripts.CloneAsync("builtin.blocking", "my-blocking");
        Assert.IsFalse(clone.Enabled);
        Assert.IsFalse(clone.ReadOnly);
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => host.Scripts.CloneAsync("builtin.blocking", "my-blocking"));
        await host.Scripts.SaveAsync("my-blocking", clone.Code.Replace("DnsQueryStatus.BlockedExact", "DnsQueryStatus.Custom1", StringComparison.Ordinal), true, clone.Order);
        ScriptInfo? info = await host.Scripts.GetAsync("my-blocking");
        Assert.IsTrue(info!.Status is { Loaded: true }, string.Join("; ", info.Status?.Diagnostics ?? []));
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("ads.example"));
        await host.Log.RefreshAsync(flush: true);
        Assert.AreEqual(DnsQueryStatus.Custom1, host.Log.Query(UserScope.For(new ApplicationUser { Role = AppRoles.Admin }, null), new QueryFilter(Domain: "ads.example"), 0, 1, out _)[0].Status);

        await host.Scripts.DeleteAsync("my-blocking");
        Assert.IsNull(await host.Scripts.GetAsync("my-blocking"));
        Assert.AreEqual(Upstream, await host.AddressAsync("ads.example"));

        // A changed built-in script in the store is written again at the next start.
        DnsScriptSource stored = (await host.Io.GetScriptsAsync()).First(s => s.Name == "builtin.log");
        await host.Io.SaveScriptAsync(stored with { Code = "// tampered" });
        Assert.AreEqual(1, await BuiltInScripts.InstallAsync(host.Io));
        Assert.AreEqual(BuiltInScripts.All.First(s => s.Name == "builtin.log").Code, (await host.Io.GetScriptsAsync()).First(s => s.Name == "builtin.log").Code);
    }

    [TestMethod]
    public async Task SubscribedListUpdatesFromAFile()
    {
        string directory = Path.Combine(Environment.GetEnvironmentVariable("TEDD_DNS_TEST_ROOT") is { Length: > 0 } root ? root : Path.Combine(Path.GetTempPath(), "tedd-dns-tests"), "web", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            string file = Path.Combine(directory, "list.txt");
            await File.WriteAllTextAsync(file, "# a hosts file\n0.0.0.0 ads.filelist.example\n127.0.0.1 localhost\n||filter.example^\nplain.example\nplain.example\nhttp://not/a/domain\n");
            await using WebTestHost host = await WebTestHost.StartAsync();
            var listService = new SubscribedListService(host.Io, host.Data, host.Settings, null!, Microsoft.Extensions.Logging.Abstractions.NullLogger<SubscribedListService>.Instance);
            var good = new SubscribedList { Address = file };
            var missing = new SubscribedList { Address = Path.Combine(directory, "missing.txt") };
            await host.Data.Lists.SaveAsync(good);
            await host.Data.Lists.SaveAsync(missing);

            var messages = new List<SubscribedListProgress>();
            Assert.IsTrue(await listService.UpdateAsync(null, new SynchronousProgress(messages.Add)));
            SubscribedList updated = (await host.Data.Lists.GetAsync(good.Id))!;
            Assert.AreEqual(3, updated.EntryCount);
            Assert.AreEqual(1, updated.InvalidCount);
            Assert.AreEqual("", updated.Status);
            Assert.IsNotNull(updated.LastUpdated);
            Assert.AreNotEqual("", (await host.Data.Lists.GetAsync(missing.Id))!.Status);
            Assert.HasCount(4, messages);
            Assert.AreEqual(1, messages.Count(m => m.IsError));

            Assert.AreEqual("0.0.0.0", await host.AddressAsync("ads.filelist.example"));
            Assert.AreEqual("0.0.0.0", await host.AddressAsync("www.filter.example"));
            Assert.AreEqual(Upstream, await host.AddressAsync("localhost.example"));

            List<(SubscribedList List, string Match)> found = await listService.SearchAsync("a.b.Plain.Example.");
            Assert.HasCount(1, found);
            Assert.AreEqual("plain.example", found[0].Match);
            Assert.IsEmpty(await listService.SearchAsync("example"));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    private sealed class SynchronousProgress(Action<SubscribedListProgress> action) : IProgress<SubscribedListProgress>
    {
        public void Report(SubscribedListProgress value) => action(value);
    }

    [TestMethod]
    public void ClientAddressesAndDomainRulesAreNormalized()
    {
        Assert.AreEqual("192.168.1.20", DnsData.NormalizeClientAddress(" 192.168.1.20 ", out _));
        Assert.AreEqual("192.168.1.0/24", DnsData.NormalizeClientAddress("192.168.1.0/24", out _));
        Assert.AreEqual("192.168.1.7", DnsData.NormalizeClientAddress("192.168.1.7/32", out _));
        Assert.AreEqual("192.168.1.7", DnsData.NormalizeClientAddress("::ffff:192.168.1.7", out _));
        Assert.AreEqual("fd00::/64", DnsData.NormalizeClientAddress("FD00:0:0:0::/64", out _));
        foreach (string bad in new[] { "", "host", "192.168.1.0/33", "fd00::/129", "192.168.1.0/x", "fe80::1%eth0" })
        {
            Assert.IsNull(DnsData.NormalizeClientAddress(bad, out string? error), bad);
            Assert.IsNotNull(error);
        }
        Assert.AreEqual("ads.example.com", DnsData.NormalizeDomainRule(" Ads.Example.COM. ", DomainMatch.Exact, out _));
        Assert.IsNull(DnsData.NormalizeDomainRule("bad domain", DomainMatch.Exact, out _));
        Assert.IsNull(DnsData.NormalizeDomainRule("a..b", DomainMatch.Exact, out _));
        Assert.AreEqual("xn--bcher-kva.example", DnsData.NormalizeDomainRule("Bücher.example", DomainMatch.Exact, out _));
        Assert.AreEqual("_dmarc.example.com", DnsData.NormalizeDomainRule("_dmarc.example.com", DomainMatch.Exact, out _));
        Assert.IsNull(DnsData.NormalizeDomainRule("(", DomainMatch.Regex, out string? regexError));
        Assert.IsNotNull(regexError);
        Assert.AreEqual(@"^a\.", DnsData.NormalizeDomainRule(@"^a\.", DomainMatch.Regex, out _));
        Assert.AreEqual("rt.g.x.denyrx", DnsData.GroupList("x", DomainKind.Deny, DomainMatch.Regex));
        Assert.AreEqual("rt.g.x.allow", DnsData.GroupList("x", DomainKind.Allow, DomainMatch.Exact));
        Assert.AreEqual("nas.home.lan. 60 IN A 192.168.1.10", new LocalRecord { Name = "nas.home.lan.", Type = "a", Value = "192.168.1.10", Ttl = 60 }.ToZoneLine());
        Assert.AreEqual("60", 60.ToString(CultureInfo.InvariantCulture));
    }

    [TestMethod]
    public void ReverseNameHelpersRoundTripAndNormalizePtrNames()
    {
        string v4Reverse = DnsData.ReverseName(System.Net.IPAddress.Parse("192.168.1.10"));
        Assert.AreEqual("10.1.168.192.in-addr.arpa", v4Reverse);
        Assert.IsTrue(DnsData.TryParseReverseName(v4Reverse, out System.Net.IPAddress? v4Parsed));
        Assert.AreEqual(System.Net.IPAddress.Parse("192.168.1.10"), v4Parsed);
        Assert.IsTrue(DnsData.TryParseReverseName("10.1.168.192.IN-ADDR.ARPA.", out System.Net.IPAddress? v4Upper));
        Assert.AreEqual(System.Net.IPAddress.Parse("192.168.1.10"), v4Upper);

        string v6Reverse = DnsData.ReverseName(System.Net.IPAddress.Parse("fd00::10"));
        Assert.AreEqual("0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa", v6Reverse);
        Assert.IsTrue(DnsData.TryParseReverseName(v6Reverse, out System.Net.IPAddress? v6Parsed));
        Assert.AreEqual(System.Net.IPAddress.Parse("fd00::10"), v6Parsed);

        foreach (string bad in new[] { "", "nas.home.lan", "1.2.3.in-addr.arpa", "256.1.1.1.in-addr.arpa", "a.b.c.d.in-addr.arpa", "0.1.ip6.arpa", "g.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa" })
            Assert.IsFalse(DnsData.TryParseReverseName(bad, out _), bad);

        Assert.AreEqual(v4Reverse, DnsData.NormalizeRecordName("192.168.1.10", "PTR"));
        Assert.AreEqual(v6Reverse, DnsData.NormalizeRecordName("fd00::10", "PTR"));
        Assert.AreEqual(v4Reverse, DnsData.NormalizeRecordName("10.1.168.192.IN-ADDR.ARPA.", "PTR"));
        Assert.AreEqual("nas.home.lan", DnsData.NormalizeRecordName("NAS.home.lan.", "A"));
        Assert.IsNull(DnsData.NormalizeRecordName("fd00::10", "A"));
    }

    [TestMethod]
    public async Task LocalRecordsReverseLookupSupportsAutoReverseAndExplicitPtr()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        await host.Data.Records.SaveAsync(new LocalRecord { Name = "nas.home.lan", Type = "A", Value = "192.168.1.10", Ttl = 120 });
        await host.Data.Records.SaveAsync(new LocalRecord { Name = "files.home.lan", Type = "A", Value = "192.168.1.10", Ttl = 120 });
        await host.Data.Records.SaveAsync(new LocalRecord { Name = "nas.home.lan", Type = "AAAA", Value = "fd00::10", Ttl = 120 });
        await host.Data.Records.SaveAsync(new LocalRecord { Name = "router.home.lan", Type = "A", Value = "192.168.1.1", Ttl = 60 });
        await host.Data.Records.SaveAsync(new LocalRecord { Name = DnsData.ReverseName(System.Net.IPAddress.Parse("192.168.1.1")), Type = "PTR", Value = "gateway.home.lan.", Ttl = 60 });
        await host.Data.RebuildRuntimeAsync();

        string nasV4Reverse = DnsData.ReverseName(System.Net.IPAddress.Parse("192.168.1.10"));
        string nasV6Reverse = DnsData.ReverseName(System.Net.IPAddress.Parse("fd00::10"));
        string routerReverse = DnsData.ReverseName(System.Net.IPAddress.Parse("192.168.1.1"));

        // Explicit PTR works even when automatic reverse lookup is off.
        DnsMessage? explicitPtr = await host.AskAsync(routerReverse, DnsRecordType.PTR);
        Assert.IsNotNull(explicitPtr);
        Assert.IsTrue(explicitPtr.IsAuthoritative);
        Assert.HasCount(1, explicitPtr.Answers);
        Assert.AreEqual("gateway.home.lan", ((NameRecordData)explicitPtr.Answers[0].Data).Target.ToString());

        // With local.autoReverse off (default), no PTR is synthesized for nas.home.lan (forwarded upstream).
        int before = host.UpstreamRequests;
        DnsMessage? offReply = await host.AskAsync(nasV4Reverse, DnsRecordType.PTR);
        Assert.IsNotNull(offReply);
        Assert.IsEmpty(offReply.Answers);
        Assert.AreEqual(before + 1, host.UpstreamRequests);

        // Turn local.autoReverse on: IPv4 and IPv6 A/AAAA records answer PTR authoritatively.
        await host.Settings.SetAsync(UiConfigKeys.LocalAutoReverse, true);
        await host.Host.NotifyChangedAsync();

        before = host.UpstreamRequests;
        DnsMessage? autoV4 = await host.AskAsync(nasV4Reverse, DnsRecordType.PTR);
        Assert.IsNotNull(autoV4);
        Assert.IsTrue(autoV4.IsAuthoritative);
        Assert.AreEqual(before, host.UpstreamRequests);
        string[] v4Targets = [.. autoV4.Answers.Select(a => ((NameRecordData)a.Data).Target.ToString()).Order(StringComparer.Ordinal)];
        CollectionAssert.AreEqual(new[] { "files.home.lan", "nas.home.lan" }, v4Targets);

        DnsMessage? autoV6 = await host.AskAsync(nasV6Reverse, DnsRecordType.PTR);
        Assert.IsNotNull(autoV6);
        Assert.IsTrue(autoV6.IsAuthoritative);
        Assert.HasCount(1, autoV6.Answers);
        Assert.AreEqual("nas.home.lan", ((NameRecordData)autoV6.Answers[0].Data).Target.ToString());

        // An explicit PTR record still wins over the auto-generated reverse record.
        DnsMessage? routerPtr = await host.AskAsync(routerReverse, DnsRecordType.PTR);
        Assert.IsNotNull(routerPtr);
        Assert.HasCount(1, routerPtr.Answers);
        Assert.AreEqual("gateway.home.lan", ((NameRecordData)routerPtr.Answers[0].Data).Target.ToString());

        // Turning local.autoReverse off again stops answering synthesized PTR records.
        await host.Settings.SetAsync(UiConfigKeys.LocalAutoReverse, false);
        await host.Host.NotifyChangedAsync();

        before = host.UpstreamRequests;
        DnsMessage? offAgain = await host.AskAsync(nasV4Reverse, DnsRecordType.PTR);
        Assert.IsNotNull(offAgain);
        Assert.IsEmpty(offAgain.Answers);
        Assert.AreEqual(before + 1, host.UpstreamRequests);
    }

    [TestMethod]
    public async Task NetworkDiscoveryUpdatesForwardAndReverseDnsAutomatically()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        var src = new NetEndPoint(System.Net.IPAddress.Parse("192.168.1.50"), 5353);

        await host.Server.DispatchDiscoveryAsync(new DnsDiscoveryEvent(DnsDiscoveryProtocol.Mdns, "nas.local", System.Net.IPAddress.Parse("192.168.1.50"), 120, src));
        await host.Server.DispatchDiscoveryAsync(new DnsDiscoveryEvent(DnsDiscoveryProtocol.Mdns, "nas.local", System.Net.IPAddress.Parse("fd00::50"), 120, src));
        await host.Server.DispatchDiscoveryAsync(new DnsDiscoveryEvent(DnsDiscoveryProtocol.Llmnr, "Laptop", System.Net.IPAddress.Parse("192.168.1.51"), 30, src));
        await host.Server.DispatchDiscoveryAsync(new DnsDiscoveryEvent(DnsDiscoveryProtocol.NetBios, "WORKSTATION", System.Net.IPAddress.Parse("192.168.1.52"), 300, src));

        // Forward DNS (A and AAAA) under default domain "home.lan".
        Assert.AreEqual("192.168.1.50", await host.AddressAsync("nas.home.lan"));
        Assert.AreEqual("fd00::50", await host.AddressAsync("nas.home.lan", DnsRecordType.AAAA));
        Assert.AreEqual("192.168.1.51", await host.AddressAsync("laptop.home.lan"));
        Assert.AreEqual("192.168.1.52", await host.AddressAsync("workstation.home.lan"));

        // Reverse DNS (PTR) for IPv4 and IPv6.
        string nasV4Rev = DnsData.ReverseName(System.Net.IPAddress.Parse("192.168.1.50"));
        string nasV6Rev = DnsData.ReverseName(System.Net.IPAddress.Parse("fd00::50"));
        string nbRev = DnsData.ReverseName(System.Net.IPAddress.Parse("192.168.1.52"));
        Assert.AreEqual("nas.home.lan", ((NameRecordData)(await host.AskAsync(nasV4Rev, DnsRecordType.PTR))!.Answers[0].Data).Target.ToString());
        Assert.AreEqual("nas.home.lan", ((NameRecordData)(await host.AskAsync(nasV6Rev, DnsRecordType.PTR))!.Answers[0].Data).Target.ToString());
        Assert.AreEqual("workstation.home.lan", ((NameRecordData)(await host.AskAsync(nbRev, DnsRecordType.PTR))!.Answers[0].Data).Target.ToString());

        // Persisted in rt.discovered for the Web UI and cluster nodes.
        List<DnsData.DiscoveredHostEntry> stored = await host.Data.GetDiscoveredHostsAsync();
        Assert.HasCount(4, stored);

        // Turning autoForward off stops forward answers while reverse answers stay active.
        await host.Settings.SetAsync(DnsConfigKeys.DiscoveryAutoForward, false);
        await host.Host.NotifyChangedAsync();
        Assert.AreEqual(Upstream, await host.AddressAsync("laptop.home.lan"));
        Assert.AreEqual("nas.home.lan", ((NameRecordData)(await host.AskAsync(nasV4Rev, DnsRecordType.PTR))!.Answers[0].Data).Target.ToString());

        // Turning autoReverse off stops reverse answers.
        await host.Settings.SetAsync(DnsConfigKeys.DiscoveryAutoReverse, false);
        await host.Host.NotifyChangedAsync();
        Assert.IsEmpty((await host.AskAsync(nasV4Rev, DnsRecordType.PTR))!.Answers);

        // Re-enable both and change domain suffix: hosts move to the new domain immediately.
        await host.Settings.SetAsync(DnsConfigKeys.DiscoveryAutoForward, true);
        await host.Settings.SetAsync(DnsConfigKeys.DiscoveryAutoReverse, true);
        await host.Settings.SetAsync(DnsConfigKeys.DiscoveryDomain, "corp.lan");
        await host.Host.NotifyChangedAsync();
        Assert.AreEqual("192.168.1.50", await host.AddressAsync("nas.corp.lan"));
        Assert.AreEqual("nas.corp.lan", ((NameRecordData)(await host.AskAsync(nasV4Rev, DnsRecordType.PTR))!.Answers[0].Data).Target.ToString());

        // Explicit Local DNS record wins over discovered host.
        await host.Data.Records.SaveAsync(new LocalRecord { Name = "nas.corp.lan", Type = "A", Value = "10.0.0.99" });
        await host.Data.RebuildRuntimeAsync();
        Assert.AreEqual("10.0.0.99", await host.AddressAsync("nas.corp.lan"));

        // Removal event (mDNS goodbye / NetBIOS release) removes the discovered entry.
        await host.Server.DispatchDiscoveryAsync(new DnsDiscoveryEvent(DnsDiscoveryProtocol.NetBios, "WORKSTATION", System.Net.IPAddress.Parse("192.168.1.52"), 0, src, IsRemoval: true));
        Assert.AreEqual(Upstream, await host.AddressAsync("workstation.corp.lan"));
        Assert.IsEmpty((await host.AskAsync(nbRev, DnsRecordType.PTR))!.Answers);
    }

    [TestMethod]
    public async Task Blocking_ResolvedClientCache_UsesBoundedStructTableAndHandlesManyClients()
    {
        DnsScriptSource source = BuiltInScripts.All.Single(s => s.Name == "builtin.blocking");
        Assert.DoesNotContain("ConcurrentDictionary", source.Code, StringComparison.Ordinal);
        ScriptCompilation compilation = ScriptCompiler.Compile(source.Name, source.Code);
        Assert.IsTrue(compilation.Success, string.Join("; ", compilation.Diagnostics));
        Assert.IsEmpty(compilation.Diagnostics, string.Join("; ", compilation.Diagnostics));

        await using WebTestHost host = await WebTestHost.StartAsync();
        var open = new DnsGroup { Name = "Open" };
        await host.Data.Groups.SaveAsync(open);
        await host.Data.Clients.SaveAsync(new DnsClientEntry { Address = "10.20.0.0/16", GroupIds = [open.Id] });
        await host.AddRuleAsync("ads.example");

        // Many distinct clients in both the subnet (permitted) and outside (default group -> blocked).
        for (int i = 1; i <= 200; i++)
        {
            Assert.AreEqual(Upstream, await host.AddressAsync("ads.example", client: $"10.20.{i / 250}.{i % 250 + 1}"));
            Assert.AreEqual("0.0.0.0", await host.AddressAsync("ads.example", client: $"10.30.{i / 250}.{i % 250 + 1}"));
        }
        // Repeat lookups hit the resolved client cache.
        Assert.AreEqual(Upstream, await host.AddressAsync("ads.example", client: "10.20.0.2"));
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("ads.example", client: "10.30.0.2"));
    }

    [TestMethod]
    public async Task Blocking_VerdictCache_InvalidatesOnListRuleGroupChangesAndRespectsModeAndGroups()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        var blockList = new SubscribedList { Address = "memory-wc", Kind = ListKind.Block, Format = ListFormat.Wildcard };
        var allowList = new SubscribedList { Address = "memory-allow", Kind = ListKind.Allow };
        await host.Data.Lists.SaveAsync(blockList);
        await host.Data.Lists.SaveAsync(allowList);
        await host.Io.ReplaceListAsync(blockList.StoreName, ["*telemetry*.example.com"]);
        await host.Io.ReplaceListAsync(allowList.StoreName, []);
        await host.Data.RebuildRuntimeAsync();

        // Populate cached verdicts: blocked by wildcard list + allowed domain.
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("events.telemetry.example.com"));
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("EVENTS.telemetry.example.com"), "Cached hit is case-insensitive.");
        Assert.AreEqual("::", await host.AddressAsync("events.telemetry.example.com", DnsRecordType.AAAA), "Cached verdict applies across record types.");
        Assert.AreEqual(Upstream, await host.AddressAsync("www.example.com"));
        Assert.AreEqual(Upstream, await host.AddressAsync("www.example.com"));

        // Exact query status is preserved on cached hits.
        long blockedListBefore = host.Server.GetStatistics()[DnsQueryStatus.BlockedList];
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("events.telemetry.example.com"));
        Assert.AreEqual(blockedListBefore + 1, host.Server.GetStatistics()[DnsQueryStatus.BlockedList]);

        // Changing blocking.mode and blocking.ttl applies immediately even for cached verdicts.
        await host.Settings.SetAsync(UiConfigKeys.BlockingMode, "nxdomain");
        await host.Host.NotifyChangedAsync();
        Assert.AreEqual(DnsResponseCode.NameError, (await host.AskAsync("events.telemetry.example.com"))!.ResponseCode);
        await host.Settings.SetAsync(UiConfigKeys.BlockingMode, "null");
        await host.Settings.SetAsync(UiConfigKeys.BlockingTtl, "42");
        await host.Host.NotifyChangedAsync();
        DnsMessage? withNewTtl = await host.AskAsync("events.telemetry.example.com");
        Assert.AreEqual(42u, withNewTtl!.Answers[0].Ttl);

        // Updating ONLY the subscribed block list (without rt.groups changing) invalidates cached verdicts.
        await host.Io.ReplaceListAsync(blockList.StoreName, ["*ads*.example.com"]);
        await host.Server.PollAsync();
        Assert.AreEqual(Upstream, await host.AddressAsync("events.telemetry.example.com"), "Previously blocked domain must be allowed after list update.");
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("banner.ads.example.com"), "Newly blocked wildcard must take effect immediately.");

        // Updating ONLY the subscribed allow list invalidates cached verdicts.
        await host.Io.ReplaceListAsync(allowList.StoreName, ["banner.ads.example.com"]);
        await host.Server.PollAsync();
        Assert.AreEqual(Upstream, await host.AddressAsync("banner.ads.example.com"), "Allow list update must override previously cached block.");

        // Updating ONLY a rule list (rt.g.default.deny) invalidates cached verdicts.
        await host.Io.ReplaceListAsync("rt.g.default.deny", ["www.example.com"]);
        await host.Server.PollAsync();
        long blockedExactBefore = host.Server.GetStatistics()[DnsQueryStatus.BlockedExact];
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("www.example.com"));
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("www.example.com"));
        Assert.AreEqual(blockedExactBefore + 2, host.Server.GetStatistics()[DnsQueryStatus.BlockedExact]);

        // Multi-group isolation: another group does not inherit default's cached verdict.
        await host.AddRuleAsync("www.example.com");
        var open = new DnsGroup { Name = "Open" };
        await host.Data.Groups.SaveAsync(open);
        await host.Data.Clients.SaveAsync(new DnsClientEntry { Address = "192.168.50.10", GroupIds = [open.Id] });
        await host.Data.RebuildRuntimeAsync();
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("www.example.com", client: "192.168.50.1"));
        Assert.AreEqual(Upstream, await host.AddressAsync("www.example.com", client: "192.168.50.10"));
        // Repeat both to hit the verdict cache for each group set.
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("www.example.com", client: "192.168.50.2"));
        Assert.AreEqual(Upstream, await host.AddressAsync("www.example.com", client: "192.168.50.10"));
    }
}
