using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Tedd.DNS.Web.Data;

namespace Tedd.DNS.Web.Tests;

/// <summary>
/// The syntax of the subscribed lists (hosts file, filter list, one entry for each line, custom expression), its
/// detection, and the database update that brings the data of an older version to the current version.
/// </summary>
[TestClass]
public sealed class ListSyntaxTests
{
    private const string Upstream = "10.5.5.5";
    private const string Blocked = "0.0.0.0";

    // The starts of three public lists, in the form in which they are published.
    private const string FilterListWithHashComments = """
        # Alle Listen des Projekts sind selbst erstellte Listen, teilweise basierend auf Grunddaten
        # aus verschiedenen Quellen (s.u.).
        #

        ||0--9-9-8---7-77-7-7-6--65-5--4-3-3-3-2-1.com^
        ||0--loook.net^
        ||0-0-0-0-0-0-0-0-0-0-0-0-0-1-0-0-0-0-0-0-0-0-0-0-0-0-0.info^
        ||0-0-0-0-0-0-0-0-0-0-0-0-0-10-0-0-0-0-0-0-0-0-0-0-0-0-0.info^
        """;

    private const string FilterListWithHeader = """
        [Adblock Plus]
        ! Title: Threat Intelligence Feeds
        ! Expires: 8 hours
        ! Syntax: AdBlock
        !
        ||v23.0.xxx^
        ||m.0-f.uk^
        ||m.0000461.com^
        ||sub2.000181.xyz^
        ||api.000339.xyz^
        """;

    private const string HostsFile = """
        # Title: StevenBlack/hosts
        #
        # ===============================================================

        127.0.0.1 localhost
        127.0.0.1 localhost.localdomain
        127.0.0.1 local
        255.255.255.255 broadcasthost
        ::1 localhost
        ::1 ip6-localhost
        ::1 ip6-loopback
        fe80::1%lo0 localhost
        ff00::0 ip6-localnet
        ff00::0 ip6-mcastprefix
        ff02::1 ip6-allnodes
        ff02::2 ip6-allrouters
        ff02::3 ip6-allhosts
        0.0.0.0 0.0.0.0

        # Custom host records are listed here.

        # End of custom host records.
        # Start StevenBlack

        #=====================================
        # Title: Hosts contributed by Steven Black
        # http://stevenblack.com

        0.0.0.0 ad-assets.futurecdn.net
        0.0.0.0 ck.getcookiestxt.com
        0.0.0.0 webmail-who-int.000webhostapp.com
        0.0.0.0 0byv9mgbn0.com
        0.0.0.0 www.analytics.247sports.com
        """;

    private static Task<ListParseResult> ParseAsync(string text, ListSyntax syntax = ListSyntax.Auto, ListFormat format = ListFormat.Domains, ListKind kind = ListKind.Block,
        string? pattern = null, int maxLines = int.MaxValue) =>
        ListParser.ParseAsync(new StringReader(text), format, kind, syntax, pattern, maxLines, ignoredSamples: 10);

    // ----- Detection and the three sample lists -----

    [TestMethod]
    public async Task TheSyntaxOfTheSampleListsIsDetected()
    {
        ListParseResult filter = await ParseAsync(FilterListWithHashComments);
        Assert.AreEqual(ListSyntax.Adblock, filter.Syntax);
        CollectionAssert.AreEqual(new[]
        {
            "0--9-9-8---7-77-7-7-6--65-5--4-3-3-3-2-1.com", "0--loook.net",
            "0-0-0-0-0-0-0-0-0-0-0-0-0-1-0-0-0-0-0-0-0-0-0-0-0-0-0.info", "0-0-0-0-0-0-0-0-0-0-0-0-0-10-0-0-0-0-0-0-0-0-0-0-0-0-0.info",
        }, filter.Entries);
        Assert.AreEqual(0, filter.Ignored);

        ListParseResult header = await ParseAsync(FilterListWithHeader);
        Assert.AreEqual(ListSyntax.Adblock, header.Syntax);
        CollectionAssert.AreEqual(new[] { "v23.0.xxx", "m.0-f.uk", "m.0000461.com", "sub2.000181.xyz", "api.000339.xyz" }, header.Entries);
        Assert.AreEqual(0, header.Ignored);

        ListParseResult hosts = await ParseAsync(HostsFile);
        Assert.AreEqual(ListSyntax.Hosts, hosts.Syntax);
        // The names of the machine itself, the local aliases, and "0.0.0.0" are not entries, and not errors.
        CollectionAssert.AreEqual(new[] { "ad-assets.futurecdn.net", "ck.getcookiestxt.com", "webmail-who-int.000webhostapp.com", "0byv9mgbn0.com", "www.analytics.247sports.com" }, hosts.Entries);
        Assert.AreEqual(0, hosts.Ignored, string.Join(" | ", hosts.IgnoredSamples));

        ListParseResult plain = await ParseAsync("# comment\nads.example.com\ntracker.example.net # note\n\nbücher.example\n");
        Assert.AreEqual(ListSyntax.Lines, plain.Syntax);
        CollectionAssert.AreEqual(new[] { "ads.example.com", "tracker.example.net", "xn--bcher-kva.example" }, plain.Entries);

        Assert.AreEqual(ListSyntax.Lines, ListParser.Detect([]));
        Assert.AreEqual(ListSyntax.Lines, ListParser.Detect(["# only comments", "! and more"]));
    }

    [TestMethod]
    public async Task TheDetectionLooksAtTheMajorityOfTheFirstLines()
    {
        // A hosts file with a few plain lines, and a filter list with a few hosts lines.
        Assert.AreEqual(ListSyntax.Hosts, (await ParseAsync("0.0.0.0 a.example\n0.0.0.0 b.example\nc.example\n")).Syntax);
        Assert.AreEqual(ListSyntax.Adblock, (await ParseAsync("||a.example^\n||b.example^\n0.0.0.0 c.example\n")).Syntax);
        // With detection, a line in the form of another syntax is read in that syntax: a mixed list loses no entry.
        ListParseResult mixed = await ParseAsync("0.0.0.0 a.example\n0.0.0.0 b.example\n0.0.0.0 f.example\nc.example\n||d.example^\n@@||e.example^\n");
        Assert.AreEqual(ListSyntax.Hosts, mixed.Syntax);
        CollectionAssert.AreEqual(new[] { "a.example", "b.example", "f.example", "c.example", "d.example" }, mixed.Entries);
        Assert.AreEqual(1, mixed.Ignored, "The exception rule permits a name; it is not an entry of a block list.");
        // In a filter list, a plain name means that name only, so it stays ignored.
        ListParseResult filter = await ParseAsync("||a.example^\n||b.example^\nc.example\n0.0.0.0 d.example\n");
        Assert.AreEqual(ListSyntax.Adblock, filter.Syntax);
        CollectionAssert.AreEqual(new[] { "a.example", "b.example", "d.example" }, filter.Entries);
        Assert.AreEqual(1, filter.Ignored);
        // A syntax that the administrator selected is not detected, and each line must have its form.
        ListParseResult strict = await ParseAsync("0.0.0.0 a.example\nb.example\n", ListSyntax.Lines);
        Assert.AreEqual(ListSyntax.Lines, strict.Syntax);
        CollectionAssert.AreEqual(new[] { "b.example" }, strict.Entries);
        Assert.AreEqual(1, strict.Ignored);
    }

    // ----- Lines of each syntax -----

    [TestMethod]
    // Hosts file: each name after the address is an entry; the address is never used.
    [DataRow(ListSyntax.Hosts, "0.0.0.0 ads.example.com", "ads.example.com", false)]
    [DataRow(ListSyntax.Hosts, "127.0.0.1\tTracker.Example.COM  # comment", "tracker.example.com", false)]
    [DataRow(ListSyntax.Hosts, "::1 ip6.example.com", "ip6.example.com", false)]
    [DataRow(ListSyntax.Hosts, "0.0.0.0 one.example two.example\tthree.example", "one.example,two.example,three.example", false)]
    [DataRow(ListSyntax.Hosts, "10.1.2.3 192.168.1.1", null, false)]
    [DataRow(ListSyntax.Hosts, "127.0.0.1 localhost", null, false)]
    [DataRow(ListSyntax.Hosts, "ff02::1 ip6-allnodes", null, false)]
    [DataRow(ListSyntax.Hosts, "not_an_address host.example.com", null, true)]
    [DataRow(ListSyntax.Hosts, "plain.example.com", null, true)]
    [DataRow(ListSyntax.Hosts, "0.0.0.0 bad..name", null, true)]
    [DataRow(ListSyntax.Hosts, "# 0.0.0.0 commented.example", null, false)]
    // Filter list: only rules for a full domain, without modifiers or with "$important".
    [DataRow(ListSyntax.Adblock, "||filter.example.com^", "filter.example.com", false)]
    [DataRow(ListSyntax.Adblock, "||filter.example.com^$important", "filter.example.com", false)]
    [DataRow(ListSyntax.Adblock, "||filter.example.com^|", "filter.example.com", false)]
    [DataRow(ListSyntax.Adblock, "||filter.example.com", "filter.example.com", false)]
    [DataRow(ListSyntax.Adblock, "||filter.example.com^$third-party", null, true)]
    [DataRow(ListSyntax.Adblock, "||filter.example.com^$important,badfilter", null, true)]
    [DataRow(ListSyntax.Adblock, "||filter.example.com^$dnstype=AAAA", null, true)]
    [DataRow(ListSyntax.Adblock, "@@||allowed.example.com^", null, true)]
    [DataRow(ListSyntax.Adblock, "||example.com^path", null, true)]
    [DataRow(ListSyntax.Adblock, "||ads.*.example.com^", null, true)]
    [DataRow(ListSyntax.Adblock, "plain.example.com", null, true)]
    [DataRow(ListSyntax.Adblock, "example.com##.banner", null, true)]
    [DataRow(ListSyntax.Adblock, "/ads[0-9]+\\.example/", null, true)]
    [DataRow(ListSyntax.Adblock, "! comment", null, false)]
    [DataRow(ListSyntax.Adblock, "# comment", null, false)]
    [DataRow(ListSyntax.Adblock, "[Adblock Plus 2.0]", null, false)]
    // One entry for each line.
    [DataRow(ListSyntax.Lines, "plain.example.com", "plain.example.com", false)]
    [DataRow(ListSyntax.Lines, "plain.example.com.", "plain.example.com", false)]
    [DataRow(ListSyntax.Lines, "plain.example.com # comment", "plain.example.com", false)]
    [DataRow(ListSyntax.Lines, "0.0.0.0 ads.example.com", null, true)]
    [DataRow(ListSyntax.Lines, "singlelabel", null, true)]
    [DataRow(ListSyntax.Lines, "<html>", null, true)]
    [DataRow(ListSyntax.Lines, "http://example.com/list", null, true)]
    [DataRow(ListSyntax.Lines, "192.168.1.1", null, false)]
    [DataRow(ListSyntax.Lines, "", null, false)]
    public void TheLinesOfEachSyntaxAreRead(ListSyntax syntax, string line, string? expected, bool ignored)
    {
        ListParser parser = ListParser.Create(ListFormat.Domains, ListKind.Block, syntax);
        var entries = new List<string>();
        ListParser.LineResult result = parser.ReadLine(line, entries);
        Assert.AreEqual(expected, entries.Count == 0 ? null : string.Join(",", entries), line);
        Assert.AreEqual(ignored, result == ListParser.LineResult.Ignored, line);
    }

    [TestMethod]
    public void AnExceptionRuleIsAnEntryOfAnAllowList()
    {
        var entries = new List<string>();
        ListParser allow = ListParser.Create(ListFormat.Domains, ListKind.Allow, ListSyntax.Adblock);
        Assert.AreEqual(ListParser.LineResult.Entries, allow.ReadLine("@@||allowed.example.com^", entries));
        Assert.AreEqual(ListParser.LineResult.Entries, allow.ReadLine("||also.example.com^", entries));
        CollectionAssert.AreEqual(new[] { "allowed.example.com", "also.example.com" }, entries);
    }

    [TestMethod]
    public void HostsAndFilterSyntaxesAreForDomainsOnly()
    {
        Assert.AreEqual(ListSyntax.Lines, ListParser.Effective(ListFormat.Wildcard, ListSyntax.Hosts));
        Assert.AreEqual(ListSyntax.Lines, ListParser.Effective(ListFormat.Regex, ListSyntax.Auto));
        Assert.AreEqual(ListSyntax.Custom, ListParser.Effective(ListFormat.Wildcard, ListSyntax.Custom));
        Assert.AreEqual(ListSyntax.Auto, ListParser.Effective(ListFormat.Domains, ListSyntax.Auto));
        CollectionAssert.AreEqual(new[] { ListSyntax.Lines, ListSyntax.Custom }, ListParser.SyntaxesFor(ListFormat.Regex).ToArray());
    }

    // ----- Custom expression -----

    [TestMethod]
    public async Task ACustomExpressionFindsTheEntries()
    {
        const string text = "block ads.example.com since 2020\nblock tracker.example.net\nallow good.example.org\nblock not_a_domain\n# comment\n";

        // The group "name" is the entry.
        ListParseResult named = await ParseAsync(text, ListSyntax.Custom, pattern: @"^block\s+(?<name>\S+)");
        CollectionAssert.AreEqual(new[] { "ads.example.com", "tracker.example.net" }, named.Entries);
        // "allow …" has no match and "not_a_domain" is not a valid name: both lines are ignored. The comment is not.
        Assert.AreEqual(2, named.Ignored);
        Assert.AreEqual(ListSyntax.Custom, named.Syntax);

        // Without the group "name", the first group is the entry.
        CollectionAssert.AreEqual(new[] { "ads.example.com", "tracker.example.net" }, (await ParseAsync(text, ListSyntax.Custom, pattern: @"^block\s+(\S+)")).Entries);

        // Without a group, the full match is the entry; each match on a line is one entry.
        ListParseResult all = await ParseAsync("1.2.3.4 a.example b.example\n", ListSyntax.Custom, pattern: @"[a-z][a-z0-9-]*(?:\.[a-z0-9-]+)+(?=\s|$)");
        CollectionAssert.AreEqual(new[] { "a.example", "b.example" }, all.Entries);

        // A wildcard list checks the found text as a wildcard pattern.
        ListParseResult wildcard = await ParseAsync("rule *.ads.example\nrule *\n", ListSyntax.Custom, ListFormat.Wildcard, pattern: @"^rule (\S+)");
        CollectionAssert.AreEqual(new[] { "*.ads.example" }, wildcard.Entries);
        Assert.AreEqual(1, wildcard.Ignored, "\"*\" matches all names and is not an entry.");
    }

    [TestMethod]
    public async Task ACustomExpressionIsCheckedAndBounded()
    {
        Assert.IsNull(ListParser.CreateCustom("(unclosed", out string? error));
        Assert.IsNotNull(error);
        Assert.IsNull(ListParser.CreateCustom("  ", out error));
        Assert.IsNotNull(error);
        Assert.IsNotNull(ListParser.CreateCustom(@"(?<=x)(\S+)", out error), "A lookbehind gets the backtracking engine with a time limit.");
        Assert.ThrowsExactly<ArgumentException>(() => ListParser.Create(ListFormat.Domains, ListKind.Block, ListSyntax.Custom, "(bad"));

        // An expression that needs exponential time on a line stops the read of the list at that line.
        string slow = new string('a', 40) + "!";
        InvalidOperationException e = await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => ParseAsync("ok.example\n" + slow + "\n", ListSyntax.Custom, pattern: @"^(?=a)(a+)+$"));
        StringAssert.Contains(e.Message, "line 2");
    }

    [TestMethod]
    public async Task TheCheckOfAListReadsOnlyTheFirstLines()
    {
        string text = string.Join("\n", Enumerable.Range(0, 50).Select(i => $"0.0.0.0 host{i}.example"));
        ListParseResult part = await ParseAsync(text, maxLines: 10);
        Assert.AreEqual((10, 10, false, ListSyntax.Hosts), (part.Entries.Count, part.Lines, part.Complete, part.Syntax));
        ListParseResult all = await ParseAsync(text, maxLines: 50);
        Assert.AreEqual((50, true), (all.Entries.Count, all.Complete));
    }

    // ----- Download -----

    private static SubscribedListService Service(WebTestHost host) => new(host.Io, host.Data, host.Settings, null!, NullLogger<SubscribedListService>.Instance,
        new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["Dns:NodeName"] = "node-a" }).Build());

    [TestMethod]
    public async Task ADownloadStoresTheDetectedSyntaxAndBlocksEachNameOfAHostsLine()
    {
        using var directory = new SubscribedListTests.ListDirectory();
        await using WebTestHost host = await WebTestHost.StartAsync();
        var list = new SubscribedList { Address = directory.Write("hosts.txt", "# hosts\n0.0.0.0 first.example second.example\n127.0.0.1 localhost\n"), UpdateEvery = 1 };
        await host.Data.Lists.SaveAsync(list);
        SubscribedListService listService = Service(host);
        Assert.IsTrue(await listService.UpdateAsync(list.Id));

        SubscribedList stored = (await host.Data.Lists.GetAsync(list.Id))!;
        Assert.AreEqual((ListSyntax.Auto, ListSyntax.Hosts, 2, 0), (stored.Syntax, stored.DetectedSyntax, stored.EntryCount, stored.InvalidCount));
        Assert.AreEqual(Blocked, await host.AddressAsync("first.example"));
        Assert.AreEqual(Blocked, await host.AddressAsync("www.second.example"));
        Assert.AreEqual(Upstream, await host.AddressAsync("other.example"));

        // A custom expression that finds nothing fails the download, and the entries of the last good download stay.
        await host.Data.Lists.UpdateAsync(list.Id, l => (l.Syntax, l.Pattern) = (ListSyntax.Custom, @"^nothing (\S+)"));
        Assert.IsTrue(await listService.UpdateAsync(list.Id));
        stored = (await host.Data.Lists.GetAsync(list.Id))!;
        Assert.AreEqual(1, stored.FailureCount);
        StringAssert.Contains(stored.Status, "custom expression");
        Assert.AreEqual(Blocked, await host.AddressAsync("first.example"));

        // A preview reads the list without a change of the store.
        ListParseResult preview = await listService.PreviewAsync(list.Address, ListFormat.Domains, ListKind.Block, ListSyntax.Auto, null);
        Assert.AreEqual((ListSyntax.Hosts, 2), (preview.Syntax, preview.Entries.Count));
        Assert.AreEqual(1, (await host.Data.Lists.GetAsync(list.Id))!.FailureCount);
    }

    // ----- Several addresses -----

    [TestMethod]
    public void TheAddDialogReadsOneAddressForEachLine()
    {
        string root = Path.GetFullPath(Path.Combine(Path.GetTempPath(), "list.txt"));
        List<string> addresses = ListAddresses.Parse($"https://a.example/hosts.txt\r\n\n  # a comment\nhttp://b.example/list \nHTTPS://A.example/hosts.txt\n{root}\n", out string? error);
        Assert.IsNull(error);
        CollectionAssert.AreEqual(new[] { "https://a.example/hosts.txt", "http://b.example/list", root }, addresses, "An address that occurs again counts once.");

        Assert.IsEmpty(ListAddresses.Parse("https://a.example/\nftp://b.example/list\n", out error));
        Assert.AreEqual("Line 2: The server cannot read \"ftp:\" addresses. Use https, http, or a file on the server.", error);
        Assert.IsEmpty(ListAddresses.Parse("relative/list.txt", out error));
        StringAssert.StartsWith(error, "Enter a web address", "One address gets the message without a line number.");
        Assert.IsEmpty(ListAddresses.Parse(" \n# only a comment\n", out error));
        Assert.AreEqual("Enter the address of the list.", error);
        Assert.IsEmpty(ListAddresses.Parse(string.Join("\n", Enumerable.Range(0, ListAddresses.MaxCount + 1).Select(i => $"https://l{i}.example/")), out error));
        Assert.IsNotNull(error);
    }

    [TestMethod]
    public async Task AnUpdateOfASetDownloadsOnlyTheListsOfTheSet()
    {
        using var directory = new SubscribedListTests.ListDirectory();
        await using WebTestHost host = await WebTestHost.StartAsync();
        SubscribedList[] lists = [.. Enumerable.Range(0, 3).Select(i => new SubscribedList { Address = directory.Write($"l{i}.txt", $"l{i}.example\n"), UpdateEvery = 1 })];
        foreach (SubscribedList list in lists) await host.Data.Lists.SaveAsync(list);
        Assert.IsTrue(await Service(host).UpdateListsAsync([lists[0].Id, lists[2].Id]));
        Assert.AreEqual((1, 0, 1), ((await host.Data.Lists.GetAsync(lists[0].Id))!.EntryCount, (await host.Data.Lists.GetAsync(lists[1].Id))!.EntryCount, (await host.Data.Lists.GetAsync(lists[2].Id))!.EntryCount));
        Assert.AreEqual(Blocked, await host.AddressAsync("l2.example"));
        Assert.AreEqual(Upstream, await host.AddressAsync("l1.example"));
    }

    // ----- Database update -----

    private static (DataUpgradeService Upgrade, SubscribedListService ListService) Upgrade(WebTestHost host)
    {
        SubscribedListService listService = Service(host);
        return (new DataUpgradeService(host.Io, new UserDirectory(host.Io, host.Watcher), host.Watcher, listService, NullLogger<DataUpgradeService>.Instance), listService);
    }

    [TestMethod]
    public async Task ANewStoreHasTheCurrentDataVersion()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        (DataUpgradeService upgrade, _) = Upgrade(host);
        await upgrade.StartAsync(CancellationToken.None);
        Assert.AreEqual(DataUpgradeService.CurrentVersion, upgrade.StoredVersion);
        Assert.IsFalse(upgrade.IsPending);
        Assert.IsEmpty(upgrade.PendingSteps);
        await upgrade.StopAsync(CancellationToken.None);
    }

    [TestMethod]
    public async Task AStoreOfAnOlderVersionIsUpdatedStepByStep()
    {
        using var directory = new SubscribedListTests.ListDirectory();
        await using WebTestHost host = await WebTestHost.StartAsync((UiConfigKeys.ListUpdateHours, "48"));
        // A store of an older version: a user, no data version, and a list without an interval and without a syntax.
        await host.Io.SetValueAsync(UserDirectory.Store, "u1", """{"Id":"u1","UserName":"admin"}""");
        string file = directory.Write("hosts.txt", "0.0.0.0 one.example two.example\n");
        await host.Io.SetValueAsync(host.Data.Lists.StoreName, "old", $$"""{"Address":{{System.Text.Json.JsonSerializer.Serialize(file)}},"Kind":"Block","Enabled":true,"GroupIds":["default"],"EntryCount":1,"Status":""}""");
        await host.Io.ReplaceListAsync("list.old", ["one.example"]);

        (DataUpgradeService upgrade, _) = Upgrade(host);
        await upgrade.StartAsync(CancellationToken.None);
        Assert.AreEqual(0, upgrade.StoredVersion);
        Assert.IsTrue(upgrade.IsPending);
        CollectionAssert.AreEqual(new[] { 1, 2 }, upgrade.PendingSteps.Select(s => s.Version).ToArray());

        var log = new List<string>();
        Assert.IsTrue(await upgrade.RunAsync(new SynchronousProgress(log.Add)));
        Assert.AreEqual(DataUpgradeService.CurrentVersion, upgrade.StoredVersion);
        Assert.IsFalse(upgrade.IsPending);
        Assert.IsTrue(log.Any(line => line.Contains("one.example") || line.Contains("2 entries")), string.Join(" | ", log));

        SubscribedList list = (await host.Data.Lists.GetAsync("old"))!;
        Assert.AreEqual((2, ListIntervalUnit.Days), (list.UpdateEvery, list.UpdateUnit));
        Assert.AreEqual((ListSyntax.Hosts, 2), (list.DetectedSyntax, list.EntryCount));
        Assert.AreEqual(Blocked, await host.AddressAsync("two.example"), "The second name of the hosts line is an entry after the update.");

        // A second server reads the version from the store and does not ask.
        (DataUpgradeService other, _) = Upgrade(host);
        await other.StartAsync(CancellationToken.None);
        Assert.IsFalse(other.IsPending);
        // The update can run again: it has nothing to do.
        log.Clear();
        Assert.IsTrue(await other.RunAsync(new SynchronousProgress(log.Add)));
        Assert.HasCount(1, log);
        await upgrade.StopAsync(CancellationToken.None);
        await other.StopAsync(CancellationToken.None);
    }

    [TestMethod]
    public async Task AFailedDownloadDoesNotStopTheUpdate()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        await host.Io.SetValueAsync(UserDirectory.Store, "u1", """{"Id":"u1","UserName":"admin"}""");
        await host.Data.Lists.SaveAsync(new SubscribedList { Id = "gone", Address = "Z:\\no\\such\\file.txt", UpdateEvery = 1 });
        (DataUpgradeService upgrade, _) = Upgrade(host);
        await upgrade.StartAsync(CancellationToken.None);
        Assert.IsTrue(await upgrade.RunAsync());
        Assert.IsFalse(upgrade.IsPending);
        Assert.AreEqual(1, (await host.Data.Lists.GetAsync("gone"))!.FailureCount);
        await upgrade.StopAsync(CancellationToken.None);
    }

    [TestMethod]
    [DataRow("/lists", "~/lists")]
    [DataRow("/lists?x=1", "~/lists?x=1")]
    [DataRow("/", "~/")]
    [DataRow(null, "~/")]
    [DataRow("", "~/")]
    [DataRow("//evil.example/x", "~/")]
    [DataRow("/\\evil.example", "~/")]
    [DataRow("https://evil.example/", "~/")]
    [DataRow("lists", "~/")]
    public void TheReturnAddressOfTheUpdatePageStaysOnTheSite(string? returnUrl, string expected) =>
        Assert.AreEqual(expected, UpgradeLater.SafeReturnUrl(returnUrl));

    private sealed class SynchronousProgress(Action<string> action) : IProgress<string>
    {
        public void Report(string value) => action(value);
    }
}
