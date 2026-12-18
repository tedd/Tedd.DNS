using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;

namespace Tedd.DNS.Web.Tests;

/// <summary>
/// The subscribed lists: the three formats, the schedule of each list, the claim that gives a download to one server of
/// a cluster, the wait after a failure, and the write of the difference to the store.
/// </summary>
[TestClass]
public sealed class SubscribedListTests
{
    private const string Upstream = "10.5.5.5";
    private const string Blocked = "0.0.0.0";

    /// <summary>A clock that a test sets.</summary>
    internal sealed class TestClock : TimeProvider
    {
        public DateTimeOffset Now = new(2026, 3, 1, 12, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => Now;
    }

    /// <summary>A directory for list files, removed at the end of the test.</summary>
    internal sealed class ListDirectory : IDisposable
    {
        public string Path { get; } = System.IO.Path.Combine(
            Environment.GetEnvironmentVariable("TEDD_DNS_TEST_ROOT") is { Length: > 0 } root ? root : System.IO.Path.Combine(System.IO.Path.GetTempPath(), "tedd-dns-tests"), "web", Guid.NewGuid().ToString("N"));

        public ListDirectory() => Directory.CreateDirectory(Path);

        public string Write(string name, string content)
        {
            string file = System.IO.Path.Combine(Path, name);
            File.WriteAllText(file, content);
            return file;
        }

        public void Dispose() => Directory.Delete(Path, recursive: true);
    }

    /// <summary>The update service of one web server of a cluster on the store of the host.</summary>
    private static SubscribedListService Service(WebTestHost host, TestClock clock, string node = "node-a") => new(host.Io, host.Data, host.Settings, null!, NullLogger<SubscribedListService>.Instance,
        new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?> { ["Dns:NodeName"] = node }).Build(), clock);

    private static async Task<SubscribedList> AddAsync(WebTestHost host, SubscribedList list)
    {
        list.UpdateEvery ??= 1;
        await host.Data.Lists.SaveAsync(list);
        return list;
    }

    private static async Task<string[]> EntriesAsync(WebTestHost host, SubscribedList list) => [.. (await host.Io.GetListAsync(list.StoreName)).Select(e => e.Value)];

    private static async Task<long> ListTokenAsync(WebTestHost host, SubscribedList list) =>
        (await host.Io.GetSyncTokensAsync()).FirstOrDefault(t => t.Name == DnsSyncTokens.ForList(list.StoreName)).Version;

    // ----- Formats -----

    [TestMethod]
    public async Task AWildcardListMatchesTheFullName()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        SubscribedList block = await AddAsync(host, new SubscribedList { Address = "memory-block", Kind = ListKind.Block, Format = ListFormat.Wildcard });
        await host.Io.ReplaceListAsync(block.StoreName, ["*.ads.example.net", "track?.example.org", "exact.example.com", "ad*.cdn.example"]);
        await host.Data.RebuildRuntimeAsync();

        Assert.AreEqual(Blocked, await host.AddressAsync("a.ads.example.net"));
        Assert.AreEqual(Blocked, await host.AddressAsync("A.B.ADS.example.net"));
        Assert.AreEqual(Upstream, await host.AddressAsync("ads.example.net"), "\"*.name\" does not match the name itself.");
        Assert.AreEqual(Blocked, await host.AddressAsync("track1.example.org"));
        Assert.AreEqual(Upstream, await host.AddressAsync("track12.example.org"), "\"?\" is one character.");
        Assert.AreEqual(Upstream, await host.AddressAsync("track.example.org"));
        Assert.AreEqual(Blocked, await host.AddressAsync("exact.example.com"));
        Assert.AreEqual(Upstream, await host.AddressAsync("www.exact.example.com"), "A pattern without a wildcard matches only that name.");
        Assert.AreEqual(Blocked, await host.AddressAsync("ad.cdn.example"));
        Assert.AreEqual(Blocked, await host.AddressAsync("adserver-7.cdn.example"));
        Assert.AreEqual(Upstream, await host.AddressAsync("bad.cdn.example"));

        // An allow list of wildcard patterns wins over a block list.
        SubscribedList allow = await AddAsync(host, new SubscribedList { Address = "memory-allow", Kind = ListKind.Allow, Format = ListFormat.Wildcard });
        await host.Io.ReplaceListAsync(allow.StoreName, ["good.*.example.net"]);
        await host.Data.RebuildRuntimeAsync();
        Assert.AreEqual(Upstream, await host.AddressAsync("good.ads.example.net"));
        Assert.AreEqual(Blocked, await host.AddressAsync("bad.ads.example.net"));

        // The list applies only to the clients of its groups.
        await host.Data.Groups.SaveAsync(new DnsGroup { Id = "kids", Name = "Kids" });
        await host.Data.Clients.SaveAsync(new DnsClientEntry { Address = "192.0.2.50", GroupIds = ["kids"] });
        await host.Data.RebuildRuntimeAsync();
        Assert.AreEqual(Upstream, await host.AddressAsync("a.ads.example.net", client: "192.0.2.50"));

        // A list that is turned off has no effect.
        await host.Data.Lists.UpdateAsync(block.Id, list => list.Enabled = false);
        await host.Data.RebuildRuntimeAsync();
        Assert.AreEqual(Upstream, await host.AddressAsync("a.ads.example.net"));
    }

    [TestMethod]
    public async Task ARegexListMatchesAPartOfTheName()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        SubscribedList block = await AddAsync(host, new SubscribedList { Address = "memory-block", Kind = ListKind.Block, Format = ListFormat.Regex });
        await host.Io.ReplaceListAsync(block.StoreName, [@"^ad[0-9]+\.", @"tracker", @"\.zip$"]);
        SubscribedList allow = await AddAsync(host, new SubscribedList { Address = "memory-allow", Kind = ListKind.Allow, Format = ListFormat.Regex });
        await host.Io.ReplaceListAsync(allow.StoreName, [@"^ad1\.safe\."]);
        await host.Data.RebuildRuntimeAsync();

        Assert.AreEqual(Blocked, await host.AddressAsync("ad42.example.com"));
        Assert.AreEqual(Blocked, await host.AddressAsync("AD42.example.com"));
        Assert.AreEqual(Upstream, await host.AddressAsync("ad.example.com"));
        Assert.AreEqual(Upstream, await host.AddressAsync("www.ad42.example.com"));
        Assert.AreEqual(Blocked, await host.AddressAsync("my-tracker.example.org"));
        Assert.AreEqual(Blocked, await host.AddressAsync("files.example.zip"));
        Assert.AreEqual(Upstream, await host.AddressAsync("ad1.safe.example"), "An allow list wins.");
        Assert.AreEqual(Blocked, await host.AddressAsync("ad2.safe.example"));
    }

    [TestMethod]
    public async Task TheThreeFormatsWorkInOneGroup()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        SubscribedList domains = await AddAsync(host, new SubscribedList { Address = "memory-domains" });
        SubscribedList wildcards = await AddAsync(host, new SubscribedList { Address = "memory-wildcards", Format = ListFormat.Wildcard });
        SubscribedList expressions = await AddAsync(host, new SubscribedList { Address = "memory-regex", Format = ListFormat.Regex });
        await host.Io.ReplaceListAsync(domains.StoreName, ["plain.example"]);
        await host.Io.ReplaceListAsync(wildcards.StoreName, ["*.wild.example"]);
        await host.Io.ReplaceListAsync(expressions.StoreName, [@"^rx[0-9]\."]);
        await host.Data.RebuildRuntimeAsync();
        StringAssert.Contains((await host.Io.GetValueAsync(DnsData.GroupsStore, DnsGroup.DefaultId))!, $"blockwc={wildcards.Id};blockrx={expressions.Id}");

        Assert.AreEqual(Blocked, await host.AddressAsync("www.plain.example"), "A plain domain covers its subdomains.");
        Assert.AreEqual(Blocked, await host.AddressAsync("www.wild.example"));
        Assert.AreEqual(Blocked, await host.AddressAsync("rx7.example"));
        Assert.AreEqual(Upstream, await host.AddressAsync("www.other.example"));
        // The entries of one format are not read in the way of another format.
        Assert.AreEqual(Upstream, await host.AddressAsync("wild.example"));

        // The manual rules stay as they are, and an allow rule wins over each list.
        await host.AddRuleAsync("rx7.example", DomainKind.Allow);
        await host.AddRuleAsync("manual.example");
        Assert.AreEqual(Upstream, await host.AddressAsync("rx7.example"));
        Assert.AreEqual(Blocked, await host.AddressAsync("manual.example"));
    }

    [TestMethod]
    [DataRow("*.ads.example.com", "*.ads.example.com", false)]
    [DataRow("  Ads?.Example.COM.  ", "ads?.example.com", false)]
    [DataRow("exact.example.com # comment", "exact.example.com", false)]
    [DataRow("ad*", "ad*", false)]
    [DataRow("# comment", null, false)]
    [DataRow("! comment", null, false)]
    [DataRow("", null, false)]
    [DataRow("*", null, true)]
    [DataRow("*.*", null, true)]
    [DataRow("a..b", null, true)]
    [DataRow("0.0.0.0 ads.example.com", null, true)]
    [DataRow("http://example.com/*", null, true)]
    [DataRow("*.bücher.example", null, true)]
    [DataRow("bücher.example", "xn--bcher-kva.example", false)]
    public void WildcardLinesAreRead(string line, string? expected, bool invalid)
    {
        Assert.AreEqual(expected, SubscribedListService.ParseWildcardLine(line, out bool bad), line);
        Assert.AreEqual(invalid, bad, line);
    }

    [TestMethod]
    [DataRow(@"^ad[0-9]+\.", @"^ad[0-9]+\.", false)]
    [DataRow(@"  (^|\.)tracker\.example$  ", @"(^|\.)tracker\.example$", false)]
    [DataRow("a # b", "a # b", false)]
    [DataRow("# comment", null, false)]
    [DataRow("   ", null, false)]
    [DataRow("(unclosed", null, true)]
    [DataRow("[a-", null, true)]
    // The engine with a linear worst case cannot run these, so a subscribed list must not bring them.
    [DataRow(@"(?=ads)\w+", null, true)]
    [DataRow(@"(a)\1", null, true)]
    public void RegexLinesAreRead(string line, string? expected, bool invalid)
    {
        Assert.AreEqual(expected, SubscribedListService.ParseRegexLine(line, out bool bad), line);
        Assert.AreEqual(invalid, bad, line);
    }

    [TestMethod]
    public async Task EachFormatIsDownloadedAndSearched()
    {
        using var directory = new ListDirectory();
        await using WebTestHost host = await WebTestHost.StartAsync();
        var clock = new TestClock();
        SubscribedListService listService = Service(host, clock);
        SubscribedList wildcards = await AddAsync(host, new SubscribedList
        {
            Address = directory.Write("wild.txt", "# patterns\n*.Ads.example.net\n*.ads.example.net\ntrack?.example.org\n*\nnot a pattern\n"), Format = ListFormat.Wildcard,
        });
        SubscribedList expressions = await AddAsync(host, new SubscribedList
        {
            Address = directory.Write("regex.txt", "# expressions\n^ad[0-9]+\\.\n(unclosed\n(?=x)y\n\n^ad[0-9]+\\.\n"), Format = ListFormat.Regex,
        });

        Assert.AreEqual(2, await listService.UpdateDueAsync());
        wildcards = (await host.Data.Lists.GetAsync(wildcards.Id))!;
        expressions = (await host.Data.Lists.GetAsync(expressions.Id))!;
        CollectionAssert.AreEqual(new[] { "*.ads.example.net", "track?.example.org" }, await EntriesAsync(host, wildcards));
        Assert.AreEqual(2, wildcards.EntryCount);
        Assert.AreEqual(2, wildcards.InvalidCount);
        CollectionAssert.AreEqual(new[] { @"^ad[0-9]+\." }, await EntriesAsync(host, expressions));
        Assert.AreEqual(2, expressions.InvalidCount);
        Assert.AreEqual(clock.Now, wildcards.LastUpdated);

        Assert.AreEqual(Blocked, await host.AddressAsync("x.ads.example.net"));
        Assert.AreEqual(Blocked, await host.AddressAsync("ad7.example.com"));
        Assert.AreEqual(Upstream, await host.AddressAsync("www.example.com"));

        List<(SubscribedList List, string Match)> found = await listService.SearchAsync("X.Ads.Example.Net.");
        Assert.HasCount(1, found);
        Assert.AreEqual(("*.ads.example.net", wildcards.Id), (found[0].Match, found[0].List.Id));
        found = await listService.SearchAsync("track9.example.org");
        Assert.AreEqual("track?.example.org", found.Single().Match);
        found = await listService.SearchAsync("ad12.example.com");
        Assert.AreEqual((@"^ad[0-9]+\.", expressions.Id), (found.Single().Match, found.Single().List.Id));
        Assert.IsEmpty(await listService.SearchAsync("ads.example.net"));

        // A change of the format removes the entries: they were read in the old format.
        await listService.ClearAsync(wildcards.Id);
        Assert.IsEmpty(await EntriesAsync(host, wildcards));
        wildcards = (await host.Data.Lists.GetAsync(wildcards.Id))!;
        Assert.IsNull(wildcards.LastUpdated);
        Assert.AreEqual(0, wildcards.EntryCount);
    }

    // ----- The entry search -----

    [TestMethod]
    [DataRow(DataSearchMode.Subdomains, "Example.com.", "example.com", true)]
    [DataRow(DataSearchMode.Subdomains, "example.com", "ADS.example.com", true)]
    [DataRow(DataSearchMode.Subdomains, "example.com", "*.ads.example.com", true)]
    [DataRow(DataSearchMode.Subdomains, "*.example.com", "a.example.com", true)]
    [DataRow(DataSearchMode.Subdomains, "https://example.com/path", "a.example.com", true)]
    [DataRow(DataSearchMode.Subdomains, "example.com", "notexample.com", false)]
    [DataRow(DataSearchMode.Subdomains, "example.com", "example.com.net", false)]
    [DataRow(DataSearchMode.Wildcard, "*.ads.*", "x.ADS.example.com", true)]
    [DataRow(DataSearchMode.Wildcard, "ad?.example.com", "ad1.example.com", true)]
    [DataRow(DataSearchMode.Wildcard, "ad?.example.com", "ad12.example.com", false)]
    [DataRow(DataSearchMode.Wildcard, "track", "tracker.example", false)]
    [DataRow(DataSearchMode.Wildcard, "*track*", "tracker.example", true)]
    [DataRow(DataSearchMode.Regex, @"^ad[0-9]+\.", "AD12.example.com", true)]
    [DataRow(DataSearchMode.Regex, @"^ad[0-9]+\.", "bad1.example.com", false)]
    [DataRow(DataSearchMode.Regex, "track", "a.tracker.example", true)]
    public void TheEntryTestMatches(DataSearchMode mode, string input, string entry, bool expected)
    {
        // The page gives the host of a web address to the subdomain test.
        if (input.Contains("://", StringComparison.Ordinal)) input = new Uri(input).Host;
        Func<string, bool>? matches = DataSearch.CreateMatcher(mode, input, out string? error);
        Assert.IsNull(error);
        Assert.IsNotNull(matches);
        Assert.AreEqual(expected, matches(entry), $"{mode} {input} {entry}");
    }

    [TestMethod]
    [DataRow(DataSearchMode.Subdomains, "")]
    [DataRow(DataSearchMode.Subdomains, "not a domain")]
    [DataRow(DataSearchMode.Wildcard, "  ")]
    [DataRow(DataSearchMode.Regex, "")]
    [DataRow(DataSearchMode.Regex, "(unclosed")]
    [DataRow(DataSearchMode.Regex, @"(a)\1")]
    public void AnInputThatCannotBeUsedHasAnError(DataSearchMode mode, string input)
    {
        Assert.IsNull(DataSearch.CreateMatcher(mode, input, out string? error));
        Assert.IsFalse(string.IsNullOrEmpty(error));
    }

    [TestMethod]
    public void TheNameModeHasNoEntryTest() =>
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => DataSearch.CreateMatcher(DataSearchMode.Name, "example.com", out _));

    [TestMethod]
    public async Task TheEntrySearchGivesTheFirstEntriesAndTheCount()
    {
        using var directory = new ListDirectory();
        await using WebTestHost host = await WebTestHost.StartAsync();
        SubscribedListService listService = Service(host, new TestClock());
        SubscribedList domains = await AddAsync(host, new SubscribedList
        {
            Address = directory.Write("domains.txt", "example.com\nads.example.com\nnotexample.com\nad1.example.com\nad2.example.com\nother.net\n"),
        });
        SubscribedList wildcards = await AddAsync(host, new SubscribedList
        {
            Address = directory.Write("wild.txt", "*.ads.example.com\ntrack?.example.org\n"), Format = ListFormat.Wildcard,
        });
        SubscribedList none = await AddAsync(host, new SubscribedList { Address = directory.Write("none.txt", "unrelated.org\n") });
        Assert.AreEqual(3, await listService.UpdateDueAsync());

        List<DataListEntries> found = await listService.SearchEntriesAsync(DataSearch.CreateMatcher(DataSearchMode.Subdomains, "example.com", out _)!);
        Assert.HasCount(2, found);
        DataListEntries inDomains = found.Single(f => f.List.Id == domains.Id);
        Assert.AreEqual(4, inDomains.Count);
        CollectionAssert.AreEquivalent(new[] { "example.com", "ads.example.com", "ad1.example.com", "ad2.example.com" }, inDomains.Entries.ToArray());
        CollectionAssert.AreEqual(new[] { "*.ads.example.com" }, found.Single(f => f.List.Id == wildcards.Id).Entries.ToArray());
        Assert.IsFalse(found.Any(f => f.List.Id == none.Id));

        // The limit cuts the entries, not the count: ads, ad1, and ad2 match.
        found = await listService.SearchEntriesAsync(DataSearch.CreateMatcher(DataSearchMode.Wildcard, "ad?.example.com", out _)!, limit: 1);
        Assert.AreEqual((3, 1), (found.Single().Count, found.Single().Entries.Count));

        found = await listService.SearchEntriesAsync(DataSearch.CreateMatcher(DataSearchMode.Regex, @"^track\?", out _)!);
        Assert.AreEqual((wildcards.Id, "track?.example.org"), (found.Single().List.Id, found.Single().Entries.Single()));
    }

    // ----- The store names of an older version -----

    [TestMethod]
    public async Task TheStoresOfAnOlderVersionGetTheNewName()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        await host.Io.ReplaceListAsync("gravity.a", ["one.example", "two.example"]);
        await host.Io.ReplaceListAsync("gravity.b", ["old.example"]);
        await host.Io.ReplaceListAsync("list.b", ["new.example"]);

        Assert.AreEqual(2, await SubscribedListService.MoveLegacyStoresAsync(host.Io));
        CollectionAssert.AreEqual(new[] { "one.example", "two.example" }, (await host.Io.GetListAsync("list.a")).Select(e => e.Value).ToArray());
        CollectionAssert.AreEqual(new[] { "new.example" }, (await host.Io.GetListAsync("list.b")).Select(e => e.Value).ToArray(), "A store with the new name is kept.");
        Assert.IsFalse((await host.Io.GetListStoresAsync()).Any(store => store.StartsWith("gravity.", StringComparison.Ordinal)));
        Assert.AreEqual(0, await SubscribedListService.MoveLegacyStoresAsync(host.Io), "A second run changes nothing.");
    }

    // ----- The difference -----

    [TestMethod]
    public void TheDifferenceHasOnlyTheChangedEntries()
    {
        ListEntry[] stored = [new(1, "keep"), new(2, "remove"), new(3, "twice"), new(4, "twice"), new(5, "Keep")];
        (List<string> remove, List<string> add) = SubscribedListService.Delta(stored, ["keep", "twice", "new"]);
        CollectionAssert.AreEquivalent(new[] { "remove", "twice", "Keep" }, remove);
        CollectionAssert.AreEquivalent(new[] { "twice", "new" }, add, "A value that the store has two times is written again one time.");

        (remove, add) = SubscribedListService.Delta(stored, []);
        CollectionAssert.AreEquivalent(new[] { "keep", "remove", "twice", "Keep" }, remove);
        Assert.IsEmpty(add);

        (remove, add) = SubscribedListService.Delta([], ["a", "b"]);
        Assert.IsEmpty(remove);
        CollectionAssert.AreEquivalent(new[] { "a", "b" }, add);

        (remove, add) = SubscribedListService.Delta([new(1, "a"), new(2, "b")], ["b", "a"]);
        Assert.IsEmpty(remove);
        Assert.IsEmpty(add);

        // Duplicate unwanted entries and triple-duplicate wanted entries.
        (remove, add) = SubscribedListService.Delta(
            [new(1, "gone"), new(2, "gone"), new(3, "dup"), new(4, "dup"), new(5, "dup")],
            ["dup", "dup", "fresh"]);
        CollectionAssert.AreEquivalent(new[] { "gone", "dup" }, remove);
        CollectionAssert.AreEquivalent(new[] { "dup", "fresh" }, add);
    }

    [TestMethod]
    public async Task SearchAsync_PrefersMostSpecificDomainMatch()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        var clock = new TestClock();
        SubscribedListService listService = Service(host, clock);
        SubscribedList list = await AddAsync(host, new SubscribedList { Address = "memory-specific", Kind = ListKind.Block, Format = ListFormat.Domains });
        await host.Io.ReplaceListAsync(list.StoreName, ["example.com", "sub.example.com", "other.org"]);

        List<(SubscribedList List, string Match)> hits = await listService.SearchAsync("a.sub.example.com");
        Assert.HasCount(1, hits);
        Assert.AreEqual("sub.example.com", hits[0].Match);

        List<(SubscribedList List, string Match)> parentHits = await listService.SearchAsync("b.example.com");
        Assert.HasCount(1, parentHits);
        Assert.AreEqual("example.com", parentHits[0].Match);

        Assert.IsEmpty(await listService.SearchAsync("notlisted.net"));
    }

    [TestMethod]
    public async Task AnUpdateWritesTheDifferenceInOneOperation()
    {
        using var directory = new ListDirectory();
        await using WebTestHost host = await WebTestHost.StartAsync();
        var clock = new TestClock();
        SubscribedListService listService = Service(host, clock);
        SubscribedList list = await AddAsync(host, new SubscribedList { Address = directory.Write("list.txt", "one.example\ntwo.example\nthree.example\n") });
        SubscribedList other = await AddAsync(host, new SubscribedList { Address = directory.Write("other.txt", "one.example\nother.example\n"), UpdateEvery = 0 });
        Assert.IsTrue(await listService.UpdateAsync());
        CollectionAssert.AreEqual(new[] { "one.example", "two.example", "three.example" }, await EntriesAsync(host, list));
        long[] ids = [.. (await host.Io.GetListAsync(list.StoreName)).Select(e => e.Id)];
        long token = await ListTokenAsync(host, list);
        long otherToken = await ListTokenAsync(host, other);
        Assert.AreEqual(Blocked, await host.AddressAsync("two.example"));

        // The same content: nothing is written, so no other server reads the list again.
        clock.Now = clock.Now.AddDays(1);
        Assert.AreEqual(1, await listService.UpdateDueAsync());
        Assert.AreEqual(token, await ListTokenAsync(host, list));
        Assert.AreEqual(clock.Now, (await host.Data.Lists.GetAsync(list.Id))!.LastUpdated);

        // One entry leaves and two come: the rows of the entries that stay are not written again, and the token of the
        // list changes one time, so another server cannot read a list with a part of the change.
        File.WriteAllText(list.Address, "one.example\nthree.example\nfour.example\nfive.example\n");
        clock.Now = clock.Now.AddDays(1);
        Assert.AreEqual(1, await listService.UpdateDueAsync());
        IReadOnlyList<ListEntry> entries = await host.Io.GetListAsync(list.StoreName);
        CollectionAssert.AreEqual(new[] { "one.example", "three.example", "four.example", "five.example" }, entries.Select(e => e.Value).ToArray());
        CollectionAssert.AreEqual(new[] { ids[0], ids[2] }, entries.Take(2).Select(e => e.Id).ToArray());
        Assert.AreEqual(token + 1, await ListTokenAsync(host, list));
        Assert.AreEqual(4, (await host.Data.Lists.GetAsync(list.Id))!.EntryCount);

        // The entries belong to their list: the other list has the same domain and keeps it.
        Assert.AreEqual(otherToken, await ListTokenAsync(host, other));
        CollectionAssert.AreEqual(new[] { "one.example", "other.example" }, await EntriesAsync(host, other));
        Assert.AreEqual(Upstream, await host.AddressAsync("two.example"));
        Assert.AreEqual(Blocked, await host.AddressAsync("five.example"));
        Assert.AreEqual(Blocked, await host.AddressAsync("other.example"));
    }

    // ----- Schedule -----

    [TestMethod]
    public void TheIntervalGivesTheNextUpdate()
    {
        var last = new DateTimeOffset(2026, 1, 31, 8, 0, 0, TimeSpan.Zero);
        SubscribedList List(int? every, ListIntervalUnit unit) => new() { UpdateEvery = every, UpdateUnit = unit, LastUpdated = last };

        Assert.AreEqual(last.AddHours(6), ListSchedule.NextUpdate(List(6, ListIntervalUnit.Hours)));
        Assert.AreEqual(last.AddDays(3), ListSchedule.NextUpdate(List(3, ListIntervalUnit.Days)));
        Assert.AreEqual(new DateTimeOffset(2026, 2, 28, 8, 0, 0, TimeSpan.Zero), ListSchedule.NextUpdate(List(1, ListIntervalUnit.Months)));
        Assert.AreEqual(new DateTimeOffset(2026, 3, 31, 8, 0, 0, TimeSpan.Zero), ListSchedule.NextUpdate(List(2, ListIntervalUnit.Months)));
        Assert.IsNull(ListSchedule.NextUpdate(List(0, ListIntervalUnit.Days)), "0 turns the automatic update off.");
        Assert.AreEqual(last.AddDays(SubscribedList.DefaultUpdateEvery), ListSchedule.NextUpdate(List(null, ListIntervalUnit.Days)));

        SubscribedList never = new() { UpdateEvery = 1 };
        Assert.IsTrue(ListSchedule.IsDue(never, last), "A list without a download is due.");
        never.Enabled = false;
        Assert.IsFalse(ListSchedule.IsDue(never, last));

        SubscribedList daily = List(1, ListIntervalUnit.Days);
        Assert.IsFalse(ListSchedule.IsDue(daily, last.AddHours(23)));
        Assert.IsTrue(ListSchedule.IsDue(daily, last.AddHours(24)));

        Assert.AreEqual("day", ListSchedule.DescribeInterval(1, ListIntervalUnit.Days));
        Assert.AreEqual("6 hours", ListSchedule.DescribeInterval(6, ListIntervalUnit.Hours));
        Assert.AreEqual("2 months", ListSchedule.DescribeInterval(2, ListIntervalUnit.Months));
    }

    [TestMethod]
    public void TheWaitAfterAFailureDoubles()
    {
        Assert.AreEqual(TimeSpan.FromMinutes(10), ListSchedule.RetryDelay(10, 1));
        Assert.AreEqual(TimeSpan.FromMinutes(20), ListSchedule.RetryDelay(10, 2));
        Assert.AreEqual(TimeSpan.FromMinutes(40), ListSchedule.RetryDelay(10, 3));
        Assert.AreEqual(TimeSpan.FromMinutes(640), ListSchedule.RetryDelay(10, 7));
        Assert.AreEqual(TimeSpan.FromMinutes(1280), ListSchedule.RetryDelay(10, 8));
        Assert.AreEqual(TimeSpan.FromDays(1), ListSchedule.RetryDelay(10, 9), "The wait has a maximum of one day.");
        Assert.AreEqual(TimeSpan.FromDays(1), ListSchedule.RetryDelay(10, 5000));
        Assert.AreEqual(TimeSpan.FromMinutes(1), ListSchedule.RetryDelay(0, 1));
    }

    [TestMethod]
    public async Task AListIsDownloadedAtItsOwnInterval()
    {
        using var directory = new ListDirectory();
        await using WebTestHost host = await WebTestHost.StartAsync();
        var clock = new TestClock();
        SubscribedListService listService = Service(host, clock);
        SubscribedList hourly = await AddAsync(host, new SubscribedList { Address = directory.Write("hourly.txt", "hourly.example\n"), UpdateEvery = 2, UpdateUnit = ListIntervalUnit.Hours });
        SubscribedList monthly = await AddAsync(host, new SubscribedList { Address = directory.Write("monthly.txt", "monthly.example\n"), UpdateEvery = 1, UpdateUnit = ListIntervalUnit.Months });
        SubscribedList byHand = await AddAsync(host, new SubscribedList { Address = directory.Write("hand.txt", "hand.example\n"), UpdateEvery = 0 });
        SubscribedList off = await AddAsync(host, new SubscribedList { Address = directory.Write("off.txt", "off.example\n"), Enabled = false });

        async Task<DateTimeOffset?> LastAsync(SubscribedList list) => (await host.Data.Lists.GetAsync(list.Id))!.LastUpdated;

        DateTimeOffset start = clock.Now;
        Assert.AreEqual(2, await listService.UpdateDueAsync(), "The lists without a download are due; the list for updates by hand and the list that is off are not.");
        Assert.IsNull(await LastAsync(byHand));
        Assert.IsNull(await LastAsync(off));
        Assert.AreEqual(0, await listService.UpdateDueAsync());

        clock.Now = start.AddHours(1).AddMinutes(59);
        Assert.AreEqual(0, await listService.UpdateDueAsync());
        clock.Now = start.AddHours(2);
        Assert.AreEqual(1, await listService.UpdateDueAsync());
        Assert.AreEqual(clock.Now, await LastAsync(hourly));
        Assert.AreEqual(start, await LastAsync(monthly));

        clock.Now = start.AddMonths(1).AddMinutes(-1);
        Assert.AreEqual(1, await listService.UpdateDueAsync());
        Assert.AreEqual(start, await LastAsync(monthly));
        clock.Now = start.AddMonths(1);
        Assert.AreEqual(1, await listService.UpdateDueAsync());
        Assert.AreEqual(clock.Now, await LastAsync(monthly));

        // An update that a person starts does not look at the schedule.
        Assert.IsTrue(await listService.UpdateAsync(byHand.Id));
        Assert.AreEqual(clock.Now, await LastAsync(byHand));
        Assert.AreEqual(Blocked, await host.AddressAsync("hand.example"));
    }

    [TestMethod]
    public async Task AListOfAnOlderVersionGetsTheOldGlobalInterval()
    {
        using var directory = new ListDirectory();
        await using WebTestHost host = await WebTestHost.StartAsync((UiConfigKeys.ListUpdateHours, "48"));
        var clock = new TestClock();
        string file = directory.Write("list.txt", "one.example\n");
        // The form in which an older version stored a list: no format, no interval.
        await host.Io.SetValueAsync(host.Data.Lists.StoreName, "old", $$"""{"Address":{{System.Text.Json.JsonSerializer.Serialize(file)}},"Kind":"Block","Enabled":true,"GroupIds":["default"],"LastUpdated":"{{clock.Now.AddHours(-47):o}}","EntryCount":1,"Status":""}""");
        await host.Io.SetValueAsync(host.Data.Lists.StoreName, "odd", $$"""{"Address":"{{file.Replace('\\', '/')}}2","Kind":"Allow","Enabled":false,"GroupIds":["default"]}""");

        SubscribedListService listService = Service(host, clock);
        // Until the database update, the list uses the default interval of 7 days: it is not due after 47 hours either way.
        Assert.AreEqual(2, await listService.ApplyLegacyIntervalAsync());
        Assert.AreEqual(0, await listService.ApplyLegacyIntervalAsync(), "The step can run again without a change.");
        Assert.AreEqual(0, await listService.UpdateDueAsync());
        SubscribedList list = (await host.Data.Lists.GetAsync("old"))!;
        Assert.AreEqual((2, ListIntervalUnit.Days, ListFormat.Domains), (list.UpdateEvery, list.UpdateUnit, list.Format));
        Assert.AreEqual((SubscribedList.DefaultRetryMinutes, SubscribedList.DefaultGiveUpDays), (list.RetryMinutes, list.GiveUpDays));
        Assert.AreEqual(2, (await host.Data.Lists.GetAsync("odd"))!.UpdateEvery);

        clock.Now = clock.Now.AddHours(1);
        Assert.AreEqual(1, await Service(host, clock).UpdateDueAsync());
    }

    // ----- Claim -----

    [TestMethod]
    public async Task AClaimKeepsTheOtherServersAwayForTenMinutes()
    {
        using var directory = new ListDirectory();
        await using WebTestHost host = await WebTestHost.StartAsync();
        var clock = new TestClock();
        SubscribedListService first = Service(host, clock, "node-a"), second = Service(host, clock, "node-b");
        SubscribedList list = await AddAsync(host, new SubscribedList { Address = directory.Write("list.txt", "one.example\n") });

        // Another server has taken the download and has not ended it.
        var claim = new ListClaim("node-c#12345678", clock.Now.Add(SubscribedListService.ClaimDuration));
        await host.Io.SetValueAsync(SubscribedListService.ClaimStore, list.Id, claim.ToString());
        Assert.AreEqual("node-c", (await first.GetClaimsAsync())[list.Id].Node);

        Assert.AreEqual(0, await first.UpdateDueAsync());
        Assert.AreEqual(0, await second.UpdateDueAsync());
        var messages = new List<SubscribedListProgress>();
        Assert.IsTrue(await first.UpdateAsync(list.Id, new SynchronousProgress(messages.Add)), "An update by hand also leaves the list to the server that has it.");
        StringAssert.Contains(messages.Single().Message, "node-c");
        clock.Now = clock.Now.AddMinutes(9).AddSeconds(59);
        Assert.AreEqual(0, await second.UpdateDueAsync());
        Assert.IsNull((await host.Data.Lists.GetAsync(list.Id))!.LastUpdated);
        Assert.IsEmpty(await EntriesAsync(host, list));
        Assert.AreEqual(claim.ToString(), await host.Io.GetValueAsync(SubscribedListService.ClaimStore, list.Id));

        // The download did not end in 10 minutes: another server is free to try.
        clock.Now = clock.Now.AddSeconds(1);
        Assert.IsEmpty(await second.GetClaimsAsync());
        Assert.AreEqual(1, await second.UpdateDueAsync());
        Assert.AreEqual(clock.Now, (await host.Data.Lists.GetAsync(list.Id))!.LastUpdated);
        CollectionAssert.AreEqual(new[] { "one.example" }, await EntriesAsync(host, list));
        Assert.IsNull(await host.Io.GetValueAsync(SubscribedListService.ClaimStore, list.Id), "The claim is released after the download.");
        Assert.AreEqual(0, await first.UpdateDueAsync(), "The other server sees the result and does not download the list again.");
    }

    [TestMethod]
    public async Task OfManyServersOneDownloadsAList()
    {
        using var directory = new ListDirectory();
        await using WebTestHost host = await WebTestHost.StartAsync();
        var clock = new TestClock();
        SubscribedList[] lists = new SubscribedList[6];
        for (int i = 0; i < lists.Length; i++)
            lists[i] = await AddAsync(host, new SubscribedList { Address = directory.Write($"list{i}.txt", string.Concat(Enumerable.Range(0, 200).Select(n => $"host{n}.list{i}.example\n"))) });

        for (int round = 0; round < 5; round++)
        {
            SubscribedListService[] servers = [.. Enumerable.Range(0, 8).Select(i => Service(host, clock, "node-" + i))];
            int[] attempts = await Task.WhenAll(servers.Select(server => Task.Run(() => server.UpdateDueAsync())));
            Assert.AreEqual(lists.Length, attempts.Sum(), $"Round {round}: each list is downloaded one time.");
            foreach (SubscribedList list in lists)
            {
                Assert.HasCount(200, await EntriesAsync(host, list));
                Assert.AreEqual(clock.Now, (await host.Data.Lists.GetAsync(list.Id))!.LastUpdated);
            }
            Assert.IsEmpty(await host.Io.GetKeyValuesAsync(SubscribedListService.ClaimStore));
            clock.Now = clock.Now.AddDays(1);
        }
    }

    // ----- Failures -----

    [TestMethod]
    public async Task AFailedDownloadIsTriedAgainWithALongerWaitAndThenNotAtAll()
    {
        using var directory = new ListDirectory();
        await using WebTestHost host = await WebTestHost.StartAsync();
        var clock = new TestClock();
        SubscribedListService first = Service(host, clock, "node-a"), second = Service(host, clock, "node-b");
        string file = directory.Write("list.txt", "good.example\n");
        SubscribedList list = await AddAsync(host, new SubscribedList { Address = file, RetryMinutes = 15, GiveUpDays = 2 });
        Assert.AreEqual(1, await first.UpdateDueAsync());
        File.Delete(file);

        async Task<SubscribedList> StoredAsync() => (await host.Data.Lists.GetAsync(list.Id))!;

        // The first failure.
        clock.Now = clock.Now.AddDays(1);
        DateTimeOffset failingSince = clock.Now;
        Assert.AreEqual(1, await first.UpdateDueAsync());
        SubscribedList stored = await StoredAsync();
        Assert.AreEqual((1, failingSince, clock.Now.AddMinutes(15), false), (stored.FailureCount, stored.FailingSince, stored.NextAttempt, stored.GaveUp));
        Assert.AreNotEqual("", stored.Status);
        CollectionAssert.AreEqual(new[] { "good.example" }, await EntriesAsync(host, list), "The entries of the last good download stay in use.");
        Assert.AreEqual(Blocked, await host.AddressAsync("good.example"));

        // The state is in the store, so no server of the cluster tries before the time.
        clock.Now = clock.Now.AddMinutes(14);
        Assert.AreEqual(0, await first.UpdateDueAsync());
        Assert.AreEqual(0, await second.UpdateDueAsync());

        // Each more failure doubles the wait: 15, 30, 60, ... minutes, to a maximum of one day.
        var waits = new List<double>();
        while (!stored.GaveUp)
        {
            clock.Now = stored.NextAttempt!.Value;
            Assert.AreEqual(1, await (stored.FailureCount % 2 == 0 ? first : second).UpdateDueAsync());
            SubscribedList next = await StoredAsync();
            Assert.AreEqual(stored.FailureCount + 1, next.FailureCount);
            if (!next.GaveUp) waits.Add((next.NextAttempt!.Value - clock.Now).TotalMinutes);
            stored = next;
            Assert.IsLessThan(50, stored.FailureCount);
        }
        CollectionAssert.AreEqual(new double[] { 30, 60, 120, 240, 480, 960, 1440 }, waits);
        Assert.IsGreaterThanOrEqualTo(TimeSpan.FromDays(2), clock.Now - failingSince, "The attempts end after the days of the list.");
        Assert.IsNull(stored.NextAttempt);
        Assert.AreEqual(failingSince, stored.FailingSince);

        // Gave up: no server tries again, however much time passes.
        clock.Now = clock.Now.AddDays(400);
        Assert.AreEqual(0, await first.UpdateDueAsync());
        Assert.AreEqual(0, await second.UpdateDueAsync());
        Assert.AreEqual(Blocked, await host.AddressAsync("good.example"));

        // A person starts an update: that is a new series of attempts.
        Assert.IsTrue(await first.UpdateAsync(list.Id));
        stored = await StoredAsync();
        Assert.AreEqual((1, clock.Now, clock.Now.AddMinutes(15), false), (stored.FailureCount, stored.FailingSince, stored.NextAttempt, stored.GaveUp));

        // The list is there again: the next attempt ends the series.
        File.WriteAllText(file, "good.example\nnew.example\n");
        clock.Now = clock.Now.AddMinutes(15);
        Assert.AreEqual(1, await second.UpdateDueAsync());
        stored = await StoredAsync();
        Assert.AreEqual((0, null, null, false, ""), (stored.FailureCount, stored.FailingSince, stored.NextAttempt, stored.GaveUp, stored.Status));
        Assert.AreEqual(clock.Now, stored.LastUpdated);
        Assert.AreEqual(Blocked, await host.AddressAsync("new.example"));
    }

    [TestMethod]
    public async Task AListThatNeverGivesUpIsTriedEachDay()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        var clock = new TestClock();
        SubscribedListService listService = Service(host, clock);
        SubscribedList list = await AddAsync(host, new SubscribedList { Address = Path.Combine(Path.GetTempPath(), "tedd-dns-no-such-directory", "missing.txt"), GiveUpDays = 0 });
        for (int i = 0; i < 40; i++)
        {
            Assert.AreEqual(1, await listService.UpdateDueAsync());
            clock.Now = (await host.Data.Lists.GetAsync(list.Id))!.NextAttempt!.Value;
        }
        SubscribedList stored = (await host.Data.Lists.GetAsync(list.Id))!;
        Assert.IsFalse(stored.GaveUp);
        Assert.AreEqual(40, stored.FailureCount);
    }

    [TestMethod]
    public async Task AChangeOfTheObjectDuringADownloadIsKept()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        SubscribedList list = await AddAsync(host, new SubscribedList { Address = "a", Comment = "old" });

        // Two writers change different properties of one object at the same time. Both changes must be in the store.
        await Task.WhenAll(Enumerable.Range(0, 16).Select(i => Task.Run(() => i % 2 == 0
            ? host.Data.Lists.UpdateAsync(list.Id, item => item.EntryCount++)
            : host.Data.Lists.UpdateAsync(list.Id, item => item.InvalidCount++))));
        SubscribedList stored = (await host.Data.Lists.GetAsync(list.Id))!;
        Assert.AreEqual((8, 8, "old"), (stored.EntryCount, stored.InvalidCount, stored.Comment));
        Assert.IsNull(await host.Data.Lists.UpdateAsync("missing", item => item.Comment = "x"));
    }

    [TestMethod]
    public void AClaimIsStoredAsText()
    {
        var claim = new ListClaim("node-a#1a2b3c4d", DateTimeOffset.FromUnixTimeMilliseconds(1_800_000_000_123));
        Assert.AreEqual("node-a#1a2b3c4d|1800000000123", claim.ToString());
        Assert.AreEqual(claim, ListClaim.Parse(claim.ToString()));
        Assert.AreEqual("node-a", claim.Node);
        Assert.AreEqual("a|b", ListClaim.Parse("a|b#1|5")!.Node);
        Assert.IsNull(ListClaim.Parse(null));
        Assert.IsNull(ListClaim.Parse("no expiry"));
        Assert.IsNull(ListClaim.Parse("node|soon"));
        Assert.IsNull(ListClaim.Parse("|5"));
    }

    private sealed class SynchronousProgress(Action<SubscribedListProgress> action) : IProgress<SubscribedListProgress>
    {
        public void Report(SubscribedListProgress value) => action(value);
    }
}
