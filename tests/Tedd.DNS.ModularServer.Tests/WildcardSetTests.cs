namespace Tedd.DNS.ModularServer.Tests;

/// <summary>The wildcard view of a value list.</summary>
[TestClass]
public sealed class WildcardSetTests
{
    private static readonly string[] Patterns =
    [
        "exact.example.com", "*.ads.example.net", "*.Tracker.Example.", "track?.example.org", "ad*.cdn.example", "*-metrics.*", "  spaced.example  ",
        "# comment", "", "   ", "*.ads.example.net", "ad*.cdn.example",
    ];

    [TestMethod]
    [DataRow("exact.example.com", "exact.example.com")]
    [DataRow("EXACT.Example.COM.", "exact.example.com")]
    [DataRow("www.exact.example.com", null)]
    [DataRow("spaced.example", "spaced.example")]
    [DataRow("a.ads.example.net", "*.ads.example.net")]
    [DataRow("a.b.c.ADS.example.net", "*.ads.example.net")]
    [DataRow("ads.example.net", null)]
    [DataRow("notads.example.net", null)]
    [DataRow("x.tracker.example", "*.Tracker.Example")]
    [DataRow("track1.example.org", "track?.example.org")]
    [DataRow("trackAB.example.org", null)]
    [DataRow("track.example.org", null)]
    [DataRow("ad.cdn.example", "ad*.cdn.example")]
    [DataRow("ad-server.eu.cdn.example", "ad*.cdn.example")]
    [DataRow("bad.cdn.example", null)]
    [DataRow("app-metrics.vendor.example", "*-metrics.*")]
    [DataRow("metrics.vendor.example", null)]
    [DataRow("comment", null)]
    [DataRow("", null)]
    [DataRow(".", null)]
    public void APatternMatchesTheFullName(string name, string? pattern)
    {
        var set = new DnsWildcardSet(Patterns);
        Assert.AreEqual(pattern is not null, set.IsMatch(name), name);
        Assert.AreEqual(pattern, set.FindMatch(name), name);
    }

    [TestMethod]
    public void OnlyThePatternsWithAWildcardInsideAreScanned()
    {
        var set = new DnsWildcardSet(Patterns);
        Assert.AreEqual(7, set.Count, "Comments, blank values, and duplicates are not patterns.");
        Assert.AreEqual(3, set.ScannedCount, "A name and a \"*.name\" pattern are found in a set.");

        var empty = new DnsWildcardSet([]);
        Assert.AreEqual(0, empty.Count);
        Assert.IsFalse(empty.IsMatch("example.com"));
    }

    [TestMethod]
    public void ALargeListOfSuffixPatternsNeedsNoScan()
    {
        var set = new DnsWildcardSet(Enumerable.Range(0, 200_000).Select(i => $"*.host{i}.example.com").Append("plain.example.com"));
        Assert.AreEqual(200_001, set.Count);
        Assert.AreEqual(0, set.ScannedCount);
        Assert.IsTrue(set.IsMatch("a.b.host199999.example.com"));
        Assert.IsFalse(set.IsMatch("host199999.example.com"));
        Assert.IsFalse(set.IsMatch("a.host200000.example.com"));
    }

    [TestMethod]
    public void AMatchDoesNotAllocate()
    {
        var set = new DnsWildcardSet(Patterns);
        char[] hit = "a.b.ads.example.net".ToCharArray(), scanned = "ad-server.eu.cdn.example".ToCharArray(), miss = "www.example.org".ToCharArray();
        // The first calls can allocate in the matcher and in the runtime; the request path is the calls after them.
        for (int i = 0; i < 100; i++)
        {
            set.IsMatch(hit);
            set.IsMatch(scanned);
            set.IsMatch(miss);
        }
        long before = GC.GetAllocatedBytesForCurrentThread();
        int matches = 0;
        for (int i = 0; i < 1000; i++)
        {
            if (set.IsMatch(hit)) matches++;
            if (set.IsMatch(scanned)) matches++;
            if (set.IsMatch(miss)) matches++;
        }
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.AreEqual(2000, matches);
        Assert.AreEqual(0, allocated);
    }
}
