namespace Tedd.DNS.ModularServer.Tests;

/// <summary><see cref="DnsDuration"/>: durations as text for people.</summary>
[TestClass]
public sealed class DnsDurationTests
{
    [TestMethod]
    [DataRow("86400", 86_400L)]
    [DataRow("0", 0L)]
    [DataRow("90s", 90L)]
    [DataRow("5m", 300L)]
    [DataRow("5 min", 300L)]
    [DataRow("2 minutes", 120L)]
    [DataRow("1h", 3_600L)]
    [DataRow("1h 30m", 5_400L)]
    [DataRow("1h30m", 5_400L)]
    [DataRow("1d 2h", 93_600L)]
    [DataRow("1 day, 2 hours and 3 seconds", 93_603L)]
    [DataRow("1w", 604_800L)]
    [DataRow("2 weeks", 1_209_600L)]
    [DataRow("1 month", 2_592_000L)]
    [DataRow("1mo", 2_592_000L)]
    [DataRow("1y", 31_536_000L)]
    [DataRow("1 YEAR", 31_536_000L)]
    [DataRow("1.5h", 5_400L)]
    [DataRow(" 10 sec ", 10L)]
    [DataRow("3 secs", 3L)]
    public void TryParse_ReadsTheDuration(string text, long expected)
    {
        Assert.IsTrue(DnsDuration.TryParse(text, out long seconds), text);
        Assert.AreEqual(expected, seconds, text);
    }

    [TestMethod]
    [DataRow("")]
    [DataRow("  ")]
    [DataRow("h")]
    [DataRow("5 parsecs")]
    [DataRow("-5m")]
    [DataRow("1h 30")]
    [DataRow("99999999999999999999y")]
    public void TryParse_RejectsInvalidText(string text) => Assert.IsFalse(DnsDuration.TryParse(text, out _), text);

    [TestMethod]
    [DataRow(0L, "0s")]
    [DataRow(45L, "45s")]
    [DataRow(60L, "1m")]
    [DataRow(5_400L, "1h 30m")]
    [DataRow(86_400L, "1d")]
    [DataRow(93_603L, "1d 2h 3s")]
    [DataRow(2_592_000L, "30d")]
    [DataRow(31_536_000L, "1y")]
    [DataRow(3_155_760_000L, "100y 25d")]
    public void Format_GivesTheShortForm_ThatReadsBack(long seconds, string expected)
    {
        string text = DnsDuration.Format(seconds);
        Assert.AreEqual(expected, text);
        Assert.IsTrue(DnsDuration.TryParse(text, out long back));
        Assert.AreEqual(seconds, back);
    }

    [TestMethod]
    public void TryParseConfigValue_AcceptsDurationsOnlyForDurationKeys()
    {
        Assert.IsTrue(DnsDuration.TryParseConfigValue(DnsConfigKeys.CacheStaleSeconds, "1d", out long stale));
        Assert.AreEqual(86_400L, stale);
        Assert.IsTrue(DnsDuration.TryParseConfigValue(DnsConfigKeys.DiscoveryTtl, "5m", out long ttl));
        Assert.AreEqual(300L, ttl);
        Assert.IsTrue(DnsDuration.TryParseConfigValue(DnsConfigKeys.LogRetentionDays, "2w", out long days));
        Assert.AreEqual(14L, days);
        Assert.IsFalse(DnsDuration.TryParseConfigValue(DnsConfigKeys.LogRetentionDays, "36h", out _), "Days must be whole.");
        Assert.IsFalse(DnsDuration.TryParseConfigValue(DnsConfigKeys.CacheMaxEntries, "1h", out _), "Not a duration key.");
        Assert.IsTrue(DnsDuration.TryParseConfigValue(DnsConfigKeys.CacheMaxEntries, "5000", out long entries));
        Assert.AreEqual(5_000L, entries);
    }
}
