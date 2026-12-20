namespace Tedd.DNS.ModularServer.Tests;

/// <summary>Counts as text: "125k", "10m". The store keeps the number; the keys of a count also read the text.</summary>
[TestClass]
public sealed class DnsCountTests
{
    [TestMethod]
    [DataRow("0", 0L)]
    [DataRow("16", 16L)]
    [DataRow("100000", 100_000L)]
    [DataRow(" 100000 ", 100_000L)]
    [DataRow("100 000", 100_000L)]
    [DataRow("100_000", 100_000L)]
    [DataRow("100k", 100_000L)]
    [DataRow("125k", 125_000L)]
    [DataRow("125K", 125_000L)]
    [DataRow("125 k", 125_000L)]
    [DataRow("1.5k", 1_500L)]
    [DataRow("0.5m", 500_000L)]
    [DataRow("10m", 10_000_000L)]
    [DataRow("10M", 10_000_000L)]
    [DataRow("2g", 2_000_000_000L)]
    [DataRow("2b", 2_000_000_000L)]
    [DataRow("9223372036854775807", long.MaxValue)]
    public void TryParse_ReadsACount(string text, long expected)
    {
        Assert.IsTrue(DnsCount.TryParse(text, out long count), text);
        Assert.AreEqual(expected, count);
    }

    [TestMethod]
    [DataRow(null)]
    [DataRow("")]
    [DataRow("   ")]
    [DataRow("k")]
    [DataRow("-5")]
    [DataRow("-5k")]
    [DataRow("1.5")]
    [DataRow("0.0001k")]
    [DataRow("12x")]
    [DataRow("1kk")]
    [DataRow("1k 500")]
    [DataRow("5m 30s")]
    [DataRow("1,5k")]
    [DataRow("_100")]
    [DataRow("100_")]
    [DataRow("1__0")]
    [DataRow("1..5k")]
    [DataRow("9223372036854775808")]
    [DataRow("10000000000g")]
    [DataRow("99999999999999999999999999999999999999999999")]
    public void TryParse_RefusesTextThatIsNotAWholeCount(string? text) =>
        Assert.IsFalse(DnsCount.TryParse(text, out _), text);

    [TestMethod]
    [DataRow(0L, "0")]
    [DataRow(16L, "16")]
    [DataRow(1_000L, "1000")]
    [DataRow(9_000L, "9000")]
    [DataRow(10_000L, "10k")]
    [DataRow(100_000L, "100k")]
    [DataRow(125_000L, "125k")]
    [DataRow(123_456L, "123456")]
    [DataRow(1_000_000L, "1m")]
    [DataRow(1_500_000L, "1500k")]
    [DataRow(10_000_000L, "10m")]
    [DataRow(2_000_000_000L, "2g")]
    [DataRow(2_147_483_647L, "2147483647")]
    [DataRow(-5_000_000L, "-5000000")]
    public void Format_WritesTheShortForm_AndTheTextReadsBack(long count, string expected)
    {
        Assert.AreEqual(expected, DnsCount.Format(count));
        if (count >= 0)
        {
            Assert.IsTrue(DnsCount.TryParse(expected, out long back));
            Assert.AreEqual(count, back);
        }
    }

    [TestMethod]
    public void AConfigurationValue_IsACount_OnlyForAKeyOfACount()
    {
        Assert.IsTrue(DnsDuration.TryParseConfigValue(DnsConfigKeys.CacheMaxEntries, "125k", out long entries));
        Assert.AreEqual(125_000, entries);
        Assert.IsTrue(DnsDuration.TryParseConfigValue(DnsConfigKeys.CacheMaxEntries, "10m", out entries));
        Assert.AreEqual(10_000_000, entries, "For a count, m is million.");
        Assert.IsTrue(DnsDuration.TryParseConfigValue(DnsConfigKeys.CacheKeepFreshCount, "2k", out long keepFresh));
        Assert.AreEqual(2_000, keepFresh);
        Assert.IsTrue(DnsDuration.TryParseConfigValue("ratelimit.count", "5k", out long limit));
        Assert.AreEqual(5_000, limit);

        Assert.IsTrue(DnsDuration.TryParseConfigValue(DnsConfigKeys.CacheStaleSeconds, "10m", out long seconds));
        Assert.AreEqual(600, seconds, "For a duration, m is minutes.");
        Assert.IsFalse(DnsDuration.TryParseConfigValue(DnsConfigKeys.CacheStaleSeconds, "125k", out _));
        Assert.IsFalse(DnsDuration.TryParseConfigValue(DnsConfigKeys.LogBufferBytes, "256k", out _), "A size in bytes takes only a whole number.");
        Assert.IsFalse(DnsDuration.TryParseConfigValue(DnsConfigKeys.CacheMaxEntries, "5m 30s", out _));
    }
}
