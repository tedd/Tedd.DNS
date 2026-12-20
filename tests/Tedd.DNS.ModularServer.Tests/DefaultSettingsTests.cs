using static Tedd.DNS.ModularServer.Tests.TestHost;

namespace Tedd.DNS.ModularServer.Tests;

/// <summary>The settings of a server on an empty store: what a new installation does before an administrator changes a value.</summary>
[TestClass]
public sealed class DefaultSettingsTests
{
    private const long ThreeDays = 3 * 86_400;

    [TestMethod]
    public async Task AnEmptyStore_KeepsExpiredAnswersForThreeDays()
    {
        var io = new MemoryIoModule();
        await using ModularDnsServer server = await StartAsync(io);

        CachingDnsClient[] caches = [.. server.ActiveCaches()];
        Assert.AreNotEqual(0, caches.Length, "The answer cache is on.");
        foreach (CachingDnsClient cache in caches)
        {
            Assert.AreEqual(ThreeDays, cache.Options.StaleSeconds);
            Assert.IsGreaterThanOrEqualTo(ThreeDays * 1000, cache.RetentionMilliseconds, "An expired answer is not removed before three days.");
        }
    }

    [TestMethod]
    public async Task AnEmptyStore_ServesExpiredAnswersAtOnce_ForTheGracePeriod()
    {
        var io = new MemoryIoModule();
        await using ModularDnsServer server = await StartAsync(io);
        DnsCacheOptions options = server.ActiveCaches().First().Options;
        Assert.AreEqual(ThreeDays, options.QuickReplyStaleSeconds, "Serve stale is on, up to the grace period.");

        // The window follows a changed grace period while it has no value of its own.
        await io.SetConfigAsync(DnsConfigKeys.CacheStaleSeconds, "7d");
        await server.PollAsync();
        Assert.AreEqual(7 * 86_400, options.StaleSeconds);
        Assert.AreEqual(7 * 86_400, options.QuickReplyStaleSeconds);

        await io.SetConfigAsync(DnsConfigKeys.CacheQuickReplySeconds, "1h");
        await server.PollAsync();
        Assert.AreEqual(3_600, options.QuickReplyStaleSeconds);
        Assert.AreEqual(7 * 86_400, options.StaleSeconds);

        await io.SetConfigAsync(DnsConfigKeys.CacheQuickReply, "false");
        await server.PollAsync();
        Assert.AreEqual(0, options.QuickReplyStaleSeconds, "Off: an expired answer waits for the upstream servers.");
    }

    [TestMethod]
    public async Task AnEmptyStore_HasTheAnswerCacheOn_With100000Answers_And1000DomainsKeptFresh()
    {
        var io = new MemoryIoModule();
        await using ModularDnsServer server = await StartAsync(io);
        CachingDnsClient[] caches = [.. server.ActiveCaches()];
        Assert.AreNotEqual(0, caches.Length, "The answer cache is on.");
        DnsCacheOptions options = caches[0].Options;
        Assert.AreEqual(100_000, options.MaxEntries);
        Assert.AreEqual(1_000, options.KeepFreshCount);

        // A count as text in the store, for example from the page of all settings, is read as the number.
        await io.SetConfigAsync(DnsConfigKeys.CacheMaxEntries, "125k");
        await io.SetConfigAsync(DnsConfigKeys.CacheKeepFreshCount, "2k");
        await server.PollAsync();
        Assert.AreEqual(125_000, options.MaxEntries);
        Assert.AreEqual(2_000, options.KeepFreshCount);

        await io.SetConfigAsync(DnsConfigKeys.CacheMaxEntries, "10m");
        await server.PollAsync();
        Assert.AreEqual(10_000_000, options.MaxEntries, "For a count, m is million.");

        await io.SetConfigAsync(DnsConfigKeys.CacheMaxEntries, "250000");
        await server.PollAsync();
        Assert.AreEqual(250_000, options.MaxEntries);
    }

    [TestMethod]
    public async Task AnEmptyStore_WritesTheSharedCacheEachFiveMinutes()
    {
        var io = new MemoryIoModule();
        await using ModularDnsServer server = await StartAsync(io);
        Assert.IsTrue(server.IsCacheShared, "The store of the test has a shared cache store.");
        Assert.AreEqual(TimeSpan.FromMinutes(5), server.SharedCacheWriteInterval);

        await io.SetConfigAsync(DnsConfigKeys.CacheShareWriteSeconds, "30");
        await server.PollAsync();
        Assert.AreEqual(TimeSpan.FromSeconds(30), server.SharedCacheWriteInterval);
    }

    [TestMethod]
    public async Task AnEmptyStore_ResolvesFromTheRootServers_WithEmergencyModeAtLevelOne()
    {
        var io = new MemoryIoModule();
        await using ModularDnsServer server = await StartAsync(io);

        Assert.IsTrue(server.IsRecursive, "The resolution is from the root servers.");
        Assert.IsTrue(server.Emergency.Options.Enabled, "Emergency mode is on.");
        Assert.AreEqual(1, server.Emergency.Options.Level);
        Assert.IsFalse(server.Emergency.Options.Force);
        Assert.AreEqual(DnsUpstreamMode.Parallel, server.UpstreamMode, "A question to the upstream servers goes to all of them.");

        // A value in the store has precedence, and its removal gives the default again.
        await io.SetConfigAsync(DnsConfigKeys.Resolution, DnsConfigKeys.ResolutionForward);
        await io.SetConfigAsync(DnsConfigKeys.UpstreamMode, DnsConfigKeys.UpstreamModeFailover);
        await server.PollAsync();
        Assert.IsFalse(server.IsRecursive);
        Assert.AreEqual(DnsUpstreamMode.Failover, server.UpstreamMode);

        await io.SetConfigAsync(DnsConfigKeys.Resolution, null);
        await io.SetConfigAsync(DnsConfigKeys.UpstreamMode, null);
        await server.PollAsync();
        Assert.IsTrue(server.IsRecursive);
        Assert.AreEqual(DnsUpstreamMode.Parallel, server.UpstreamMode);
    }

    [TestMethod]
    [DataRow(null, true)]
    [DataRow("", true)]
    [DataRow("recursive", true)]
    [DataRow(" Recursive ", true)]
    [DataRow("forward", false)]
    [DataRow("FORWARD", false)]
    [DataRow("unknown", true)]
    public void TheResolutionMode_IsFromTheRootServers_UnlessTheValueIsForward(string? raw, bool recursive) =>
        Assert.AreEqual(recursive, ModularDnsServer.IsRecursiveResolution(raw));

    [TestMethod]
    public void TheDefaultUpstreamServers_AreCloudflareGoogleAndOpenDns()
    {
        string[] servers = DnsConfigKeys.DefaultUpstreams.Split([',', ' '], StringSplitOptions.RemoveEmptyEntries);
        CollectionAssert.AreEqual(new[] { "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "208.67.222.222", "208.67.220.220" }, servers);
    }
}
