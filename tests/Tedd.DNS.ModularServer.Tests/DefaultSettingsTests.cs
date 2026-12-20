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
}
