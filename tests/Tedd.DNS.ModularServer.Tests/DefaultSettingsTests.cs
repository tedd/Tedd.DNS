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
}
