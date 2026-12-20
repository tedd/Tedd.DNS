using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Tedd.DNS.Web.Components.Pages.SettingsPages;

namespace Tedd.DNS.Web.Tests;

/// <summary>The defaults that the settings forms show for an empty store, and fields whose default comes from another setting.</summary>
[TestClass]
public sealed class SettingsDefaultTests
{
    private static async Task<(MemoryIoModule Io, SettingsService Settings)> CreateAsync()
    {
        var io = new MemoryIoModule();
        IConfiguration config = new ConfigurationBuilder().Build();
        var watcher = new StoreWatcher(io, config, NullLogger<StoreWatcher>.Instance);
        var settings = new SettingsService(io, watcher, new EphemeralDataProtectionProvider());
        await settings.GetAllAsync();
        return (io, settings);
    }

    [TestMethod]
    public async Task TheServeStaleWindow_ShowsTheGracePeriod_UntilItHasItsOwnValue()
    {
        (MemoryIoModule io, SettingsService settings) = await CreateAsync();
        await using MemoryIoModule _ = io;
        var draft = new SettingsDraft(settings);
        SettingsField window = draft.Duration(DnsConfigKeys.CacheQuickReplySeconds,
            () => settings.GetInt64(DnsConfigKeys.CacheStaleSeconds, DnsConfigKeys.DefaultCacheStaleSeconds));
        Assert.AreEqual("3d", window.Value, "An empty store: the grace period of three days.");

        await settings.SetAsync(DnsConfigKeys.CacheStaleSeconds, "604800");
        draft.Refresh();
        Assert.AreEqual("7d", window.Value, "The field follows the grace period.");
        Assert.IsFalse(draft.IsDirty);
        Assert.IsFalse(settings.Current.ContainsKey(DnsConfigKeys.CacheQuickReplySeconds), "A field that only follows stores nothing.");

        window.Value = "1h";
        Assert.IsTrue(window.RequireDuration(0, 3_155_760_000));
        await draft.SaveAsync();
        await settings.SetAsync(DnsConfigKeys.CacheStaleSeconds, "86400");
        draft.Refresh();
        Assert.AreEqual("1h", window.Value, "A stored window does not follow the grace period.");
    }

    [TestMethod]
    public async Task TheCacheSize_ShowsAndTakesAShortCount_AndStoresTheNumber()
    {
        (MemoryIoModule io, SettingsService settings) = await CreateAsync();
        await using MemoryIoModule _ = io;
        var draft = new SettingsDraft(settings);
        SettingsField size = draft.Count(DnsConfigKeys.CacheMaxEntries, DnsConfigKeys.DefaultCacheMaxEntries);
        SettingsField keepFresh = draft.Count(DnsConfigKeys.CacheKeepFreshCount, DnsConfigKeys.DefaultCacheKeepFreshCount);
        Assert.AreEqual("100k", size.Value, "An empty store: 100000 answers.");
        Assert.AreEqual("1000", keepFresh.Value, "A count below 10000 shows its digits.");
        Assert.IsFalse(draft.IsDirty);

        foreach ((string text, string shown, string stored) in new[]
        {
            ("125k", "125k", "125000"), ("10m", "10m", "10000000"), ("10M", "10m", "10000000"), ("250000", "250k", "250000"),
            ("1.5m", "1500k", "1500000"), ("100 000", "100k", "100000"), ("123456", "123456", "123456"), ("2g", "2g", "2000000000"),
        })
        {
            size.Value = text;
            Assert.IsTrue(size.RequireCount(16, int.MaxValue), text + ": " + size.Error);
            Assert.AreEqual(shown, size.Value);
            await draft.SaveAsync();
            Assert.AreEqual(stored, settings.Current[DnsConfigKeys.CacheMaxEntries], text);
            Assert.AreEqual(shown, size.Value, "The field shows the short form after the save.");
            Assert.IsFalse(draft.IsDirty);
        }

        foreach (string text in new[] { "", "12x", "k", "1.5", "0.0001k", "-5", "15", "3g", "1k 5", "5m 30s" })
        {
            size.Value = text;
            Assert.IsFalse(size.RequireCount(16, int.MaxValue), "'" + text + "' is not a count from 16 to 2147483647.");
            Assert.IsNotNull(size.Error);
            size.Error = null;
        }
    }

    [TestMethod]
    public void TheCatalog_ShowsTheCacheAsOn_With100000Answers_And1000DomainsKeptFresh()
    {
        Assert.AreEqual("true", SettingsCatalog.Find(DnsConfigKeys.CacheEnabled)!.Default);
        Assert.AreEqual("100000", SettingsCatalog.Find(DnsConfigKeys.CacheMaxEntries)!.Default);
        Assert.AreEqual("1000", SettingsCatalog.Find(DnsConfigKeys.CacheKeepFreshCount)!.Default);
        Assert.AreEqual("300 (5m)", SettingsCatalog.Find(DnsConfigKeys.CacheShareWriteSeconds)!.Default, "The catalog adds the short form of a duration.");
    }

    [TestMethod]
    public void TheCatalog_ShowsServeStaleAsOn()
    {
        Assert.AreEqual("true", SettingsCatalog.Find(DnsConfigKeys.CacheQuickReply)!.Default);
        StringAssert.StartsWith(SettingsCatalog.Find(DnsConfigKeys.CacheStaleSeconds)!.Default, "259200");
    }

    [TestMethod]
    public void TheCatalog_ShowsTheResolutionFromTheRootServers_AndParallelUpstreamServers()
    {
        Assert.AreEqual("recursive", SettingsCatalog.Find(DnsConfigKeys.Resolution)!.Default);
        Assert.AreEqual("parallel", SettingsCatalog.Find(DnsConfigKeys.UpstreamMode)!.Default);
        Assert.AreEqual("true", SettingsCatalog.Find(DnsConfigKeys.EmergencyEnabled)!.Default);
        Assert.AreEqual("1", SettingsCatalog.Find(DnsConfigKeys.EmergencyLevel)!.Default);
    }

    [TestMethod]
    public void TheDefaultUpstreamServers_AreTheResolversCloudflareGoogleAndOpenDns()
    {
        string[] expected = [.. new[] { "Cloudflare", "Google", "OpenDNS" }
            .SelectMany(name => SettingsDnsRules.Resolvers.Single(resolver => resolver.Name == name).IPv4)];
        string[] servers = SettingsDnsRules.SplitServers(DnsConfigKeys.DefaultUpstreams);
        CollectionAssert.AreEqual(expected, servers);
        CollectionAssert.AreEqual(servers, SettingsDnsRules.SplitServers(SettingsCatalog.Find(DnsConfigKeys.Upstreams)!.Default));
        foreach (string server in servers) Assert.IsNull(SettingsDnsRules.ValidateServer(server), server);
    }

    [TestMethod]
    public async Task ACacheFlushRequest_GetsTheNextNumberOfTheStore_AndTheServiceHasTheNewValue()
    {
        (MemoryIoModule io, SettingsService settings) = await CreateAsync();
        await using MemoryIoModule _ = io;
        int changes = 0;
        settings.Changed += () => changes++;

        await settings.RequestCacheFlushAsync(Tedd.DNS.Client.DnsNamePattern.Parse("*.example.org"));
        string first = (await io.GetConfigAsync())[DnsConfigKeys.CacheFlush];
        Assert.IsTrue(DnsCacheFlushRequest.TryParse(first, out DnsCacheFlushRequest request));
        Assert.AreEqual(1, request.Sequence);
        Assert.AreEqual("*.example.org", request.Pattern.Text);
        Assert.AreEqual(first, settings.Get(DnsConfigKeys.CacheFlush, ""));
        Assert.AreEqual(1, changes);

        // The same names again are a new request: each DNS server must flush again.
        await settings.RequestCacheFlushAsync(Tedd.DNS.Client.DnsNamePattern.Parse("*.example.org"));
        Assert.IsTrue(DnsCacheFlushRequest.TryParse((await io.GetConfigAsync())[DnsConfigKeys.CacheFlush], out request));
        Assert.AreEqual(2, request.Sequence);

        // A request of another web server, which this service did not read yet: the number comes from the store.
        await io.SetConfigAsync(DnsConfigKeys.CacheFlush, new DnsCacheFlushRequest(9, 1_800_000_000_000, Tedd.DNS.Client.DnsNamePattern.All).ToConfigValue());
        await settings.RequestCacheFlushAsync(Tedd.DNS.Client.DnsNamePattern.All);
        Assert.IsTrue(DnsCacheFlushRequest.TryParse(settings.Get(DnsConfigKeys.CacheFlush, ""), out request));
        Assert.AreEqual(10, request.Sequence);
    }

    [TestMethod]
    public void EachKeyOfTheDnsPage_NamesASectionThatThePageHas()
    {
        // An address that is no section opens the first section, so a wrong address in the catalog would send the user to the wrong place without an error.
        var withKeys = new HashSet<string>(StringComparer.Ordinal);
        foreach (SettingsKeyInfo info in SettingsCatalog.All)
        {
            if (!info.Page.StartsWith("settings/dns", StringComparison.Ordinal)) continue;
            CollectionAssert.Contains(DnsSettings.SectionAddresses.ToList(), info.Page, info.Key);
            StringAssert.StartsWith(info.PageName, "DNS · ", info.Key);
            withKeys.Add(info.Page);
        }
        CollectionAssert.AreEquivalent(DnsSettings.SectionAddresses.ToList(), withKeys.ToList(), "Each section edits one key or more.");
        Assert.AreEqual("settings/dns/cache", SettingsCatalog.Find(DnsConfigKeys.CacheMaxEntries)!.Page);
        Assert.AreEqual("settings/dns", SettingsCatalog.Find(DnsConfigKeys.Resolution)!.Page);
        Assert.AreEqual("settings/dns/upstream", SettingsCatalog.Find(DnsConfigKeys.Upstreams)!.Page);
    }
}
