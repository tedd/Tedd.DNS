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
}
