using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Tedd.DNS.Web.Components.Pages.SettingsPages;

namespace Tedd.DNS.Web.Tests;

/// <summary>Duration fields of the settings forms: text such as "1h 30m" in the form, a whole number in the store.</summary>
[TestClass]
public sealed class SettingsDurationTests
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
    public async Task ADurationField_ShowsTextAndStoresSeconds()
    {
        (MemoryIoModule io, SettingsService settings) = await CreateAsync();
        await using MemoryIoModule _ = io;
        var draft = new SettingsDraft(settings);
        SettingsField stale = draft.Duration(DnsConfigKeys.CacheStaleSeconds, 86_400);
        Assert.AreEqual("1d", stale.Value);
        Assert.IsFalse(draft.IsDirty);

        stale.Value = "1d 2h";
        Assert.IsTrue(stale.RequireDuration(0, 3_155_760_000));
        Assert.AreEqual("1d 2h", stale.Value);
        await draft.SaveAsync();

        Assert.AreEqual("93600", settings.Current[DnsConfigKeys.CacheStaleSeconds]);
        Assert.AreEqual(93_600, settings.GetInt64(DnsConfigKeys.CacheStaleSeconds, 0));
        Assert.AreEqual("1d 2h", stale.Value);
        Assert.IsFalse(draft.IsDirty);
    }

    [TestMethod]
    public async Task ADurationField_RejectsTextOutOfRange()
    {
        (MemoryIoModule io, SettingsService settings) = await CreateAsync();
        await using MemoryIoModule _ = io;
        var draft = new SettingsDraft(settings);
        SettingsField sync = draft.Duration(DnsConfigKeys.SyncSeconds, 60);
        sync.Value = "2d";
        Assert.IsFalse(sync.RequireDuration(1, 86_400));
        StringAssert.Contains(sync.Error, "1s to 1d");
        sync.Value = "ten minutes";
        Assert.IsFalse(sync.RequireDuration(1, 86_400));
        sync.Value = "600";
        Assert.IsTrue(sync.RequireDuration(1, 86_400));
        Assert.AreEqual("10m", sync.Value);
    }

    [TestMethod]
    public async Task AnIntervalField_HasNoLimitBelowTheRangeOfTheNumber()
    {
        (MemoryIoModule io, SettingsService settings) = await CreateAsync();
        await using MemoryIoModule _ = io;
        var draft = new SettingsDraft(settings);
        SettingsField sync = draft.Duration(DnsConfigKeys.SyncSeconds, 60);
        // The settings pages use this range for each interval: the largest number that the server reads.
        sync.Value = "4w";
        Assert.IsTrue(sync.RequireDuration(1, int.MaxValue), sync.Error);
        await draft.SaveAsync();
        Assert.AreEqual("2419200", settings.Current[DnsConfigKeys.SyncSeconds]);
        Assert.AreEqual(2_419_200, settings.GetInt32(DnsConfigKeys.SyncSeconds, 60));

        sync.Value = "2147483647";
        Assert.IsTrue(sync.RequireDuration(1, int.MaxValue), sync.Error);
        await draft.SaveAsync();
        Assert.AreEqual(int.MaxValue, settings.GetInt32(DnsConfigKeys.SyncSeconds, 60));

        sync.Value = "2147483648";
        Assert.IsFalse(sync.RequireDuration(1, int.MaxValue), "The server reads no larger number: it would use the default.");
        sync.Value = "0";
        Assert.IsFalse(sync.RequireDuration(1, int.MaxValue), "The minimum stays.");
    }

    [TestMethod]
    public async Task AFieldOfDays_TakesDaysOrADurationInWholeDays()
    {
        (MemoryIoModule io, SettingsService settings) = await CreateAsync();
        await using MemoryIoModule _ = io;
        var draft = new SettingsDraft(settings);
        SettingsField days = draft.Duration(DnsConfigKeys.LogRetentionDays, 30, DnsDuration.Day);
        Assert.AreEqual("30d", days.Value);

        days.Value = "2w";
        Assert.IsTrue(days.RequireDuration(0, 36_500));
        await draft.SaveAsync();
        Assert.AreEqual("14", settings.Current[DnsConfigKeys.LogRetentionDays]);

        days.Value = "90";
        Assert.IsTrue(days.RequireDuration(0, 36_500));
        Assert.AreEqual("90d", days.Value);
        days.Value = "36h";
        Assert.IsFalse(days.RequireDuration(0, 36_500), "Not whole days.");
        days.Value = "0";
        Assert.IsTrue(days.RequireDuration(0, 36_500));
        Assert.AreEqual("0d", days.Value);
    }
}
