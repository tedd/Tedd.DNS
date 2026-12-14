using System.Net;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;

namespace Tedd.DNS.Web.Tests;

[TestClass]
public sealed class UpdateCheckTests
{
    private sealed class StubHttpClientFactory(Func<HttpRequestMessage, HttpResponseMessage> handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(new StubHandler(handler), disposeHandler: true);

        private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
        {
            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
                Task.FromResult(responder(request));
        }
    }

    private sealed class FixedTimeProvider(DateTimeOffset utcNow) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => utcNow;
    }

    [TestMethod]
    public void AppVersionParsesAndComparesSemVer()
    {
        Assert.IsTrue(AppVersion.TryParse("0.3.0", out AppVersion v030));
        Assert.IsTrue(AppVersion.TryParse("v0.4.0", out AppVersion v040));
        Assert.IsTrue(AppVersion.TryParse("0.4.0-beta.1", out AppVersion v040Beta1));
        Assert.IsTrue(AppVersion.TryParse("0.4.0-beta.2", out AppVersion v040Beta2));
        Assert.IsTrue(AppVersion.TryParse("0.4.0-beta.10", out AppVersion v040Beta10));
        Assert.IsTrue(AppVersion.TryParse("0.4.0-rc.1", out AppVersion v040Rc1));
        Assert.IsTrue(AppVersion.TryParse("0.3.0+528d7b4", out AppVersion v030WithSha));
        Assert.IsTrue(AppVersion.TryParse("1.0", out AppVersion v10));

        Assert.AreEqual(0, v030.CompareTo(v030WithSha));
        Assert.IsTrue(v040 > v030);
        Assert.IsTrue(v040Beta1 > v030);
        Assert.IsTrue(v040Beta2 > v040Beta1);
        Assert.IsTrue(v040Beta10 > v040Beta2);
        Assert.IsTrue(v040Rc1 > v040Beta10);
        Assert.IsTrue(v040 > v040Rc1);
        Assert.IsTrue(v10 > v040);

        Assert.IsFalse(AppVersion.TryParse("", out _));
        Assert.IsFalse(AppVersion.TryParse("invalid", out _));
        Assert.IsFalse(AppVersion.TryParse("2026", out _));
        Assert.IsFalse(AppVersion.TryParse("1.2.3-", out _));
        Assert.IsFalse(AppVersion.TryParse("1.2.3.4.5", out _));
    }

    [TestMethod]
    public void ParseResponseReadsDirectoryBuildPropsXml()
    {
        const string xml = """
            <Project>
              <PropertyGroup>
                <Version>0.4.1</Version>
              </PropertyGroup>
            </Project>
            """;

        UpdateReleaseInfo? release = UpdateCheckService.ParseResponse(xml);
        Assert.IsNotNull(release);
        Assert.AreEqual("0.4.1", release.Version);
        Assert.AreEqual(UpdateCheckService.DefaultProjectUrl, release.ReleaseUrl);
    }

    [TestMethod]
    public void ParseResponseReadsGitHubReleaseJsonAndSkipsDrafts()
    {
        const string json = """
            {
              "tag_name": "v0.5.0",
              "html_url": "https://github.com/tedd/Tedd.DNS/releases/tag/v0.5.0",
              "published_at": "2026-12-15T10:00:00Z",
              "draft": false
            }
            """;

        UpdateReleaseInfo? release = UpdateCheckService.ParseResponse(json);
        Assert.IsNotNull(release);
        Assert.AreEqual("0.5.0", release.Version);
        Assert.AreEqual("https://github.com/tedd/Tedd.DNS/releases/tag/v0.5.0", release.ReleaseUrl);
        Assert.AreEqual(new DateTimeOffset(2026, 12, 15, 10, 0, 0, TimeSpan.Zero), release.PublishedAt);

        const string draftJson = """{ "tag_name": "v0.6.0", "draft": true }""";
        Assert.IsNull(UpdateCheckService.ParseResponse(draftJson));

        // Non-HTTP release URLs are ignored in favor of the default project URL.
        const string badUrlJson = """{ "version": "0.5.1", "url": "javascript:alert(1)" }""";
        UpdateReleaseInfo? safeRelease = UpdateCheckService.ParseResponse(badUrlJson);
        Assert.IsNotNull(safeRelease);
        Assert.AreEqual("0.5.1", safeRelease.Version);
        Assert.AreEqual(UpdateCheckService.DefaultProjectUrl, safeRelease.ReleaseUrl);
    }

    [TestMethod]
    public async Task CheckNowDetectsNewerVersionAndRespectsToggle()
    {
        await using var io = new MemoryIoModule();
        IConfiguration config = new ConfigurationBuilder().Build();
        var watcher = new StoreWatcher(io, config, NullLogger<StoreWatcher>.Instance);
        var settings = new SettingsService(io, watcher, new EphemeralDataProtectionProvider());
        await settings.GetAllAsync();

        var now = new DateTimeOffset(2026, 12, 14, 22, 0, 0, TimeSpan.Zero);
        var http = new StubHttpClientFactory(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("<Project><PropertyGroup><Version>0.4.0</Version></PropertyGroup></Project>", Encoding.UTF8, "application/xml"),
        });

        using var service = new UpdateCheckService(settings, http, config, NullLogger<UpdateCheckService>.Instance, new FixedTimeProvider(now), currentVersion: "0.3.0+abc123");
        int notifications = 0;
        service.Changed += () => notifications++;

        Assert.IsFalse(service.IsUpdateAvailable);
        Assert.IsTrue(await service.CheckNowAsync());
        Assert.IsTrue(service.IsUpdateAvailable);
        Assert.AreEqual("0.4.0", service.LatestVersion);
        Assert.AreEqual("0.3.0", service.CurrentVersion);
        Assert.AreEqual(now, service.LastCheckedAt);
        Assert.IsNull(service.LastError);
        Assert.IsGreaterThanOrEqualTo(2, notifications);

        // Turning off update checks hides the update notification immediately.
        await settings.SetAsync(UiConfigKeys.UpdateCheckEnabled, false);
        Assert.IsFalse(service.IsEnabled);
        Assert.IsFalse(service.IsUpdateAvailable);

        // Turning it back on restores it.
        await settings.SetAsync(UiConfigKeys.UpdateCheckEnabled, true);
        Assert.IsTrue(service.IsUpdateAvailable);
    }

    [TestMethod]
    public async Task CheckNowReportsUpToDateWhenCurrentIsEqualOrNewer()
    {
        await using var io = new MemoryIoModule();
        IConfiguration config = new ConfigurationBuilder().Build();
        var watcher = new StoreWatcher(io, config, NullLogger<StoreWatcher>.Instance);
        var settings = new SettingsService(io, watcher, new EphemeralDataProtectionProvider());
        await settings.GetAllAsync();

        var http = new StubHttpClientFactory(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("<Project><PropertyGroup><Version>0.3.0</Version></PropertyGroup></Project>", Encoding.UTF8, "application/xml"),
        });

        using var equal = new UpdateCheckService(settings, http, config, NullLogger<UpdateCheckService>.Instance, currentVersion: "0.3.0");
        Assert.IsTrue(await equal.CheckNowAsync());
        Assert.IsFalse(equal.IsUpdateAvailable);
        Assert.AreEqual("0.3.0", equal.LatestVersion);

        using var devAhead = new UpdateCheckService(settings, http, config, NullLogger<UpdateCheckService>.Instance, currentVersion: "0.4.0-dev");
        Assert.IsTrue(await devAhead.CheckNowAsync());
        Assert.IsFalse(devAhead.IsUpdateAvailable);
    }

    [TestMethod]
    public async Task CheckNowFallsBackToGitHubReleasesWhenPropsUnavailable()
    {
        await using var io = new MemoryIoModule();
        IConfiguration config = new ConfigurationBuilder().Build();
        var watcher = new StoreWatcher(io, config, NullLogger<StoreWatcher>.Instance);
        var settings = new SettingsService(io, watcher, new EphemeralDataProtectionProvider());
        await settings.GetAllAsync();

        var requested = new List<string>();
        var http = new StubHttpClientFactory(request =>
        {
            string url = request.RequestUri!.ToString();
            requested.Add(url);
            if (url == UpdateCheckService.DefaultPropsUrl) return new HttpResponseMessage(HttpStatusCode.NotFound);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"tag_name":"v0.5.0","html_url":"https://github.com/tedd/Tedd.DNS/releases/tag/v0.5.0"}""", Encoding.UTF8, "application/json"),
            };
        });

        using var service = new UpdateCheckService(settings, http, config, NullLogger<UpdateCheckService>.Instance, currentVersion: "0.3.0");
        Assert.IsTrue(await service.CheckNowAsync());
        Assert.HasCount(2, requested);
        Assert.IsTrue(service.IsUpdateAvailable);
        Assert.AreEqual("0.5.0", service.LatestVersion);
        Assert.AreEqual("https://github.com/tedd/Tedd.DNS/releases/tag/v0.5.0", service.ReleaseUrl);
    }

    [TestMethod]
    public async Task CheckNowRecordsErrorWithoutThrowingWhenSourceFails()
    {
        await using var io = new MemoryIoModule();
        IConfiguration config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Ui:UpdateCheckUrl"] = "https://example.invalid/version.xml",
        }).Build();
        var watcher = new StoreWatcher(io, config, NullLogger<StoreWatcher>.Instance);
        var settings = new SettingsService(io, watcher, new EphemeralDataProtectionProvider());
        await settings.GetAllAsync();

        var http = new StubHttpClientFactory(_ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));

        using var service = new UpdateCheckService(settings, http, config, NullLogger<UpdateCheckService>.Instance, currentVersion: "0.3.0");
        Assert.IsFalse(await service.CheckNowAsync());
        Assert.IsFalse(service.IsUpdateAvailable);
        Assert.IsNotNull(service.LastCheckedAt);
        Assert.IsNotNull(service.LastError);
        Assert.Contains("503", service.LastError);
    }
}
