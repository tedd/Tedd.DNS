using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using ModelContextProtocol;
using Tedd.DNS.Web.Mcp;

namespace Tedd.DNS.Web.Tests;

/// <summary>The MCP server: the tokens, the data and script tools, the reference text, and the run order in steps of 1000.</summary>
[TestClass]
public sealed class McpTests
{
    // ----- Run order -----

    private static async Task StoreOldBuiltInsAsync(IDnsIoModule io)
    {
        foreach (DnsScriptSource script in BuiltInScripts.All) await io.SaveScriptAsync(script with { Order = script.Order / BuiltInScripts.OrderScale });
    }

    [TestMethod]
    public void TheBuiltInScriptsHaveGapsOf1000()
    {
        CollectionAssert.AreEqual(new[] { 5000, 10000, 11000, 12000, 20000, 90000, 99000 }, BuiltInScripts.All.Select(s => s.Order).ToArray());
    }

    [TestMethod]
    public async Task AnOldStoreGetsTheUserScriptOrdersScaledOneTime()
    {
        await using var io = new MemoryIoModule();
        await StoreOldBuiltInsAsync(io);
        await io.SaveScriptAsync(new DnsScriptSource("early", "//", Order: 3));
        await io.SaveScriptAsync(new DnsScriptSource("middle", "//", Order: 50));
        await io.SaveScriptAsync(new DnsScriptSource("late", "//", Enabled: false, Order: 250));

        await BuiltInScripts.InstallAsync(io);
        Dictionary<string, DnsScriptSource> scripts = (await io.GetScriptsAsync()).ToDictionary(s => s.Name);
        Assert.AreEqual(3000, scripts["early"].Order);
        Assert.AreEqual(50000, scripts["middle"].Order);
        Assert.AreEqual(250000, scripts["late"].Order);
        Assert.IsFalse(scripts["late"].Enabled, "The scale keeps the on/off state.");
        Assert.AreEqual(20000, scripts["builtin.blocking"].Order);
        Assert.AreEqual("1000", await io.GetValueAsync(BuiltInScripts.MetaStore, BuiltInScripts.OrderScaleKey));

        // A second start changes nothing: an order below 1000 that a user sets later stays.
        await io.SaveScriptAsync(new DnsScriptSource("first", "//", Order: 7));
        Assert.AreEqual(0, await BuiltInScripts.ScaleUserScriptOrderAsync(io));
        await BuiltInScripts.InstallAsync(io);
        Assert.AreEqual(7, (await io.GetScriptsAsync()).Single(s => s.Name == "first").Order);
        Assert.AreEqual(3000, (await io.GetScriptsAsync()).Single(s => s.Name == "early").Order);
    }

    [TestMethod]
    public async Task AnInterruptedScaleSetsEachOrderFromTheMarkAndNotTwice()
    {
        await using var io = new MemoryIoModule();
        await StoreOldBuiltInsAsync(io);
        // The first run stored the mark and scaled "done" before it stopped; "todo" still has the old order.
        await io.SaveScriptAsync(new DnsScriptSource("done", "//", Order: 15000));
        await io.SaveScriptAsync(new DnsScriptSource("todo", "//", Order: 95));
        await io.SetValueAsync(BuiltInScripts.MetaStore, BuiltInScripts.OrderScaleKey, "pending:done=15;todo=95");

        Assert.AreEqual(1, await BuiltInScripts.ScaleUserScriptOrderAsync(io));
        Dictionary<string, int> orders = (await io.GetScriptsAsync()).ToDictionary(s => s.Name, s => s.Order);
        Assert.AreEqual(15000, orders["done"]);
        Assert.AreEqual(95000, orders["todo"]);
    }

    [TestMethod]
    public async Task ANewStoreIsMarkedWithoutAChange()
    {
        await using var io = new MemoryIoModule();
        await io.SaveScriptAsync(new DnsScriptSource("mine", "//", Order: 40));
        await BuiltInScripts.InstallAsync(io);
        Assert.AreEqual(40, (await io.GetScriptsAsync()).Single(s => s.Name == "mine").Order, "Without built-in scripts of the old scale there is nothing to scale.");
        Assert.AreEqual("1000", await io.GetValueAsync(BuiltInScripts.MetaStore, BuiltInScripts.OrderScaleKey));
    }

    [TestMethod]
    public void ABackupOfVersion1GetsTheNewScale()
    {
        string json = """{"Product":"Tedd.DNS","Version":1,"Scripts":[{"Name":"custom","Code":"//","Enabled":true,"Order":30}]}""";
        Assert.AreEqual(30000, BackupService.Read(json).Scripts[0].Order);
        string current = json.Replace("\"Version\":1", $"\"Version\":{BackupService.FormatVersion}");
        Assert.AreEqual(30, BackupService.Read(current).Scripts[0].Order, "A file of the current version keeps its orders.");
    }

    // ----- Tokens -----

    private static (McpTokenService Tokens, MemoryIoModule Io) CreateTokens()
    {
        var io = new MemoryIoModule();
        var watcher = new StoreWatcher(io, new ConfigurationBuilder().Build(), NullLogger<StoreWatcher>.Instance);
        var settings = new SettingsService(io, watcher, new Microsoft.AspNetCore.DataProtection.EphemeralDataProtectionProvider());
        return (new McpTokenService(io, settings), io);
    }

    [TestMethod]
    public async Task ATokenIsFoundByItsTextAndOnlyItsHashIsStored()
    {
        (McpTokenService tokens, MemoryIoModule io) = CreateTokens();
        await using MemoryIoModule _ = io;
        var admin = new ApplicationUser { UserName = "admin", Role = AppRoles.Admin };
        McpNewToken made = await tokens.CreateAsync(admin, " laptop ", McpAccess.ReadWrite, null);
        Assert.StartsWith(McpTokenService.TextPrefix, made.Text);
        Assert.AreEqual("laptop", made.Token.Name);

        string stored = (await io.GetKeyValuesAsync(McpTokenService.Store)).Single().Value;
        Assert.DoesNotContain(made.Text, stored, "The store has the hash, not the token.");
        Assert.Contains(McpTokenService.HashOf(made.Text), stored);

        McpToken? found = await tokens.FindAsync(made.Text);
        Assert.IsNotNull(found);
        Assert.AreEqual(admin.Id, found.UserId);
        Assert.AreEqual(McpAccess.ReadWrite, found.Access);
        Assert.IsNotNull((await tokens.GetAllAsync()).Single().LastUsedAt, "The use is recorded.");
        Assert.IsNull(await tokens.FindAsync(made.Text + "x"));
        Assert.IsNull(await tokens.FindAsync("not-a-token"));

        Assert.IsFalse(await tokens.DeleteAsync(made.Token.Id, "another-user"), "A user cannot delete the token of another user.");
        Assert.IsTrue(await tokens.DeleteAsync(made.Token.Id, admin.Id));
        Assert.IsNull(await tokens.FindAsync(made.Text));
    }

    [TestMethod]
    public async Task AUserGetsNoWriteTokenAndAnExpiredTokenDoesNotWork()
    {
        (McpTokenService tokens, MemoryIoModule io) = CreateTokens();
        await using MemoryIoModule _ = io;
        var user = new ApplicationUser { UserName = "viewer", Role = AppRoles.User };
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => tokens.CreateAsync(user, "x", McpAccess.ReadWrite, null));
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => tokens.CreateAsync(user, "  ", McpAccess.Read, null));
        McpNewToken made = await tokens.CreateAsync(user, "read", McpAccess.Read, DateTimeOffset.UtcNow.AddMinutes(5));
        Assert.IsNotNull(await tokens.FindAsync(made.Text));

        // The expiry is stored in the token object; a token whose time passed does not sign in.
        string json = (await io.GetValueAsync(McpTokenService.Store, made.Token.Id))!;
        McpToken token = JsonSerializer.Deserialize<McpToken>(json, new JsonSerializerOptions { Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() } })!;
        token.ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(-1);
        await io.SetValueAsync(McpTokenService.Store, made.Token.Id, JsonSerializer.Serialize(token, new JsonSerializerOptions { Converters = { new System.Text.Json.Serialization.JsonStringEnumConverter() } }));
        Assert.IsNull(await tokens.FindAsync(made.Text));
    }

    // ----- Data -----

    private static McpData CreateData(WebTestHost host) =>
        new(host.Data, new SubscribedListService(host.Io, host.Data, host.Settings, null!, NullLogger<SubscribedListService>.Instance), NullLogger<McpData>.Instance);

    [TestMethod]
    public async Task SaveDataValidatesLikeThePagesAndChangesOnlyTheGivenProperties()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        McpData data = CreateData(host);

        await Assert.ThrowsExactlyAsync<McpException>(() => data.SaveAsync("clients", """{"Address":"not an address"}""", CancellationToken.None));
        await Assert.ThrowsExactlyAsync<McpException>(() => data.SaveAsync("clients", """{"Address":"10.0.0.1","GroupIds":["nope"]}""", CancellationToken.None));
        await Assert.ThrowsExactlyAsync<McpException>(() => data.SaveAsync("domains", """{"Domain":"(","Match":"Regex"}""", CancellationToken.None));
        await Assert.ThrowsExactlyAsync<McpException>(() => data.SaveAsync("domains", """{"Domain":"a.example","Colour":"red"}""", CancellationToken.None));
        await Assert.ThrowsExactlyAsync<McpException>(() => data.SaveAsync("planets", "{}", CancellationToken.None));

        string saved = await data.SaveAsync("clients", """{"Address":"192.168.001.0/24 ","Comment":"LAN"}""", CancellationToken.None);
        DnsClientEntry client = JsonSerializer.Deserialize<DnsClientEntry>(saved, McpData.Json)!;
        Assert.AreEqual("192.168.1.0/24", client.Address);

        string rule = await data.SaveAsync("domains", """{"Domain":"Ads.Example.com.","Kind":"Deny","Match":"Exact","Comment":"first"}""", CancellationToken.None);
        string id = JsonSerializer.Deserialize<DomainRule>(rule, McpData.Json)!.Id;
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("ads.example.com"), "The rule applies at once.");
        await data.SaveAsync("domains", $$"""{"Id":"{{id}}","Comment":"second"}""", CancellationToken.None);
        DomainRule changed = (await host.Data.Domains.GetAsync(id))!;
        Assert.AreEqual("second", changed.Comment);
        Assert.AreEqual("ads.example.com", changed.Domain, "The properties that the JSON does not have keep their values.");
    }

    [TestMethod]
    public async Task AListKeepsTheStateThatTheDownloadServiceWrote()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        McpData data = CreateData(host);
        var list = new SubscribedList { Address = "https://lists.example/hosts.txt", Kind = ListKind.Block, EntryCount = 42, LastUpdated = DateTimeOffset.UtcNow, Enabled = false };
        await host.Data.Lists.SaveAsync(list);

        await data.SaveAsync("lists", $$"""{"Id":"{{list.Id}}","Comment":"ads","EntryCount":0}""", CancellationToken.None);
        SubscribedList stored = (await host.Data.Lists.GetAsync(list.Id))!;
        Assert.AreEqual("ads", stored.Comment);
        Assert.AreEqual(42, stored.EntryCount, "A client cannot write the counters.");
        await Assert.ThrowsExactlyAsync<McpException>(() => data.SaveAsync("lists", """{"Address":"ftp://x"}""", CancellationToken.None));

        // As the list page: a syntax that the format does not have becomes Lines, and only Custom keeps a pattern.
        await data.SaveAsync("lists", $$"""{"Id":"{{list.Id}}","Format":"Regex","Syntax":"Hosts","Pattern":"x","DetectedSyntax":"Adblock"}""", CancellationToken.None);
        stored = (await host.Data.Lists.GetAsync(list.Id))!;
        Assert.AreEqual(ListSyntax.Lines, stored.Syntax);
        Assert.AreEqual("", stored.Pattern);
        Assert.IsNull(stored.DetectedSyntax, "A client cannot write the detected syntax.");
        McpException pattern = await Assert.ThrowsExactlyAsync<McpException>(() =>
            data.SaveAsync("lists", $$"""{"Id":"{{list.Id}}","Format":"Domains","Syntax":"Custom","Pattern":"("}""", CancellationToken.None));
        Assert.Contains("Pattern", pattern.Message);
    }

    [TestMethod]
    public async Task ADeletedGroupLeavesItsClients()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        McpData data = CreateData(host);
        DnsGroup group = JsonSerializer.Deserialize<DnsGroup>(await data.SaveAsync("groups", """{"Name":"Kids"}""", CancellationToken.None), McpData.Json)!;
        DnsClientEntry client = JsonSerializer.Deserialize<DnsClientEntry>(
            await data.SaveAsync("clients", $$"""{"Address":"10.0.0.5","GroupIds":["default","{{group.Id}}"]}""", CancellationToken.None), McpData.Json)!;
        await Assert.ThrowsExactlyAsync<McpException>(() => data.DeleteAsync("groups", DnsGroup.DefaultId, CancellationToken.None));
        await data.DeleteAsync("groups", group.Id, CancellationToken.None);
        CollectionAssert.AreEqual(new[] { DnsGroup.DefaultId }, (await host.Data.Clients.GetAsync(client.Id))!.GroupIds);
    }

    // ----- Scripts -----

    private static McpAdminWriteTools CreateWriteTools(WebTestHost host)
    {
        var accessor = new HttpContextAccessor { HttpContext = new DefaultHttpContext() };
        var caller = new McpCaller(accessor, new UserDirectory(host.Io, host.Watcher));
        return new McpAdminWriteTools(CreateData(host), host.Scripts, host.Io, host.Settings, host.Host, caller, NullLogger<McpAdminWriteTools>.Instance);
    }

    [TestMethod]
    public async Task ACountSettingTakesTheShortForm_AndStoresTheNumber()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        McpAdminWriteTools tools = CreateWriteTools(host);

        await tools.SetSetting(DnsConfigKeys.CacheMaxEntries, "125k", CancellationToken.None);
        Assert.AreEqual("125000", host.Settings.Current[DnsConfigKeys.CacheMaxEntries]);
        await tools.SetSetting(DnsConfigKeys.CacheMaxEntries, "10m", CancellationToken.None);
        Assert.AreEqual("10000000", host.Settings.Current[DnsConfigKeys.CacheMaxEntries], "For a count, m is million.");
        await tools.SetSetting(DnsConfigKeys.CacheMaxEntries, "250000", CancellationToken.None);
        Assert.AreEqual("250000", host.Settings.Current[DnsConfigKeys.CacheMaxEntries]);
        await tools.SetSetting(DnsConfigKeys.CacheKeepFreshCount, "2k", CancellationToken.None);
        Assert.AreEqual("2000", host.Settings.Current[DnsConfigKeys.CacheKeepFreshCount]);

        // Below the minimum of 16, and text that is not a count.
        await Assert.ThrowsExactlyAsync<McpException>(() => tools.SetSetting(DnsConfigKeys.CacheMaxEntries, "0.01k", CancellationToken.None));
        await Assert.ThrowsExactlyAsync<McpException>(() => tools.SetSetting(DnsConfigKeys.CacheMaxEntries, "12x", CancellationToken.None));
        await Assert.ThrowsExactlyAsync<McpException>(() => tools.SetSetting(DnsConfigKeys.CacheMaxEntries, "3g", CancellationToken.None));
        Assert.AreEqual("250000", host.Settings.Current[DnsConfigKeys.CacheMaxEntries]);
        // The count of the answers to keep fresh is a whole number, 0 or more.
        await tools.SetSetting(DnsConfigKeys.CacheKeepFreshCount, "0", CancellationToken.None);
        Assert.AreEqual("0", host.Settings.Current[DnsConfigKeys.CacheKeepFreshCount]);
        await Assert.ThrowsExactlyAsync<McpException>(() => tools.SetSetting(DnsConfigKeys.CacheKeepFreshCount, "many", CancellationToken.None));
        await Assert.ThrowsExactlyAsync<McpException>(() => tools.SetSetting(DnsConfigKeys.CacheKeepFreshCount, "-1", CancellationToken.None));
        Assert.AreEqual("0", host.Settings.Current[DnsConfigKeys.CacheKeepFreshCount]);
        // A key of a duration does not take a count.
        await Assert.ThrowsExactlyAsync<McpException>(() => tools.SetSetting(DnsConfigKeys.SyncSeconds, "1k", CancellationToken.None));
    }

    [TestMethod]
    public async Task ABuiltInScriptIsTakenOverAndReleased()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        await host.AddRuleAsync("ads.example.com");
        McpAdminWriteTools tools = CreateWriteTools(host);

        McpException refused = await Assert.ThrowsExactlyAsync<McpException>(() => tools.SaveScript("builtin.blocking", "//", cancellationToken: CancellationToken.None));
        Assert.Contains("take_over_builtin", refused.Message, "The error says what to do.");

        await tools.TakeOverBuiltin("builtin.blocking", cancellationToken: CancellationToken.None);
        Dictionary<string, DnsScriptSource> scripts = (await host.Io.GetScriptsAsync()).ToDictionary(s => s.Name);
        Assert.IsFalse(scripts["builtin.blocking"].Enabled);
        Assert.IsTrue(scripts["custom.blocking"].Enabled);
        Assert.AreEqual(20000, scripts["custom.blocking"].Order);
        Assert.IsFalse(scripts["custom.blocking"].ReadOnly);
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("ads.example.com"), "The copy blocks as the built-in script did.");

        await Assert.ThrowsExactlyAsync<McpException>(() => tools.SaveScript("custom.blocking", "this is not C#", cancellationToken: CancellationToken.None));
        await tools.ReleaseBuiltin("builtin.blocking", "custom.blocking", deleteCopy: true, CancellationToken.None);
        scripts = (await host.Io.GetScriptsAsync()).ToDictionary(s => s.Name);
        Assert.IsTrue(scripts["builtin.blocking"].Enabled);
        Assert.IsFalse(scripts.ContainsKey("custom.blocking"));
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("ads.example.com"));
    }

    [TestMethod]
    [DataRow(DnsConfigKeys.DiscoveryTtl)]
    [DataRow(UiConfigKeys.BlockingTtl)]
    public async Task ATtlSettingTakesEachTtlOfTheProtocol(string key)
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        McpAdminWriteTools tools = CreateWriteTools(host);

        await tools.SetSetting(key, "2419200", CancellationToken.None);
        Assert.AreEqual("2419200", host.Settings.Current[key], "4 weeks is a valid TTL.");
        await tools.SetSetting(key, "2147483647", CancellationToken.None);
        Assert.AreEqual("2147483647", host.Settings.Current[key], "The largest TTL of the protocol is valid.");

        // A larger number is not a TTL: the server could not send it.
        await Assert.ThrowsExactlyAsync<McpException>(() => tools.SetSetting(key, "2147483648", CancellationToken.None));
        await Assert.ThrowsExactlyAsync<McpException>(() => tools.SetSetting(key, "-1", CancellationToken.None));
        Assert.AreEqual("2147483647", host.Settings.Current[key]);
    }

    [TestMethod]
    [DataRow(DnsConfigKeys.SyncSeconds)]
    [DataRow(DnsConfigKeys.LogFlushSeconds)]
    [DataRow(DnsConfigKeys.DiscoveryBrowseSeconds)]
    [DataRow(UiConfigKeys.RateLimitSeconds)]
    [DataRow(UiConfigKeys.ZonePollSeconds)]
    [DataRow(UiConfigKeys.RateLimitCount)]
    [DataRow(DnsConfigKeys.CacheMaxEntries)]
    public async Task AnIntervalOrCountSettingHasNoLimitBelowTheRangeOfTheNumber(string key)
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        McpAdminWriteTools tools = CreateWriteTools(host);

        await tools.SetSetting(key, "2419200", CancellationToken.None);
        Assert.AreEqual("2419200", host.Settings.Current[key], "4 weeks in seconds is valid.");
        await tools.SetSetting(key, "2147483647", CancellationToken.None);
        Assert.AreEqual("2147483647", host.Settings.Current[key], "The largest number that the server reads is valid.");
        Assert.AreEqual(int.MaxValue, host.Settings.GetInt32(key, -1));

        // A larger number does not fit the reader of the setting: the server would use the default.
        await Assert.ThrowsExactlyAsync<McpException>(() => tools.SetSetting(key, "2147483648", CancellationToken.None));
        Assert.AreEqual("2147483647", host.Settings.Current[key]);
    }

    [TestMethod]
    public async Task AReadOnlyTokenCannotRunADraftScript()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        McpAdminTools Tools(string access)
        {
            var identity = new System.Security.Claims.ClaimsIdentity(
                [new(System.Security.Claims.ClaimTypes.Role, AppRoles.Admin), new(McpAuth.AccessClaim, access)], McpAuth.Scheme);
            var accessor = new HttpContextAccessor { HttpContext = new DefaultHttpContext { User = new(identity) } };
            var listService = new SubscribedListService(host.Io, host.Data, host.Settings, null!, NullLogger<SubscribedListService>.Instance);
            return new McpAdminTools(CreateData(host), host.Scripts, new McpScriptLab(host.Io, host.Host), host.Host, host.Data, listService,
                host.Settings, new McpCaller(accessor, new UserDirectory(host.Io, host.Watcher)));
        }

        McpException refused = await Assert.ThrowsExactlyAsync<McpException>(() =>
            Tools(McpAuth.ReadValue).TestScript([new McpTestQuery("app.dev.test")], DevScript, cancellationToken: CancellationToken.None));
        Assert.Contains("read-write", refused.Message);
        string stored = await Tools(McpAuth.ReadValue).TestScript([new McpTestQuery("app.dev.test")], includeLists: false, cancellationToken: CancellationToken.None);
        Assert.DoesNotContain("127.0.0.1", stored, "Without a draft, the stored chain runs.");
        string draft = await Tools(McpAuth.WriteValue).TestScript([new McpTestQuery("app.dev.test")], DevScript, includeLists: false, cancellationToken: CancellationToken.None);
        Assert.Contains("127.0.0.1", draft, "A read-write token runs the draft.");
    }

    private const string DevScript = """
        public sealed class DevNames : DnsScript
        {
            public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
            {
                if (request.QuestionName.EndsWith(".dev.test"))
                {
                    Host.Trace("dev name " + request.QuestionNameString);
                    response.SetAddress(IPAddress.Loopback, ttl: 30);
                }
                return default;
            }
        }
        """;

    [TestMethod]
    public async Task TestScriptRunsTheDraftInASandboxWithoutAChangeOfTheServer()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        var lab = new McpScriptLab(host.Io, host.Host);
        string result = McpData.Serialize(await lab.TestAsync("dev", DevScript, 15000, [], [new McpTestQuery("app.dev.test"), new McpTestQuery("www.example.org")], includeLists: true, CancellationToken.None));
        using JsonDocument document = JsonDocument.Parse(result);
        JsonElement results = document.RootElement.GetProperty("Results");
        Assert.Contains("127.0.0.1", results[0].GetProperty("Answers")[0].GetString()!);
        Assert.Contains("10.5.5.5", results[1].GetProperty("Answers")[0].GetString()!, "The other names go through the rest of the chain.");
        Assert.IsTrue(document.RootElement.GetProperty("Draft").GetProperty("Loaded").GetBoolean());
        Assert.IsTrue(document.RootElement.GetProperty("Trace").EnumerateArray().Any(t => t.GetString()!.Contains("dev name app.dev.test")));
        Assert.IsTrue(document.RootElement.GetProperty("Chain").EnumerateArray().Any(t => t.GetString() == "15000 dev"));

        Assert.IsFalse((await host.Io.GetScriptsAsync()).Any(s => s.Name == "dev"), "The live store has no draft.");
        Assert.AreEqual(DnsResponseCode.NoError, (await host.AskAsync("app.dev.test"))!.ResponseCode);
        Assert.AreEqual("10.5.5.5", await host.AddressAsync("app.dev.test"), "The live server does not know the draft.");
    }

    [TestMethod]
    public async Task ASavedScriptRunsInTheLiveServer()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        McpAdminWriteTools tools = CreateWriteTools(host);
        await tools.SaveScript("dev", DevScript, order: 15000, cancellationToken: CancellationToken.None);
        var lab = new McpScriptLab(host.Io, host.Host);
        string live = McpData.Serialize(await lab.QueryLiveAsync([new McpTestQuery("x.dev.test", "A", "10.9.9.9")], CancellationToken.None));
        Assert.Contains("127.0.0.1", live);
    }

    // ----- Reference -----

    [TestMethod]
    public async Task TheGuideHasTheApiAndTheCurrentRunOrder()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        List<ScriptInfo> scripts = await host.Scripts.GetAllAsync();
        string api = McpReference.Get("api", scripts);
        Assert.Contains("public interface IDnsScript", api, "The API topic has the source of the contract.");
        Assert.Contains("enum DnsQueryStatus", api);
        string scripting = McpReference.Get("scripting", scripts);
        Assert.Contains("| 20000 | builtin.blocking | yes | built-in |", scripting);
        Assert.Contains("take_over_builtin", scripting);
        Assert.Contains("blocking.mode", McpReference.Get("settings", scripts));
        Assert.StartsWith("Unknown topic", McpReference.Get("nothing", scripts));
    }
}
