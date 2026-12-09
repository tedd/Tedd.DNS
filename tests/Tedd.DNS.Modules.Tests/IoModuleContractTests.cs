using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;

namespace Tedd.DNS.Modules.Tests;

/// <summary>
/// The contract of <see cref="IDnsIoModule"/>. Each storage module has one derived class that supplies a new empty store
/// for each test.
/// </summary>
public abstract partial class IoModuleContractTests
{
    /// <summary>All test data of this project is below this directory.</summary>
    protected static readonly string WorkRoot = Path.Combine(
        Environment.GetEnvironmentVariable("TEDD_DNS_TEST_ROOT") is { Length: > 0 } root ? root : Path.Combine(Path.GetTempPath(), "tedd-dns-tests"),
        "modules");

    private readonly ConcurrentBag<IDnsIoModule> _modules = [];

    public TestContext TestContext { get; set; } = null!;

    /// <summary>The configuration string of the store of the current test.</summary>
    protected string Configuration { get; private set; } = "";

    protected CancellationToken Cancellation => TestContext.CancellationToken;

    /// <summary>The value of <see cref="IDnsIoModule.Name"/>.</summary>
    protected abstract string ModuleName { get; }

    /// <summary>All names of the module in <see cref="DnsIoModules"/>.</summary>
    protected abstract string[] RegistryNames { get; }

    protected abstract Type ModuleType { get; }

    /// <summary>False for a module that keeps store names in a case-insensitive file system.</summary>
    protected virtual bool StoreNamesAreCaseSensitive => true;

    /// <summary>False for a database that ignores spaces at the end of a key. The module then refuses such a key.</summary>
    protected virtual bool KeysCanEndWithSpace => true;

    /// <summary>False for a database whose text cannot hold the character U+0000. The module then refuses such a value.</summary>
    protected virtual bool ValuesCanHaveNulCharacter => true;

    /// <summary>Creates a new empty store and returns its configuration string. Ends the test as inconclusive if the database is not available.</summary>
    protected abstract ValueTask<string> CreateStoreAsync();

    /// <summary>Removes the store of the current test. All modules are disposed before the call.</summary>
    protected virtual ValueTask DeleteStoreAsync() => ValueTask.CompletedTask;

    [TestInitialize]
    public async Task InitializeStore() => Configuration = await CreateStoreAsync();

    [TestCleanup]
    public async Task CleanupStore()
    {
        foreach (IDnsIoModule module in _modules) await module.DisposeAsync();
        if (Configuration.Length > 0) await DeleteStoreAsync();
    }

    /// <summary>Creates a module on the store of the current test. The test cleanup disposes it.</summary>
    protected async Task<IDnsIoModule> OpenAsync()
    {
        IDnsIoModule module = (IDnsIoModule)Activator.CreateInstance(ModuleType)!;
        _modules.Add(module);
        await module.InitializeAsync(Configuration, Cancellation);
        return module;
    }

    // ----- Helpers -----

    private const string Awkward = "quote ' double \" back \\ slash / tab \t semi ; '; DROP TABLE dns_kv; -- % _ [x] {y} \u00e6\u00f8\u00e5 \u65e5\u672c\u8a9e \U0001F525 end";

    private static string LargeText(int length)
    {
        const string pattern = "// \u00fcn\u00efc\u00f6d\u00e9 \u65e5\u672c\u8a9e \U0001F525 \"double\" 'single' \\back\\ \t tab; '; DROP TABLE dns_script; --\r\n";
        StringBuilder text = new(length + pattern.Length);
        while (text.Length < length) text.Append(pattern);
        return text.ToString();
    }

    private async Task<Dictionary<string, long>> TokensAsync(IDnsIoModule module)
    {
        Dictionary<string, long> tokens = new(StringComparer.Ordinal);
        foreach (SyncToken token in await module.GetSyncTokensAsync(Cancellation)) tokens.Add(token.Name, token.Version);
        return tokens;
    }

    private async Task<long?> TokenAsync(IDnsIoModule module, string name) =>
        (await TokensAsync(module)).TryGetValue(name, out long version) ? version : null;

    /// <summary>Asserts that <paramref name="change"/> increases exactly the token <paramref name="token"/> and no other token.</summary>
    private async Task AssertChangesOnlyAsync(IDnsIoModule module, string token, Func<Task> change, IDnsIoModule? observer = null)
    {
        observer ??= module;
        Dictionary<string, long> before = await TokensAsync(observer);
        await change();
        Dictionary<string, long> after = await TokensAsync(observer);

        Assert.IsTrue(after.ContainsKey(token), $"The token '{token}' does not exist after the change.");
        if (before.TryGetValue(token, out long old)) Assert.IsGreaterThan(old, after[token], $"The token '{token}' did not increase.");
        foreach ((string name, long version) in before)
        {
            Assert.IsTrue(after.ContainsKey(name), $"The token '{name}' disappeared.");
            if (name != token) Assert.AreEqual(version, after[name], $"The token '{name}' changed with a change of '{token}'.");
        }
        foreach (string name in after.Keys)
            if (name != token) Assert.IsTrue(before.ContainsKey(name), $"The token '{name}' appeared with a change of '{token}'.");

        Dictionary<string, long> again = await TokensAsync(observer);
        Assert.AreEqual(after[token], again[token], $"The token '{token}' changed without a change of the data.");
    }

    /// <summary>Asserts that <paramref name="action"/> changes no token.</summary>
    private async Task AssertChangesNothingAsync(IDnsIoModule module, Func<Task> action)
    {
        Dictionary<string, long> before = await TokensAsync(module);
        await action();
        Dictionary<string, long> after = await TokensAsync(module);
        CollectionAssert.AreEquivalent(before.ToList(), after.ToList());
    }

    /// <summary>Reads the tokens in a loop until <paramref name="stop"/> and asserts that no version decreases and no token disappears.</summary>
    private async Task PollTokensAsync(IDnsIoModule module, CancellationToken stop)
    {
        Dictionary<string, long> last = new(StringComparer.Ordinal);
        while (!stop.IsCancellationRequested)
        {
            Dictionary<string, long> now = await TokensAsync(module);
            foreach ((string name, long version) in last)
            {
                Assert.IsTrue(now.TryGetValue(name, out long current), $"The token '{name}' disappeared.");
                Assert.IsGreaterThanOrEqualTo(version, current, $"The token '{name}' decreased from {version} to {current}.");
            }
            last = now;
            await Task.Yield();
        }
    }

    private static Task ThrowsArgumentAsync(Func<ValueTask> action) => Assert.ThrowsAsync<ArgumentException>(() => action().AsTask());

    private static Task ThrowsArgumentAsync<T>(Func<ValueTask<T>> action) => Assert.ThrowsAsync<ArgumentException>(() => action().AsTask());

    private async Task<List<QueryLogBatch>> ReadLogAsync(IDnsIoModule module, long writtenAfter)
    {
        List<QueryLogBatch> batches = [];
        await foreach (QueryLogBatch batch in module.ReadQueryLogAsync(writtenAfter, Cancellation)) batches.Add(batch);
        return batches;
    }

    // ----- Module and registry -----

    [TestMethod]
    public async Task Name_IsTheModuleName()
    {
        IDnsIoModule module = await OpenAsync();
        Assert.AreEqual(ModuleName, module.Name);
    }

    [TestMethod]
    public async Task Registry_ResolvesEachName()
    {
        Assert.AreEqual(1, DnsIoModules.RegisterAssembly(ModuleType.Assembly));
        foreach (string name in RegistryNames)
        {
            Assert.Contains(name, DnsIoModules.Names);
            await using IDnsIoModule module = DnsIoModules.Create(name);
            Assert.IsInstanceOfType(module, ModuleType, name);
            await using IDnsIoModule upper = DnsIoModules.Create(name.ToUpperInvariant());
            Assert.IsInstanceOfType(upper, ModuleType, name);
        }

        await using IDnsIoModule opened = await DnsIoModules.OpenAsync(ModuleName, Configuration, Cancellation);
        Assert.AreEqual(ModuleName, opened.Name);
        await opened.SetConfigAsync("registry", "works", Cancellation);
        Assert.AreEqual("works", (await opened.GetConfigAsync(Cancellation))["registry"]);
    }

    [TestMethod]
    public async Task Initialize_Twice_KeepsTheData()
    {
        IDnsIoModule first = await OpenAsync();
        await first.SetConfigAsync("key", "value", Cancellation);
        await first.SetValueAsync("store", "k", "v", Cancellation);
        await first.AddListValuesAsync("list", ["a", "b"], Cancellation);
        long token = (await TokenAsync(first, DnsSyncTokens.ForKeyValue("store")))!.Value;

        await first.InitializeAsync(Configuration, Cancellation);
        IDnsIoModule second = await OpenAsync();
        await second.InitializeAsync(Configuration, Cancellation);

        foreach (IDnsIoModule module in new[] { first, second })
        {
            Assert.AreEqual("value", (await module.GetConfigAsync(Cancellation))["key"]);
            Assert.AreEqual("v", await module.GetValueAsync("store", "k", Cancellation));
            Assert.AreEqual(2L, await module.GetListCountAsync("list", Cancellation));
            Assert.AreEqual(token, await TokenAsync(module, DnsSyncTokens.ForKeyValue("store")));
        }
    }

    [TestMethod]
    public async Task Dispose_Twice_IsSafe_AndTheDataRemains()
    {
        IDnsIoModule first = await OpenAsync();
        await first.SetConfigAsync("kept", Awkward, Cancellation);
        await first.SaveScriptAsync(new DnsScriptSource("kept", "code"), Cancellation);
        await first.SetValueAsync("kept", "k", "v", Cancellation);
        await first.ReplaceListAsync("kept", ["1", "2", "2"], Cancellation);
        await first.AppendQueryLogAsync(5, 1, new byte[] { 1, 2, 3 }, Cancellation);
        Dictionary<string, long> tokens = await TokensAsync(first);
        await first.DisposeAsync();
        await first.DisposeAsync();

        IDnsIoModule second = await OpenAsync();
        Assert.AreEqual(Awkward, (await second.GetConfigAsync(Cancellation))["kept"]);
        Assert.AreEqual("code", (await second.GetScriptsAsync(Cancellation)).Single().Code);
        Assert.AreEqual("v", await second.GetValueAsync("kept", "k", Cancellation));
        CollectionAssert.AreEqual(new[] { "1", "2", "2" }, (await second.GetListAsync("kept", Cancellation)).Select(e => e.Value).ToArray());
        Assert.HasCount(1, await ReadLogAsync(second, 0));
        CollectionAssert.AreEquivalent(tokens.ToList(), (await TokensAsync(second)).ToList());
    }

    // ----- Configuration -----

    [TestMethod]
    public async Task Config_SetGetRemove()
    {
        IDnsIoModule module = await OpenAsync();
        Assert.IsEmpty(await module.GetConfigAsync(Cancellation));

        await module.SetConfigAsync("plain", "value", Cancellation);
        await module.SetConfigAsync("empty", "", Cancellation);
        await module.SetConfigAsync("awkward", Awkward, Cancellation);
        await module.SetConfigAsync("Case", "upper", Cancellation);
        await module.SetConfigAsync("case", "lower", Cancellation);
        await module.SetConfigAsync("CASE", "all", Cancellation);
        await module.SetConfigAsync("k\u00e9y \u65e5\u672c '\"\\;--", "unicode key", Cancellation);
        await module.SetConfigAsync("multi", "line 1\r\nline 2\n\ttabbed", Cancellation);

        IReadOnlyDictionary<string, string> config = await module.GetConfigAsync(Cancellation);
        Assert.HasCount(8, config);
        Assert.AreEqual("value", config["plain"]);
        Assert.AreEqual("", config["empty"]);
        Assert.AreEqual(Awkward, config["awkward"]);
        Assert.AreEqual("upper", config["Case"]);
        Assert.AreEqual("lower", config["case"]);
        Assert.AreEqual("all", config["CASE"]);
        Assert.AreEqual("unicode key", config["k\u00e9y \u65e5\u672c '\"\\;--"]);
        Assert.AreEqual("line 1\r\nline 2\n\ttabbed", config["multi"]);

        await module.SetConfigAsync("plain", "replaced", Cancellation);
        await module.SetConfigAsync("case", null, Cancellation);
        await module.SetConfigAsync("never-existed", null, Cancellation);
        config = await module.GetConfigAsync(Cancellation);
        Assert.HasCount(7, config);
        Assert.AreEqual("replaced", config["plain"]);
        Assert.IsFalse(config.ContainsKey("case"));
        Assert.AreEqual("upper", config["Case"]);
        Assert.AreEqual("all", config["CASE"]);
    }

    [TestMethod]
    public async Task Config_EachChange_ChangesOnlyTheConfigToken()
    {
        IDnsIoModule module = await OpenAsync();
        await module.SetValueAsync("other", "k", "v", Cancellation);
        await module.AddListValuesAsync("other", ["v"], Cancellation);
        await AssertChangesOnlyAsync(module, DnsSyncTokens.Config, () => module.SetConfigAsync("a", "1", Cancellation).AsTask());
        await AssertChangesOnlyAsync(module, DnsSyncTokens.Config, () => module.SetConfigAsync("a", "2", Cancellation).AsTask());
        await AssertChangesOnlyAsync(module, DnsSyncTokens.Config, () => module.SetConfigAsync("b", "", Cancellation).AsTask());
        await AssertChangesOnlyAsync(module, DnsSyncTokens.Config, () => module.SetConfigAsync("a", null, Cancellation).AsTask());
    }

    // ----- Scripts -----

    [TestMethod]
    public async Task Scripts_SaveUpsertsByName_AndSetsModified()
    {
        IDnsIoModule module = await OpenAsync();
        Assert.IsEmpty(await module.GetScriptsAsync(Cancellation));

        long before = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        await module.SaveScriptAsync(new DnsScriptSource("second", "// two", Enabled: false, Order: 20, ReadOnly: true, Modified: 12345), Cancellation);
        await module.SaveScriptAsync(new DnsScriptSource("first", "// one", Modified: long.MaxValue), Cancellation);
        await module.SaveScriptAsync(new DnsScriptSource("Block.List-2_x", "", Order: -5), Cancellation);
        long after = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

        IReadOnlyList<DnsScriptSource> scripts = await module.GetScriptsAsync(Cancellation);
        Assert.HasCount(3, scripts);
        DnsScriptSource second = scripts.Single(s => s.Name == "second");
        Assert.AreEqual("// two", second.Code);
        Assert.IsFalse(second.Enabled);
        Assert.AreEqual(20, second.Order);
        Assert.IsTrue(second.ReadOnly);
        DnsScriptSource first = scripts.Single(s => s.Name == "first");
        Assert.IsTrue(first.Enabled);
        Assert.AreEqual(100, first.Order);
        Assert.IsFalse(first.ReadOnly);
        DnsScriptSource empty = scripts.Single(s => s.Name == "Block.List-2_x");
        Assert.AreEqual("", empty.Code);
        Assert.AreEqual(-5, empty.Order);
        // The time of the file system can be a few milliseconds behind the clock of the process.
        foreach (DnsScriptSource script in scripts)
            Assert.IsTrue(script.Modified >= before - 2000 && script.Modified <= after + 2000, $"Modified {script.Modified} is not between {before} and {after}.");

        await module.SaveScriptAsync(new DnsScriptSource("second", "// two, changed", Enabled: true, Order: 7, ReadOnly: false), Cancellation);
        scripts = await module.GetScriptsAsync(Cancellation);
        Assert.HasCount(3, scripts);
        second = scripts.Single(s => s.Name == "second");
        Assert.AreEqual("// two, changed", second.Code);
        Assert.IsTrue(second.Enabled);
        Assert.AreEqual(7, second.Order);
        Assert.IsFalse(second.ReadOnly);
    }

    [TestMethod]
    public async Task Scripts_OneMegabyteUnicodeCode_RoundTrips()
    {
        IDnsIoModule module = await OpenAsync();
        string code = LargeText(1 << 20);
        await module.SaveScriptAsync(new DnsScriptSource("large", code), Cancellation);
        await module.SaveScriptAsync(new DnsScriptSource("awkward", Awkward), Cancellation);
        IReadOnlyList<DnsScriptSource> scripts = await module.GetScriptsAsync(Cancellation);
        Assert.AreEqual(code, scripts.Single(s => s.Name == "large").Code);
        Assert.AreEqual(Awkward, scripts.Single(s => s.Name == "awkward").Code);
    }

    [TestMethod]
    public async Task Scripts_Delete_AndToken()
    {
        IDnsIoModule module = await OpenAsync();
        await module.SetConfigAsync("other", "1", Cancellation);
        await AssertChangesOnlyAsync(module, DnsSyncTokens.Scripts, () => module.SaveScriptAsync(new DnsScriptSource("a", "1"), Cancellation).AsTask());
        await AssertChangesOnlyAsync(module, DnsSyncTokens.Scripts, () => module.SaveScriptAsync(new DnsScriptSource("b", "2"), Cancellation).AsTask());
        await AssertChangesOnlyAsync(module, DnsSyncTokens.Scripts, () => module.SaveScriptAsync(new DnsScriptSource("a", "1", Enabled: false), Cancellation).AsTask());

        Assert.IsFalse(await module.DeleteScriptAsync("missing", Cancellation));
        await AssertChangesOnlyAsync(module, DnsSyncTokens.Scripts, async () => Assert.IsTrue(await module.DeleteScriptAsync("b", Cancellation)));
        Assert.IsFalse(await module.DeleteScriptAsync("b", Cancellation));
        Assert.AreEqual("a", (await module.GetScriptsAsync(Cancellation)).Single().Name);
        await AssertChangesOnlyAsync(module, DnsSyncTokens.Scripts, async () => Assert.IsTrue(await module.DeleteScriptAsync("a", Cancellation)));
        Assert.IsEmpty(await module.GetScriptsAsync(Cancellation));
    }

    // ----- Key-value stores -----

    [TestMethod]
    public async Task KeyValue_SetGetDelete()
    {
        IDnsIoModule module = await OpenAsync();
        Assert.IsNull(await module.GetValueAsync("store", "missing", Cancellation));
        Assert.IsEmpty(await module.GetKeyValuesAsync("store", Cancellation));
        Assert.IsFalse(await module.DeleteValueAsync("store", "missing", Cancellation));

        Dictionary<string, string> expected = new(StringComparer.Ordinal)
        {
            ["plain"] = "value",
            ["empty"] = "",
            ["awkward"] = Awkward,
            ["Key"] = "upper",
            ["key"] = "lower",
            ["KEY"] = "all",
            ["'; DROP TABLE dns_kv; --"] = "injection",
            ["quote ' double \" back \\ slash /"] = "punctuation",
            ["\u043a\u043b\u044e\u0447 \u9375 \U0001F511"] = "unicode",
            ["  leading space"] = "space",
            [new string('k', DnsStoreNames.MaxKeyLength)] = "longest key",
            ["multi"] = "line 1\r\nline 2\n\ttabbed",
        };
        foreach ((string key, string value) in expected) await module.SetValueAsync("store", key, value, Cancellation);

        foreach ((string key, string value) in expected) Assert.AreEqual(value, await module.GetValueAsync("store", key, Cancellation), key);
        IReadOnlyList<KeyValueEntry> entries = await module.GetKeyValuesAsync("store", Cancellation);
        Assert.HasCount(expected.Count, entries);
        foreach (KeyValueEntry entry in entries) Assert.AreEqual(expected[entry.Key], entry.Value, entry.Key);
        Assert.HasCount(expected.Count, entries.Select(e => e.Id).Distinct().ToList());
        Assert.IsTrue(entries.All(e => e.Id > 0));

        await module.SetValueAsync("store", "plain", "replaced", Cancellation);
        Assert.AreEqual("replaced", await module.GetValueAsync("store", "plain", Cancellation));
        Assert.AreEqual("upper", await module.GetValueAsync("store", "Key", Cancellation));
        Assert.IsTrue(await module.DeleteValueAsync("store", "key", Cancellation));
        Assert.IsFalse(await module.DeleteValueAsync("store", "key", Cancellation));
        Assert.IsNull(await module.GetValueAsync("store", "key", Cancellation));
        Assert.AreEqual("upper", await module.GetValueAsync("store", "Key", Cancellation));
        Assert.AreEqual("all", await module.GetValueAsync("store", "KEY", Cancellation));
        Assert.HasCount(expected.Count - 1, await module.GetKeyValuesAsync("store", Cancellation));

        // The same key in another store is another value.
        await module.SetValueAsync("other", "plain", "other value", Cancellation);
        Assert.AreEqual("replaced", await module.GetValueAsync("store", "plain", Cancellation));
        Assert.AreEqual("other value", await module.GetValueAsync("other", "plain", Cancellation));
    }

    [TestMethod]
    public async Task KeyValue_KeyThatEndsWithSpace_IsItsOwnKeyOrIsRefused()
    {
        IDnsIoModule module = await OpenAsync();
        await module.SetValueAsync("store", "a", "no space", Cancellation);
        if (KeysCanEndWithSpace)
        {
            await module.SetValueAsync("store", "a ", "space", Cancellation);
            Assert.AreEqual("no space", await module.GetValueAsync("store", "a", Cancellation));
            Assert.AreEqual("space", await module.GetValueAsync("store", "a ", Cancellation));
            Assert.IsTrue(await module.DeleteValueAsync("store", "a ", Cancellation));
        }
        else
        {
            await ThrowsArgumentAsync(() => module.SetValueAsync("store", "a ", "space", Cancellation));
            await ThrowsArgumentAsync(() => module.GetValueAsync("store", "a ", Cancellation));
            await ThrowsArgumentAsync(() => module.DeleteValueAsync("store", "a ", Cancellation));
            await ThrowsArgumentAsync(() => module.SetValuesAsync("store", [new("b ", "x")], cancellationToken: Cancellation));
            await ThrowsArgumentAsync(() => module.SetConfigAsync("a ", "x", Cancellation));
        }
        Assert.AreEqual("no space", await module.GetValueAsync("store", "a", Cancellation));
        Assert.HasCount(1, await module.GetKeyValuesAsync("store", Cancellation));
    }

    [TestMethod]
    public async Task Values_WithTheNulCharacter_RoundTripOrAreRefused()
    {
        IDnsIoModule module = await OpenAsync();
        string value = "before" + (char)0 + "after";
        await module.SetValueAsync("store", "plain", "x", Cancellation);
        if (ValuesCanHaveNulCharacter)
        {
            await module.SetValueAsync("store", "nul", value, Cancellation);
            await module.SetValuesAsync("store", [new("nul2", value)], cancellationToken: Cancellation);
            await module.SetConfigAsync("nul", value, Cancellation);
            await module.AddListValuesAsync("list", [value, "plain"], Cancellation);
            await module.SaveScriptAsync(new DnsScriptSource("nul", value), Cancellation);

            Assert.AreEqual(value, await module.GetValueAsync("store", "nul", Cancellation));
            Assert.AreEqual(value, (await module.GetKeyValuesAsync("store", Cancellation)).Single(e => e.Key == "nul2").Value);
            Assert.AreEqual(value, (await module.GetConfigAsync(Cancellation))["nul"]);
            CollectionAssert.AreEqual(new[] { value, "plain" }, (await module.GetListAsync("list", Cancellation)).Select(e => e.Value).ToArray());
            Assert.AreEqual(value, (await module.GetScriptsAsync(Cancellation)).Single().Code);
            Assert.AreEqual(1, await module.RemoveListValuesAsync("list", [value], Cancellation));
        }
        else
        {
            await AssertChangesNothingAsync(module, async () =>
            {
                await ThrowsArgumentAsync(() => module.SetValueAsync("store", "nul", value, Cancellation));
                await ThrowsArgumentAsync(() => module.SetValuesAsync("store", [new("nul2", value)], cancellationToken: Cancellation));
                await ThrowsArgumentAsync(() => module.SetConfigAsync("nul", value, Cancellation));
                await ThrowsArgumentAsync(() => module.AddListValuesAsync("list", [value, "plain"], Cancellation));
                await ThrowsArgumentAsync(() => module.ReplaceListAsync("list", [value], Cancellation));
                await ThrowsArgumentAsync(() => module.SaveScriptAsync(new DnsScriptSource("nul", value), Cancellation));
            });
            Assert.HasCount(1, await module.GetKeyValuesAsync("store", Cancellation));
        }
    }

    [TestMethod]
    public async Task KeyValue_OneMegabyteValue_RoundTrips()
    {
        IDnsIoModule module = await OpenAsync();
        string value = LargeText(1 << 20);
        await module.SetValueAsync("large", "big", value, Cancellation);
        await module.SetValueAsync("large", "small", "x", Cancellation);
        Assert.AreEqual(value, await module.GetValueAsync("large", "big", Cancellation));
        Assert.AreEqual(value, (await module.GetKeyValuesAsync("large", Cancellation)).Single(e => e.Key == "big").Value);
        await module.SetValuesAsync("large", [new("big2", value), new("big3", value)], cancellationToken: Cancellation);
        Assert.AreEqual(value, await module.GetValueAsync("large", "big3", Cancellation));
        Assert.AreEqual("x", await module.GetValueAsync("large", "small", Cancellation));
    }

    [TestMethod]
    public async Task KeyValue_SetValues_MergesOrReplaces()
    {
        IDnsIoModule module = await OpenAsync();
        await module.SetValuesAsync("store", [new("a", "1"), new("b", "2"), new("c", "3")], cancellationToken: Cancellation);
        await module.SetValuesAsync("store", [new("b", "20"), new("d", "4"), new("d", "40"), new("D", "upper")], cancellationToken: Cancellation);
        Dictionary<string, string> all = (await module.GetKeyValuesAsync("store", Cancellation)).ToDictionary(e => e.Key, e => e.Value, StringComparer.Ordinal);
        Assert.HasCount(5, all);
        Assert.AreEqual("1", all["a"]);
        Assert.AreEqual("20", all["b"]);
        Assert.AreEqual("3", all["c"]);
        Assert.AreEqual("40", all["d"]);
        Assert.AreEqual("upper", all["D"]);

        // No values and no replacement: nothing changes.
        await AssertChangesNothingAsync(module, () => module.SetValuesAsync("store", [], cancellationToken: Cancellation).AsTask());

        await module.SetValuesAsync("store", [new("x", Awkward), new("b", "200"), new("y", "")], replaceStore: true, Cancellation);
        all = (await module.GetKeyValuesAsync("store", Cancellation)).ToDictionary(e => e.Key, e => e.Value, StringComparer.Ordinal);
        Assert.HasCount(3, all);
        Assert.AreEqual(Awkward, all["x"]);
        Assert.AreEqual("200", all["b"]);
        Assert.AreEqual("", all["y"]);
        Assert.IsNull(await module.GetValueAsync("store", "a", Cancellation));

        await module.SetValuesAsync("store", [], replaceStore: true, Cancellation);
        Assert.IsEmpty(await module.GetKeyValuesAsync("store", Cancellation));
        Assert.IsNotNull(await TokenAsync(module, DnsSyncTokens.ForKeyValue("store")));
    }

    [TestMethod]
    public async Task KeyValue_SetValues_ManyPairs()
    {
        IDnsIoModule module = await OpenAsync();
        const int count = 7500;
        List<KeyValuePair<string, string>> pairs = [.. Enumerable.Range(0, count).Select(i => new KeyValuePair<string, string>($"key-{i}", $"value-{i}"))];
        await module.SetValuesAsync("many", pairs, cancellationToken: Cancellation);
        await module.SetValuesAsync("many", pairs.Where((_, i) => i % 2 == 0).Select(p => new KeyValuePair<string, string>(p.Key, p.Value + "!")), cancellationToken: Cancellation);
        IReadOnlyList<KeyValueEntry> entries = await module.GetKeyValuesAsync("many", Cancellation);
        Assert.HasCount(count, entries);
        Dictionary<string, string> all = entries.ToDictionary(e => e.Key, e => e.Value, StringComparer.Ordinal);
        for (int i = 0; i < count; i++) Assert.AreEqual(i % 2 == 0 ? $"value-{i}!" : $"value-{i}", all[$"key-{i}"]);

        await module.SetValuesAsync("many", pairs.Take(6000), replaceStore: true, Cancellation);
        entries = await module.GetKeyValuesAsync("many", Cancellation);
        Assert.HasCount(6000, entries);
        Assert.IsTrue(entries.All(e => e.Value == "value-" + e.Key[4..]));
    }

    [TestMethod]
    public async Task KeyValue_EachChange_ChangesOnlyTheStoreToken()
    {
        IDnsIoModule module = await OpenAsync();
        string token = DnsSyncTokens.ForKeyValue("store");
        await module.SetValueAsync("other", "k", "v", Cancellation);
        await module.AddListValuesAsync("store", ["a list with the same name"], Cancellation);

        await AssertChangesOnlyAsync(module, token, () => module.SetValueAsync("store", "a", "1", Cancellation).AsTask());
        await AssertChangesOnlyAsync(module, token, () => module.SetValueAsync("store", "a", "2", Cancellation).AsTask());
        await AssertChangesOnlyAsync(module, token, () => module.SetValuesAsync("store", [new("b", "1"), new("c", "1")], cancellationToken: Cancellation).AsTask());
        await AssertChangesOnlyAsync(module, token, () => module.SetValuesAsync("store", [new("z", "1")], replaceStore: true, Cancellation).AsTask());
        await AssertChangesOnlyAsync(module, token, async () => Assert.IsTrue(await module.DeleteValueAsync("store", "z", Cancellation)));
        await module.SetValueAsync("store", "again", "1", Cancellation);
        await AssertChangesOnlyAsync(module, token, () => module.DeleteKeyValueStoreAsync("store", Cancellation).AsTask());

        // Reads change nothing.
        await AssertChangesNothingAsync(module, async () =>
        {
            await module.GetKeyValuesAsync("store", Cancellation);
            await module.GetValueAsync("store", "a", Cancellation);
            await module.GetKeyValueStoresAsync(Cancellation);
            await module.GetConfigAsync(Cancellation);
            await module.GetScriptsAsync(Cancellation);
            await module.GetListAsync("store", Cancellation);
            await module.GetListCountAsync("store", Cancellation);
            await module.GetListStoresAsync(Cancellation);
        });
    }

    [TestMethod]
    public async Task KeyValue_Stores_AreTheStoresWithEntries()
    {
        IDnsIoModule module = await OpenAsync();
        Assert.IsEmpty(await module.GetKeyValueStoresAsync(Cancellation));
        await module.SetValueAsync("alpha", "k", "v", Cancellation);
        await module.SetValueAsync("beta.store-1_x", "k", "v", Cancellation);
        await module.SetValueAsync("gamma", "k", "v", Cancellation);
        await module.AddListValuesAsync("a-list", ["not a key-value store"], Cancellation);
        CollectionAssert.AreEquivalent(new[] { "alpha", "beta.store-1_x", "gamma" }, (await module.GetKeyValueStoresAsync(Cancellation)).ToArray());

        Assert.IsTrue(await module.DeleteValueAsync("gamma", "k", Cancellation));
        long token = (await TokenAsync(module, DnsSyncTokens.ForKeyValue("alpha")))!.Value;
        await module.DeleteKeyValueStoreAsync("alpha", Cancellation);
        CollectionAssert.AreEquivalent(new[] { "beta.store-1_x" }, (await module.GetKeyValueStoresAsync(Cancellation)).ToArray());
        Assert.IsEmpty(await module.GetKeyValuesAsync("alpha", Cancellation));
        Assert.IsNull(await module.GetValueAsync("alpha", "k", Cancellation));
        Assert.IsGreaterThan(token, (await TokenAsync(module, DnsSyncTokens.ForKeyValue("alpha")))!.Value);

        // A store that never existed can be deleted; its token then exists.
        await module.DeleteKeyValueStoreAsync("never", Cancellation);
        Assert.IsNotNull(await TokenAsync(module, DnsSyncTokens.ForKeyValue("never")));
        CollectionAssert.AreEquivalent(new[] { "beta.store-1_x" }, (await module.GetKeyValueStoresAsync(Cancellation)).ToArray());

        // A deleted store can be used again.
        await module.SetValueAsync("alpha", "new", "value", Cancellation);
        Assert.AreEqual("new", (await module.GetKeyValuesAsync("alpha", Cancellation)).Single().Key);
    }

    [TestMethod]
    public async Task StoreNames_AreCaseSensitive()
    {
        if (!StoreNamesAreCaseSensitive) Assert.Inconclusive("The store names of this module follow the file system, which is not case-sensitive.");
        IDnsIoModule module = await OpenAsync();
        await module.SetValueAsync("Store", "k", "upper", Cancellation);
        await module.SetValueAsync("store", "k", "lower", Cancellation);
        await module.AddListValuesAsync("List", ["upper"], Cancellation);
        await module.AddListValuesAsync("list", ["lower"], Cancellation);
        Assert.AreEqual("upper", await module.GetValueAsync("Store", "k", Cancellation));
        Assert.AreEqual("lower", await module.GetValueAsync("store", "k", Cancellation));
        Assert.IsNull(await module.GetValueAsync("STORE", "k", Cancellation));
        CollectionAssert.AreEquivalent(new[] { "Store", "store" }, (await module.GetKeyValueStoresAsync(Cancellation)).ToArray());
        Assert.AreEqual("upper", (await module.GetListAsync("List", Cancellation)).Single().Value);
        Assert.AreEqual("lower", (await module.GetListAsync("list", Cancellation)).Single().Value);
        CollectionAssert.AreEquivalent(new[] { "List", "list" }, (await module.GetListStoresAsync(Cancellation)).ToArray());
        await module.DeleteKeyValueStoreAsync("store", Cancellation);
        Assert.AreEqual("upper", await module.GetValueAsync("Store", "k", Cancellation));
    }

    [TestMethod]
    public async Task KeyValue_32ConcurrentWriters_LoseNoUpdate()
    {
        IDnsIoModule module = await OpenAsync();
        await RunConcurrentKeyValueWritersAsync([module], 32);
    }

    [TestMethod]
    public async Task KeyValue_ConcurrentWritersOfTwoInstances_LoseNoUpdate()
    {
        IDnsIoModule first = await OpenAsync();
        IDnsIoModule second = await OpenAsync();
        await RunConcurrentKeyValueWritersAsync([first, second], 16);
    }

    private async Task RunConcurrentKeyValueWritersAsync(IDnsIoModule[] modules, int writers)
    {
        const int keys = 20;
        const string store = "shared";
        using CancellationTokenSource stop = CancellationTokenSource.CreateLinkedTokenSource(Cancellation);
        Task poller = Task.Run(() => PollTokensAsync(modules[0], stop.Token), Cancellation);

        await Task.WhenAll(Enumerable.Range(0, writers).Select(writer => Task.Run(async () =>
        {
            IDnsIoModule module = modules[writer % modules.Length];
            for (int i = 0; i < keys; i++)
            {
                await module.SetValueAsync(store, $"w{writer}-k{i}", $"value {writer}/{i}", Cancellation);
                if (i % 5 == 4)
                    await module.SetValuesAsync(store, [new($"w{writer}-batch{i}-a", "a"), new($"w{writer}-batch{i}-b", "b")], cancellationToken: Cancellation);
            }
            await module.SetValueAsync(store, $"w{writer}-k0", "updated", Cancellation);
            Assert.IsTrue(await module.DeleteValueAsync(store, $"w{writer}-k1", Cancellation));
            Assert.AreEqual("updated", await module.GetValueAsync(store, $"w{writer}-k0", Cancellation));
        }, Cancellation)));

        await stop.CancelAsync();
        await poller;

        foreach (IDnsIoModule module in modules)
        {
            Dictionary<string, string> all = (await module.GetKeyValuesAsync(store, Cancellation)).ToDictionary(e => e.Key, e => e.Value, StringComparer.Ordinal);
            Assert.HasCount(writers * (keys - 1 + 2 * (keys / 5)), all);
            for (int writer = 0; writer < writers; writer++)
            {
                Assert.AreEqual("updated", all[$"w{writer}-k0"]);
                Assert.IsFalse(all.ContainsKey($"w{writer}-k1"));
                for (int i = 2; i < keys; i++) Assert.AreEqual($"value {writer}/{i}", all[$"w{writer}-k{i}"]);
                for (int i = 4; i < keys; i += 5)
                {
                    Assert.AreEqual("a", all[$"w{writer}-batch{i}-a"]);
                    Assert.AreEqual("b", all[$"w{writer}-batch{i}-b"]);
                }
            }
        }
    }

    [TestMethod]
    public async Task KeyValue_CompareAndSet_ChangesOnlyTheExpectedValue()
    {
        IDnsIoModule module = await OpenAsync();
        const string store = "claims";
        string token = DnsSyncTokens.ForKeyValue(store);
        await module.SetValueAsync(store, "other", "kept", Cancellation);

        // A key that does not exist has the expected value null.
        await AssertChangesNothingAsync(module, async () => Assert.IsFalse(await module.CompareAndSetValueAsync(store, "k", "x", "new", Cancellation)));
        Assert.IsNull(await module.GetValueAsync(store, "k", Cancellation));
        await AssertChangesOnlyAsync(module, token, async () => Assert.IsTrue(await module.CompareAndSetValueAsync(store, "k", null, "one", Cancellation)));
        Assert.AreEqual("one", await module.GetValueAsync(store, "k", Cancellation));

        await AssertChangesNothingAsync(module, async () => Assert.IsFalse(await module.CompareAndSetValueAsync(store, "k", null, "two", Cancellation)));
        await AssertChangesNothingAsync(module, async () => Assert.IsFalse(await module.CompareAndSetValueAsync(store, "k", "ONE", "two", Cancellation)));
        await AssertChangesNothingAsync(module, async () => Assert.IsFalse(await module.CompareAndSetValueAsync(store, "k", "one ", "two", Cancellation)));
        Assert.AreEqual("one", await module.GetValueAsync(store, "k", Cancellation));

        await AssertChangesOnlyAsync(module, token, async () => Assert.IsTrue(await module.CompareAndSetValueAsync(store, "k", "one", Awkward, Cancellation)));
        Assert.AreEqual(Awkward, await module.GetValueAsync(store, "k", Cancellation));
        // The value that the key has already is not a change.
        await AssertChangesNothingAsync(module, async () => Assert.IsTrue(await module.CompareAndSetValueAsync(store, "k", Awkward, Awkward, Cancellation)));

        await AssertChangesNothingAsync(module, async () => Assert.IsFalse(await module.CompareAndSetValueAsync(store, "k", "one", null, Cancellation)));
        await AssertChangesOnlyAsync(module, token, async () => Assert.IsTrue(await module.CompareAndSetValueAsync(store, "k", Awkward, null, Cancellation)));
        Assert.IsNull(await module.GetValueAsync(store, "k", Cancellation));
        await AssertChangesNothingAsync(module, async () => Assert.IsTrue(await module.CompareAndSetValueAsync(store, "k", null, null, Cancellation)));
        Assert.AreEqual("kept", await module.GetValueAsync(store, "other", Cancellation));
        Assert.HasCount(1, await module.GetKeyValuesAsync(store, Cancellation));

        await ThrowsArgumentAsync(() => module.CompareAndSetValueAsync("bad name", "k", null, "v", Cancellation));
        await ThrowsArgumentAsync(() => module.CompareAndSetValueAsync(store, "", null, "v", Cancellation));
    }

    [TestMethod]
    public async Task KeyValue_CompareAndSet_OfTwoInstances_GivesEachRoundToOneWriter()
    {
        IDnsIoModule first = await OpenAsync();
        IDnsIoModule second = await OpenAsync();
        const int rounds = 20, contenders = 8;
        for (int round = 0; round < rounds; round++)
        {
            // All contenders read the same value, as servers do that see the same expired claim.
            string? expected = await first.GetValueAsync("claims", "lease", Cancellation);
            int current = round;
            bool[] won = await Task.WhenAll(Enumerable.Range(0, contenders).Select(contender => Task.Run(async () =>
                await (contender % 2 == 0 ? first : second).CompareAndSetValueAsync("claims", "lease", expected, $"round {current} owner {contender}", Cancellation), Cancellation)));
            Assert.AreEqual(1, won.Count(w => w), $"Round {round}: exactly one writer must get the key.");
            string value = $"round {round} owner {Array.IndexOf(won, true)}";
            Assert.AreEqual(value, await first.GetValueAsync("claims", "lease", Cancellation));
            Assert.AreEqual(value, await second.GetValueAsync("claims", "lease", Cancellation));
        }
    }

    // ----- Value lists -----

    [TestMethod]
    public async Task List_KeepsOrderAndDuplicates()
    {
        IDnsIoModule module = await OpenAsync();
        Assert.IsEmpty(await module.GetListAsync("list", Cancellation));
        Assert.AreEqual(0L, await module.GetListCountAsync("list", Cancellation));

        string[] first = ["zebra", "apple", "apple", "", Awkward, "Apple", " leading", "trailing ", "\u65e5\u672c\u8a9e \U0001F525", "tab\tinside"];
        await module.AddListValuesAsync("list", first, Cancellation);
        await module.AddListValuesAsync("list", ["apple", "mango"], Cancellation);
        await module.AddListValuesAsync("list", [""], Cancellation);
        string[] expected = [.. first, "apple", "mango", ""];

        IReadOnlyList<ListEntry> entries = await module.GetListAsync("list", Cancellation);
        CollectionAssert.AreEqual(expected, entries.Select(e => e.Value).ToArray());
        Assert.AreEqual((long)expected.Length, await module.GetListCountAsync("list", Cancellation));
        for (int i = 1; i < entries.Count; i++) Assert.IsGreaterThan(entries[i - 1].Id, entries[i].Id);
        Assert.IsGreaterThan(0L, entries[0].Id);

        // No values: nothing changes.
        await AssertChangesNothingAsync(module, () => module.AddListValuesAsync("list", [], Cancellation).AsTask());

        // Another list is not affected.
        await module.AddListValuesAsync("other", ["x"], Cancellation);
        Assert.AreEqual((long)expected.Length, await module.GetListCountAsync("list", Cancellation));
        Assert.AreEqual(1L, await module.GetListCountAsync("other", Cancellation));
    }

    [TestMethod]
    public async Task List_Remove_ComparesOrdinal_AndRemovesAllEqualRows()
    {
        IDnsIoModule module = await OpenAsync();
        await module.AddListValuesAsync("list", ["a", "A", "a ", " a", "a", "b", "\u00e4", "a\u0308", "", "c", "a", "'; DROP TABLE dns_list; --"], Cancellation);

        Assert.AreEqual(0, await module.RemoveListValuesAsync("list", ["missing", "B", "a  "], Cancellation));
        Assert.AreEqual(3, await module.RemoveListValuesAsync("list", ["a"], Cancellation));
        CollectionAssert.AreEqual(new[] { "A", "a ", " a", "b", "\u00e4", "a\u0308", "", "c", "'; DROP TABLE dns_list; --" },
            (await module.GetListAsync("list", Cancellation)).Select(e => e.Value).ToArray());

        Assert.AreEqual(3, await module.RemoveListValuesAsync("list", ["a ", "\u00e4", "", "a ", "not there"], Cancellation));
        CollectionAssert.AreEqual(new[] { "A", " a", "b", "a\u0308", "c", "'; DROP TABLE dns_list; --" },
            (await module.GetListAsync("list", Cancellation)).Select(e => e.Value).ToArray());

        Assert.AreEqual(1, await module.RemoveListValuesAsync("list", ["'; DROP TABLE dns_list; --"], Cancellation));
        Assert.AreEqual(0, await module.RemoveListValuesAsync("list", [], Cancellation));
        Assert.AreEqual(5L, await module.GetListCountAsync("list", Cancellation));

        // Many values in one call.
        await module.ReplaceListAsync("many", Enumerable.Range(0, 5000).Select(i => "v" + i), Cancellation);
        Assert.AreEqual(2500, await module.RemoveListValuesAsync("many", Enumerable.Range(0, 5000).Where(i => i % 2 == 1).Select(i => "v" + i).Append("V0"), Cancellation));
        CollectionAssert.AreEqual(Enumerable.Range(0, 5000).Where(i => i % 2 == 0).Select(i => "v" + i).ToArray(),
            (await module.GetListAsync("many", Cancellation)).Select(e => e.Value).ToArray());
    }

    [TestMethod]
    public async Task List_Replace_SetsTheExactContent()
    {
        IDnsIoModule module = await OpenAsync();
        await module.AddListValuesAsync("list", ["old 1", "old 2"], Cancellation);
        await module.ReplaceListAsync("list", ["c", "a", "b", "a", "", Awkward], Cancellation);
        CollectionAssert.AreEqual(new[] { "c", "a", "b", "a", "", Awkward }, (await module.GetListAsync("list", Cancellation)).Select(e => e.Value).ToArray());
        await module.ReplaceListAsync("list", ["only"], Cancellation);
        CollectionAssert.AreEqual(new[] { "only" }, (await module.GetListAsync("list", Cancellation)).Select(e => e.Value).ToArray());
        await module.ReplaceListAsync("list", [], Cancellation);
        Assert.IsEmpty(await module.GetListAsync("list", Cancellation));
        Assert.AreEqual(0L, await module.GetListCountAsync("list", Cancellation));
        Assert.IsNotNull(await TokenAsync(module, DnsSyncTokens.ForList("list")));
        await module.ReplaceListAsync("new", ["x", "x"], Cancellation);
        Assert.AreEqual(2L, await module.GetListCountAsync("new", Cancellation));
    }

    [TestMethod]
    public async Task List_Stores_Delete_AndToken()
    {
        IDnsIoModule module = await OpenAsync();
        string token = DnsSyncTokens.ForList("list");
        Assert.IsEmpty(await module.GetListStoresAsync(Cancellation));
        await module.SetValueAsync("list", "a key-value store with the same name", "v", Cancellation);
        await module.AddListValuesAsync("other", ["x"], Cancellation);

        await AssertChangesOnlyAsync(module, token, () => module.AddListValuesAsync("list", ["a", "b", "a"], Cancellation).AsTask());
        await AssertChangesOnlyAsync(module, token, () => module.AddListValuesAsync("list", ["c"], Cancellation).AsTask());
        await AssertChangesOnlyAsync(module, token, async () => Assert.AreEqual(2, await module.RemoveListValuesAsync("list", ["a"], Cancellation)));
        await AssertChangesOnlyAsync(module, token, () => module.ReplaceListAsync("list", ["x", "y"], Cancellation).AsTask());
        CollectionAssert.AreEquivalent(new[] { "list", "other" }, (await module.GetListStoresAsync(Cancellation)).ToArray());

        await AssertChangesOnlyAsync(module, token, () => module.DeleteListAsync("list", Cancellation).AsTask());
        CollectionAssert.AreEquivalent(new[] { "other" }, (await module.GetListStoresAsync(Cancellation)).ToArray());
        Assert.IsEmpty(await module.GetListAsync("list", Cancellation));
        Assert.AreEqual(0L, await module.GetListCountAsync("list", Cancellation));
        Assert.AreEqual("v", await module.GetValueAsync("list", "a key-value store with the same name", Cancellation));

        await module.DeleteListAsync("never", Cancellation);
        Assert.IsNotNull(await TokenAsync(module, DnsSyncTokens.ForList("never")));
        await module.AddListValuesAsync("list", ["again"], Cancellation);
        Assert.AreEqual("again", (await module.GetListAsync("list", Cancellation)).Single().Value);
    }

    [TestMethod]
    public async Task List_Change_RemovesAndAddsInOneOperation()
    {
        IDnsIoModule module = await OpenAsync();
        IDnsIoModule observer = await OpenAsync();
        string token = DnsSyncTokens.ForList("list");
        await module.ReplaceListAsync("list", ["a", "b", "a", "c", Awkward], Cancellation);
        await module.AddListValuesAsync("other", ["a"], Cancellation);

        ListChange change = default;
        // One change of the token for the removal and the addition, also for another server.
        await AssertChangesOnlyAsync(module, token, async () => change = await module.ChangeListValuesAsync("list", ["a", "missing", Awkward, "a", "B"], ["d", "e", "d"], Cancellation), observer);
        Assert.AreEqual(new ListChange(3, 3), change);
        CollectionAssert.AreEqual(new[] { "b", "c", "d", "e", "d" }, (await observer.GetListAsync("list", Cancellation)).Select(e => e.Value).ToArray());

        await AssertChangesNothingAsync(module, async () => Assert.AreEqual(default, await module.ChangeListValuesAsync("list", ["missing"], [], Cancellation)));
        await AssertChangesNothingAsync(module, async () => Assert.AreEqual(default, await module.ChangeListValuesAsync("list", [], [], Cancellation)));

        await AssertChangesOnlyAsync(module, token, async () => Assert.AreEqual(new ListChange(0, 1), await module.ChangeListValuesAsync("list", [], ["x"], Cancellation)));
        await AssertChangesOnlyAsync(module, token, async () => Assert.AreEqual(new ListChange(2, 0), await module.ChangeListValuesAsync("list", ["d"], [], Cancellation)));
        // A value in both sets is removed first and then added: it is in the list one time, at the end.
        Assert.AreEqual(new ListChange(1, 1), await module.ChangeListValuesAsync("list", ["b"], ["b"], Cancellation));
        CollectionAssert.AreEqual(new[] { "c", "e", "x", "b" }, (await module.GetListAsync("list", Cancellation)).Select(e => e.Value).ToArray());

        Assert.AreEqual("a", (await module.GetListAsync("other", Cancellation)).Single().Value);
        Assert.AreEqual(new ListChange(0, 2), await module.ChangeListValuesAsync("new", ["q"], ["n1", "n2"], Cancellation));
        Assert.AreEqual(2L, await module.GetListCountAsync("new", Cancellation));

        await ThrowsArgumentAsync(() => module.ChangeListValuesAsync("bad name", ["v"], ["v"], Cancellation));
        await ThrowsArgumentAsync(() => module.ChangeListValuesAsync("list", ["line\nbreak"], [], Cancellation));
        await ThrowsArgumentAsync(() => module.ChangeListValuesAsync("list", [], ["line\rbreak"], Cancellation));
        await ThrowsArgumentAsync(() => module.ChangeListValuesAsync("list", null!, [], Cancellation));
        await ThrowsArgumentAsync(() => module.ChangeListValuesAsync("list", [], null!, Cancellation));
        CollectionAssert.AreEqual(new[] { "c", "e", "x", "b" }, (await module.GetListAsync("list", Cancellation)).Select(e => e.Value).ToArray());
    }

    [TestMethod]
    public async Task List_Change_20000Values()
    {
        IDnsIoModule module = await OpenAsync();
        await module.ReplaceListAsync("large", Enumerable.Range(0, 20_000).Select(i => $"old-{i}.example.com"), Cancellation);
        ListChange change = await module.ChangeListValuesAsync("large",
            Enumerable.Range(0, 20_000).Where(i => i % 2 == 0).Select(i => $"old-{i}.example.com"), Enumerable.Range(0, 12_000).Select(i => $"new-{i}.example.com"), Cancellation);
        Assert.AreEqual(new ListChange(10_000, 12_000), change);
        string[] values = [.. (await module.GetListAsync("large", Cancellation)).Select(e => e.Value)];
        Assert.HasCount(22_000, values);
        CollectionAssert.AreEqual(
            Enumerable.Range(0, 20_000).Where(i => i % 2 == 1).Select(i => $"old-{i}.example.com").Concat(Enumerable.Range(0, 12_000).Select(i => $"new-{i}.example.com")).ToArray(), values);
    }

    [TestMethod]
    public async Task List_32ConcurrentWriters_LoseNoValue()
    {
        IDnsIoModule first = await OpenAsync();
        IDnsIoModule second = await OpenAsync();
        const int writers = 32, calls = 8, perCall = 5;
        using CancellationTokenSource stop = CancellationTokenSource.CreateLinkedTokenSource(Cancellation);
        Task poller = Task.Run(() => PollTokensAsync(second, stop.Token), Cancellation);

        await Task.WhenAll(Enumerable.Range(0, writers).Select(writer => Task.Run(async () =>
        {
            // The first half of the writers use one module instance; the others alternate between two instances.
            for (int call = 0; call < calls; call++)
            {
                IDnsIoModule module = writer < writers / 2 || call % 2 == 0 ? first : second;
                await module.AddListValuesAsync("shared", Enumerable.Range(0, perCall).Select(i => $"w{writer}-c{call}-v{i}"), Cancellation);
            }
            Assert.AreEqual(1, await first.RemoveListValuesAsync("shared", [$"w{writer}-c0-v0"], Cancellation));
        }, Cancellation)));

        await stop.CancelAsync();
        await poller;

        IReadOnlyList<ListEntry> entries = await second.GetListAsync("shared", Cancellation);
        Assert.HasCount(writers * (calls * perCall - 1), entries);
        Assert.AreEqual((long)entries.Count, await first.GetListCountAsync("shared", Cancellation));
        HashSet<string> values = [.. entries.Select(e => e.Value)];
        Assert.HasCount(entries.Count, values);
        Dictionary<string, int> positions = entries.Select((e, i) => (e.Value, i)).ToDictionary(p => p.Value, p => p.i, StringComparer.Ordinal);
        for (int writer = 0; writer < writers; writer++)
            for (int call = 0; call < calls; call++)
                for (int i = call == 0 ? 2 : 1; i < perCall; i++)
                {
                    // The values of one call keep their order.
                    Assert.IsGreaterThan(positions[$"w{writer}-c{call}-v{i - 1}"], positions[$"w{writer}-c{call}-v{i}"]);
                }
    }

    [TestMethod]
    public async Task List_Replace100000Values_RoundTrips()
    {
        IDnsIoModule module = await OpenAsync();
        await RoundTripLargeListAsync(module, 100_000);
    }

    [TestMethod]
    public async Task List_Replace200000Values_RoundTrips()
    {
        IDnsIoModule module = await OpenAsync();
        await RoundTripLargeListAsync(module, 200_000);
    }

    private async Task RoundTripLargeListAsync(IDnsIoModule module, int count)
    {
        string[] values = new string[count];
        for (int i = 0; i < count; i++) values[i] = $"host-{(uint)(i * 2654435761u) % 1_000_003}.zone{i % 97}.example.com";
        await module.AddListValuesAsync("large", ["replaced 1", "replaced 2"], Cancellation);

        Stopwatch watch = Stopwatch.StartNew();
        await module.ReplaceListAsync("large", values, Cancellation);
        TimeSpan replace = watch.Elapsed;
        watch.Restart();
        long stored = await module.GetListCountAsync("large", Cancellation);
        TimeSpan countTime = watch.Elapsed;
        watch.Restart();
        IReadOnlyList<ListEntry> entries = await module.GetListAsync("large", Cancellation);
        TimeSpan read = watch.Elapsed;
        TestContext.WriteLine($"{ModuleName}: ReplaceListAsync({count:N0}) {replace.TotalMilliseconds:N0} ms, GetListCountAsync {countTime.TotalMilliseconds:N0} ms, GetListAsync {read.TotalMilliseconds:N0} ms");

        Assert.AreEqual((long)count, stored);
        Assert.HasCount(count, entries);
        for (int i = 0; i < count; i++)
        {
            if (!ReferenceEquals(values[i], entries[i].Value) && values[i] != entries[i].Value) Assert.Fail($"Value {i} is '{entries[i].Value}', expected '{values[i]}'.");
            if (i > 0 && entries[i].Id <= entries[i - 1].Id) Assert.Fail($"The identifier of row {i} is not above the identifier of the row before it.");
        }

        watch.Restart();
        await module.AddListValuesAsync("large", values.AsSpan(0, 10_000).ToArray(), Cancellation);
        TestContext.WriteLine($"{ModuleName}: AddListValuesAsync(10,000) to {count:N0} values {watch.Elapsed.TotalMilliseconds:N0} ms");
        Assert.AreEqual(count + 10_000L, await module.GetListCountAsync("large", Cancellation));
        Assert.IsLessThan(60.0, replace.TotalSeconds, "ReplaceListAsync is too slow.");
    }

    // ----- Synchronization tokens -----

    [TestMethod]
    public async Task Tokens_Touch_CreatesAndIncreases()
    {
        IDnsIoModule module = await OpenAsync();
        Assert.IsNull(await TokenAsync(module, "custom"));

        long first = 0;
        await AssertChangesOnlyAsync(module, "custom", async () => first = await module.TouchSyncTokenAsync("custom", Cancellation));
        Assert.AreEqual(first, await TokenAsync(module, "custom"));
        long last = first;
        for (int i = 0; i < 50; i++)
        {
            long next = await module.TouchSyncTokenAsync("custom", Cancellation);
            Assert.IsGreaterThan(last, next);
            last = next;
        }
        Assert.AreEqual(last, await TokenAsync(module, "custom"));

        long other = 0;
        await AssertChangesOnlyAsync(module, "Other.token-2_x", async () => other = await module.TouchSyncTokenAsync("Other.token-2_x", Cancellation));
        Assert.AreEqual(other, await TokenAsync(module, "Other.token-2_x"));
        Assert.AreEqual(last, await TokenAsync(module, "custom"));
    }

    [TestMethod]
    public async Task Tokens_Touch_AcceptsTheStandardNames()
    {
        IDnsIoModule module = await OpenAsync();
        await module.SetConfigAsync("a", "1", Cancellation);
        await module.SaveScriptAsync(new DnsScriptSource("a", "1"), Cancellation);
        await module.SetValueAsync("store", "a", "1", Cancellation);
        await module.AddListValuesAsync("store", ["1"], Cancellation);

        foreach (string name in new[] { DnsSyncTokens.Config, DnsSyncTokens.Scripts, DnsSyncTokens.ForKeyValue("store"), DnsSyncTokens.ForList("store"), DnsSyncTokens.ForKeyValue("new-store"), DnsSyncTokens.ForList("new-list") })
        {
            long version = 0;
            await AssertChangesOnlyAsync(module, name, async () => version = await module.TouchSyncTokenAsync(name, Cancellation));
            Assert.AreEqual(version, await TokenAsync(module, name), name);
            long next = await module.TouchSyncTokenAsync(name, Cancellation);
            Assert.IsGreaterThan(version, next, name);
        }

        // A touch changes no data.
        Assert.AreEqual("1", (await module.GetConfigAsync(Cancellation))["a"]);
        Assert.AreEqual("1", (await module.GetScriptsAsync(Cancellation)).Single().Code);
        Assert.AreEqual("1", await module.GetValueAsync("store", "a", Cancellation));
        Assert.AreEqual("1", (await module.GetListAsync("store", Cancellation)).Single().Value);
        Assert.IsEmpty(await module.GetKeyValuesAsync("new-store", Cancellation));
        Assert.IsEmpty(await module.GetListAsync("new-list", Cancellation));
        CollectionAssert.AreEquivalent(new[] { "store" }, (await module.GetKeyValueStoresAsync(Cancellation)).ToArray());
        CollectionAssert.AreEquivalent(new[] { "store" }, (await module.GetListStoresAsync(Cancellation)).ToArray());

        // The data change after a touch still increases the token.
        long touched = (await TokenAsync(module, DnsSyncTokens.ForKeyValue("store")))!.Value;
        await module.SetValueAsync("store", "b", "2", Cancellation);
        Assert.IsGreaterThan(touched, (await TokenAsync(module, DnsSyncTokens.ForKeyValue("store")))!.Value);
    }

    [TestMethod]
    public async Task Tokens_OnlyIncrease_OverManyChanges()
    {
        IDnsIoModule module = await OpenAsync();
        Dictionary<string, long> last = new(StringComparer.Ordinal);
        async Task CheckAsync(string changed)
        {
            Dictionary<string, long> now = await TokensAsync(module);
            foreach ((string name, long version) in last)
            {
                if (name == changed) Assert.IsGreaterThan(version, now[name], name);
                else Assert.AreEqual(version, now[name], name);
            }
            Assert.IsTrue(now.ContainsKey(changed));
            last = now;
        }

        for (int round = 0; round < 25; round++)
        {
            await module.SetConfigAsync("k", round.ToString(), Cancellation);
            await CheckAsync(DnsSyncTokens.Config);
            await module.SaveScriptAsync(new DnsScriptSource("s" + round % 3, "code " + round), Cancellation);
            await CheckAsync(DnsSyncTokens.Scripts);
            await module.SetValueAsync("kv", "k" + round % 4, round.ToString(), Cancellation);
            await CheckAsync(DnsSyncTokens.ForKeyValue("kv"));
            await module.AddListValuesAsync("list", [round.ToString()], Cancellation);
            await CheckAsync(DnsSyncTokens.ForList("list"));
            if (round % 5 == 4)
            {
                await module.DeleteScriptAsync("s" + round % 3, Cancellation);
                await CheckAsync(DnsSyncTokens.Scripts);
                await module.DeleteKeyValueStoreAsync("kv", Cancellation);
                await CheckAsync(DnsSyncTokens.ForKeyValue("kv"));
                await module.DeleteListAsync("list", Cancellation);
                await CheckAsync(DnsSyncTokens.ForList("list"));
                await module.TouchSyncTokenAsync("custom", Cancellation);
                await CheckAsync("custom");
            }
        }
    }

    [TestMethod]
    public async Task Tokens_ConcurrentTouches_GiveDifferentVersions()
    {
        IDnsIoModule first = await OpenAsync();
        IDnsIoModule second = await OpenAsync();
        const int tasks = 32, touches = 10;
        long[][] versions = await Task.WhenAll(Enumerable.Range(0, tasks).Select(task => Task.Run(async () =>
        {
            long[] result = new long[touches];
            for (int i = 0; i < touches; i++) result[i] = await (task % 2 == 0 ? first : second).TouchSyncTokenAsync("race", Cancellation);
            for (int i = 1; i < touches; i++) Assert.IsGreaterThan(result[i - 1], result[i]);
            return result;
        }, Cancellation)));
        long[] all = [.. versions.SelectMany(v => v)];
        Assert.HasCount(tasks * touches, all.Distinct().ToList());
        Assert.AreEqual(all.Max(), await TokenAsync(first, "race"));
    }

    // ----- Two instances on one store -----

    [TestMethod]
    public async Task TwoInstances_SeeEachOthersDataAndTokens()
    {
        IDnsIoModule a = await OpenAsync();
        IDnsIoModule b = await OpenAsync();

        await AssertChangesOnlyAsync(a, DnsSyncTokens.Config, () => a.SetConfigAsync("from", "a", Cancellation).AsTask(), observer: b);
        Assert.AreEqual("a", (await b.GetConfigAsync(Cancellation))["from"]);
        await AssertChangesOnlyAsync(b, DnsSyncTokens.Config, () => b.SetConfigAsync("from", "b", Cancellation).AsTask(), observer: a);
        Assert.AreEqual("b", (await a.GetConfigAsync(Cancellation))["from"]);

        await AssertChangesOnlyAsync(a, DnsSyncTokens.Scripts, () => a.SaveScriptAsync(new DnsScriptSource("s", "from a"), Cancellation).AsTask(), observer: b);
        Assert.AreEqual("from a", (await b.GetScriptsAsync(Cancellation)).Single().Code);
        await AssertChangesOnlyAsync(b, DnsSyncTokens.Scripts, async () => Assert.IsTrue(await b.DeleteScriptAsync("s", Cancellation)), observer: a);
        Assert.IsEmpty(await a.GetScriptsAsync(Cancellation));

        string kv = DnsSyncTokens.ForKeyValue("store");
        Assert.IsNull(await b.GetValueAsync("store", "k", Cancellation));
        await AssertChangesOnlyAsync(a, kv, () => a.SetValueAsync("store", "k", "from a", Cancellation).AsTask(), observer: b);
        Assert.AreEqual("from a", await b.GetValueAsync("store", "k", Cancellation));
        await AssertChangesOnlyAsync(b, kv, () => b.SetValueAsync("store", "k", "from b", Cancellation).AsTask(), observer: a);
        Assert.AreEqual("from b", await a.GetValueAsync("store", "k", Cancellation));
        await AssertChangesOnlyAsync(a, kv, () => a.SetValuesAsync("store", [new("k2", "2"), new("k3", "3")], cancellationToken: Cancellation).AsTask(), observer: b);
        Assert.HasCount(3, await b.GetKeyValuesAsync("store", Cancellation));
        await AssertChangesOnlyAsync(b, kv, async () => Assert.IsTrue(await b.DeleteValueAsync("store", "k2", Cancellation)), observer: a);
        Assert.IsNull(await a.GetValueAsync("store", "k2", Cancellation));
        Assert.AreEqual("3", await a.GetValueAsync("store", "k3", Cancellation));
        await AssertChangesOnlyAsync(a, kv, () => a.SetValuesAsync("store", [new("only", "1")], replaceStore: true, Cancellation).AsTask(), observer: b);
        Assert.AreEqual("only", (await b.GetKeyValuesAsync("store", Cancellation)).Single().Key);
        await AssertChangesOnlyAsync(b, kv, () => b.DeleteKeyValueStoreAsync("store", Cancellation).AsTask(), observer: a);
        Assert.IsEmpty(await a.GetKeyValuesAsync("store", Cancellation));
        Assert.IsEmpty(await a.GetKeyValueStoresAsync(Cancellation));

        string list = DnsSyncTokens.ForList("list");
        await AssertChangesOnlyAsync(a, list, () => a.AddListValuesAsync("list", ["1", "2"], Cancellation).AsTask(), observer: b);
        await AssertChangesOnlyAsync(b, list, () => b.AddListValuesAsync("list", ["3", "1"], Cancellation).AsTask(), observer: a);
        CollectionAssert.AreEqual(new[] { "1", "2", "3", "1" }, (await a.GetListAsync("list", Cancellation)).Select(e => e.Value).ToArray());
        await AssertChangesOnlyAsync(a, list, async () => Assert.AreEqual(2, await a.RemoveListValuesAsync("list", ["1"], Cancellation)), observer: b);
        CollectionAssert.AreEqual(new[] { "2", "3" }, (await b.GetListAsync("list", Cancellation)).Select(e => e.Value).ToArray());
        Assert.AreEqual(2L, await b.GetListCountAsync("list", Cancellation));

        long touched = await a.TouchSyncTokenAsync("shared-token", Cancellation);
        Assert.AreEqual(touched, await TokenAsync(b, "shared-token"));
        Assert.IsGreaterThan(touched, await b.TouchSyncTokenAsync("shared-token", Cancellation));

        await a.AppendQueryLogAsync(1000, 1, new byte[] { 1 }, Cancellation);
        await b.AppendQueryLogAsync(1001, 2, new byte[] { 2, 2 }, Cancellation);
        List<QueryLogBatch> fromA = await ReadLogAsync(a, 0);
        List<QueryLogBatch> fromB = await ReadLogAsync(b, 0);
        Assert.HasCount(2, fromA);
        CollectionAssert.AreEqual(fromA.Select(x => x.Key).ToArray(), fromB.Select(x => x.Key).ToArray());
        Assert.AreEqual(1L, await b.PurgeQueryLogAsync(1001, Cancellation));
        Assert.AreEqual(1001L, (await ReadLogAsync(a, 0)).Single().WrittenAt);
    }

    // ----- Query log -----

    [TestMethod]
    public async Task QueryLog_AppendAndRead_OrdersByWrittenAt()
    {
        IDnsIoModule module = await OpenAsync();
        Assert.IsEmpty(await ReadLogAsync(module, 0));
        Assert.IsEmpty(await ReadLogAsync(module, long.MinValue));

        long start = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        byte[] large = new byte[200_000];
        Random.Shared.NextBytes(large);
        // Appended out of order.
        await module.AppendQueryLogAsync(start + 30, 3, new byte[] { 3, 3, 3 }, Cancellation);
        await module.AppendQueryLogAsync(start + 10, 1, new byte[] { 1 }, Cancellation);
        await module.AppendQueryLogAsync(start + 40, 0, ReadOnlyMemory<byte>.Empty, Cancellation);
        await module.AppendQueryLogAsync(start + 20, 2000, large, Cancellation);
        await module.AppendQueryLogAsync(start + 20, 2, large.AsMemory(5, 100), Cancellation);
        await module.AppendQueryLogAsync(start + 3_600_000, 7, new byte[] { 7 }, Cancellation);

        List<QueryLogBatch> all = await ReadLogAsync(module, 0);
        CollectionAssert.AreEqual(new[] { start + 10, start + 20, start + 20, start + 30, start + 40, start + 3_600_000 }, all.Select(b => b.WrittenAt).ToArray());
        Assert.HasCount(6, all.Select(b => b.Key).Distinct().ToList());
        Assert.IsTrue(all.All(b => !string.IsNullOrEmpty(b.Key)));
        CollectionAssert.AreEqual(new byte[] { 1 }, all[0].Data.ToArray());
        Assert.AreEqual(1, all[0].RecordCount);
        QueryLogBatch big = all.Single(b => b.RecordCount == 2000);
        CollectionAssert.AreEqual(large, big.Data.ToArray());
        QueryLogBatch slice = all.Single(b => b.RecordCount == 2);
        CollectionAssert.AreEqual(large.AsSpan(5, 100).ToArray(), slice.Data.ToArray());
        Assert.AreEqual(start + 20, big.WrittenAt);
        Assert.AreEqual(start + 20, slice.WrittenAt);
        CollectionAssert.AreEqual(new byte[] { 3, 3, 3 }, all[3].Data.ToArray());
        Assert.AreEqual(0, all[4].RecordCount);
        Assert.AreEqual(0, all[4].Data.Length);
        Assert.AreEqual(7, all[5].RecordCount);

        // The limit is exclusive.
        Assert.HasCount(6, await ReadLogAsync(module, start + 9));
        Assert.HasCount(5, await ReadLogAsync(module, start + 10));
        Assert.HasCount(3, await ReadLogAsync(module, start + 20));
        Assert.HasCount(1, await ReadLogAsync(module, start + 40));
        Assert.IsEmpty(await ReadLogAsync(module, start + 3_600_000));

        // The keys are stable.
        CollectionAssert.AreEqual(all.Select(b => b.Key).ToArray(), (await ReadLogAsync(module, 0)).Select(b => b.Key).ToArray());
        CollectionAssert.AreEqual(all.Skip(3).Select(b => b.Key).ToArray(), (await ReadLogAsync(module, start + 20)).Select(b => b.Key).ToArray());

        // The query log has no token.
        await AssertChangesNothingAsync(module, () => module.AppendQueryLogAsync(start + 50, 1, new byte[] { 5 }, Cancellation).AsTask());
    }

    [TestMethod]
    public async Task QueryLog_1200Batches_ReadInPages()
    {
        IDnsIoModule module = await OpenAsync();
        const int count = 1200;
        const long start = 1_800_000_000_000;
        // Three batches share each time, so that equal times lie on both sides of the page limits. The order of the appends is random.
        int[] order = [.. Enumerable.Range(0, count)];
        new Random(12345).Shuffle(order);
        await Parallel.ForEachAsync(order, new ParallelOptions { MaxDegreeOfParallelism = 8, CancellationToken = Cancellation }, async (i, cancel) =>
        {
            byte[] data = new byte[16 + i % 50];
            BitConverter.TryWriteBytes(data, i);
            await module.AppendQueryLogAsync(start + i / 3 * 7, i, data, cancel);
        });

        List<QueryLogBatch> all = await ReadLogAsync(module, start - 1);
        Assert.HasCount(count, all);
        Assert.HasCount(count, all.Select(b => b.Key).Distinct().ToList());
        bool[] seen = new bool[count];
        for (int n = 0; n < count; n++)
        {
            QueryLogBatch batch = all[n];
            if (n > 0) Assert.IsGreaterThanOrEqualTo(all[n - 1].WrittenAt, batch.WrittenAt);
            int i = BitConverter.ToInt32(batch.Data.Span);
            Assert.IsFalse(seen[i]);
            seen[i] = true;
            Assert.AreEqual(i, batch.RecordCount);
            Assert.AreEqual(start + i / 3 * 7, batch.WrittenAt);
            Assert.AreEqual(16 + i % 50, batch.Data.Length);
        }

        // A read from the middle, also from a time that three batches share.
        long middle = start + 200 * 7;
        List<QueryLogBatch> tail = await ReadLogAsync(module, middle);
        Assert.HasCount(count - 201 * 3, tail);
        Assert.IsTrue(tail.All(b => b.WrittenAt > middle));
        CollectionAssert.AreEqual(all.Skip(201 * 3).Select(b => b.Key).ToArray(), tail.Select(b => b.Key).ToArray());

        // The reader can stop early, and the store can change while a reader waits between two batches.
        int read = 0;
        await foreach (QueryLogBatch batch in module.ReadQueryLogAsync(start - 1, Cancellation))
        {
            if (read == 10)
            {
                await module.AppendQueryLogAsync(start + count * 7, 1, new byte[] { 1 }, Cancellation);
                await module.SetConfigAsync("written-during-read", "yes", Cancellation);
            }
            if (++read == 150) break;
        }
        Assert.AreEqual(150, read);
        Assert.HasCount(count + 1, await ReadLogAsync(module, start - 1));

        // Purge the first half.
        long limit = start + 200 * 7;
        Assert.AreEqual(600L, await module.PurgeQueryLogAsync(limit, Cancellation));
        List<QueryLogBatch> rest = await ReadLogAsync(module, 0);
        Assert.HasCount(count + 1 - 600, rest);
        Assert.IsTrue(rest.All(b => b.WrittenAt >= limit));
        CollectionAssert.AreEqual(all.Skip(600).Select(b => b.Key).ToArray(), rest.Take(600).Select(b => b.Key).ToArray());
    }

    [TestMethod]
    public async Task QueryLog_Purge_DeletesOlderBatches()
    {
        IDnsIoModule module = await OpenAsync();
        Assert.AreEqual(0L, await module.PurgeQueryLogAsync(long.MaxValue, Cancellation));

        // Batches of three days, two for each hour.
        long day = new DateTimeOffset(2026, 3, 1, 0, 0, 0, TimeSpan.Zero).ToUnixTimeMilliseconds();
        const long hour = 3_600_000;
        for (int h = 0; h < 72; h++)
        {
            await module.AppendQueryLogAsync(day + h * hour + 5, h, new byte[] { (byte)h }, Cancellation);
            await module.AppendQueryLogAsync(day + h * hour + 1_800_000, h, new byte[] { (byte)h, 1 }, Cancellation);
        }
        Assert.HasCount(144, await ReadLogAsync(module, 0));

        Assert.AreEqual(0L, await module.PurgeQueryLogAsync(day + 5, Cancellation));
        Assert.AreEqual(1L, await module.PurgeQueryLogAsync(day + 6, Cancellation));
        // The limit is exclusive: the batch at the limit remains.
        Assert.AreEqual(48L, await module.PurgeQueryLogAsync(day + 24 * hour + 1_800_000, Cancellation));
        List<QueryLogBatch> rest = await ReadLogAsync(module, 0);
        Assert.HasCount(95, rest);
        Assert.AreEqual(day + 24 * hour + 1_800_000, rest[0].WrittenAt);
        Assert.AreEqual(0L, await module.PurgeQueryLogAsync(day + 24 * hour + 1_800_000, Cancellation));

        await module.AppendQueryLogAsync(day + 10, 1, new byte[] { 9 }, Cancellation);
        Assert.AreEqual(day + 10, (await ReadLogAsync(module, 0))[0].WrittenAt);
        Assert.AreEqual(96L, await module.PurgeQueryLogAsync(long.MaxValue, Cancellation));
        Assert.IsEmpty(await ReadLogAsync(module, 0));
    }

    // ----- Validation -----

    [TestMethod]
    public async Task Validation_RefusesInvalidNamesKeysAndValues()
    {
        IDnsIoModule module = await OpenAsync();
        string[] badNames = ["", ".hidden", "has space", "a/b", "a\\b", "a:b", "kv:a", "..", "\u00fcml\u00e4ut", "new\nline", "quote'", new string('n', DnsStoreNames.MaxNameLength + 1), "a*", "con?"];
        foreach (string name in badNames)
        {
            await ThrowsArgumentAsync(() => module.GetKeyValuesAsync(name, Cancellation));
            await ThrowsArgumentAsync(() => module.GetValueAsync(name, "k", Cancellation));
            await ThrowsArgumentAsync(() => module.SetValueAsync(name, "k", "v", Cancellation));
            await ThrowsArgumentAsync(() => module.SetValuesAsync(name, [new("k", "v")], cancellationToken: Cancellation));
            await ThrowsArgumentAsync(() => module.DeleteValueAsync(name, "k", Cancellation));
            await ThrowsArgumentAsync(() => module.DeleteKeyValueStoreAsync(name, Cancellation));
            await ThrowsArgumentAsync(() => module.GetListAsync(name, Cancellation));
            await ThrowsArgumentAsync(() => module.GetListCountAsync(name, Cancellation));
            await ThrowsArgumentAsync(() => module.AddListValuesAsync(name, ["v"], Cancellation));
            await ThrowsArgumentAsync(() => module.RemoveListValuesAsync(name, ["v"], Cancellation));
            await ThrowsArgumentAsync(() => module.ReplaceListAsync(name, ["v"], Cancellation));
            await ThrowsArgumentAsync(() => module.DeleteListAsync(name, Cancellation));
            await ThrowsArgumentAsync(() => module.SaveScriptAsync(new DnsScriptSource(name, "code"), Cancellation));
            await ThrowsArgumentAsync(() => module.DeleteScriptAsync(name, Cancellation));
        }

        string[] badKeys = ["", new string('k', DnsStoreNames.MaxKeyLength + 1), "new\nline", "tab\tkey", "nul\0", "escape\u001b"];
        foreach (string key in badKeys)
        {
            await ThrowsArgumentAsync(() => module.GetValueAsync("store", key, Cancellation));
            await ThrowsArgumentAsync(() => module.SetValueAsync("store", key, "v", Cancellation));
            await ThrowsArgumentAsync(() => module.SetValuesAsync("store", [new("good", "v"), new(key, "v")], cancellationToken: Cancellation));
            await ThrowsArgumentAsync(() => module.SetValuesAsync("store", [new("good", "v"), new(key, "v")], replaceStore: true, Cancellation));
            await ThrowsArgumentAsync(() => module.DeleteValueAsync("store", key, Cancellation));
            await ThrowsArgumentAsync(() => module.SetConfigAsync(key, "v", Cancellation));
            await ThrowsArgumentAsync(() => module.SetConfigAsync(key, null, Cancellation));
        }

        foreach (string value in new[] { "line\nbreak", "carriage\rreturn", "both\r\n" })
        {
            await ThrowsArgumentAsync(() => module.AddListValuesAsync("list", ["good", value], Cancellation));
            await ThrowsArgumentAsync(() => module.ReplaceListAsync("list", ["good", value], Cancellation));
            await ThrowsArgumentAsync(() => module.RemoveListValuesAsync("list", ["good", value], Cancellation));
        }

        string[] badTokens = ["", ".hidden", "has space", "kv:", "list:", "kv:.x", "list:bad name", "other:name", "kv:list:x", "KV:store", new string('t', DnsStoreNames.MaxNameLength + 1), "kv:" + new string('t', DnsStoreNames.MaxNameLength + 1)];
        foreach (string token in badTokens) await ThrowsArgumentAsync(() => module.TouchSyncTokenAsync(token, Cancellation));

        // Null arguments.
        await ThrowsArgumentAsync(() => module.SetValueAsync(null!, "k", "v", Cancellation));
        await ThrowsArgumentAsync(() => module.SetValueAsync("store", null!, "v", Cancellation));
        await ThrowsArgumentAsync(() => module.SetValueAsync("store", "k", null!, Cancellation));
        await ThrowsArgumentAsync(() => module.SetValuesAsync("store", null!, cancellationToken: Cancellation));
        await ThrowsArgumentAsync(() => module.SetValuesAsync("store", [new("k", null!)], cancellationToken: Cancellation));
        await ThrowsArgumentAsync(() => module.AddListValuesAsync("list", null!, Cancellation));
        await ThrowsArgumentAsync(() => module.AddListValuesAsync("list", [null!], Cancellation));
        await ThrowsArgumentAsync(() => module.ReplaceListAsync("list", null!, Cancellation));
        await ThrowsArgumentAsync(() => module.RemoveListValuesAsync("list", null!, Cancellation));
        await ThrowsArgumentAsync(() => module.SaveScriptAsync(null!, Cancellation));
        await ThrowsArgumentAsync(() => module.SaveScriptAsync(new DnsScriptSource("name", null!), Cancellation));
        await ThrowsArgumentAsync(() => module.SetConfigAsync(null!, "v", Cancellation));
        await ThrowsArgumentAsync(() => module.TouchSyncTokenAsync(null!, Cancellation));
        await ThrowsArgumentAsync(() => module.AppendQueryLogAsync(-1, 1, new byte[] { 1 }, Cancellation));
        await ThrowsArgumentAsync(() => module.AppendQueryLogAsync(1, -1, new byte[] { 1 }, Cancellation));

        // Nothing was stored, and no token was made, by the refused calls.
        Assert.IsEmpty(await module.GetConfigAsync(Cancellation));
        Assert.IsEmpty(await module.GetScriptsAsync(Cancellation));
        Assert.IsEmpty(await module.GetKeyValueStoresAsync(Cancellation));
        Assert.IsEmpty(await module.GetListStoresAsync(Cancellation));
        Assert.IsEmpty(await ReadLogAsync(module, 0));
        Assert.IsFalse((await TokensAsync(module)).Keys.Any(name => name.Contains(':') || name == DnsSyncTokens.Config));

        // The longest names are valid.
        string longest = new('N', DnsStoreNames.MaxNameLength);
        await module.SetValueAsync(longest, "k", "v", Cancellation);
        await module.AddListValuesAsync(longest, ["v"], Cancellation);
        await module.SaveScriptAsync(new DnsScriptSource(longest, "code"), Cancellation);
        Assert.IsGreaterThan(0L, await module.TouchSyncTokenAsync(longest, Cancellation));
        Assert.AreEqual("v", await module.GetValueAsync(longest, "k", Cancellation));
        Assert.AreEqual(longest, (await module.GetListStoresAsync(Cancellation)).Single());
        Assert.AreEqual(longest, (await module.GetScriptsAsync(Cancellation)).Single().Name);
        Assert.IsNotNull(await TokenAsync(module, DnsSyncTokens.ForKeyValue(longest)));
        Assert.IsNotNull(await TokenAsync(module, DnsSyncTokens.ForList(longest)));
    }
}
