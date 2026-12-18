using System.Text;
using Tedd.DNS.Modules.FileSystem;

namespace Tedd.DNS.Modules.Tests;

[TestClass]
public sealed class FileSystemIoModuleTests : IoModuleContractTests
{
    private static readonly string Root = Path.Combine(WorkRoot, "fs");

    protected override string ModuleName => "filesystem";
    protected override string[] RegistryNames => ["filesystem", "fs", "directory"];
    protected override Type ModuleType => typeof(FileSystemIoModule);
    protected override bool StoreNamesAreCaseSensitive => !OperatingSystem.IsWindows() && !OperatingSystem.IsMacOS();

    // The module creates the directory.
    protected override ValueTask<string> CreateStoreAsync() => ValueTask.FromResult(Path.Combine(Root, Guid.NewGuid().ToString("N")));

    protected override ValueTask DeleteStoreAsync()
    {
        for (int attempt = 0; Directory.Exists(Configuration); attempt++)
        {
            try
            {
                Directory.Delete(Configuration, recursive: true);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException && attempt < 20)
            {
                Thread.Sleep(50);
            }
        }
        return ValueTask.CompletedTask;
    }

    private string PathOf(params string[] parts) => Path.Combine([Configuration, .. parts]);

    private async Task<long> TokenAsync(IDnsIoModule module, string name) =>
        (await module.GetSyncTokensAsync(Cancellation)).Single(t => t.Name == name).Version;

    [TestMethod]
    public async Task Layout_IsTheDocumentedLayout()
    {
        IDnsIoModule module = await OpenAsync();
        await module.SetConfigAsync("upstream", "9.9.9.9", Cancellation);
        await module.SetConfigAsync("note", "say \"hi\" æøå", Cancellation);
        await module.SaveScriptAsync(new DnsScriptSource("block", "// code 日本\r\nreturn;", Enabled: false, Order: 5, ReadOnly: true), Cancellation);
        await module.SetValueAsync("hosts", "a.example", "192.0.2.1", Cancellation);
        await module.SetValueAsync("hosts", "b.example", "192.0.2.2", Cancellation);
        await module.DeleteValueAsync("hosts", "a.example", Cancellation);
        await module.ReplaceListAsync("blocked", ["ads.example", "", "tracker.example æ"], Cancellation);
        await module.AddListValuesAsync("blocked", ["more.example"], Cancellation);
        long touched = await module.TouchSyncTokenAsync("my-token", Cancellation);
        long writtenAt = new DateTimeOffset(2026, 12, 8, 14, 30, 0, TimeSpan.Zero).ToUnixTimeMilliseconds();
        await module.AppendQueryLogAsync(writtenAt, 3, new byte[] { 1, 2, 3, 4 }, Cancellation);

        Assert.AreEqual("{\n  \"upstream\": \"9.9.9.9\",\n  \"note\": \"say \\\"hi\\\" æøå\"\n}\n", File.ReadAllText(PathOf("config.json")));
        CollectionAssert.AreEqual(Encoding.UTF8.GetBytes("// code 日本\r\nreturn;"), File.ReadAllBytes(PathOf("scripts", "block.cs")));
        Assert.AreEqual("{\n  \"block\": {\n    \"enabled\": false,\n    \"order\": 5,\n    \"readOnly\": true\n  }\n}\n", File.ReadAllText(PathOf("scripts", "scripts.json")));
        Assert.AreEqual("[\"a.example\",\"192.0.2.1\"]\n[\"b.example\",\"192.0.2.2\"]\n[\"a.example\"]\n", File.ReadAllText(PathOf("kv", "hosts.jsonl")));
        CollectionAssert.AreEqual(Encoding.UTF8.GetBytes("ads.example\n\ntracker.example æ\nmore.example\n"), File.ReadAllBytes(PathOf("lists", "blocked.txt")));
        Assert.AreEqual(0L, new FileInfo(PathOf("tokens", "my-token.token")).Length);
        Assert.AreEqual(touched, File.GetLastWriteTimeUtc(PathOf("tokens", "my-token.token")).Ticks);

        string file = Directory.GetFiles(PathOf("querylog", "2026120814")).Single();
        StringAssert.Matches(Path.GetFileName(file), new System.Text.RegularExpressions.Regex($"^{writtenAt}-[0-9a-f]{{8}}-[0-9a-f]{{8}}-3\\.tql$"));
        CollectionAssert.AreEqual(new byte[] { 1, 2, 3, 4 }, File.ReadAllBytes(file));
        QueryLogBatch batch = default!;
        await foreach (QueryLogBatch b in module.ReadQueryLogAsync(0, Cancellation)) batch = b;
        Assert.AreEqual("2026120814/" + Path.GetFileName(file), batch.Key);
        Assert.AreEqual(3, batch.RecordCount);

        // No temporary files remain.
        Assert.IsEmpty(Directory.GetFiles(Configuration, "*.tmp", SearchOption.AllDirectories));
    }

    [TestMethod]
    public async Task Tokens_AreTheModificationTimesOfTheFiles()
    {
        IDnsIoModule module = await OpenAsync();
        await module.SetConfigAsync("a", "1", Cancellation);
        await module.SetValueAsync("store", "k", "v", Cancellation);
        await module.AddListValuesAsync("list", ["v"], Cancellation);
        await module.SaveScriptAsync(new DnsScriptSource("s", "code"), Cancellation);
        await module.TouchSyncTokenAsync("custom", Cancellation);

        Assert.AreEqual(File.GetLastWriteTimeUtc(PathOf("config.json")).Ticks, await TokenAsync(module, "config"));
        Assert.AreEqual(File.GetLastWriteTimeUtc(PathOf("kv", "store.jsonl")).Ticks, await TokenAsync(module, "kv:store"));
        Assert.AreEqual(File.GetLastWriteTimeUtc(PathOf("lists", "list.txt")).Ticks, await TokenAsync(module, "list:list"));
        Assert.AreEqual(File.GetLastWriteTimeUtc(PathOf("tokens", "custom.token")).Ticks, await TokenAsync(module, "custom"));
        long scripts = await TokenAsync(module, "scripts");
        Assert.AreEqual(new[] { Directory.GetLastWriteTimeUtc(PathOf("scripts")).Ticks, File.GetLastWriteTimeUtc(PathOf("scripts", "s.cs")).Ticks, File.GetLastWriteTimeUtc(PathOf("scripts", "scripts.json")).Ticks }.Max(), scripts);

        // Many writes inside the resolution of the clock: each one gives a later time.
        long last = await TokenAsync(module, "kv:store");
        for (int i = 0; i < 300; i++)
        {
            await module.SetValueAsync("store", "k", i.ToString(), Cancellation);
            long now = await TokenAsync(module, "kv:store");
            Assert.IsGreaterThan(last, now);
            last = now;
        }
        last = await TokenAsync(module, "config");
        for (int i = 0; i < 100; i++)
        {
            await module.SetConfigAsync("a", i.ToString(), Cancellation);
            long now = await TokenAsync(module, "config");
            Assert.IsGreaterThan(last, now);
            last = now;
        }

        // A file with a time in the future: the next change is still later.
        DateTime future = DateTime.UtcNow.AddHours(1);
        File.SetLastWriteTimeUtc(PathOf("lists", "list.txt"), future);
        Assert.AreEqual(future.Ticks, await TokenAsync(module, "list:list"));
        await module.AddListValuesAsync("list", ["later"], Cancellation);
        Assert.AreEqual(future.Ticks + 1, await TokenAsync(module, "list:list"));
        Assert.AreEqual(future.Ticks + 2, await module.TouchSyncTokenAsync("list:list", Cancellation));
        await module.ReplaceListAsync("list", ["x"], Cancellation);
        Assert.AreEqual(future.Ticks + 3, await TokenAsync(module, "list:list"));
    }

    [TestMethod]
    public async Task Scripts_FileAddedByHand_HasTheDefaults_AndChangesTheToken()
    {
        IDnsIoModule module = await OpenAsync();
        await module.SaveScriptAsync(new DnsScriptSource("saved", "saved code", Order: 200), Cancellation);
        long token = await TokenAsync(module, "scripts");

        await Task.Delay(30, Cancellation);
        byte[] withByteOrderMark = [.. Encoding.UTF8.Preamble, .. Encoding.UTF8.GetBytes("// dropped æ")];
        File.WriteAllBytes(PathOf("scripts", "dropped.cs"), withByteOrderMark);
        File.WriteAllText(PathOf("scripts", "not a valid name.cs"), "ignored");
        File.WriteAllText(PathOf("scripts", "notes.txt"), "ignored");
        long afterAdd = await TokenAsync(module, "scripts");
        Assert.IsGreaterThan(token, afterAdd);

        IReadOnlyList<DnsScriptSource> scripts = await module.GetScriptsAsync(Cancellation);
        CollectionAssert.AreEqual(new[] { "dropped", "saved" }, scripts.Select(s => s.Name).ToArray());
        DnsScriptSource dropped = scripts[0];
        Assert.AreEqual("// dropped æ", dropped.Code);
        Assert.IsTrue(dropped.Enabled);
        Assert.AreEqual(100, dropped.Order);
        Assert.IsFalse(dropped.ReadOnly);
        Assert.AreEqual(new DateTimeOffset(File.GetLastWriteTimeUtc(PathOf("scripts", "dropped.cs"))).ToUnixTimeMilliseconds(), dropped.Modified);

        // A change of the settings file by hand.
        await Task.Delay(30, Cancellation);
        File.WriteAllText(PathOf("scripts", "scripts.json"), "{ \"dropped\": { \"enabled\": false, \"order\": 1 }, // comment\n \"saved\": { \"readOnly\": true }, }");
        long afterEdit = await TokenAsync(module, "scripts");
        Assert.IsGreaterThan(afterAdd, afterEdit);
        scripts = await module.GetScriptsAsync(Cancellation);
        Assert.IsFalse(scripts.Single(s => s.Name == "dropped").Enabled);
        Assert.AreEqual(1, scripts.Single(s => s.Name == "dropped").Order);
        Assert.IsTrue(scripts.Single(s => s.Name == "saved").ReadOnly);
        Assert.AreEqual(100, scripts.Single(s => s.Name == "saved").Order);

        // A file removed by hand: the time of the directory changes the token.
        await Task.Delay(30, Cancellation);
        File.Delete(PathOf("scripts", "notes.txt"));
        long afterDelete = await TokenAsync(module, "scripts");
        Assert.IsGreaterThan(afterEdit, afterDelete);

        // The module deletes the file that has the latest time of the directory: the token still increases.
        await module.SaveScriptAsync(new DnsScriptSource("newest", "x"), Cancellation);
        File.SetLastWriteTimeUtc(PathOf("scripts", "newest.cs"), DateTime.UtcNow.AddMinutes(5));
        long beforeDelete = await TokenAsync(module, "scripts");
        Assert.IsTrue(await module.DeleteScriptAsync("newest", Cancellation));
        Assert.IsGreaterThan(beforeDelete, await TokenAsync(module, "scripts"));
        Assert.IsFalse(File.Exists(PathOf("scripts", "newest.cs")));
        Assert.DoesNotContain("newest", File.ReadAllText(PathOf("scripts", "scripts.json")));
    }

    [TestMethod]
    public async Task List_FileMadeByHand_IsRead()
    {
        IDnsIoModule module = await OpenAsync();
        byte[] content = [.. Encoding.UTF8.Preamble, .. Encoding.UTF8.GetBytes("one\r\ntwo æ\n\nfour")];
        File.WriteAllBytes(PathOf("lists", "hand.txt"), content);
        File.WriteAllBytes(PathOf("lists", "empty.txt"), []);

        CollectionAssert.AreEqual(new[] { "hand" }, (await module.GetListStoresAsync(Cancellation)).ToArray());
        IReadOnlyList<ListEntry> entries = await module.GetListAsync("hand", Cancellation);
        CollectionAssert.AreEqual(new[] { "one", "two æ", "", "four" }, entries.Select(e => e.Value).ToArray());
        CollectionAssert.AreEqual(new long[] { 1, 2, 3, 4 }, entries.Select(e => e.Id).ToArray());
        Assert.AreEqual(4L, await module.GetListCountAsync("hand", Cancellation));
        Assert.AreEqual(0L, await module.GetListCountAsync("empty", Cancellation));
        Assert.AreEqual(File.GetLastWriteTimeUtc(PathOf("lists", "hand.txt")).Ticks, await TokenAsync(module, "list:hand"));
        Assert.IsGreaterThan(0L, await TokenAsync(module, "list:empty"));

        // An append after a last line without a line end starts a new line.
        await module.AddListValuesAsync("hand", ["five", "six"], Cancellation);
        CollectionAssert.AreEqual(new[] { "one", "two æ", "", "four", "five", "six" }, (await module.GetListAsync("hand", Cancellation)).Select(e => e.Value).ToArray());
        Assert.AreEqual(6L, await module.GetListCountAsync("hand", Cancellation));

        Assert.AreEqual(1, await module.RemoveListValuesAsync("hand", ["one"], Cancellation));
        CollectionAssert.AreEqual(Encoding.UTF8.GetBytes("two æ\n\nfour\nfive\nsix\n"), File.ReadAllBytes(PathOf("lists", "hand.txt")));

        await module.DeleteListAsync("hand", Cancellation);
        Assert.AreEqual(0L, new FileInfo(PathOf("lists", "hand.txt")).Length);
        Assert.IsEmpty(await module.GetListStoresAsync(Cancellation));
    }

    [TestMethod]
    public async Task Config_FileChangedByHand_IsRead_AndABrokenFileIsNotOverwritten()
    {
        IDnsIoModule module = await OpenAsync();
        File.WriteAllText(PathOf("config.json"), "{\n  // a comment\n  \"text\": \"value\",\n  \"number\": 53,\n  \"flag\": true,\n  \"nothing\": null,\n  \"list\": [1, 2],\n}\n");
        IReadOnlyDictionary<string, string> config = await module.GetConfigAsync(Cancellation);
        Assert.HasCount(4, config);
        Assert.AreEqual("value", config["text"]);
        Assert.AreEqual("53", config["number"]);
        Assert.AreEqual("true", config["flag"]);
        Assert.AreEqual("[1, 2]", config["list"]);

        await module.SetConfigAsync("added", "by module", Cancellation);
        config = await module.GetConfigAsync(Cancellation);
        Assert.AreEqual("value", config["text"]);
        Assert.AreEqual("by module", config["added"]);

        const string broken = "{ \"text\": \"value\", oops }";
        File.WriteAllText(PathOf("config.json"), broken);
        await Assert.ThrowsAsync<InvalidDataException>(() => module.GetConfigAsync(Cancellation).AsTask());
        await Assert.ThrowsAsync<InvalidDataException>(() => module.SetConfigAsync("x", "y", Cancellation).AsTask());
        Assert.AreEqual(broken, File.ReadAllText(PathOf("config.json")));

        // An empty file is an empty configuration.
        File.WriteAllText(PathOf("config.json"), "");
        Assert.IsEmpty(await module.GetConfigAsync(Cancellation));
    }

    [TestMethod]
    public async Task KeyValue_JournalChangedByHand_IsRead_AndADamagedEndIsRepaired()
    {
        IDnsIoModule module = await OpenAsync();
        await module.SetValueAsync("store", "a", "1", Cancellation);
        Assert.AreEqual("1", await module.GetValueAsync("store", "a", Cancellation));

        // Lines added by hand, with an empty line, a line that is not valid, and CR LF.
        await Task.Delay(30, Cancellation);
        File.AppendAllText(PathOf("kv", "store.jsonl"), "[\"hand\",\"made æ\"]\r\n\nnot json\n[\"b\",\"2\"]\n[\"a\"]\n");
        Assert.AreEqual("made æ", await module.GetValueAsync("store", "hand", Cancellation));
        Assert.IsNull(await module.GetValueAsync("store", "a", Cancellation));
        IReadOnlyList<KeyValueEntry> entries = await module.GetKeyValuesAsync("store", Cancellation);
        CollectionAssert.AreEqual(new[] { "hand", "b" }, entries.Select(e => e.Key).ToArray());
        CollectionAssert.AreEqual(new long[] { 1, 2 }, entries.Select(e => e.Id).ToArray());

        // A line without a line feed at the end (an interrupted append) is not used, and the next write removes it.
        await Task.Delay(30, Cancellation);
        File.AppendAllText(PathOf("kv", "store.jsonl"), "[\"torn\",\"val");
        Assert.IsNull(await module.GetValueAsync("store", "torn", Cancellation));
        Assert.AreEqual("2", await module.GetValueAsync("store", "b", Cancellation));
        await module.SetValueAsync("store", "c", "3", Cancellation);
        Assert.AreEqual("[\"hand\",\"made æ\"]\n[\"b\",\"2\"]\n[\"c\",\"3\"]\n", File.ReadAllText(PathOf("kv", "store.jsonl")));
        Assert.AreEqual("3", await module.GetValueAsync("store", "c", Cancellation));

        // A journal with only removed keys is not a store. A deleted store is an empty file.
        await module.SetValueAsync("gone", "k", "v", Cancellation);
        await module.DeleteValueAsync("gone", "k", Cancellation);
        await module.SetValueAsync("deleted", "k", "v", Cancellation);
        await module.DeleteKeyValueStoreAsync("deleted", Cancellation);
        CollectionAssert.AreEqual(new[] { "store" }, (await module.GetKeyValueStoresAsync(Cancellation)).ToArray());
        Assert.IsGreaterThan(0L, new FileInfo(PathOf("kv", "gone.jsonl")).Length);
        Assert.AreEqual(0L, new FileInfo(PathOf("kv", "deleted.jsonl")).Length);
    }

    [TestMethod]
    public async Task KeyValue_Journal_IsCompacted()
    {
        IDnsIoModule module = await OpenAsync();
        IDnsIoModule other = await OpenAsync();
        await module.SetValuesAsync("store", Enumerable.Range(0, 10).Select(i => new KeyValuePair<string, string>("fixed" + i, "f" + i)), cancellationToken: Cancellation);
        for (int i = 0; i < 2500; i++) await module.SetValueAsync("store", "counter", i.ToString(), Cancellation);

        string[] lines = File.ReadAllLines(PathOf("kv", "store.jsonl"));
        // 11 live keys. The journal is written again each time the dead lines exceed 1000.
        Assert.IsLessThan(1100, lines.Length);
        Assert.IsGreaterThan(11, lines.Length);
        Assert.AreEqual("2499", await module.GetValueAsync("store", "counter", Cancellation));
        Assert.AreEqual("2499", await other.GetValueAsync("store", "counter", Cancellation));
        IReadOnlyList<KeyValueEntry> entries = await other.GetKeyValuesAsync("store", Cancellation);
        Assert.HasCount(11, entries);
        // The order of the journal survives the compaction.
        CollectionAssert.AreEqual(Enumerable.Range(0, 10).Select(i => "fixed" + i).Append("counter").ToArray(), entries.Select(e => e.Key).ToArray());
        Assert.AreEqual("f7", await module.GetValueAsync("store", "fixed7", Cancellation));
    }

    [TestMethod]
    public async Task Writes_WaitForTheLockOfAnotherProcess_AndReadsWaitForAnExclusiveHandle()
    {
        IDnsIoModule module = await OpenAsync();
        await module.SetValueAsync("store", "k", "1", Cancellation);

        // The lock file is the lock between processes. A handle without sharing is what another process holds.
        // The delay starts when the task runs: on a busy thread pool the task can start late, and a time that is
        // measured in a task that started after the lock was released would be zero.
        Task<long> write;
        using (new FileStream(PathOf("locks", "kv-store.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None))
        {
            TaskCompletionSource writeStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
            write = Task.Run(async () =>
            {
                long start = Environment.TickCount64;
                writeStarted.SetResult();
                await module.SetValueAsync("store", "k", "2", Cancellation);
                return Environment.TickCount64 - start;
            }, Cancellation);
            await writeStarted.Task.WaitAsync(Cancellation);
            await Task.Delay(300, Cancellation);
            Assert.IsFalse(write.IsCompleted, "The write did not wait for the lock.");
            // A read does not need the lock.
            Assert.AreEqual("1", await module.GetValueAsync("store", "k", Cancellation));
        }
        Assert.IsGreaterThanOrEqualTo(250L, await write);
        Assert.AreEqual("2", await module.GetValueAsync("store", "k", Cancellation));

        Task<IReadOnlyList<ListEntry>> read;
        await module.ReplaceListAsync("list", ["a", "b"], Cancellation);
        using (new FileStream(PathOf("lists", "list.txt"), FileMode.Open, FileAccess.Read, FileShare.None))
        {
            TaskCompletionSource readStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
            read = Task.Run(() =>
            {
                readStarted.SetResult();
                return module.GetListAsync("list", Cancellation).AsTask();
            }, Cancellation);
            await readStarted.Task.WaitAsync(Cancellation);
            await Task.Delay(200, Cancellation);
            Assert.IsFalse(read.IsCompleted, "The read did not wait for the file.");
        }
        Assert.HasCount(2, await read);
    }

    [TestMethod]
    public async Task QueryLog_Purge_RemovesEmptyHourDirectories()
    {
        IDnsIoModule module = await OpenAsync();
        long hour0 = new DateTimeOffset(2026, 1, 31, 23, 0, 0, TimeSpan.Zero).ToUnixTimeMilliseconds();
        const long hour = 3_600_000;
        await module.AppendQueryLogAsync(hour0 + 1, 1, new byte[] { 1 }, Cancellation);
        await module.AppendQueryLogAsync(hour0 + hour - 1, 1, new byte[] { 2 }, Cancellation);
        await module.AppendQueryLogAsync(hour0 + hour, 1, new byte[] { 3 }, Cancellation);
        await module.AppendQueryLogAsync(hour0 + hour + 500, 1, new byte[] { 4 }, Cancellation);
        await module.AppendQueryLogAsync(hour0 + 2 * hour + 7, 1, new byte[] { 5 }, Cancellation);
        CollectionAssert.AreEquivalent(new[] { "2026013123", "2026020100", "2026020101" }, Directory.GetDirectories(PathOf("querylog")).Select(Path.GetFileName).ToArray());

        // The second hour keeps one file, so its directory stays.
        Assert.AreEqual(3L, await module.PurgeQueryLogAsync(hour0 + hour + 500, Cancellation));
        CollectionAssert.AreEquivalent(new[] { "2026020100", "2026020101" }, Directory.GetDirectories(PathOf("querylog")).Select(Path.GetFileName).ToArray());
        Assert.HasCount(1, Directory.GetFiles(PathOf("querylog", "2026020100")));

        Assert.AreEqual(2L, await module.PurgeQueryLogAsync(long.MaxValue, Cancellation));
        Assert.IsEmpty(Directory.GetDirectories(PathOf("querylog")));

        // The directory of an hour is made again when a block for it arrives.
        await module.AppendQueryLogAsync(hour0 + 5, 9, new byte[] { 9 }, Cancellation);
        QueryLogBatch only = default!;
        await foreach (QueryLogBatch batch in module.ReadQueryLogAsync(long.MinValue, Cancellation)) only = batch;
        Assert.AreEqual(9, only.RecordCount);
        StringAssert.StartsWith(only.Key, "2026013123/");
    }

    [TestMethod]
    public async Task Configuration_IsTheRootDirectory_AndIsCreated()
    {
        string root = Path.Combine(Configuration, "nested", "root") + Path.DirectorySeparatorChar;
        await using FileSystemIoModule module = new();
        await Assert.ThrowsAsync<InvalidOperationException>(() => module.GetConfigAsync(Cancellation).AsTask());
        await module.InitializeAsync(root, Cancellation);
        foreach (string directory in new[] { "scripts", "kv", "lists", "tokens", "querylog", "locks" })
            Assert.IsTrue(Directory.Exists(Path.Combine(root, directory)), directory);
        await module.SetValueAsync("store", "k", "v", Cancellation);
        Assert.IsTrue(File.Exists(Path.Combine(root, "kv", "store.jsonl")));
        await module.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => module.GetConfigAsync(Cancellation).AsTask());
    }

    [TestMethod]
    public async Task RunMaintenanceAsync_CompactsJournals_AndCleansEmptyDirsAndStaleTempFiles()
    {
        IDnsIoModule module = await OpenAsync();
        IDnsMaintenanceStore maintenance = (IDnsMaintenanceStore)module;
        Assert.IsFalse(string.IsNullOrWhiteSpace(maintenance.MaintenanceDescription));

        // Write and overwrite a key several times so dead lines accumulate in the journal.
        for (int i = 0; i < 20; i++)
            await module.SetValueAsync("store", "k", "value-" + i, Cancellation);
        await module.SetValueAsync("store", "keep", "live", Cancellation);
        await module.DeleteValueAsync("store", "k", Cancellation);

        string journalPath = PathOf("kv", "store.jsonl");
        long sizeBefore = new FileInfo(journalPath).Length;

        // Create an empty past querylog hour directory and a stale .tmp file.
        string emptyHourDir = PathOf("querylog", "2020010100");
        Directory.CreateDirectory(emptyHourDir);
        string staleTmp = PathOf("kv", "orphaned.jsonl.tmp");
        File.WriteAllText(staleTmp, "partial");
        File.SetLastWriteTimeUtc(staleTmp, DateTime.UtcNow.AddHours(-2));

        await maintenance.RunMaintenanceAsync(Cancellation);

        long sizeAfter = new FileInfo(journalPath).Length;
        Assert.IsLessThan(sizeBefore, sizeAfter);
        Assert.IsFalse(Directory.Exists(emptyHourDir));
        Assert.IsFalse(File.Exists(staleTmp));
        Assert.AreEqual("live", await module.GetValueAsync("store", "keep", Cancellation));
        Assert.IsNull(await module.GetValueAsync("store", "k", Cancellation));
    }

    [TestMethod]
    public async Task Lists_StreamedCountAndParse_HandlesBomCrLfAndLargeFiles()
    {
        IDnsIoModule module = await OpenAsync();
        string listsDir = PathOf("lists");
        Directory.CreateDirectory(listsDir);

        // BOM-only file has 0 lines.
        await File.WriteAllBytesAsync(Path.Combine(listsDir, "bomonly.txt"), [0xEF, 0xBB, 0xBF], Cancellation);
        Assert.AreEqual(0L, await module.GetListCountAsync("bomonly", Cancellation));
        Assert.IsEmpty(await module.GetListAsync("bomonly", Cancellation));

        // BOM + CRLF + no trailing LF.
        byte[] bomCrLf = [0xEF, 0xBB, 0xBF, .. System.Text.Encoding.UTF8.GetBytes("alpha\r\nbeta\r\ngamma")];
        await File.WriteAllBytesAsync(Path.Combine(listsDir, "bomcrlf.txt"), bomCrLf, Cancellation);
        Assert.AreEqual(3L, await module.GetListCountAsync("bomcrlf", Cancellation));
        CollectionAssert.AreEqual(new[] { "alpha", "beta", "gamma" }, (await module.GetListAsync("bomcrlf", Cancellation)).Select(e => e.Value).ToArray());

        // Large multi-chunk file (> 128 KB, > 5,000 lines).
        string[] many = [.. Enumerable.Range(0, 6_000).Select(i => $"sub{i}.host-{i}.blocklist.example.com")];
        await module.ReplaceListAsync("large", many, Cancellation);
        Assert.AreEqual(6_000L, await module.GetListCountAsync("large", Cancellation));
        IReadOnlyList<ListEntry> read = await module.GetListAsync("large", Cancellation);
        Assert.HasCount(6_000, read);
        Assert.AreEqual(many[0], read[0].Value);
        Assert.AreEqual(many[^1], read[^1].Value);
    }
}
