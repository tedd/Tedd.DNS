using Microsoft.Data.Sqlite;
using Tedd.DNS.Modules.Sqlite;

namespace Tedd.DNS.Modules.Tests;

[TestClass]
public sealed class SqliteIoModuleTests : IoModuleContractTests
{
    static SqliteIoModuleTests() => SqliteIoModule.EnsureProviderRegistered();

    private static readonly string Root = Path.Combine(WorkRoot, "sqlite");
    private string _file = "";

    protected override string ModuleName => "sqlite";
    protected override string[] RegistryNames => ["sqlite"];
    protected override Type ModuleType => typeof(SqliteIoModule);

    protected override ValueTask<string> CreateStoreAsync()
    {
        Directory.CreateDirectory(Root);
        // A path without '=' is a valid configuration string.
        _file = Path.Combine(Root, Guid.NewGuid().ToString("N") + ".db");
        return ValueTask.FromResult(_file);
    }

    protected override ValueTask DeleteStoreAsync()
    {
        DeleteDatabase(_file);
        return ValueTask.CompletedTask;
    }

    private static void DeleteDatabase(string file)
    {
        foreach (string path in new[] { file, file + "-wal", file + "-shm" })
            for (int attempt = 0; File.Exists(path); attempt++)
            {
                try
                {
                    File.Delete(path);
                }
                catch (IOException) when (attempt < 20)
                {
                    Thread.Sleep(50);
                }
            }
    }

    [TestMethod]
    public async Task Configuration_CanBeAConnectionString()
    {
        string file = Path.Combine(Root, "sub-" + Guid.NewGuid().ToString("N"), "named.db");
        try
        {
            await using (SqliteIoModule module = new())
            {
                await module.InitializeAsync($"Data Source={file};Default Timeout=20", Cancellation);
                await module.SetValueAsync("store", "k", "v", Cancellation);
            }
            Assert.IsTrue(File.Exists(file));

            // The same file by its path.
            await using (SqliteIoModule module = new())
            {
                await module.InitializeAsync(file, Cancellation);
                Assert.AreEqual("v", await module.GetValueAsync("store", "k", Cancellation));
            }
        }
        finally
        {
            DeleteDatabase(file);
            Directory.Delete(Path.GetDirectoryName(file)!);
        }
    }

    [TestMethod]
    public async Task Database_UsesTheWriteAheadLog()
    {
        await OpenAsync();
        await using SqliteConnection connection = new(new SqliteConnectionStringBuilder { DataSource = Configuration, Pooling = false }.ToString());
        await connection.OpenAsync(Cancellation);
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText = "PRAGMA journal_mode";
        Assert.AreEqual("wal", (string?)await command.ExecuteScalarAsync(Cancellation));
    }

    [TestMethod]
    public async Task Configuration_InMemory_IsRefused()
    {
        await using SqliteIoModule module = new();
        await Assert.ThrowsAsync<ArgumentException>(() => module.InitializeAsync(":memory:", Cancellation).AsTask());
        await Assert.ThrowsAsync<ArgumentException>(() => module.InitializeAsync("Data Source=x;Mode=Memory;Cache=Shared", Cancellation).AsTask());
        await Assert.ThrowsAsync<InvalidOperationException>(() => module.GetConfigAsync(Cancellation).AsTask());
    }

    [TestMethod]
    public async Task InitializeAsync_UpgradesLegacySchema_PreservingData()
    {
        Directory.CreateDirectory(Root);
        string file = Path.Combine(Root, "legacy-" + Guid.NewGuid().ToString("N") + ".db");
        try
        {
            // Seed a database using the pre-normalized schema (text store columns and text dns_cache.v).
            await using (SqliteConnection conn = new(new SqliteConnectionStringBuilder { DataSource = file, Pooling = false }.ToString()))
            {
                await conn.OpenAsync(Cancellation);
                await using SqliteCommand cmd = conn.CreateCommand();
                cmd.CommandText = """
                    CREATE TABLE "dns_kv" ("id" INTEGER PRIMARY KEY AUTOINCREMENT, "store" TEXT NOT NULL, "k" TEXT NOT NULL, "v" TEXT NOT NULL);
                    CREATE UNIQUE INDEX "ux_dns_kv" ON "dns_kv" ("store", "k");
                    CREATE TABLE "dns_list" ("id" INTEGER PRIMARY KEY AUTOINCREMENT, "store" TEXT NOT NULL, "v" TEXT NOT NULL);
                    CREATE INDEX "ix_dns_list" ON "dns_list" ("store", "id");
                    CREATE TABLE "dns_cache" ("store" TEXT NOT NULL, "k" TEXT NOT NULL, "stored_at" INTEGER NOT NULL, "expires_at" INTEGER NOT NULL, "v" TEXT NOT NULL, "version" INTEGER NOT NULL, CONSTRAINT "pk_dns_cache" PRIMARY KEY ("store", "k"));
                    INSERT INTO "dns_kv" ("store", "k", "v") VALUES ('ui.lists', 'a', '1'), ('ui.lists', 'b', '2'), ('ui.groups', 'default', 'g');
                    INSERT INTO "dns_list" ("store", "v") VALUES ('rt.block', 'first.test'), ('rt.block', 'second.test'), ('rt.allow', 'ok.test');
                    INSERT INTO "dns_cache" ("store", "k", "stored_at", "expires_at", "v", "version") VALUES ('forward', 'AA==', 1000, 2000, 'AAEC', 1);
                    """;
                await cmd.ExecuteNonQueryAsync(Cancellation);
            }

            await using (SqliteIoModule module = new())
            {
                await module.InitializeAsync(file, Cancellation);
                // Calling InitializeAsync a second time must be a safe no-op.
                await module.InitializeAsync(file, Cancellation);

                CollectionAssert.AreEqual(new[] { "ui.groups", "ui.lists" }, (await module.GetKeyValueStoresAsync(Cancellation)).ToArray());
                CollectionAssert.AreEqual(new[] { ("a", "1"), ("b", "2") }, (await module.GetKeyValuesAsync("ui.lists", Cancellation)).Select(e => (e.Key, e.Value)).ToArray());
                Assert.AreEqual("g", await module.GetValueAsync("ui.groups", "default", Cancellation));

                CollectionAssert.AreEqual(new[] { "rt.allow", "rt.block" }, (await module.GetListStoresAsync(Cancellation)).ToArray());
                CollectionAssert.AreEqual(new[] { "first.test", "second.test" }, (await module.GetListAsync("rt.block", Cancellation)).Select(e => e.Value).ToArray());
                CollectionAssert.AreEqual(new[] { "ok.test" }, (await module.GetListAsync("rt.allow", Cancellation)).Select(e => e.Value).ToArray());

                // Legacy cache rows were dropped and the table now stores binary keys and responses.
                Assert.IsEmpty(await module.ReadCacheAsync(0, Cancellation));
                byte[] key = [0x03, (byte)'m', (byte)'c', (byte)'r', 0x00, 0x00, 0x01, 0x00, 0x01, 0x04];
                byte[] wire = [0xDE, 0xAD, 0xBE, 0xEF];
                await module.WriteCacheAsync([new DnsCacheRow("forward", key, 1000, 2000, wire)], Cancellation);
                DnsCacheRow row = (await module.ReadCacheAsync(0, Cancellation)).Single();
                Assert.AreEqual("forward", row.Cache);
                CollectionAssert.AreEqual(key, row.Key);
                CollectionAssert.AreEqual(wire, row.Response);
            }
        }
        finally
        {
            DeleteDatabase(file);
        }
    }

    [TestMethod]
    public async Task RunMaintenanceAsync_ReclaimsFreePages_AndPreservesData()
    {
        IDnsIoModule module = await OpenAsync();
        IDnsMaintenanceStore maintenance = (IDnsMaintenanceStore)module;
        Assert.IsFalse(string.IsNullOrWhiteSpace(maintenance.MaintenanceDescription));

        // Insert and delete a substantial amount of data to create free pages in SQLite.
        byte[] payload = new byte[4096];
        Array.Fill(payload, (byte)0x5A);
        for (int i = 0; i < 200; i++)
            await module.AppendQueryLogAsync(1000 + i, 1, payload, Cancellation);
        await module.SetValueAsync("keep", "k1", "v1", Cancellation);
        Assert.AreEqual(200L, await module.PurgeQueryLogAsync(long.MaxValue, Cancellation));

        long freelistBefore;
        await using (SqliteConnection conn = new(new SqliteConnectionStringBuilder { DataSource = Configuration, Pooling = false }.ToString()))
        {
            await conn.OpenAsync(Cancellation);
            await using SqliteCommand cmd = conn.CreateCommand();
            cmd.CommandText = "PRAGMA freelist_count";
            freelistBefore = Convert.ToInt64(await cmd.ExecuteScalarAsync(Cancellation));
        }
        Assert.IsGreaterThan(0L, freelistBefore);

        await maintenance.RunMaintenanceAsync(Cancellation);

        long freelistAfter;
        await using (SqliteConnection conn = new(new SqliteConnectionStringBuilder { DataSource = Configuration, Pooling = false }.ToString()))
        {
            await conn.OpenAsync(Cancellation);
            await using SqliteCommand cmd = conn.CreateCommand();
            cmd.CommandText = "PRAGMA freelist_count";
            freelistAfter = Convert.ToInt64(await cmd.ExecuteScalarAsync(Cancellation));
        }
        Assert.AreEqual(0L, freelistAfter);
        Assert.AreEqual("v1", await module.GetValueAsync("keep", "k1", Cancellation));
    }

    [TestMethod]
    public async Task Cache_ReadCacheAsync_ReusesCacheNameStringInstances()
    {
        IDnsIoModule module = await OpenAsync();
        IDnsCacheStore cache = (IDnsCacheStore)module;
        DnsCacheRow[] rows =
        [
            .. Enumerable.Range(0, 20).Select(i => new DnsCacheRow("forward", BitConverter.GetBytes(i), 1000, 61_000, [0x01, 0x02])),
            .. Enumerable.Range(0, 20).Select(i => new DnsCacheRow("root", BitConverter.GetBytes(i), 1000, 61_000, [0x03, 0x04])),
        ];
        await cache.WriteCacheAsync(rows, Cancellation);

        IReadOnlyList<DnsCacheRow> read = await cache.ReadCacheAsync(0, Cancellation);
        Assert.HasCount(40, read);

        string[] forwardNames = [.. read.Where(r => r.Cache == "forward").Select(r => r.Cache)];
        string[] rootNames = [.. read.Where(r => r.Cache == "root").Select(r => r.Cache)];
        Assert.HasCount(20, forwardNames);
        Assert.HasCount(20, rootNames);
        for (int i = 1; i < forwardNames.Length; i++)
            Assert.IsTrue(ReferenceEquals(forwardNames[0], forwardNames[i]), "Expected ReadCacheAsync to reuse the same cache name string instance.");
        for (int i = 1; i < rootNames.Length; i++)
            Assert.IsTrue(ReferenceEquals(rootNames[0], rootNames[i]), "Expected ReadCacheAsync to reuse the same cache name string instance.");
    }
}
