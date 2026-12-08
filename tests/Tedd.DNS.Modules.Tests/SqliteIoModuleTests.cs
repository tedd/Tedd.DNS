using Microsoft.Data.Sqlite;
using Tedd.DNS.Modules.Sqlite;

namespace Tedd.DNS.Modules.Tests;

[TestClass]
public sealed class SqliteIoModuleTests : IoModuleContractTests
{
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
}
