using Tedd.DNS.Modules.FileSystem;
using Tedd.DNS.Modules.MySql;
using Tedd.DNS.Modules.PostgreSql;
using Tedd.DNS.Modules.Sql;
using Tedd.DNS.Modules.Sqlite;
using Tedd.DNS.Modules.SqlServer;

namespace Tedd.DNS.Modules.Tests;

/// <summary>The names of the modules in <see cref="DnsIoModules"/>. The tests need no database.</summary>
[TestClass]
public sealed class ModuleRegistryTests
{
    [TestMethod]
    [DataRow(typeof(FileSystemIoModule), "filesystem", "filesystem", "fs", "directory")]
    [DataRow(typeof(SqliteIoModule), "sqlite", "sqlite")]
    [DataRow(typeof(SqlServerIoModule), "sqlserver", "sqlserver", "mssql")]
    [DataRow(typeof(MySqlIoModule), "mysql", "mysql", "mariadb")]
    [DataRow(typeof(PostgreSqlIoModule), "postgresql", "postgresql", "postgres", "pgsql")]
    public async Task RegisterAssembly_RegistersEachName(Type moduleType, string moduleName, params string[] names)
    {
        Assert.AreEqual(1, DnsIoModules.RegisterAssembly(moduleType.Assembly));
        foreach (string name in names)
        {
            Assert.Contains(name, DnsIoModules.Names);
            await using IDnsIoModule module = DnsIoModules.Create(name);
            Assert.IsInstanceOfType(module, moduleType, name);
            Assert.AreEqual(moduleName, module.Name);
            await using IDnsIoModule upper = DnsIoModules.Create(name.ToUpperInvariant());
            Assert.IsInstanceOfType(upper, moduleType, name);
        }
    }

    [TestMethod]
    public void RegisterAssembly_OfTheSharedSqlAssembly_RegistersNothing() =>
        Assert.AreEqual(0, DnsIoModules.RegisterAssembly(typeof(SqlIoModule).Assembly));

    [TestMethod]
    [DataRow(typeof(FileSystemIoModule))]
    [DataRow(typeof(SqliteIoModule))]
    [DataRow(typeof(SqlServerIoModule))]
    [DataRow(typeof(MySqlIoModule))]
    [DataRow(typeof(PostgreSqlIoModule))]
    public async Task Module_BeforeInitialize_RefusesUse_AndCanBeDisposed(Type moduleType)
    {
        IDnsIoModule module = (IDnsIoModule)Activator.CreateInstance(moduleType)!;
        await Assert.ThrowsAsync<InvalidOperationException>(() => module.GetConfigAsync(CancellationToken.None).AsTask());
        await Assert.ThrowsAsync<ArgumentException>(() => module.InitializeAsync(" ", CancellationToken.None).AsTask());
        await module.DisposeAsync();
        await module.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => module.GetConfigAsync(CancellationToken.None).AsTask());
    }

    [TestMethod]
    [DataRow(typeof(SqlServerIoModule))]
    [DataRow(typeof(MySqlIoModule))]
    public async Task Module_ThatIgnoresSpacesAtTheEnd_RefusesSuchAKey_WithoutADatabase(Type moduleType)
    {
        await using IDnsIoModule module = (IDnsIoModule)Activator.CreateInstance(moduleType)!;
        await Assert.ThrowsAsync<ArgumentException>(() => module.SetValueAsync("store", "key ", "value", CancellationToken.None).AsTask());
        await Assert.ThrowsAsync<ArgumentException>(() => module.SetConfigAsync("key ", "value", CancellationToken.None).AsTask());
    }

    [TestMethod]
    public async Task PostgreSql_RefusesTheNulCharacter_WithoutADatabase()
    {
        await using PostgreSqlIoModule module = new();
        string value = "a" + (char)0 + "b";
        await Assert.ThrowsAsync<ArgumentException>(() => module.SetValueAsync("store", "key", value, CancellationToken.None).AsTask());
        await Assert.ThrowsAsync<ArgumentException>(() => module.AddListValuesAsync("list", [value], CancellationToken.None).AsTask());
        await Assert.ThrowsAsync<ArgumentException>(() => module.SaveScriptAsync(new DnsScriptSource("s", value), CancellationToken.None).AsTask());
    }
}
