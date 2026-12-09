using Microsoft.Data.SqlClient;
using Tedd.DNS.Modules.SqlServer;

namespace Tedd.DNS.Modules.Tests;

/// <summary>
/// The contract on a database of the LocalDB instance <c>(localdb)\MSSQLLocalDB</c>. The class creates one database with its
/// files below <see cref="IoModuleContractTests.WorkRoot"/> and drops it at the end. Each test starts without the tables.
/// </summary>
[TestClass]
[DoNotParallelize]
public sealed class SqlServerIoModuleTests : IoModuleContractTests
{
    private const string Server = @"Server=(localdb)\MSSQLLocalDB;Integrated Security=true;Encrypt=false;Connect Timeout=60";
    private static readonly string Root = Path.Combine(WorkRoot, "mssql");
    private static string? s_database;
    private static string? s_connectionString;
    private static string? s_unavailable;

    protected override string ModuleName => "sqlserver";
    protected override string[] RegistryNames => ["sqlserver", "mssql"];
    protected override Type ModuleType => typeof(SqlServerIoModule);
    protected override bool KeysCanEndWithSpace => false;

    [ClassInitialize]
    public static async Task CreateDatabase(TestContext context)
    {
        try
        {
            Directory.CreateDirectory(Root);
            string database = "TeddDnsTests_" + Guid.NewGuid().ToString("N");
            string data = Path.Combine(Root, database + ".mdf");
            string log = Path.Combine(Root, database + "_log.ldf");
            await ExecuteAsync(Server, $"CREATE DATABASE [{database}] ON (NAME = N'{database}', FILENAME = N'{data}') LOG ON (NAME = N'{database}_log', FILENAME = N'{log}')", context.CancellationToken);
            s_database = database;
            s_connectionString = $"{Server};Database={database}";
        }
        catch (Exception e) when (e is SqlException or InvalidOperationException or IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            s_unavailable = $"SQL Server LocalDB is not available: {e.Message}";
        }
    }

    [ClassCleanup]
    public static async Task DropDatabase()
    {
        if (s_database is null) return;
        SqlConnection.ClearAllPools();
        await ExecuteAsync(Server, $"ALTER DATABASE [{s_database}] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [{s_database}]", CancellationToken.None);
        s_database = null;
    }

    protected override async ValueTask<string> CreateStoreAsync()
    {
        if (s_connectionString is null) Assert.Inconclusive(s_unavailable ?? "SQL Server LocalDB is not available.");
        await ExecuteAsync(s_connectionString, "DROP TABLE IF EXISTS dns_config, dns_script, dns_kv, dns_list, dns_sync, dns_querylog, dns_cache", Cancellation);
        return s_connectionString;
    }

    private static async Task ExecuteAsync(string connectionString, string sql, CancellationToken cancellationToken)
    {
        await using SqlConnection connection = new(connectionString);
        await connection.OpenAsync(cancellationToken);
        await using SqlCommand command = connection.CreateCommand();
        command.CommandText = sql;
        command.CommandTimeout = 120;
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    [TestMethod]
    public async Task NameAndKeyColumns_HaveABinaryCollation()
    {
        await OpenAsync();
        await using SqlConnection connection = new(s_connectionString);
        await connection.OpenAsync(Cancellation);
        await using SqlCommand command = connection.CreateCommand();
        command.CommandText = """
            SELECT COUNT(*) FROM sys.columns c JOIN sys.tables t ON t.object_id = c.object_id
            WHERE t.name LIKE 'dns[_]%' AND c.collation_name = 'Latin1_General_100_BIN2'
              AND t.name + '.' + c.name IN ('dns_config.k', 'dns_script.name', 'dns_kv.store', 'dns_kv.k', 'dns_list.store', 'dns_list.v', 'dns_sync.name')
            """;
        Assert.AreEqual(7, (int)(await command.ExecuteScalarAsync(Cancellation))!);
    }
}
