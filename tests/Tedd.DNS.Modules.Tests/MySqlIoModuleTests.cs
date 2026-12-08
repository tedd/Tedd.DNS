using Tedd.DNS.Modules.MySql;

namespace Tedd.DNS.Modules.Tests;

/// <summary>
/// The contract on the MySQL or MariaDB database of the environment variable <c>TEDD_DNS_TEST_MYSQL</c> (a connection
/// string of MySqlConnector). Every test is inconclusive without the variable. Each test drops the tables of the module at
/// its start and at its end, so the database must be one that is only for these tests.
/// </summary>
[TestClass]
[DoNotParallelize]
public sealed class MySqlIoModuleTests : IoModuleContractTests
{
    private const string Variable = "TEDD_DNS_TEST_MYSQL";

    protected override string ModuleName => "mysql";
    protected override string[] RegistryNames => ["mysql", "mariadb"];
    protected override Type ModuleType => typeof(MySqlIoModule);
    protected override bool KeysCanEndWithSpace => false;

    protected override async ValueTask<string> CreateStoreAsync()
    {
        string connectionString = SqlTestDatabase.GetConnectionString(Variable, "MySQL");
        await SqlTestDatabase.DropTablesAsync(new MySqlIoModule(), connectionString, Cancellation);
        return connectionString;
    }

    protected override async ValueTask DeleteStoreAsync() =>
        await SqlTestDatabase.DropTablesAsync(new MySqlIoModule(), Configuration, CancellationToken.None);
}
