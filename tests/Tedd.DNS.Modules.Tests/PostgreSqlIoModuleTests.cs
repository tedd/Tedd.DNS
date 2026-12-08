using Tedd.DNS.Modules.PostgreSql;

namespace Tedd.DNS.Modules.Tests;

/// <summary>
/// The contract on the PostgreSQL database of the environment variable <c>TEDD_DNS_TEST_POSTGRESQL</c> (a connection
/// string of Npgsql). Every test is inconclusive without the variable. Each test drops the tables of the module at its
/// start and at its end, so the database must be one that is only for these tests.
/// </summary>
[TestClass]
[DoNotParallelize]
public sealed class PostgreSqlIoModuleTests : IoModuleContractTests
{
    private const string Variable = "TEDD_DNS_TEST_POSTGRESQL";

    protected override string ModuleName => "postgresql";
    protected override string[] RegistryNames => ["postgresql", "postgres", "pgsql"];
    protected override Type ModuleType => typeof(PostgreSqlIoModule);
    protected override bool ValuesCanHaveNulCharacter => false;

    protected override async ValueTask<string> CreateStoreAsync()
    {
        string connectionString = SqlTestDatabase.GetConnectionString(Variable, "PostgreSQL");
        await SqlTestDatabase.DropTablesAsync(new PostgreSqlIoModule(), connectionString, Cancellation);
        return connectionString;
    }

    protected override async ValueTask DeleteStoreAsync() =>
        await SqlTestDatabase.DropTablesAsync(new PostgreSqlIoModule(), Configuration, CancellationToken.None);
}
