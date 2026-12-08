using System.Data.Common;
using System.Reflection;
using Tedd.DNS.Modules.Sql;

namespace Tedd.DNS.Modules.Tests;

/// <summary>Access to a test database of a server whose connection string comes from an environment variable.</summary>
internal static class SqlTestDatabase
{
    /// <summary>
    /// Reads the connection string of the test database from an environment variable. Ends the test as inconclusive if the
    /// variable is not set.
    /// </summary>
    public static string GetConnectionString(string variable, string product)
    {
        string? connectionString = Environment.GetEnvironmentVariable(variable);
        if (string.IsNullOrWhiteSpace(connectionString))
            Assert.Inconclusive($"No {product} server is configured. Set the environment variable {variable} to the connection string of an empty test database to run these tests.");
        return connectionString;
    }

    /// <summary>Drops the tables of the module, so that the next test starts with an empty database.</summary>
    /// <remarks>The connection comes from the module, so this project does not name the type of a database driver.</remarks>
    public static async Task DropTablesAsync(SqlIoModule module, string connectionString, CancellationToken cancellationToken)
    {
        MethodInfo createConnection = typeof(SqlIoModule).GetMethod("CreateConnection", BindingFlags.Instance | BindingFlags.NonPublic)!;
        await using DbConnection connection = (DbConnection)createConnection.Invoke(module, [connectionString])!;
        await connection.OpenAsync(cancellationToken);
        foreach (SqlTable table in SqlIoModule.Schema)
        {
            await using DbCommand command = connection.CreateCommand();
            command.CommandText = $"DROP TABLE IF EXISTS {table.Name}";
            await command.ExecuteNonQueryAsync(cancellationToken);
        }
    }
}
