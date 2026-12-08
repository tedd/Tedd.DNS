using System.Data.Common;
using Npgsql;
using Tedd.DNS.Modular;
using Tedd.DNS.Modules.Sql;

namespace Tedd.DNS.Modules.PostgreSql;

/// <summary>The storage module for PostgreSQL (10 or later).</summary>
/// <remarks>
/// <para>The configuration string is a connection string of Npgsql. The database must exist; the module creates its tables
/// in the first schema of the search path of the user.</para>
/// <para>Names and keys are case-sensitive in every database: their columns have the collation <c>"C"</c>.</para>
/// <para>PostgreSQL cannot store the character U+0000 in text. The module refuses a value with that character.</para>
/// </remarks>
[DnsIoModule("postgresql", "postgres", "pgsql")]
public sealed class PostgreSqlIoModule : SqlIoModule
{
    /// <inheritdoc />
    public override string Name => "postgresql";

    /// <inheritdoc />
    protected override SqlDialect Dialect => PostgreSqlDialect.Instance;

    /// <inheritdoc />
    protected override DbConnection CreateConnection(string connectionString) => new NpgsqlConnection(connectionString);

    /// <inheritdoc />
    protected override bool IsUniqueViolation(DbException exception) => exception is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation };

    /// <inheritdoc />
    protected override bool IsTransient(DbException exception) =>
        exception is PostgresException { SqlState: PostgresErrorCodes.SerializationFailure or PostgresErrorCodes.DeadlockDetected };
}
