using System.Data.Common;
using Microsoft.Data.SqlClient;
using Tedd.DNS.Modular;
using Tedd.DNS.Modules.Sql;

namespace Tedd.DNS.Modules.SqlServer;

/// <summary>The storage module for Microsoft SQL Server (2016 or later) and Azure SQL Database.</summary>
/// <remarks>
/// <para>The configuration string is a connection string of Microsoft.Data.SqlClient. The database must exist; the module
/// creates its tables in the default schema of the user.</para>
/// <para>Names and keys are case-sensitive in every database: their columns have the collation
/// <c>Latin1_General_100_BIN2</c>. SQL Server ignores spaces at the end when it compares text, so the module refuses a key
/// that ends with a space.</para>
/// </remarks>
[DnsIoModule("sqlserver", "mssql")]
public sealed class SqlServerIoModule : SqlIoModule
{
    /// <inheritdoc />
    public override string Name => "sqlserver";

    /// <inheritdoc />
    protected override SqlDialect Dialect => SqlServerDialect.Instance;

    /// <inheritdoc />
    protected override DbConnection CreateConnection(string connectionString) => new SqlConnection(connectionString);

    // 2627: duplicate in a primary key or unique constraint. 2601: duplicate in a unique index.
    /// <inheritdoc />
    protected override bool IsUniqueViolation(DbException exception) => exception is SqlException { Number: 2627 or 2601 };

    // 1205: deadlock victim. 1222: lock request timeout. 3960: snapshot isolation update conflict.
    /// <inheritdoc />
    protected override bool IsTransient(DbException exception) => exception is SqlException { Number: 1205 or 1222 or 3960 };
}
