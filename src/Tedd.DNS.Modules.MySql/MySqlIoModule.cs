using System.Data.Common;
using MySqlConnector;
using Tedd.DNS.Modular;
using Tedd.DNS.Modules.Sql;

namespace Tedd.DNS.Modules.MySql;

/// <summary>The storage module for MySQL (5.7.9 or later) and MariaDB (10.2 or later), with the InnoDB engine.</summary>
/// <remarks>
/// <para>The configuration string is a connection string of MySqlConnector. The database must exist; the module creates
/// its tables in it.</para>
/// <para>Names and keys are case-sensitive in every database: all text columns have the collation <c>utf8mb4_bin</c>.
/// This collation ignores spaces at the end when it compares text, so the module refuses a key that ends with a space.</para>
/// <para>The server setting <c>max_allowed_packet</c> must be larger than the largest statement. A statement carries up to
/// 1 048 576 characters of values, or one value (a script, a key-value value, or a query log block) if that value is larger.
/// A character that is not ASCII or that needs an escape character takes more than one octet.</para>
/// <para>The changes run in READ COMMITTED transactions. A server that writes a binary log needs the <c>binlog_format</c>
/// ROW or MIXED for this isolation level.</para>
/// </remarks>
[DnsIoModule("mysql", "mariadb")]
public sealed class MySqlIoModule : SqlIoModule
{
    /// <inheritdoc />
    public override string Name => "mysql";

    /// <inheritdoc />
    protected override SqlDialect Dialect => MySqlDialect.Instance;

    /// <inheritdoc />
    protected override DbConnection CreateConnection(string connectionString) => new MySqlConnection(connectionString);

    /// <inheritdoc />
    protected override bool IsUniqueViolation(DbException exception) => exception is MySqlException { ErrorCode: MySqlErrorCode.DuplicateKeyEntry };

    // The server rolls the transaction back after a deadlock, and the module rolls it back after a lock wait timeout.
    /// <inheritdoc />
    protected override bool IsTransient(DbException exception) =>
        exception is MySqlException { ErrorCode: MySqlErrorCode.LockDeadlock or MySqlErrorCode.LockWaitTimeout };

    /// <summary>Converts existing uncompressed tables to <c>ROW_FORMAT=COMPRESSED</c>.</summary>
    protected override async ValueTask EnsureCompressionAsync(DbConnection connection, CancellationToken cancellationToken)
    {
        HashSet<string> uncompressed = new(StringComparer.OrdinalIgnoreCase);
        DbCommand query = connection.CreateCommand();
        await using (query.ConfigureAwait(false))
        {
            query.CommandText = "SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE = 'BASE TABLE' AND ROW_FORMAT <> 'Compressed'";
            DbDataReader reader = await query.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
            await using (reader.ConfigureAwait(false))
                while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false))
                    uncompressed.Add(reader.GetString(0));
        }
        foreach (SqlTable table in Schema)
        {
            if (!uncompressed.Contains(table.Name)) continue;
            DbCommand alter = connection.CreateCommand();
            await using (alter.ConfigureAwait(false))
            {
                alter.CommandText = $"ALTER TABLE {Dialect.QuoteIdentifier(table.Name)} ROW_FORMAT=COMPRESSED";
                alter.CommandTimeout = 600;
                await alter.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            }
        }
    }
}
