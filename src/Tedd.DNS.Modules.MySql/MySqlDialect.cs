using System.Text;
using Tedd.DNS.Modules.Sql;

namespace Tedd.DNS.Modules.MySql;

/// <summary>
/// The SQL of MySQL and MariaDB. All text columns have the character set <c>utf8mb4</c> and the collation
/// <c>utf8mb4_bin</c>, which compares code points (case-sensitive).
/// </summary>
internal sealed class MySqlDialect : SqlDialect
{
    public static readonly MySqlDialect Instance = new();

    private const string BinaryText = "CHARACTER SET utf8mb4 COLLATE utf8mb4_bin";

    // The limit of a prepared statement. The driver sends the values in the statement text by default, without a limit.
    public override int MaxParameters => 65535;

    // utf8mb4_bin is a PAD SPACE collation: '=' and unique indexes ignore spaces at the end.
    public override bool IgnoresTrailingSpaces => true;

    public override string QuoteIdentifier(string identifier) => $"`{identifier}`";

    protected override string ColumnType(SqlColumn column) => column.Type switch
    {
        SqlColumnType.Identity => "BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY",
        SqlColumnType.Name => $"VARCHAR({column.Length}) {BinaryText}",
        SqlColumnType.BinaryKey => $"VARBINARY({column.Length})",
        SqlColumnType.Blob => "LONGBLOB",
        SqlColumnType.Int32 => "INT",
        SqlColumnType.Int64 => "BIGINT",
        SqlColumnType.Boolean => "TINYINT(1)",
        _ => $"LONGTEXT {BinaryText}",
    };

    public override IReadOnlyList<string> CreateTable(SqlTable table)
    {
        // MySQL has no CREATE INDEX IF NOT EXISTS, so the indexes are part of the table definition.
        StringBuilder sql = new();
        sql.Append("CREATE TABLE IF NOT EXISTS ").Append(QuoteIdentifier(table.Name)).Append(" (");
        AppendColumnDefinitions(sql, table);
        foreach (SqlIndex index in table.Indexes)
        {
            sql.Append(index.Unique ? ", UNIQUE KEY " : ", KEY ").Append(QuoteIdentifier(index.Name)).Append(" (");
            AppendColumns(sql, index.Columns);
            sql.Append(')');
        }
        return [sql.Append(") ENGINE=InnoDB ROW_FORMAT=COMPRESSED").ToString()];
    }

    public override string MaintenanceDescription =>
        "Rebuilds and defragments all InnoDB tables, reclaims free space, and updates index statistics (OPTIMIZE TABLE).";

    public override bool SupportsBinaryParameterSize => true;

    public override IReadOnlyList<string> Maintenance(IReadOnlyList<SqlTable> tables)
    {
        List<string> statements = new(tables.Count);
        foreach (SqlTable table in tables)
            statements.Add($"OPTIMIZE TABLE {QuoteIdentifier(table.Name)}");
        return statements;
    }

    public override string Upsert(string table, IReadOnlyList<string> sharedColumns, IReadOnlyList<string> rowColumns, IReadOnlyList<SqlColumn> keyColumns, int rows)
    {
        string[] keyNames = [.. keyColumns.Select(static k => k.Name)];
        StringBuilder sql = new();
        AppendInsertHead(sql, table, sharedColumns, rowColumns);
        sql.Append(" VALUES ");
        AppendRows(sql, sharedColumns, rowColumns, rows, null);
        sql.Append(" ON DUPLICATE KEY UPDATE ");
        bool first = true;
        foreach (string column in sharedColumns.Concat(rowColumns).Except(keyNames))
        {
            if (!first) sql.Append(", ");
            first = false;
            // MariaDB does not have the row alias that MySQL 8 recommends in place of VALUES().
            sql.Append(QuoteIdentifier(column)).Append(" = VALUES(").Append(QuoteIdentifier(column)).Append(')');
        }
        return sql.ToString();
    }
}
