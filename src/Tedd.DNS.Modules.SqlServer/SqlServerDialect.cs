using System.Data.Common;
using System.Text;
using Tedd.DNS.Modules.Sql;

namespace Tedd.DNS.Modules.SqlServer;

/// <summary>
/// The Transact-SQL of SQL Server. Names, keys, and list values have the collation <c>Latin1_General_100_BIN2</c>, which
/// compares UTF-16 code units (ordinal).
/// </summary>
internal sealed class SqlServerDialect : SqlDialect
{
    public static readonly SqlServerDialect Instance = new();

    private const string BinaryCollation = "Latin1_General_100_BIN2";

    // The server permits 2100. The driver uses some of them for its own call.
    public override int MaxParameters => 2000;

    // SQL Server ignores spaces at the end in '=' and in unique indexes, also with a binary collation.
    public override bool IgnoresTrailingSpaces => true;

    public override string QuoteIdentifier(string identifier) => $"[{identifier}]";

    protected override string ColumnType(SqlColumn column) => column.Type switch
    {
        SqlColumnType.Identity => "BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY WITH (DATA_COMPRESSION = PAGE)",
        SqlColumnType.Name => $"NVARCHAR({column.Length}) COLLATE {BinaryCollation}",
        SqlColumnType.BinaryText => $"NVARCHAR(MAX) COLLATE {BinaryCollation}",
        SqlColumnType.BinaryKey => $"VARBINARY({column.Length})",
        SqlColumnType.Blob => "VARBINARY(MAX)",
        SqlColumnType.Int32 => "INT",
        SqlColumnType.Int64 => "BIGINT",
        SqlColumnType.Boolean => "BIT",
        _ => "NVARCHAR(MAX)",
    };

    protected override void AppendPrimaryKeyOptions(StringBuilder sql) => sql.Append(" WITH (DATA_COMPRESSION = PAGE)");

    public override IReadOnlyList<string> CreateTable(SqlTable table)
    {
        // One statement makes the table with its indexes, so another server never sees a table without them.
        StringBuilder sql = new();
        sql.Append("IF OBJECT_ID(N'").Append(QuoteIdentifier(table.Name)).Append("', N'U') IS NULL CREATE TABLE ").Append(QuoteIdentifier(table.Name)).Append(" (");
        AppendColumnDefinitions(sql, table);
        foreach (SqlIndex index in table.Indexes)
        {
            sql.Append(index.Unique ? ", CONSTRAINT " : ", INDEX ").Append(QuoteIdentifier(index.Name)).Append(index.Unique ? " UNIQUE NONCLUSTERED (" : " NONCLUSTERED (");
            AppendColumns(sql, index.Columns);
            sql.Append(") WITH (DATA_COMPRESSION = PAGE)");
        }
        return [sql.Append(')').ToString()];
    }

    public override IReadOnlyList<string> EnsureCompression(IReadOnlyList<SqlTable> tables)
    {
        List<string> statements = new(tables.Count);
        foreach (SqlTable table in tables)
        {
            string quoted = QuoteIdentifier(table.Name);
            statements.Add($"IF EXISTS (SELECT 1 FROM sys.partitions WHERE object_id = OBJECT_ID(N'{quoted}', N'U') AND data_compression = 0) ALTER INDEX ALL ON {quoted} REBUILD WITH (DATA_COMPRESSION = PAGE)");
        }
        return statements;
    }

    public override bool SupportsBinaryParameterSize => true;

    public override string MaintenanceDescription =>
        "Rebuilds all tables and indexes with PAGE compression (ALTER INDEX ALL ... REBUILD) and updates query statistics (UPDATE STATISTICS).";

    public override IReadOnlyList<string> Maintenance(IReadOnlyList<SqlTable> tables)
    {
        List<string> statements = new(tables.Count * 2);
        foreach (SqlTable table in tables)
        {
            string quoted = QuoteIdentifier(table.Name);
            statements.Add($"ALTER INDEX ALL ON {quoted} REBUILD WITH (DATA_COMPRESSION = PAGE)");
            statements.Add($"UPDATE STATISTICS {quoted}");
        }
        return statements;
    }

    public override string Limit(string select, int rows) => $"SELECT TOP ({rows}) {select["SELECT ".Length..]}";

    public override void ConfigureParameter(DbParameter parameter, SqlColumnType type)
    {
        // A fixed size gives one cached plan for each statement, and not one for each text length.
        if (parameter.Value is string text) parameter.Size = text.Length <= 4000 ? 4000 : -1;
        else if (parameter.Value is byte[] octets && parameter.Size <= 0) parameter.Size = octets.Length <= 8000 ? 8000 : -1;
    }

    // INSERT ... SELECT with ORDER BY is the form for which SQL Server assigns the identity values in the given order.
    public override string InsertRows(string table, IReadOnlyList<string> sharedColumns, IReadOnlyList<string> rowColumns, int rows)
    {
        StringBuilder sql = new();
        AppendInsertHead(sql, table, sharedColumns, rowColumns);
        sql.Append(" SELECT ");
        AppendColumns(sql, sharedColumns.Concat(rowColumns), "s.");
        sql.Append(" FROM (VALUES ");
        AppendRows(sql, sharedColumns, rowColumns, rows, static row => row.ToString(System.Globalization.CultureInfo.InvariantCulture));
        sql.Append(") AS s ([n], ");
        AppendColumns(sql, sharedColumns.Concat(rowColumns));
        sql.Append(") ORDER BY s.[n]");
        return sql.ToString();
    }

    public override string Upsert(string table, IReadOnlyList<string> sharedColumns, IReadOnlyList<string> rowColumns, IReadOnlyList<SqlColumn> keyColumns, int rows)
    {
        string[] columns = [.. sharedColumns, .. rowColumns];
        string[] keyNames = [.. keyColumns.Select(static k => k.Name)];
        StringBuilder sql = new();
        // HOLDLOCK keeps the key range locked between the search and the insert.
        sql.Append("MERGE ").Append(QuoteIdentifier(table)).Append(" WITH (HOLDLOCK) AS t USING (VALUES ");
        AppendRows(sql, sharedColumns, rowColumns, rows, null);
        sql.Append(") AS s (");
        AppendColumns(sql, columns);
        sql.Append(") ON ");
        for (int i = 0; i < keyColumns.Count; i++)
        {
            if (i > 0) sql.Append(" AND ");
            sql.Append("t.").Append(QuoteIdentifier(keyColumns[i].Name)).Append(" = s.").Append(QuoteIdentifier(keyColumns[i].Name));
            // For text key columns, the explicit collation keeps the comparison binary, whatever collation the database gives to the source.
            if (keyColumns[i].Type is SqlColumnType.Name or SqlColumnType.BinaryText)
                sql.Append(" COLLATE ").Append(BinaryCollation);
        }
        bool first = true;
        foreach (string column in columns.Except(keyNames))
        {
            sql.Append(first ? " WHEN MATCHED THEN UPDATE SET " : ", ");
            first = false;
            sql.Append("t.").Append(QuoteIdentifier(column)).Append(" = s.").Append(QuoteIdentifier(column));
        }
        sql.Append(" WHEN NOT MATCHED THEN INSERT (");
        AppendColumns(sql, columns);
        sql.Append(") VALUES (");
        AppendColumns(sql, columns, "s.");
        sql.Append(");");
        return sql.ToString();
    }
}
