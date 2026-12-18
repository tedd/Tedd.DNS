using System.Data;
using System.Text;
using Tedd.DNS.Modules.Sql;

namespace Tedd.DNS.Modules.Sqlite;

/// <summary>
/// The SQL of SQLite. Text columns have the BINARY collation of SQLite, so all comparisons are case-sensitive.
/// Standard SQLite does not support built-in SQL table compression.
/// </summary>
internal sealed class SqliteDialect : SqlDialect
{
    public static readonly SqliteDialect Instance = new();

    private static readonly string[] MaintenanceCommands =
    [
        "PRAGMA wal_checkpoint(TRUNCATE)",
        "VACUUM",
        "PRAGMA optimize",
        "PRAGMA wal_checkpoint(TRUNCATE)",
    ];

    // The limit of SQLite before version 3.32. A newer library permits 32766.
    public override int MaxParameters => 999;

    public override bool SupportsBinaryParameterSize => true;

    // BeginTransaction with this level sends BEGIN IMMEDIATE: the transaction takes the write lock at its start and waits
    // for it with the busy timeout. A deferred transaction fails without a wait when another writer comes first.
    public override IsolationLevel WriteIsolationLevel => IsolationLevel.Serializable;

    public override string MaintenanceDescription =>
        "Checkpoints the write-ahead log, rebuilds the database file to reclaim free space (VACUUM), and updates query statistics (PRAGMA optimize).";

    public override IReadOnlyList<string> Maintenance(IReadOnlyList<SqlTable> tables) => MaintenanceCommands;

    public override string QuoteIdentifier(string identifier) => $"\"{identifier}\"";

    protected override string ColumnType(SqlColumn column) => column.Type switch
    {
        SqlColumnType.Identity => "INTEGER PRIMARY KEY AUTOINCREMENT",
        SqlColumnType.BinaryKey or SqlColumnType.Blob => "BLOB",
        SqlColumnType.Int32 or SqlColumnType.Int64 or SqlColumnType.Boolean => "INTEGER",
        _ => "TEXT",
    };

    public override IReadOnlyList<string> CreateTable(SqlTable table)
    {
        List<string> statements = [];
        StringBuilder sql = new();
        sql.Append("CREATE TABLE IF NOT EXISTS ").Append(QuoteIdentifier(table.Name)).Append(" (");
        AppendColumnDefinitions(sql, table);
        statements.Add(sql.Append(')').ToString());
        foreach (SqlIndex index in table.Indexes)
        {
            sql.Clear().Append(index.Unique ? "CREATE UNIQUE INDEX IF NOT EXISTS " : "CREATE INDEX IF NOT EXISTS ")
                .Append(QuoteIdentifier(index.Name)).Append(" ON ").Append(QuoteIdentifier(table.Name)).Append(" (");
            AppendColumns(sql, index.Columns);
            statements.Add(sql.Append(')').ToString());
        }
        return statements;
    }

    public override string Upsert(string table, IReadOnlyList<string> sharedColumns, IReadOnlyList<string> rowColumns, IReadOnlyList<SqlColumn> keyColumns, int rows) =>
        UpsertOnConflict(table, sharedColumns, rowColumns, keyColumns, rows);
}
