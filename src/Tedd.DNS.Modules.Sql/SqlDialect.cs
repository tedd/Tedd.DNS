using System.Data;
using System.Data.Common;
using System.Text;
using System.Text.RegularExpressions;

namespace Tedd.DNS.Modules.Sql;

/// <summary>The data type of a column of the storage tables. A dialect maps each value to a type of its database.</summary>
public enum SqlColumnType
{
    /// <summary>A name or a key of at most <see cref="SqlColumn.Length"/> characters. The comparison is binary (case-sensitive).</summary>
    Name,
    /// <summary>Text without a length limit.</summary>
    Text,
    /// <summary>Text without a length limit with a binary (case-sensitive) comparison.</summary>
    BinaryText,
    /// <summary>Octets of at most <see cref="SqlColumn.Length"/> bytes, usable in a primary key or index.</summary>
    BinaryKey,
    /// <summary>Octets without a length limit.</summary>
    Blob,
    /// <summary>A 32-bit integer.</summary>
    Int32,
    /// <summary>A 64-bit integer.</summary>
    Int64,
    /// <summary>True or false.</summary>
    Boolean,
    /// <summary>A 64-bit number that the database assigns in ascending order. The column is the primary key of its table.</summary>
    Identity,
}

/// <summary>A column of a storage table. All columns are NOT NULL.</summary>
/// <param name="Length">The maximum length of a <see cref="SqlColumnType.Name"/> (characters) or <see cref="SqlColumnType.BinaryKey"/> (octets) column.</param>
public sealed record SqlColumn(string Name, SqlColumnType Type, int Length = 0);

/// <summary>An index of a storage table.</summary>
public sealed record SqlIndex(string Name, bool Unique, params string[] Columns);

/// <summary>A storage table.</summary>
/// <param name="PrimaryKey">The primary key columns. Empty for a table with a <see cref="SqlColumnType.Identity"/> column.</param>
public sealed record SqlTable(string Name, IReadOnlyList<SqlColumn> Columns, IReadOnlyList<string> PrimaryKey, IReadOnlyList<SqlIndex> Indexes);

/// <summary>
/// The SQL text that differs between the databases: identifier quoting, parameter naming, column types, table creation,
/// row limits, multi-row INSERT, and upsert.
/// </summary>
/// <remarks>
/// Statements name their parameters after the columns. A parameter that all rows of a statement share has the column name
/// (<c>store</c>); a parameter of row <c>i</c> has the column name and the row number (<c>k0</c>, <c>v0</c>, <c>k1</c>, ...).
/// </remarks>
public abstract partial class SqlDialect
{
    /// <summary>The maximum number of parameters of one statement.</summary>
    public abstract int MaxParameters { get; }

    /// <summary>The maximum number of rows of one multi-row INSERT statement.</summary>
    public virtual int MaxRowsPerStatement => 1000;

    /// <summary>
    /// True for a database that ignores spaces at the end when it compares text, also with a binary collation. Such a database
    /// cannot hold the keys "a" and "a " together, so the module refuses a key that ends with a space.
    /// </summary>
    public virtual bool IgnoresTrailingSpaces => false;

    /// <summary>
    /// False for a database whose text type cannot hold the character U+0000. The module then refuses a value with that
    /// character before it opens a connection.
    /// </summary>
    public virtual bool AcceptsNulCharacter => true;

    /// <summary>
    /// True when the ADO.NET provider truncates a <see cref="byte"/>[] parameter at offset 0 to <see cref="DbParameter.Size"/>,
    /// allowing sliced pooled buffers to be passed without copying.
    /// </summary>
    public virtual bool SupportsBinaryParameterSize => false;

    /// <summary>The isolation level of the write transactions.</summary>
    public virtual IsolationLevel WriteIsolationLevel => IsolationLevel.ReadCommitted;

    /// <summary>Puts the quote characters of the database around an identifier.</summary>
    public abstract string QuoteIdentifier(string identifier);

    /// <summary>The parameter marker for a parameter name, in the statement text and in <see cref="DbParameter.ParameterName"/>.</summary>
    public virtual string ParameterName(string name) => "@" + name;

    /// <summary>The statements that create the table and its indexes if they do not exist.</summary>
    public abstract IReadOnlyList<string> CreateTable(SqlTable table);

    /// <summary>The statements that enable table/index compression on existing tables where supported. Empty if none.</summary>
    public virtual IReadOnlyList<string> EnsureCompression(IReadOnlyList<SqlTable> tables) => [];

    /// <summary>Short description of what <see cref="Maintenance"/> performs for this database.</summary>
    public virtual string MaintenanceDescription => "Performs database maintenance.";

    /// <summary>The statements that perform periodic database maintenance (vacuum, index rebuild, statistics update, etc.) outside a transaction.</summary>
    public virtual IReadOnlyList<string> Maintenance(IReadOnlyList<SqlTable> tables) => [];

    /// <summary>The column type with its collation. For <see cref="SqlColumnType.Identity"/>: with the auto-increment and primary key clauses.</summary>
    protected abstract string ColumnType(SqlColumn column);

    /// <summary>Limits a statement that starts with <c>SELECT </c> to its first rows.</summary>
    public virtual string Limit(string select, int rows) => $"{select} LIMIT {rows}";

    /// <summary>Sets provider-specific properties of a parameter, for example the size. The value is set before the call.</summary>
    public virtual void ConfigureParameter(DbParameter parameter, SqlColumnType type)
    {
    }

    /// <summary>
    /// A statement that inserts rows. The database must assign the identity values in the order of the rows.
    /// </summary>
    /// <param name="sharedColumns">The columns that have the same value in all rows.</param>
    /// <param name="rowColumns">The columns that have one value for each row.</param>
    public virtual string InsertRows(string table, IReadOnlyList<string> sharedColumns, IReadOnlyList<string> rowColumns, int rows)
    {
        StringBuilder sql = new();
        AppendInsertHead(sql, table, sharedColumns, rowColumns);
        sql.Append(" VALUES ");
        AppendRows(sql, sharedColumns, rowColumns, rows, null);
        return sql.ToString();
    }

    /// <summary>
    /// A statement that inserts rows, and replaces the other columns of a row that has the same values in the key columns.
    /// The rows of one statement must have different keys.
    /// </summary>
    /// <param name="keyColumns">The columns of the primary key or of a unique index.</param>
    public abstract string Upsert(string table, IReadOnlyList<string> sharedColumns, IReadOnlyList<string> rowColumns, IReadOnlyList<SqlColumn> keyColumns, int rows);

    /// <summary>
    /// An upsert in the syntax of SQLite and PostgreSQL: <c>INSERT ... ON CONFLICT (keys) DO UPDATE SET column = excluded.column</c>.
    /// </summary>
    protected string UpsertOnConflict(string table, IReadOnlyList<string> sharedColumns, IReadOnlyList<string> rowColumns, IReadOnlyList<SqlColumn> keyColumns, int rows)
    {
        string[] keyNames = [.. keyColumns.Select(static k => k.Name)];
        StringBuilder sql = new();
        AppendInsertHead(sql, table, sharedColumns, rowColumns);
        sql.Append(" VALUES ");
        AppendRows(sql, sharedColumns, rowColumns, rows, null);
        sql.Append(" ON CONFLICT (");
        AppendColumns(sql, keyNames);
        sql.Append(") DO UPDATE SET ");
        bool first = true;
        foreach (string column in sharedColumns.Concat(rowColumns).Except(keyNames))
        {
            if (!first) sql.Append(", ");
            first = false;
            sql.Append(QuoteIdentifier(column)).Append(" = excluded.").Append(QuoteIdentifier(column));
        }
        return sql.ToString();
    }

    /// <summary>
    /// Converts a statement template: <c>[name]</c> becomes a quoted identifier and <c>@name</c> becomes a parameter marker.
    /// </summary>
    public string Format(string template) => TemplateToken().Replace(template, match =>
        match.Groups[1].Success ? QuoteIdentifier(match.Groups[1].Value) : ParameterName(match.Groups[2].Value));

    [GeneratedRegex(@"\[(\w+)\]|@(\w+)")]
    private static partial Regex TemplateToken();

    /// <summary>Appends <c>INSERT INTO table (columns)</c>.</summary>
    protected void AppendInsertHead(StringBuilder sql, string table, IReadOnlyList<string> sharedColumns, IReadOnlyList<string> rowColumns)
    {
        sql.Append("INSERT INTO ").Append(QuoteIdentifier(table)).Append(" (");
        AppendColumns(sql, sharedColumns.Concat(rowColumns));
        sql.Append(')');
    }

    /// <summary>Appends the quoted column names with commas.</summary>
    protected void AppendColumns(StringBuilder sql, IEnumerable<string> columns, string prefix = "")
    {
        bool first = true;
        foreach (string column in columns)
        {
            if (!first) sql.Append(", ");
            first = false;
            sql.Append(prefix).Append(QuoteIdentifier(column));
        }
    }

    /// <summary>Appends <c>(markers), (markers), ...</c> for the rows.</summary>
    /// <param name="rowNumber">Not null: each row starts with the value of this function (a literal row number).</param>
    protected void AppendRows(StringBuilder sql, IReadOnlyList<string> sharedColumns, IReadOnlyList<string> rowColumns, int rows, Func<int, string>? rowNumber)
    {
        for (int row = 0; row < rows; row++)
        {
            if (row > 0) sql.Append(", ");
            sql.Append('(');
            bool first = true;
            if (rowNumber is not null)
            {
                sql.Append(rowNumber(row));
                first = false;
            }
            foreach (string column in sharedColumns)
            {
                if (!first) sql.Append(", ");
                first = false;
                sql.Append(ParameterName(column));
            }
            foreach (string column in rowColumns)
            {
                if (!first) sql.Append(", ");
                first = false;
                sql.Append(ParameterName(RowParameter(column, row)));
            }
            sql.Append(')');
        }
    }

    /// <summary>Appends the column definitions and the primary key of a CREATE TABLE statement, without the parentheses.</summary>
    protected void AppendColumnDefinitions(StringBuilder sql, SqlTable table)
    {
        bool first = true;
        foreach (SqlColumn column in table.Columns)
        {
            if (!first) sql.Append(", ");
            first = false;
            sql.Append(QuoteIdentifier(column.Name)).Append(' ').Append(ColumnType(column));
            if (column.Type != SqlColumnType.Identity) sql.Append(" NOT NULL");
        }
        if (table.PrimaryKey.Count > 0)
        {
            sql.Append(", CONSTRAINT ").Append(QuoteIdentifier("pk_" + table.Name)).Append(" PRIMARY KEY (");
            AppendColumns(sql, table.PrimaryKey);
            sql.Append(')');
            AppendPrimaryKeyOptions(sql);
        }
    }

    /// <summary>Appends optional clauses after a table-level <c>PRIMARY KEY (...)</c> constraint (for example compression options).</summary>
    protected virtual void AppendPrimaryKeyOptions(StringBuilder sql)
    {
    }

    /// <summary>The name of the parameter of a row column: the column name and the row number.</summary>
    public static string RowParameter(string column, int row) => column + row.ToString(System.Globalization.CultureInfo.InvariantCulture);
}
