using System.Data.Common;
using Microsoft.Data.Sqlite;
using Tedd.DNS.Modular;
using Tedd.DNS.Modules.Sql;

namespace Tedd.DNS.Modules.Sqlite;

/// <summary>The storage module for one SQLite database file.</summary>
/// <remarks>
/// <para>The configuration string is a SQLite connection string (Microsoft.Data.Sqlite.Core backed by Tedd.SQLite3), or the path of the database file (a text
/// without <c>=</c>). The directory and the file are created if they do not exist.</para>
/// <para>The database uses the write-ahead log, and each connection waits up to <see cref="BusyTimeoutMilliseconds"/> for a
/// lock. Several processes on the same computer can therefore use the file at the same time. The write-ahead log does not
/// work on a network file system; a cluster of several computers needs one of the server databases.</para>
/// <para>Names and keys are case-sensitive.</para>
/// </remarks>
[DnsIoModule("sqlite")]
public sealed class SqliteIoModule : SqlIoModule
{
    private static int _providerRegistered;

    static SqliteIoModule() => EnsureProviderRegistered();

    /// <summary>Ensures that the managed <c>Tedd.SQLite3</c> provider is registered with SQLitePCLRaw.</summary>
    public static void EnsureProviderRegistered()
    {
        if (Interlocked.Exchange(ref _providerRegistered, 1) == 0)
            SQLitePCL.raw.SetProvider(new Tedd.SQLite3.PCLRaw.SQLite3Provider());
    }

    /// <summary>The time that a connection waits for the lock of another connection, in milliseconds.</summary>
    public const int BusyTimeoutMilliseconds = 30_000;

    /// <inheritdoc />
    public override string Name => "sqlite";

    /// <inheritdoc />
    protected override SqlDialect Dialect => SqliteDialect.Instance;

    // Microsoft.Data.Sqlite.SqliteDataReader.GetBytes routes through GetStream -> sqlite3_table_column_metadata,
    // which is not implemented by Tedd.SQLite3.PCLRaw; GetValue reads sqlite3_column_blob directly.
    /// <inheritdoc />
    protected override bool SupportsPooledGetBytes => false;

    /// <inheritdoc />
    protected override string GetConnectionString(string configuration)
    {
        SqliteConnectionStringBuilder builder = configuration.Contains('=')
            ? new SqliteConnectionStringBuilder(configuration)
            : new SqliteConnectionStringBuilder { DataSource = configuration.Trim() };
        string source = builder.DataSource;
        if (string.IsNullOrWhiteSpace(source) || builder.Mode == SqliteOpenMode.Memory || source.Contains(":memory:", StringComparison.OrdinalIgnoreCase) || source.Contains("mode=memory", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("The SQLite storage module needs a database file. Each connection to an in-memory database has its own empty database.", nameof(configuration));

        if (!source.StartsWith("file:", StringComparison.OrdinalIgnoreCase) && builder.Mode == SqliteOpenMode.ReadWriteCreate
            && Path.GetDirectoryName(Path.GetFullPath(source)) is { Length: > 0 } directory)
            Directory.CreateDirectory(directory);
        return builder.ToString();
    }

    /// <inheritdoc />
    protected override DbConnection CreateConnection(string connectionString) => new SqliteConnection(connectionString);

    /// <inheritdoc />
    protected override async ValueTask OnConnectionOpenedAsync(DbConnection connection, CancellationToken cancellationToken)
    {
        if (connection is SqliteConnection { Handle: { } handle })
        {
            // Match standard -DSQLITE_DQS=0 behavior: double-quoted tokens are identifiers, not string literals.
            const int SqliteDbConfigDqsDml = 1013;
            const int SqliteDbConfigDqsDdl = 1014;
            SQLitePCL.raw.sqlite3_db_config(handle, SqliteDbConfigDqsDml, 0, out _);
            SQLitePCL.raw.sqlite3_db_config(handle, SqliteDbConfigDqsDdl, 0, out _);
        }

        // The setting belongs to the connection, and a connection from the pool can be new.
        DbCommand command = connection.CreateCommand();
        await using (command.ConfigureAwait(false))
        {
            command.CommandText = $"PRAGMA busy_timeout = {BusyTimeoutMilliseconds}";
            await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <inheritdoc />
    protected override async ValueTask OnInitializingAsync(DbConnection connection, CancellationToken cancellationToken)
    {
        // The journal mode is stored in the database file. Readers do not block the writer in this mode.
        DbCommand command = connection.CreateCommand();
        await using (command.ConfigureAwait(false))
        {
            command.CommandText = "PRAGMA journal_mode = WAL";
            await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <inheritdoc />
    protected override bool IsUniqueViolation(DbException exception) => exception is SqliteException { SqliteErrorCode: 19 };

    // The driver and the busy timeout already wait for locks. A second level of attempts would only multiply the wait.
    /// <inheritdoc />
    protected override bool IsTransient(DbException exception) => false;

    /// <summary>Closes the idle connections of the pool, so that the database file is not in use after the last module is disposed.</summary>
    protected override ValueTask DisposeCoreAsync()
    {
        if (ConnectionString is { } connectionString)
        {
            using SqliteConnection connection = new(connectionString);
            SqliteConnection.ClearPool(connection);
        }
        return ValueTask.CompletedTask;
    }
}
