using System.Buffers;
using System.Collections.Concurrent;
using System.Data.Common;
using System.Globalization;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Tedd.DNS.Modular;

namespace Tedd.DNS.Modules.Sql;

/// <summary>
/// The storage module for SQL databases, over <see cref="System.Data.Common"/>. A derived class gives the connection type,
/// the <see cref="SqlDialect"/>, and the classification of the provider errors.
/// </summary>
/// <remarks>
/// <para>Tables: <c>dns_config(k, v)</c>, <c>dns_script(name, code, enabled, sort_order, read_only, modified)</c>,
/// <c>dns_store(id, name)</c>, <c>dns_kv(id, store_id, k, v)</c>, <c>dns_list(id, store_id, v)</c>,
/// <c>dns_sync(name, version)</c>, <c>dns_cache(store_id, k, stored_at, expires_at, v, version)</c>, and
/// <c>dns_querylog(id, written_at, records, data)</c>.</para>
/// <para>Each operation takes one connection from the pool of the driver. Each change runs in one transaction that first
/// increments the synchronization token of the changed data. The token row is therefore also the lock that puts the writers
/// of one store in sequence, on one server and in a cluster.</para>
/// <para>All values go to the database as parameters.</para>
/// </remarks>
public abstract class SqlIoModule : IDnsIoModule, IDnsCacheStore, IDnsMaintenanceStore
{
    private const int QueryLogPageSize = 64;
    private const int MaxAttempts = 8;
    private const int BulkCommandTimeoutSeconds = 600;
    private const int MaintenanceCommandTimeoutSeconds = 3600;
    /// <summary>The bulk statements stay below this number of text characters, so that a statement does not exceed a packet limit of the server.</summary>
    private const int MaxCharactersPerStatement = 1 << 20;
    private const int BulkInsertThreshold = 5000;

    private const string StoreTable = "dns_store";
    private const string KvTable = "dns_kv";
    private const string ListTable = "dns_list";
    private static readonly string[] StoreIdColumn = ["store_id"];
    private static readonly string[] KvRowColumns = ["k", "v"];
    private static readonly SqlColumn[] KvKeyColumns = [new("store_id", SqlColumnType.Int64), new("k", SqlColumnType.Name)];
    private static readonly SqlColumnType[] KvRowTypes = [SqlColumnType.Name, SqlColumnType.Text];
    private static readonly string[] ListRowColumns = ["v"];
    private const string CacheTable = "dns_cache";
    /// <summary>The number of rows of one read of the shared cache.</summary>
    private const int CachePageSize = 10_000;
    private static readonly string[] CacheSharedColumns = ["version"];
    private static readonly string[] CacheRowColumns = ["store_id", "k", "stored_at", "expires_at", "v"];
    private static readonly SqlColumn[] CacheKeyColumns = [new("store_id", SqlColumnType.Int64), new("k", SqlColumnType.BinaryKey)];
    private static readonly SqlColumnType[] CacheRowTypes = [SqlColumnType.Int64, SqlColumnType.BinaryKey, SqlColumnType.Int64, SqlColumnType.Int64, SqlColumnType.Blob];
    private static readonly SqlColumnType[] ListRowTypes = [SqlColumnType.BinaryText];

    /// <summary>The tables of the module. <see cref="SqlDialect.CreateTable"/> gives the statements that create a table.</summary>
    public static IReadOnlyList<SqlTable> Schema => Tables;

    private static readonly SqlTable KvTableDef = new(KvTable,
    [
        new("id", SqlColumnType.Identity), new("store_id", SqlColumnType.Int64),
        new("k", SqlColumnType.Name, DnsStoreNames.MaxKeyLength), new("v", SqlColumnType.Text),
    ], [], [new("ux_dns_kv", true, "store_id", "k")]);

    private static readonly SqlTable ListTableDef = new(ListTable,
    [
        new("id", SqlColumnType.Identity), new("store_id", SqlColumnType.Int64), new("v", SqlColumnType.BinaryText),
    ], [], [new("ix_dns_list", false, "store_id", "id")]);

    private static readonly SqlTable CacheTableDef = new(CacheTable,
    [
        new("store_id", SqlColumnType.Int64), new("k", SqlColumnType.BinaryKey, DnsStoreNames.MaxKeyLength),
        new("stored_at", SqlColumnType.Int64), new("expires_at", SqlColumnType.Int64), new("v", SqlColumnType.Blob), new("version", SqlColumnType.Int64),
    ], ["store_id", "k"], [new("ix_dns_cache_version", false, "version"), new("ix_dns_cache_expires", false, "expires_at")]);

    private static readonly SqlTable[] Tables =
    [
        new("dns_config", [new("k", SqlColumnType.Name, DnsStoreNames.MaxKeyLength), new("v", SqlColumnType.Text)], ["k"], []),
        new("dns_script",
        [
            new("name", SqlColumnType.Name, DnsStoreNames.MaxNameLength), new("code", SqlColumnType.Text), new("enabled", SqlColumnType.Boolean),
            new("sort_order", SqlColumnType.Int32), new("read_only", SqlColumnType.Boolean), new("modified", SqlColumnType.Int64),
        ], ["name"], []),
        new(StoreTable,
        [
            new("id", SqlColumnType.Identity), new("name", SqlColumnType.Name, DnsStoreNames.MaxNameLength),
        ], [], [new("ux_dns_store_name", true, "name")]),
        KvTableDef,
        ListTableDef,
        // A token name is a store name with the prefix "kv:" or "list:".
        new("dns_sync", [new("name", SqlColumnType.Name, DnsStoreNames.MaxNameLength + 12), new("version", SqlColumnType.Int64)], ["name"], []),
        // The shared response cache: one row for each cache and key. The version is that of the token "cache" at the write.
        CacheTableDef,
        new("dns_querylog",
        [
            new("id", SqlColumnType.Identity), new("written_at", SqlColumnType.Int64), new("records", SqlColumnType.Int32), new("data", SqlColumnType.Blob),
        ], [], [new("ix_dns_querylog", false, "written_at")]),
    ];

    private readonly ConcurrentDictionary<(string Table, bool Upsert, int Rows), string> _rowStatements = new();
    private readonly ConcurrentDictionary<(string Statement, int Count), string> _inStatements = new();
    private readonly ConcurrentDictionary<string, string[]> _formattedRowParameters = new(StringComparer.Ordinal);
    private volatile State? _state;
    private int _disposed;

    /// <inheritdoc />
    public abstract string Name { get; }

    /// <summary>The SQL dialect of the database.</summary>
    protected abstract SqlDialect Dialect { get; }

    /// <summary>The connection string from <see cref="InitializeAsync"/>, or null before that call.</summary>
    protected string? ConnectionString => _state?.ConnectionString;

    /// <summary>Creates a closed connection of the driver.</summary>
    protected abstract DbConnection CreateConnection(string connectionString);

    /// <summary>Converts the configuration string of the module to the connection string of the driver.</summary>
    protected virtual string GetConnectionString(string configuration) => configuration;

    /// <summary>Runs after each open of a connection, for settings that belong to the connection.</summary>
    protected virtual ValueTask OnConnectionOpenedAsync(DbConnection connection, CancellationToken cancellationToken) => ValueTask.CompletedTask;

    /// <summary>Runs in <see cref="InitializeAsync"/> before the tables are created, for settings that belong to the database.</summary>
    protected virtual ValueTask OnInitializingAsync(DbConnection connection, CancellationToken cancellationToken) => ValueTask.CompletedTask;

    /// <summary>True for the error of a duplicate value in a primary key or a unique index.</summary>
    protected abstract bool IsUniqueViolation(DbException exception);

    /// <summary>True for an error that goes away when the transaction runs again, for example a deadlock.</summary>
    protected virtual bool IsTransient(DbException exception) => exception.IsTransient;

    /// <summary>
    /// A fast path of the driver for the insert of many rows into <c>dns_kv</c> or <c>dns_list</c>. The rows must get their
    /// identity values in the given order.
    /// </summary>
    /// <param name="rowColumns">The columns after <c>store_id</c>.</param>
    /// <param name="rows">One list of values for each column of <paramref name="rowColumns"/>.</param>
    /// <returns>False if the module has no fast path. The caller then uses multi-row INSERT statements.</returns>
    protected virtual ValueTask<bool> TryBulkInsertAsync(DbConnection connection, DbTransaction transaction, string table, long storeId,
        IReadOnlyList<string> rowColumns, IReadOnlyList<IReadOnlyList<string>> rows, CancellationToken cancellationToken) => ValueTask.FromResult(false);

    /// <summary>Runs one time when the module is disposed.</summary>
    protected virtual ValueTask DisposeCoreAsync() => ValueTask.CompletedTask;

    /// <summary>Ensures compression is enabled on existing tables where supported. Called during <see cref="InitializeAsync"/> after tables exist.</summary>
    protected virtual async ValueTask EnsureCompressionAsync(DbConnection connection, CancellationToken cancellationToken)
    {
        IReadOnlyList<string> statements = Dialect.EnsureCompression(Tables);
        foreach (string sql in statements)
        {
            DbCommand command = connection.CreateCommand();
            await using (command.ConfigureAwait(false))
            {
                command.CommandText = sql;
                command.CommandTimeout = BulkCommandTimeoutSeconds;
                await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            }
        }
    }

    // ----- Life cycle -----

    /// <summary>Creates the tables that do not exist. The call can be repeated.</summary>
    /// <param name="configuration">The connection string.</param>
    public async ValueTask InitializeAsync(string configuration, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(configuration);
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        SqlDialect dialect = Dialect;
        State state = new(GetConnectionString(configuration), dialect, new Statements(dialect), new ConcurrentDictionary<string, (long Id, object Boxed)>(StringComparer.Ordinal));
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                DbConnection connection = await OpenAsync(state, cancellationToken).ConfigureAwait(false);
                await using (connection.ConfigureAwait(false))
                {
                    await OnInitializingAsync(connection, cancellationToken).ConfigureAwait(false);
                    Session session = new(state, connection, null, cancellationToken);
                    foreach (SqlTable table in Tables)
                        foreach (string statement in dialect.CreateTable(table))
                            await session.ExecuteAsync(statement, []).ConfigureAwait(false);
                    await UpgradeSchemaAsync(session, dialect).ConfigureAwait(false);
                    await EnsureCompressionAsync(connection, cancellationToken).ConfigureAwait(false);
                }
                break;
            }
            // Two servers that start at the same time can both try to create a table. The statements are safe to repeat.
            catch (DbException) when (attempt < 4)
            {
                await Task.Delay(100 * attempt, cancellationToken).ConfigureAwait(false);
            }
        }
        _state = state;
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        await DisposeCoreAsync().ConfigureAwait(false);
        GC.SuppressFinalize(this);
    }

    // ----- Configuration -----

    /// <inheritdoc />
    public ValueTask<IReadOnlyDictionary<string, string>> GetConfigAsync(CancellationToken cancellationToken = default) =>
        RunAsync<IReadOnlyDictionary<string, string>>(async session =>
        {
            Dictionary<string, string> result = new(StringComparer.Ordinal);
            foreach ((string key, string value) in await session.QueryAsync(session.Sql.ConfigSelect, [], r => (r.GetString(0), r.GetString(1))).ConfigureAwait(false))
                result[key] = value;
            return result;
        }, cancellationToken);

    /// <inheritdoc />
    public async ValueTask SetConfigAsync(string key, string? value, CancellationToken cancellationToken = default)
    {
        ValidateKey(key);
        if (value is not null) ValidateText(value);
        await WriteAsync(DnsSyncTokens.Config, async session =>
        {
            if (value is null)
                return (await session.ExecuteAsync(session.Sql.ConfigDelete, [new("k", SqlColumnType.Name, key)]).ConfigureAwait(false) > 0, 0);
            await session.ExecuteAsync(session.Sql.ConfigUpsert, [new("k0", SqlColumnType.Name, key), new("v0", SqlColumnType.Text, value)]).ConfigureAwait(false);
            return (true, 0);
        }, cancellationToken).ConfigureAwait(false);
    }

    // ----- Scripts -----

    /// <summary>Reads all scripts, in the order of <see cref="DnsScriptSource.Order"/> and then of the name (ordinal).</summary>
    public ValueTask<IReadOnlyList<DnsScriptSource>> GetScriptsAsync(CancellationToken cancellationToken = default) =>
        RunAsync<IReadOnlyList<DnsScriptSource>>(async session =>
        {
            List<DnsScriptSource> scripts = await session.QueryAsync(session.Sql.ScriptSelect, [], r => new DnsScriptSource(r.GetString(0), r.GetString(1),
                Convert.ToBoolean(r.GetValue(2), CultureInfo.InvariantCulture), r.GetInt32(3), Convert.ToBoolean(r.GetValue(4), CultureInfo.InvariantCulture), r.GetInt64(5))).ConfigureAwait(false);
            scripts.Sort(static (a, b) => a.Order != b.Order ? a.Order.CompareTo(b.Order) : string.CompareOrdinal(a.Name, b.Name));
            return scripts;
        }, cancellationToken);

    /// <summary>Adds or replaces the script with the same name. <see cref="DnsScriptSource.Modified"/> is set to the current time.</summary>
    public async ValueTask SaveScriptAsync(DnsScriptSource script, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(script);
        DnsStoreNames.Validate(script.Name, "script");
        if (script.Code is null) throw new ArgumentException("The script has no code.", nameof(script));
        ValidateText(script.Code);
        await WriteAsync(DnsSyncTokens.Scripts, async session =>
        {
            await session.ExecuteAsync(session.Sql.ScriptUpsert,
            [
                new("name0", SqlColumnType.Name, script.Name), new("code0", SqlColumnType.Text, script.Code), new("enabled0", SqlColumnType.Boolean, script.Enabled),
                new("sort_order0", SqlColumnType.Int32, script.Order), new("read_only0", SqlColumnType.Boolean, script.ReadOnly),
                new("modified0", SqlColumnType.Int64, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()),
            ]).ConfigureAwait(false);
            return (true, 0);
        }, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async ValueTask<bool> DeleteScriptAsync(string name, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(name, "script");
        return await WriteAsync(DnsSyncTokens.Scripts, async session =>
        {
            bool deleted = await session.ExecuteAsync(session.Sql.ScriptDelete, [new("name", SqlColumnType.Name, name)]).ConfigureAwait(false) > 0;
            return (deleted, deleted);
        }, cancellationToken).ConfigureAwait(false);
    }

    // ----- Key-value stores -----

    /// <summary>The names of the stores that have one key or more, in ordinal order.</summary>
    public ValueTask<IReadOnlyList<string>> GetKeyValueStoresAsync(CancellationToken cancellationToken = default) =>
        RunAsync<IReadOnlyList<string>>(async session => await session.QueryAsync(session.Sql.KvStores, [], r => r.GetString(0)).ConfigureAwait(false), cancellationToken);

    /// <summary>Reads all keys of the store in the order of the row identifiers.</summary>
    public ValueTask<IReadOnlyList<KeyValueEntry>> GetKeyValuesAsync(string store, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        return RunAsync<IReadOnlyList<KeyValueEntry>>(async session =>
        {
            long? storeId = await TryGetStoreIdAsync(session, store).ConfigureAwait(false);
            if (storeId is null) return [];
            return await session.QueryAsync(session.Sql.KvSelect,
                [new("store_id", SqlColumnType.Int64, storeId.Value)], r => new KeyValueEntry(r.GetInt64(0), r.GetString(1), r.GetString(2))).ConfigureAwait(false);
        }, cancellationToken);
    }

    /// <inheritdoc />
    public ValueTask<string?> GetValueAsync(string store, string key, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        ValidateKey(key);
        return RunAsync(async session =>
        {
            long? storeId = await TryGetStoreIdAsync(session, store).ConfigureAwait(false);
            if (storeId is null) return null;
            List<string> rows = await session.QueryAsync(session.Sql.KvGet, [new("store_id", SqlColumnType.Int64, storeId.Value), new("k", SqlColumnType.Name, key)], r => r.GetString(0)).ConfigureAwait(false);
            return rows.Count > 0 ? rows[0] : null;
        }, cancellationToken);
    }

    /// <inheritdoc />
    public async ValueTask SetValueAsync(string store, string key, string value, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        ValidateKey(key);
        ArgumentNullException.ThrowIfNull(value);
        ValidateText(value);
        long storeId = await GetOrCreateStoreIdAsync(store, cancellationToken).ConfigureAwait(false);
        await WriteAsync(DnsSyncTokens.ForKeyValue(store), async session =>
        {
            await session.ExecuteAsync(GetRowStatement(session.State, KvTable, upsert: true, 1),
                [new("store_id", SqlColumnType.Int64, storeId), new("k0", SqlColumnType.Name, key), new("v0", SqlColumnType.Text, value)]).ConfigureAwait(false);
            return (true, 0);
        }, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Adds or replaces many keys in one transaction. For a key that occurs more than one time, the last value is stored.</summary>
    /// <param name="replaceStore">True: the store has exactly the given keys after the call. The rows get new identifiers.</param>
    public async ValueTask SetValuesAsync(string store, IEnumerable<KeyValuePair<string, string>> values, bool replaceStore = false, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        ArgumentNullException.ThrowIfNull(values);
        List<string> keys = [];
        List<string> texts = [];
        Dictionary<string, int> positions = new(StringComparer.Ordinal);
        foreach ((string key, string value) in values)
        {
            ValidateKey(key);
            if (value is null) throw new ArgumentException($"The value of the key '{key}' is null.", nameof(values));
            ValidateText(value);
            if (positions.TryGetValue(key, out int position)) texts[position] = value;
            else
            {
                positions.Add(key, keys.Count);
                keys.Add(key);
                texts.Add(value);
            }
        }
        if (keys.Count == 0 && !replaceStore) return;

        long? storeId = keys.Count > 0 ? await GetOrCreateStoreIdAsync(store, cancellationToken).ConfigureAwait(false) : null;
        IReadOnlyList<string>[] rows = [keys, texts];
        await WriteAsync(DnsSyncTokens.ForKeyValue(store), async session =>
        {
            long? id = storeId ?? await TryGetStoreIdAsync(session, store).ConfigureAwait(false);
            if (replaceStore && id is not null)
                await session.ExecuteAsync(session.Sql.KvDeleteStore, [new("store_id", SqlColumnType.Int64, id.Value)], BulkCommandTimeoutSeconds).ConfigureAwait(false);
            if (keys.Count > 0)
                await InsertRowsAsync(session, KvTable, id!.Value, KvRowColumns, KvRowTypes, rows, upsert: !replaceStore).ConfigureAwait(false);
            return (true, 0);
        }, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async ValueTask<bool> DeleteValueAsync(string store, string key, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        ValidateKey(key);
        return await WriteAsync(DnsSyncTokens.ForKeyValue(store), async session =>
        {
            long? storeId = await TryGetStoreIdAsync(session, store).ConfigureAwait(false);
            if (storeId is null) return (false, false);
            bool deleted = await session.ExecuteAsync(session.Sql.KvDelete, [new("store_id", SqlColumnType.Int64, storeId.Value), new("k", SqlColumnType.Name, key)]).ConfigureAwait(false) > 0;
            return (deleted, deleted);
        }, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Compares and changes the key in one transaction. The increment of the token of the store locks the token row first,
    /// so two servers cannot both read the old value.
    /// </summary>
    public async ValueTask<bool> CompareAndSetValueAsync(string store, string key, string? expected, string? value, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        ValidateKey(key);
        if (value is not null) ValidateText(value);
        long? storeId = value is not null ? await GetOrCreateStoreIdAsync(store, cancellationToken).ConfigureAwait(false) : null;
        return await WriteAsync(DnsSyncTokens.ForKeyValue(store), async session =>
        {
            long? id = storeId ?? await TryGetStoreIdAsync(session, store).ConfigureAwait(false);
            string? current = null;
            if (id is not null)
            {
                List<string> rows = await session.QueryAsync(session.Sql.KvGet, [new("store_id", SqlColumnType.Int64, id.Value), new("k", SqlColumnType.Name, key)], r => r.GetString(0)).ConfigureAwait(false);
                if (rows.Count > 0) current = rows[0];
            }
            if (!string.Equals(current, expected, StringComparison.Ordinal)) return (false, false);
            // A change to the value that the key has is not a change: the token keeps its version.
            if (string.Equals(current, value, StringComparison.Ordinal)) return (false, true);
            if (value is null) await session.ExecuteAsync(session.Sql.KvDelete, [new("store_id", SqlColumnType.Int64, id!.Value), new("k", SqlColumnType.Name, key)]).ConfigureAwait(false);
            else
                await session.ExecuteAsync(GetRowStatement(session.State, KvTable, upsert: true, 1),
                    [new("store_id", SqlColumnType.Int64, id!.Value), new("k0", SqlColumnType.Name, key), new("v0", SqlColumnType.Text, value)]).ConfigureAwait(false);
            return (true, true);
        }, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Removes all keys of the store. The synchronization token of the store remains and changes.</summary>
    public async ValueTask DeleteKeyValueStoreAsync(string store, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        await WriteAsync(DnsSyncTokens.ForKeyValue(store), async session =>
        {
            long? storeId = await TryGetStoreIdAsync(session, store).ConfigureAwait(false);
            if (storeId is not null)
                await session.ExecuteAsync(session.Sql.KvDeleteStore, [new("store_id", SqlColumnType.Int64, storeId.Value)], BulkCommandTimeoutSeconds).ConfigureAwait(false);
            return (true, 0);
        }, cancellationToken).ConfigureAwait(false);
    }

    // ----- Value lists -----

    /// <summary>The names of the lists that have one value or more, in ordinal order.</summary>
    public ValueTask<IReadOnlyList<string>> GetListStoresAsync(CancellationToken cancellationToken = default) =>
        RunAsync<IReadOnlyList<string>>(async session => await session.QueryAsync(session.Sql.ListStores, [], r => r.GetString(0)).ConfigureAwait(false), cancellationToken);

    /// <summary>Reads all values of the list in the order of insertion.</summary>
    public ValueTask<IReadOnlyList<ListEntry>> GetListAsync(string store, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        return RunAsync<IReadOnlyList<ListEntry>>(async session =>
        {
            long? storeId = await TryGetStoreIdAsync(session, store).ConfigureAwait(false);
            if (storeId is null) return [];
            return await session.QueryAsync(session.Sql.ListSelect,
                [new("store_id", SqlColumnType.Int64, storeId.Value)], r => new ListEntry(r.GetInt64(0), r.GetString(1))).ConfigureAwait(false);
        }, cancellationToken);
    }

    /// <summary>Streams all values of the list directly from the data reader without buffering a <see cref="ListEntry"/> list.</summary>
    public async ValueTask ReadListAsync<TState>(string store, TState state, DnsListUtf8Action<TState> onUtf8, DnsListStringAction<TState> onString, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        ArgumentNullException.ThrowIfNull(onUtf8);
        ArgumentNullException.ThrowIfNull(onString);
        await RunAsync(async session =>
        {
            long? storeId = await TryGetStoreIdAsync(session, store).ConfigureAwait(false);
            if (storeId is null) return 0;
            DbCommand command = session.CreateCommand(session.Sql.ListSelect, 0);
            await using (command.ConfigureAwait(false))
            {
                session.AddFormattedParameter(command, session.Sql.ParamStoreId, SqlColumnType.Int64, storeId.Value);
                DbDataReader reader = await command.ExecuteReaderAsync(session.CancellationToken).ConfigureAwait(false);
                await using (reader.ConfigureAwait(false))
                    while (await reader.ReadAsync(session.CancellationToken).ConfigureAwait(false))
                        onString(state, reader.GetString(1));
            }
            return 0;
        }, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public ValueTask<long> GetListCountAsync(string store, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        return RunAsync(async session =>
        {
            long? storeId = await TryGetStoreIdAsync(session, store).ConfigureAwait(false);
            if (storeId is null) return 0L;
            return Convert.ToInt64(
                await session.ScalarAsync(session.Sql.ListCount, [new("store_id", SqlColumnType.Int64, storeId.Value)]).ConfigureAwait(false), CultureInfo.InvariantCulture);
        }, cancellationToken);
    }

    /// <inheritdoc />
    public async ValueTask AddListValuesAsync(string store, IEnumerable<string> values, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        List<string> list = ValidateListValues(values);
        if (list.Count == 0) return;
        long storeId = await GetOrCreateStoreIdAsync(store, cancellationToken).ConfigureAwait(false);
        await WriteAsync(DnsSyncTokens.ForList(store), async session =>
        {
            await InsertRowsAsync(session, ListTable, storeId, ListRowColumns, ListRowTypes, [list], upsert: false).ConfigureAwait(false);
            return (true, 0);
        }, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Removes all rows that are equal (ordinal) to one of the values.</summary>
    /// <returns>The number of removed rows.</returns>
    public async ValueTask<int> RemoveListValuesAsync(string store, IEnumerable<string> values, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        HashSet<string> wanted = new(ValidateListValues(values), StringComparer.Ordinal);
        if (wanted.Count == 0) return 0;
        List<string> list = [.. wanted];
        return await WriteAsync(DnsSyncTokens.ForList(store), async session =>
        {
            long? storeId = await TryGetStoreIdAsync(session, store).ConfigureAwait(false);
            if (storeId is null) return (false, 0);
            int removed = await RemoveListRowsAsync(session, storeId.Value, wanted, list).ConfigureAwait(false);
            return (removed > 0, removed);
        }, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Removes and appends values in one transaction, with one increment of the token of the list.</summary>
    public async ValueTask<ListChange> ChangeListValuesAsync(string store, IEnumerable<string> remove, IEnumerable<string> add, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        HashSet<string> unwanted = new(ValidateListValues(remove), StringComparer.Ordinal);
        List<string> added = ValidateListValues(add);
        if (unwanted.Count == 0 && added.Count == 0) return default;
        long? storeId = added.Count > 0 ? await GetOrCreateStoreIdAsync(store, cancellationToken).ConfigureAwait(false) : null;
        List<string> removeList = [.. unwanted];
        return await WriteAsync(DnsSyncTokens.ForList(store), async session =>
        {
            long? id = storeId ?? await TryGetStoreIdAsync(session, store).ConfigureAwait(false);
            int removed = removeList.Count == 0 || id is null ? 0 : await RemoveListRowsAsync(session, id.Value, unwanted, removeList).ConfigureAwait(false);
            if (added.Count > 0)
                await InsertRowsAsync(session, ListTable, id!.Value, ListRowColumns, ListRowTypes, [added], upsert: false).ConfigureAwait(false);
            return (removed > 0 || added.Count > 0, new ListChange(removed, added.Count));
        }, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Deletes the rows of the list that are equal (ordinal) to one of the values. Runs in the transaction of the caller.</summary>
    /// <param name="list">The values of <paramref name="wanted"/> as a list.</param>
    private async ValueTask<int> RemoveListRowsAsync(Session session, long storeId, HashSet<string> wanted, List<string> list)
    {
        // The database selects the candidates and this code compares them ordinal, because the equality of a database
        // can be wider than ordinal equality (SQL Server and MySQL ignore spaces at the end).
        List<long> ids = [];
        int maxValues = Math.Min(500, session.State.Dialect.MaxParameters - 1);
        foreach ((int start, int count) in Chunks(maxValues, [list]))
        {
            Parameter[] parameters = new Parameter[count + 1];
            parameters[0] = new("store_id", SqlColumnType.Int64, storeId);
            for (int i = 0; i < count; i++) parameters[i + 1] = new(SqlDialect.RowParameter("v", i), SqlColumnType.BinaryText, list[start + i]);
            string sql = GetInStatement(session.State, "SELECT [id], [v] FROM [dns_list] WHERE [store_id] = @store_id AND [v] IN ", "v", count);
            foreach ((long id, string value) in await session.QueryAsync(sql, parameters, r => (r.GetInt64(0), r.GetString(1))).ConfigureAwait(false))
                if (wanted.Contains(value)) ids.Add(id);
        }

        int removed = 0;
        int maxIds = Math.Min(1000, session.State.Dialect.MaxParameters);
        for (int start = 0; start < ids.Count; start += maxIds)
        {
            int count = Math.Min(maxIds, ids.Count - start);
            Parameter[] parameters = new Parameter[count];
            for (int i = 0; i < count; i++) parameters[i] = new(SqlDialect.RowParameter("id", i), SqlColumnType.Int64, ids[start + i]);
            string sql = GetInStatement(session.State, "DELETE FROM [dns_list] WHERE [id] IN ", "id", count);
            removed += await session.ExecuteAsync(sql, parameters, BulkCommandTimeoutSeconds).ConfigureAwait(false);
        }
        return removed;
    }

    /// <summary>Replaces the full content of the list in one transaction. The values keep their order.</summary>
    public async ValueTask ReplaceListAsync(string store, IEnumerable<string> values, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        List<string> list = ValidateListValues(values);
        long? storeId = list.Count > 0 ? await GetOrCreateStoreIdAsync(store, cancellationToken).ConfigureAwait(false) : null;
        await WriteAsync(DnsSyncTokens.ForList(store), async session =>
        {
            long? id = storeId ?? await TryGetStoreIdAsync(session, store).ConfigureAwait(false);
            if (id is not null)
                await session.ExecuteAsync(session.Sql.ListDeleteStore, [new("store_id", SqlColumnType.Int64, id.Value)], BulkCommandTimeoutSeconds).ConfigureAwait(false);
            if (list.Count > 0)
                await InsertRowsAsync(session, ListTable, id!.Value, ListRowColumns, ListRowTypes, [list], upsert: false).ConfigureAwait(false);
            return (true, 0);
        }, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Removes all values of the list. The synchronization token of the list remains and changes.</summary>
    public async ValueTask DeleteListAsync(string store, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        await WriteAsync(DnsSyncTokens.ForList(store), async session =>
        {
            long? storeId = await TryGetStoreIdAsync(session, store).ConfigureAwait(false);
            if (storeId is not null)
                await session.ExecuteAsync(session.Sql.ListDeleteStore, [new("store_id", SqlColumnType.Int64, storeId.Value)], BulkCommandTimeoutSeconds).ConfigureAwait(false);
            return (true, 0);
        }, cancellationToken).ConfigureAwait(false);
    }

    // ----- Synchronization tokens -----

    /// <summary>Reads all tokens. The version of a token starts at 1 and increases by 1 for each change.</summary>
    public ValueTask<IReadOnlyList<SyncToken>> GetSyncTokensAsync(CancellationToken cancellationToken = default) =>
        RunAsync<IReadOnlyList<SyncToken>>(async session =>
            await session.QueryAsync(session.Sql.SyncSelect, [], r => new SyncToken(r.GetString(0), r.GetInt64(1))).ConfigureAwait(false), cancellationToken);

    /// <summary>Increments the version of a token, and creates the token with the version 1 if it does not exist.</summary>
    /// <param name="name">A name that <see cref="DnsStoreNames.IsValid"/> accepts, or the name of a store token (<c>kv:&lt;store&gt;</c>, <c>list:&lt;store&gt;</c>).</param>
    /// <returns>The new version.</returns>
    public async ValueTask<long> TouchSyncTokenAsync(string name, CancellationToken cancellationToken = default)
    {
        ValidateTokenName(name);
        return await WriteAsync(name, async session => (true, Convert.ToInt64(
            await session.ScalarAsync(session.Sql.SyncGet, [new("name", SqlColumnType.Name, name)]).ConfigureAwait(false), CultureInfo.InvariantCulture)), cancellationToken).ConfigureAwait(false);
    }

    // ----- Query log -----

    /// <inheritdoc />
    public async ValueTask AppendQueryLogAsync(long writtenAt, int recordCount, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(writtenAt);
        ArgumentOutOfRangeException.ThrowIfNegative(recordCount);
        await RunAsync(async session =>
        {
            byte[] octets;
            int binarySize = -1;
            if (MemoryMarshal.TryGetArray(data, out ArraySegment<byte> segment) && segment.Array is not null && segment.Offset == 0)
            {
                if (segment.Count == segment.Array.Length)
                {
                    octets = segment.Array;
                }
                else if (session.State.Dialect.SupportsBinaryParameterSize)
                {
                    octets = segment.Array;
                    binarySize = segment.Count;
                }
                else
                {
                    octets = data.ToArray();
                }
            }
            else
            {
                octets = data.ToArray();
            }

            DbCommand command = session.CreateCommand(session.Sql.QueryLogInsert);
            await using (command.ConfigureAwait(false))
            {
                session.AddParameter(command, new("written_at", SqlColumnType.Int64, writtenAt));
                session.AddParameter(command, new("records", SqlColumnType.Int32, recordCount));
                session.AddParameter(command, new("data", SqlColumnType.Blob, octets), binarySize);
                return await command.ExecuteNonQueryAsync(session.CancellationToken).ConfigureAwait(false);
            }
        }, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Reads the blocks with a flush time later than <paramref name="writtenAfter"/>, in the order of the flush time and then of
    /// the row identifier. <see cref="QueryLogBatch.Key"/> is the row identifier.
    /// </summary>
    /// <remarks>The blocks are read in pages. No connection is open while the caller handles a block.</remarks>
    public async IAsyncEnumerable<QueryLogBatch> ReadQueryLogAsync(long writtenAfter, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        long after = writtenAfter;
        long afterId = long.MaxValue;
        while (true)
        {
            long pageAfter = after, pageAfterId = afterId;
            List<(long Id, QueryLogBatch Batch)> page = await RunAsync(async session => await session.QueryAsync(session.Sql.QueryLogPage,
                [new("after", SqlColumnType.Int64, pageAfter), new("id", SqlColumnType.Int64, pageAfterId)],
                r =>
                {
                    long id = r.GetInt64(0);
                    return (id, new QueryLogBatch(id.ToString(CultureInfo.InvariantCulture), r.GetInt64(1), r.GetInt32(2), (byte[])r.GetValue(3)));
                }).ConfigureAwait(false), cancellationToken).ConfigureAwait(false);

            foreach ((_, QueryLogBatch batch) in page) yield return batch;
            if (page.Count < QueryLogPageSize) yield break;
            after = page[^1].Batch.WrittenAt;
            afterId = page[^1].Id;
        }
    }

    /// <inheritdoc />
    public async ValueTask<long> PurgeQueryLogAsync(long writtenBefore, CancellationToken cancellationToken = default) =>
        await RunAsync(async session => (long)await session.ExecuteAsync(session.Sql.QueryLogPurge,
            [new("before", SqlColumnType.Int64, writtenBefore)], BulkCommandTimeoutSeconds).ConfigureAwait(false), cancellationToken).ConfigureAwait(false);

    // ----- Shared response cache -----

    /// <summary>Upserts the rows in multi-row statements in one transaction, with one increment of the token "cache".</summary>
    public async ValueTask<long> WriteCacheAsync(IReadOnlyList<DnsCacheRow> rows, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(rows);
        // One statement must not have two rows with the same key: the last row of a key wins.
        Dictionary<(string, byte[]), int> positions = new(CacheKeyComparer.Instance);
        List<DnsCacheRow> unique = new(rows.Count);
        foreach (DnsCacheRow row in rows)
        {
            DnsStoreNames.Validate(row.Cache);
            DnsStoreNames.ValidateBinaryKey(row.Key);
            if (row.Response is null) throw new ArgumentException("A cached response is null.", nameof(rows));
            if (positions.TryGetValue((row.Cache, row.Key), out int position)) unique[position] = row;
            else
            {
                positions.Add((row.Cache, row.Key), unique.Count);
                unique.Add(row);
            }
        }
        if (unique.Count == 0) return 0;

        string? lastEnsuredCache = null;
        for (int i = 0; i < unique.Count; i++)
        {
            string cache = unique[i].Cache;
            if (!ReferenceEquals(cache, lastEnsuredCache))
            {
                await GetOrCreateStoreIdAsync(cache, cancellationToken).ConfigureAwait(false);
                lastEnsuredCache = cache;
            }
        }

        return await WriteAsync(DnsSyncTokens.Cache, async session =>
        {
            long version = Convert.ToInt64(await session.ScalarSingleParamAsync(session.Sql.SyncGet, session.Sql.ParamName, SqlColumnType.Name, DnsSyncTokens.Cache).ConfigureAwait(false), CultureInfo.InvariantCulture);
            object boxedVersion = version;
            SqlDialect dialect = session.State.Dialect;
            int maxRows = Math.Max(1, Math.Min(dialect.MaxRowsPerStatement, (dialect.MaxParameters - 1) / CacheRowColumns.Length));
            int neededRows = Math.Min(maxRows, unique.Count);
            string[] storeIdParams = GetFormattedRowParameters(dialect, CacheRowColumns[0], neededRows);
            string[] keyParams = GetFormattedRowParameters(dialect, CacheRowColumns[1], neededRows);
            string[] storedAtParams = GetFormattedRowParameters(dialect, CacheRowColumns[2], neededRows);
            string[] expiresAtParams = GetFormattedRowParameters(dialect, CacheRowColumns[3], neededRows);
            string[] responseParams = GetFormattedRowParameters(dialect, CacheRowColumns[4], neededRows);
            string versionParam = session.Sql.ParamVersion;
            ConcurrentDictionary<string, (long Id, object Boxed)> storeIds = session.State.StoreIds;
            string? lastCache = null;
            object? lastBoxedStoreId = null;
            long lastTs = 0;
            object? lastBoxedTs = null;

            DbCommand? activeCommand = null;
            DbParameter[]? activeParams = null;
            int activeCount = 0;
            try
            {
                int start = 0;
                while (start < unique.Count)
                {
                    int count = 0;
                    long characters = 0;
                    while (start + count < unique.Count && count < maxRows)
                    {
                        long size = unique[start + count].Key.Length + unique[start + count].Response.Length + 64;
                        if (count > 0 && characters + size > MaxCharactersPerStatement) break;
                        characters += size;
                        count++;
                    }
                    count = SelectBucketCount(count, maxRows);
                    if (count != activeCount)
                    {
                        if (activeCommand is not null) await activeCommand.DisposeAsync().ConfigureAwait(false);
                        string sql = _rowStatements.GetOrAdd((CacheTable, true, count), static (key, d) =>
                            d.Upsert(CacheTable, CacheSharedColumns, CacheRowColumns, CacheKeyColumns, key.Rows), dialect);
                        activeCommand = session.CreateCommand(sql, BulkCommandTimeoutSeconds);
                        activeParams = new DbParameter[count * 5];
                        activeCount = count;
                        session.AddFormattedParameter(activeCommand, versionParam, SqlColumnType.Int64, boxedVersion);
                        for (int row = 0; row < count; row++)
                        {
                            DnsCacheRow value = unique[start + row];
                            object boxedStoreId = GetCachedBoxedStoreId(storeIds, value.Cache, ref lastCache, ref lastBoxedStoreId);
                            int p = row * 5;
                            activeParams[p] = session.CreateFormattedParameter(activeCommand, storeIdParams[row], CacheRowTypes[0], boxedStoreId);
                            activeParams[p + 1] = session.CreateFormattedParameter(activeCommand, keyParams[row], CacheRowTypes[1], value.Key);
                            activeParams[p + 2] = session.CreateFormattedParameter(activeCommand, storedAtParams[row], CacheRowTypes[2], BoxTimestamp(value.StoredAt, ref lastTs, ref lastBoxedTs));
                            activeParams[p + 3] = session.CreateFormattedParameter(activeCommand, expiresAtParams[row], CacheRowTypes[3], BoxTimestamp(value.ExpiresAt, ref lastTs, ref lastBoxedTs));
                            activeParams[p + 4] = session.CreateFormattedParameter(activeCommand, responseParams[row], CacheRowTypes[4], value.Response);
                        }
                    }
                    else
                    {
                        DbParameter[] parameters = activeParams!;
                        for (int row = 0; row < count; row++)
                        {
                            DnsCacheRow value = unique[start + row];
                            object boxedStoreId = GetCachedBoxedStoreId(storeIds, value.Cache, ref lastCache, ref lastBoxedStoreId);
                            int p = row * 5;
                            parameters[p].Value = boxedStoreId;
                            parameters[p + 1].Value = value.Key;
                            dialect.ConfigureParameter(parameters[p + 1], CacheRowTypes[1]);
                            parameters[p + 2].Value = BoxTimestamp(value.StoredAt, ref lastTs, ref lastBoxedTs);
                            parameters[p + 3].Value = BoxTimestamp(value.ExpiresAt, ref lastTs, ref lastBoxedTs);
                            parameters[p + 4].Value = value.Response;
                            dialect.ConfigureParameter(parameters[p + 4], CacheRowTypes[4]);
                        }
                    }
                    await activeCommand!.ExecuteNonQueryAsync(session.CancellationToken).ConfigureAwait(false);
                    start += count;
                }
            }
            finally
            {
                if (activeCommand is not null) await activeCommand.DisposeAsync().ConfigureAwait(false);
            }
            return (true, version);
        }, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Upserts a zero-copy batch of cache rows in multi-row statements in one transaction, reusing commands, parameters,
    /// and pooled binary buffers (when supported by the dialect) to avoid per-row allocations.
    /// </summary>
    public async ValueTask<long> WriteCacheAsync(IDnsCacheWriteBatch rows, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(rows);
        int total = rows.Count;
        if (total == 0) return 0;
        if (!rows.KeysAreUnique)
        {
            var materialized = new DnsCacheRow[total];
            for (int i = 0; i < total; i++)
            {
                DnsCacheWriteRow row = rows.GetRow(i);
                materialized[i] = new DnsCacheRow(row.Cache, row.Key.ToArray(), row.StoredAt, row.ExpiresAt, row.Response.ToArray());
            }
            return await WriteCacheAsync(materialized, cancellationToken).ConfigureAwait(false);
        }

        string? lastEnsuredCache = null;
        for (int i = 0; i < total; i++)
        {
            string cache = ValidateWriteBatchRow(rows, i);
            if (!ReferenceEquals(cache, lastEnsuredCache))
            {
                await GetOrCreateStoreIdAsync(cache, cancellationToken).ConfigureAwait(false);
                lastEnsuredCache = cache;
            }
        }

        return await WriteAsync(DnsSyncTokens.Cache, async session =>
        {
            long version = Convert.ToInt64(await session.ScalarSingleParamAsync(session.Sql.SyncGet, session.Sql.ParamName, SqlColumnType.Name, DnsSyncTokens.Cache).ConfigureAwait(false), CultureInfo.InvariantCulture);
            object boxedVersion = version;
            SqlDialect dialect = session.State.Dialect;
            bool supportsBinarySize = dialect.SupportsBinaryParameterSize;
            int maxRows = Math.Max(1, Math.Min(dialect.MaxRowsPerStatement, (dialect.MaxParameters - 1) / CacheRowColumns.Length));
            int neededRows = Math.Min(maxRows, total);
            string[] storeIdParams = GetFormattedRowParameters(dialect, CacheRowColumns[0], neededRows);
            string[] keyParams = GetFormattedRowParameters(dialect, CacheRowColumns[1], neededRows);
            string[] storedAtParams = GetFormattedRowParameters(dialect, CacheRowColumns[2], neededRows);
            string[] expiresAtParams = GetFormattedRowParameters(dialect, CacheRowColumns[3], neededRows);
            string[] responseParams = GetFormattedRowParameters(dialect, CacheRowColumns[4], neededRows);
            string versionParam = session.Sql.ParamVersion;
            ConcurrentDictionary<string, (long Id, object Boxed)> storeIds = session.State.StoreIds;
            string? lastCache = null;
            object? lastBoxedStoreId = null;
            long lastTs = 0;
            object? lastBoxedTs = null;

            byte[]?[]? keyBufs = null;
            byte[]?[]? respBufs = null;
            if (supportsBinarySize)
            {
                keyBufs = ArrayPool<byte[]?>.Shared.Rent(neededRows);
                respBufs = ArrayPool<byte[]?>.Shared.Rent(neededRows);
                Array.Clear(keyBufs, 0, neededRows);
                Array.Clear(respBufs, 0, neededRows);
            }

            DbCommand? activeCommand = null;
            DbParameter[]? activeParams = null;
            int activeCount = 0;
            try
            {
                int start = 0;
                while (start < total)
                {
                    int count = 0;
                    long characters = 0;
                    while (start + count < total && count < maxRows)
                    {
                        DnsCacheWriteRow row = rows.GetRow(start + count);
                        long size = row.Key.Length + row.Response.Length + 64;
                        if (count > 0 && characters + size > MaxCharactersPerStatement) break;
                        characters += size;
                        count++;
                    }
                    count = SelectBucketCount(count, maxRows);
                    if (count != activeCount)
                    {
                        if (activeCommand is not null) await activeCommand.DisposeAsync().ConfigureAwait(false);
                        string sql = _rowStatements.GetOrAdd((CacheTable, true, count), static (key, d) =>
                            d.Upsert(CacheTable, CacheSharedColumns, CacheRowColumns, CacheKeyColumns, key.Rows), dialect);
                        activeCommand = session.CreateCommand(sql, BulkCommandTimeoutSeconds);
                        activeParams = new DbParameter[count * 5];
                        activeCount = count;
                        session.AddFormattedParameter(activeCommand, versionParam, SqlColumnType.Int64, boxedVersion);
                        for (int row = 0; row < count; row++)
                        {
                            DnsCacheWriteRow value = rows.GetRow(start + row);
                            object boxedStoreId = GetCachedBoxedStoreId(storeIds, value.Cache, ref lastCache, ref lastBoxedStoreId);
                            byte[] keyVal = supportsBinarySize ? CopyToPooled(value.Key, ref keyBufs![row]) : value.Key.ToArray();
                            byte[] respVal = supportsBinarySize ? CopyToPooled(value.Response, ref respBufs![row]) : value.Response.ToArray();
                            int keySize = supportsBinarySize ? value.Key.Length : -1;
                            int respSize = supportsBinarySize ? value.Response.Length : -1;
                            int p = row * 5;
                            activeParams[p] = session.CreateFormattedParameter(activeCommand, storeIdParams[row], CacheRowTypes[0], boxedStoreId);
                            activeParams[p + 1] = session.CreateFormattedParameter(activeCommand, keyParams[row], CacheRowTypes[1], keyVal, keySize);
                            activeParams[p + 2] = session.CreateFormattedParameter(activeCommand, storedAtParams[row], CacheRowTypes[2], BoxTimestamp(value.StoredAt, ref lastTs, ref lastBoxedTs));
                            activeParams[p + 3] = session.CreateFormattedParameter(activeCommand, expiresAtParams[row], CacheRowTypes[3], BoxTimestamp(value.ExpiresAt, ref lastTs, ref lastBoxedTs));
                            activeParams[p + 4] = session.CreateFormattedParameter(activeCommand, responseParams[row], CacheRowTypes[4], respVal, respSize);
                        }
                    }
                    else
                    {
                        DbParameter[] parameters = activeParams!;
                        for (int row = 0; row < count; row++)
                        {
                            DnsCacheWriteRow value = rows.GetRow(start + row);
                            object boxedStoreId = GetCachedBoxedStoreId(storeIds, value.Cache, ref lastCache, ref lastBoxedStoreId);
                            int p = row * 5;
                            parameters[p].Value = boxedStoreId;
                            if (supportsBinarySize)
                            {
                                parameters[p + 1].Value = CopyToPooled(value.Key, ref keyBufs![row]);
                                parameters[p + 1].Size = value.Key.Length;
                                parameters[p + 2].Value = BoxTimestamp(value.StoredAt, ref lastTs, ref lastBoxedTs);
                                parameters[p + 3].Value = BoxTimestamp(value.ExpiresAt, ref lastTs, ref lastBoxedTs);
                                parameters[p + 4].Value = CopyToPooled(value.Response, ref respBufs![row]);
                                parameters[p + 4].Size = value.Response.Length;
                            }
                            else
                            {
                                parameters[p + 1].Value = value.Key.ToArray();
                                dialect.ConfigureParameter(parameters[p + 1], CacheRowTypes[1]);
                                parameters[p + 2].Value = BoxTimestamp(value.StoredAt, ref lastTs, ref lastBoxedTs);
                                parameters[p + 3].Value = BoxTimestamp(value.ExpiresAt, ref lastTs, ref lastBoxedTs);
                                parameters[p + 4].Value = value.Response.ToArray();
                                dialect.ConfigureParameter(parameters[p + 4], CacheRowTypes[4]);
                            }
                        }
                    }
                    await activeCommand!.ExecuteNonQueryAsync(session.CancellationToken).ConfigureAwait(false);
                    start += count;
                }
            }
            finally
            {
                if (activeCommand is not null) await activeCommand.DisposeAsync().ConfigureAwait(false);
                ReturnPooledBuffers(keyBufs, neededRows);
                ReturnPooledBuffers(respBufs, neededRows);
            }
            return (true, version);
        }, cancellationToken).ConfigureAwait(false);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static string ValidateWriteBatchRow(IDnsCacheWriteBatch rows, int index)
    {
        DnsCacheWriteRow row = rows.GetRow(index);
        DnsStoreNames.Validate(row.Cache);
        DnsStoreNames.ValidateBinaryKey(row.Key);
        return row.Cache;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static object GetCachedBoxedStoreId(ConcurrentDictionary<string, (long Id, object Boxed)> storeIds, string cache, ref string? lastCache, ref object? lastBoxed)
    {
        if (ReferenceEquals(cache, lastCache)) return lastBoxed!;
        object boxed = storeIds[cache].Boxed;
        lastCache = cache;
        lastBoxed = boxed;
        return boxed;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static object BoxTimestamp(long value, ref long lastValue, ref object? lastBoxed)
    {
        if (lastBoxed is not null && value == lastValue) return lastBoxed;
        object boxed = value;
        lastValue = value;
        lastBoxed = boxed;
        return boxed;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static byte[] CopyToPooled(ReadOnlySpan<byte> src, ref byte[]? buffer)
    {
        if (src.IsEmpty) return [];
        byte[]? buf = buffer;
        if (buf is null || buf.Length < src.Length)
        {
            if (buf is not null) ArrayPool<byte>.Shared.Return(buf);
            buf = ArrayPool<byte>.Shared.Rent(src.Length);
            buffer = buf;
        }
        src.CopyTo(buf);
        return buf;
    }

    private static void ReturnPooledBuffers(byte[]?[]? buffers, int count)
    {
        if (buffers is null) return;
        for (int i = 0; i < count; i++)
        {
            byte[]? b = buffers[i];
            if (b is not null)
            {
                ArrayPool<byte>.Shared.Return(b);
                buffers[i] = null;
            }
        }
        ArrayPool<byte[]?>.Shared.Return(buffers);
    }

    /// <summary>Reads at most about <see cref="CachePageSize"/> rows: whole versions only, so that the next call continues after the last version.</summary>
    public ValueTask<IReadOnlyList<DnsCacheRow>> ReadCacheAsync(long afterVersion, CancellationToken cancellationToken = default) =>
        RunAsync<IReadOnlyList<DnsCacheRow>>(async session =>
        {
            Dictionary<long, string> storeNames = [];
            DnsCacheRow Map(DbDataReader r)
            {
                long storeId = r.GetInt64(0);
                if (!storeNames.TryGetValue(storeId, out string? cacheName))
                {
                    cacheName = r.GetString(6);
                    storeNames[storeId] = cacheName;
                }
                return new(cacheName, (byte[])r.GetValue(1), r.GetInt64(2), r.GetInt64(3), (byte[])r.GetValue(4), r.GetInt64(5));
            }
            List<DnsCacheRow> rows = await session.QueryAsync(session.Sql.CachePage, [new("after", SqlColumnType.Int64, afterVersion)], Map).ConfigureAwait(false);
            if (rows.Count < CachePageSize) return rows;
            long last = rows[^1].Version;
            // One write with more rows than a page: return that version whole.
            if (rows[0].Version == last) return await session.QueryAsync(session.Sql.CacheVersion, [new("version", SqlColumnType.Int64, last)], Map).ConfigureAwait(false);
            // The page can end inside a version: leave that version for the next call.
            while (rows.Count > 0 && rows[^1].Version == last) rows.RemoveAt(rows.Count - 1);
            return rows;
        }, cancellationToken);

    /// <summary>
    /// Streams up to about <see cref="CachePageSize"/> rows as zero-copy spans without allocating per-row key/response arrays.
    /// Whole versions only are delivered so the next call continues after the last version.
    /// </summary>
    public ValueTask<int> ReadCacheAsync<TState>(long afterVersion, TState state, DnsCacheRowAction<TState> consumer, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(consumer);
        return RunAsync(async session =>
        {
            Dictionary<long, int> storeIdToNameIndex = [];
            List<string> storeNames = [];
            byte[] keyBuf = ArrayPool<byte>.Shared.Rent(512);
            byte[] respBuf = ArrayPool<byte>.Shared.Rent(4096);
            using var pendingVersion = new ChunkedByteStore(chunkSize: 256 * 1024, maxPooledChunks: 2, synchronized: false);
            try
            {
                int totalRead = 0;
                int delivered = 0;
                long firstVersion = 0;
                long currentVersion = 0;

                DbCommand pageCmd = session.CreateCommand(session.Sql.CachePage);
                await using (pageCmd.ConfigureAwait(false))
                {
                    session.AddFormattedParameter(pageCmd, session.Sql.ParamAfter, SqlColumnType.Int64, afterVersion);
                    DbDataReader reader = await pageCmd.ExecuteReaderAsync(session.CancellationToken).ConfigureAwait(false);
                    await using (reader.ConfigureAwait(false))
                    {
                        while (await reader.ReadAsync(session.CancellationToken).ConfigureAwait(false))
                        {
                            long storeId = reader.GetInt64(0);
                            if (!storeIdToNameIndex.TryGetValue(storeId, out int nameIdx))
                            {
                                nameIdx = storeNames.Count;
                                storeNames.Add(reader.GetString(6));
                                storeIdToNameIndex[storeId] = nameIdx;
                            }
                            int keyLen = ReadBytesPooled(reader, 1, ref keyBuf);
                            long storedAt = reader.GetInt64(2);
                            long expiresAt = reader.GetInt64(3);
                            int respLen = ReadBytesPooled(reader, 4, ref respBuf);
                            long version = reader.GetInt64(5);

                            if (totalRead == 0)
                            {
                                firstVersion = version;
                                currentVersion = version;
                            }
                            else if (version != currentVersion)
                            {
                                delivered += FlushPendingVersion(pendingVersion, storeNames, state, consumer);
                                pendingVersion.Clear();
                                currentVersion = version;
                            }

                            AddPendingRow(pendingVersion, nameIdx, storedAt, expiresAt, version, keyBuf.AsSpan(0, keyLen), respBuf.AsSpan(0, respLen));
                            totalRead++;
                        }
                    }
                }

                if (totalRead == 0) return 0;
                if (totalRead < CachePageSize)
                {
                    delivered += FlushPendingVersion(pendingVersion, storeNames, state, consumer);
                    return delivered;
                }
                if (firstVersion == currentVersion)
                {
                    // One write with more rows than a page: stream that version whole directly.
                    pendingVersion.Clear();
                    int versionCount = 0;
                    DbCommand verCmd = session.CreateCommand(session.Sql.CacheVersion);
                    await using (verCmd.ConfigureAwait(false))
                    {
                        session.AddFormattedParameter(verCmd, session.Sql.ParamVersion, SqlColumnType.Int64, currentVersion);
                        DbDataReader reader = await verCmd.ExecuteReaderAsync(session.CancellationToken).ConfigureAwait(false);
                        await using (reader.ConfigureAwait(false))
                        {
                            while (await reader.ReadAsync(session.CancellationToken).ConfigureAwait(false))
                            {
                                long storeId = reader.GetInt64(0);
                                if (!storeIdToNameIndex.TryGetValue(storeId, out int nameIdx))
                                {
                                    nameIdx = storeNames.Count;
                                    storeNames.Add(reader.GetString(6));
                                    storeIdToNameIndex[storeId] = nameIdx;
                                }
                                int keyLen = ReadBytesPooled(reader, 1, ref keyBuf);
                                long storedAt = reader.GetInt64(2);
                                long expiresAt = reader.GetInt64(3);
                                int respLen = ReadBytesPooled(reader, 4, ref respBuf);
                                long version = reader.GetInt64(5);
                                consumer(state, storeNames[nameIdx], keyBuf.AsSpan(0, keyLen), storedAt, expiresAt, respBuf.AsSpan(0, respLen), version);
                                versionCount++;
                            }
                        }
                    }
                    return versionCount;
                }
                // The page ended inside currentVersion: leave currentVersion for the next call.
                return delivered;
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(keyBuf);
                ArrayPool<byte>.Shared.Return(respBuf);
            }
        }, cancellationToken);
    }

    /// <summary>True when <see cref="DbDataReader.GetBytes"/> can read BLOB columns directly into a pooled buffer.</summary>
    protected virtual bool SupportsPooledGetBytes => true;

    private int ReadBytesPooled(DbDataReader reader, int ordinal, ref byte[] buffer)
    {
        if (!SupportsPooledGetBytes)
        {
            byte[] data = (byte[])reader.GetValue(ordinal);
            if (data.Length == 0) return 0;
            if (data.Length > buffer.Length)
            {
                ArrayPool<byte>.Shared.Return(buffer);
                buffer = ArrayPool<byte>.Shared.Rent(data.Length);
            }
            data.CopyTo(buffer, 0);
            return data.Length;
        }
        long length = reader.GetBytes(ordinal, 0, null, 0, 0);
        if (length <= 0) return 0;
        int len = (int)length;
        if (len > buffer.Length)
        {
            ArrayPool<byte>.Shared.Return(buffer);
            buffer = ArrayPool<byte>.Shared.Rent(len);
        }
        int offset = 0;
        while (offset < len)
        {
            int read = (int)reader.GetBytes(ordinal, offset, buffer, offset, len - offset);
            if (read <= 0) break;
            offset += read;
        }
        return offset;
    }

    private readonly ref struct StreamRowParts(int nameIdx, long storedAt, long expiresAt, long version, ReadOnlySpan<byte> key, ReadOnlySpan<byte> response)
    {
        public readonly int NameIdx = nameIdx;
        public readonly long StoredAt = storedAt;
        public readonly long ExpiresAt = expiresAt;
        public readonly long Version = version;
        public readonly ReadOnlySpan<byte> Key = key;
        public readonly ReadOnlySpan<byte> Response = response;
    }

    // Header: [0..4) int nameIdx, [4..8) int keyLen, [8..16) long storedAt, [16..24) long expiresAt, [24..32) long version
    private const int StreamRowHeaderSize = 32;

    private static void AddPendingRow(ChunkedByteStore store, int nameIdx, long storedAt, long expiresAt, long version, ReadOnlySpan<byte> key, ReadOnlySpan<byte> response)
    {
        store.Add(StreamRowHeaderSize + key.Length + response.Length, new StreamRowParts(nameIdx, storedAt, expiresAt, version, key, response), static (dst, s) =>
        {
            ref byte r = ref MemoryMarshal.GetReference(dst);
            Unsafe.WriteUnaligned(ref r, s.NameIdx);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref r, 4), s.Key.Length);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref r, 8), s.StoredAt);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref r, 16), s.ExpiresAt);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref r, 24), s.Version);
            s.Key.CopyTo(dst[StreamRowHeaderSize..]);
            s.Response.CopyTo(dst[(StreamRowHeaderSize + s.Key.Length)..]);
        });
    }

    private static int FlushPendingVersion<TState>(ChunkedByteStore store, List<string> storeNames, TState state, DnsCacheRowAction<TState> consumer)
    {
        int count = 0;
        foreach (ChunkHandle handle in store)
        {
            ReadOnlySpan<byte> blob = store.GetSpan(handle);
            ref byte r = ref MemoryMarshal.GetReference(blob);
            int nameIdx = Unsafe.ReadUnaligned<int>(ref r);
            int keyLen = Unsafe.ReadUnaligned<int>(ref Unsafe.Add(ref r, 4));
            long storedAt = Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref r, 8));
            long expiresAt = Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref r, 16));
            long version = Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref r, 24));
            consumer(state, storeNames[nameIdx], blob.Slice(StreamRowHeaderSize, keyLen), storedAt, expiresAt, blob[(StreamRowHeaderSize + keyLen)..], version);
            count++;
        }
        return count;
    }

    /// <inheritdoc />
    public async ValueTask<int> DeleteCacheAsync(string cache, IReadOnlyCollection<byte[]>? keys, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(cache);
        if (keys is null)
            return await RunAsync(async session =>
            {
                long? storeId = await TryGetStoreIdAsync(session, cache).ConfigureAwait(false);
                if (storeId is null) return 0;
                object boxedStoreId = session.State.StoreIds[cache].Boxed;
                return await session.ExecuteSingleParamAsync(session.Sql.CacheDeleteStore, session.Sql.ParamStoreId, SqlColumnType.Int64, boxedStoreId, BulkCommandTimeoutSeconds).ConfigureAwait(false);
            }, cancellationToken).ConfigureAwait(false);
        List<byte[]> list = [];
        HashSet<byte[]> seen = new(ByteArrayComparer.Instance);
        foreach (byte[] key in keys)
        {
            DnsStoreNames.ValidateBinaryKey(key);
            if (seen.Add(key)) list.Add(key);
        }
        if (list.Count == 0) return 0;
        return await RunAsync(async session =>
        {
            long? storeId = await TryGetStoreIdAsync(session, cache).ConfigureAwait(false);
            if (storeId is null) return 0;
            int deleted = 0;
            SqlDialect dialect = session.State.Dialect;
            int maxKeys = Math.Min(500, dialect.MaxParameters - 1);
            string[] keyParams = GetFormattedRowParameters(dialect, "k", Math.Min(maxKeys, list.Count));
            string storeIdParam = session.Sql.ParamStoreId;
            object boxedStoreId = session.State.StoreIds[cache].Boxed;

            DbCommand? activeCommand = null;
            DbParameter[]? activeParams = null;
            int activeCount = 0;
            try
            {
                int start = 0;
                while (start < list.Count)
                {
                    int count = SelectBucketCount(Math.Min(maxKeys, list.Count - start), maxKeys);
                    if (count != activeCount)
                    {
                        if (activeCommand is not null) await activeCommand.DisposeAsync().ConfigureAwait(false);
                        string sql = GetInStatement(session.State, "DELETE FROM [dns_cache] WHERE [store_id] = @store_id AND [k] IN ", "k", count);
                        activeCommand = session.CreateCommand(sql, BulkCommandTimeoutSeconds);
                        activeParams = new DbParameter[count];
                        activeCount = count;
                        session.AddFormattedParameter(activeCommand, storeIdParam, SqlColumnType.Int64, boxedStoreId);
                        for (int i = 0; i < count; i++)
                            activeParams[i] = session.CreateFormattedParameter(activeCommand, keyParams[i], SqlColumnType.BinaryKey, list[start + i]);
                    }
                    else
                    {
                        DbParameter[] parameters = activeParams!;
                        for (int i = 0; i < count; i++)
                        {
                            parameters[i].Value = list[start + i];
                            dialect.ConfigureParameter(parameters[i], SqlColumnType.BinaryKey);
                        }
                    }
                    deleted += await activeCommand!.ExecuteNonQueryAsync(session.CancellationToken).ConfigureAwait(false);
                    start += count;
                }
            }
            finally
            {
                if (activeCommand is not null) await activeCommand.DisposeAsync().ConfigureAwait(false);
            }
            return deleted;
        }, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Deletes rows of one cache whose keys are provided as zero-copy spans, reusing commands, parameters, and pooled binary buffers.</summary>
    public async ValueTask<int> DeleteCacheBatchAsync(string cache, IDnsCacheKeyBatch keys, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(cache);
        ArgumentNullException.ThrowIfNull(keys);
        int total = keys.Count;
        if (total == 0) return 0;
        if (!keys.KeysAreUnique)
        {
            var materialized = new byte[total][];
            for (int i = 0; i < total; i++) materialized[i] = keys.GetKey(i).ToArray();
            return await DeleteCacheAsync(cache, materialized, cancellationToken).ConfigureAwait(false);
        }
        for (int i = 0; i < total; i++)
            DnsStoreNames.ValidateBinaryKey(keys.GetKey(i));

        return await RunAsync(async session =>
        {
            long? storeId = await TryGetStoreIdAsync(session, cache).ConfigureAwait(false);
            if (storeId is null) return 0;
            int deleted = 0;
            SqlDialect dialect = session.State.Dialect;
            bool supportsBinarySize = dialect.SupportsBinaryParameterSize;
            int maxKeys = Math.Min(500, dialect.MaxParameters - 1);
            int neededKeys = Math.Min(maxKeys, total);
            string[] keyParams = GetFormattedRowParameters(dialect, "k", neededKeys);
            string storeIdParam = session.Sql.ParamStoreId;
            object boxedStoreId = session.State.StoreIds[cache].Boxed;

            byte[]?[]? keyBufs = null;
            if (supportsBinarySize)
            {
                keyBufs = ArrayPool<byte[]?>.Shared.Rent(neededKeys);
                Array.Clear(keyBufs, 0, neededKeys);
            }

            DbCommand? activeCommand = null;
            DbParameter[]? activeParams = null;
            int activeCount = 0;
            try
            {
                int start = 0;
                while (start < total)
                {
                    int count = SelectBucketCount(Math.Min(maxKeys, total - start), maxKeys);
                    if (count != activeCount)
                    {
                        if (activeCommand is not null) await activeCommand.DisposeAsync().ConfigureAwait(false);
                        string sql = GetInStatement(session.State, "DELETE FROM [dns_cache] WHERE [store_id] = @store_id AND [k] IN ", "k", count);
                        activeCommand = session.CreateCommand(sql, BulkCommandTimeoutSeconds);
                        activeParams = new DbParameter[count];
                        activeCount = count;
                        session.AddFormattedParameter(activeCommand, storeIdParam, SqlColumnType.Int64, boxedStoreId);
                        for (int i = 0; i < count; i++)
                        {
                            ReadOnlySpan<byte> key = keys.GetKey(start + i);
                            byte[] keyVal = supportsBinarySize ? CopyToPooled(key, ref keyBufs![i]) : key.ToArray();
                            int keySize = supportsBinarySize ? key.Length : -1;
                            activeParams[i] = session.CreateFormattedParameter(activeCommand, keyParams[i], SqlColumnType.BinaryKey, keyVal, keySize);
                        }
                    }
                    else
                    {
                        DbParameter[] parameters = activeParams!;
                        for (int i = 0; i < count; i++)
                        {
                            ReadOnlySpan<byte> key = keys.GetKey(start + i);
                            if (supportsBinarySize)
                            {
                                parameters[i].Value = CopyToPooled(key, ref keyBufs![i]);
                                parameters[i].Size = key.Length;
                            }
                            else
                            {
                                parameters[i].Value = key.ToArray();
                                dialect.ConfigureParameter(parameters[i], SqlColumnType.BinaryKey);
                            }
                        }
                    }
                    deleted += await activeCommand!.ExecuteNonQueryAsync(session.CancellationToken).ConfigureAwait(false);
                    start += count;
                }
            }
            finally
            {
                if (activeCommand is not null) await activeCommand.DisposeAsync().ConfigureAwait(false);
                ReturnPooledBuffers(keyBufs, neededKeys);
            }
            return deleted;
        }, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async ValueTask<long> PurgeCacheAsync(long expiredBefore, CancellationToken cancellationToken = default) =>
        await RunAsync(async session => (long)await session.ExecuteSingleParamAsync(session.Sql.CachePurge,
            session.Sql.ParamBefore, SqlColumnType.Int64, expiredBefore, BulkCommandTimeoutSeconds).ConfigureAwait(false), cancellationToken).ConfigureAwait(false);

    // ----- Maintenance -----

    /// <inheritdoc />
    public string MaintenanceDescription => Dialect.MaintenanceDescription;

    /// <inheritdoc />
    public async ValueTask RunMaintenanceAsync(CancellationToken cancellationToken = default)
    {
        IReadOnlyList<string> statements = Dialect.Maintenance(Tables);
        if (statements.Count == 0) return;
        await RunAsync(async session =>
        {
            foreach (string sql in statements)
                await session.ExecuteAsync(sql, [], MaintenanceCommandTimeoutSeconds).ConfigureAwait(false);
            return 0;
        }, cancellationToken).ConfigureAwait(false);
    }

    // ----- Implementation -----

    private State GetState()
    {
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        return _state ?? throw new InvalidOperationException($"Call {nameof(InitializeAsync)} before the first use of the module.");
    }

    private string ValidateKey(string key)
    {
        DnsStoreNames.ValidateKey(key);
        if (key[^1] == ' ' && Dialect.IgnoresTrailingSpaces)
            throw new ArgumentException($"The storage module '{Name}' does not accept a key that ends with a space, because the database ignores spaces at the end of text in comparisons.");
        return key;
    }

    private List<string> ValidateListValues(IEnumerable<string> values)
    {
        ArgumentNullException.ThrowIfNull(values);
        List<string> list = [];
        foreach (string value in values) list.Add(ValidateText(DnsStoreNames.ValidateListValue(value)));
        return list;
    }

    private string ValidateText(string value)
    {
        if (!Dialect.AcceptsNulCharacter && value.Contains((char)0))
            throw new ArgumentException($"The storage module '{Name}' does not accept a value with the character U+0000, because the database cannot store it.");
        return value;
    }

    private static void ValidateTokenName(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        ReadOnlySpan<char> rest = name;
        if (name.StartsWith(DnsSyncTokens.KeyValuePrefix, StringComparison.Ordinal)) rest = rest[DnsSyncTokens.KeyValuePrefix.Length..];
        else if (name.StartsWith(DnsSyncTokens.ListPrefix, StringComparison.Ordinal)) rest = rest[DnsSyncTokens.ListPrefix.Length..];
        if (!DnsStoreNames.IsValid(rest))
            throw new ArgumentException($"'{name}' is not a valid synchronization token name. Use a name of 1 to {DnsStoreNames.MaxNameLength} characters from A-Z, a-z, 0-9, '.', '_', '-' that does not start with '.', or 'kv:<store>' or 'list:<store>'.");
    }

    private async ValueTask<DbConnection> OpenAsync(State state, CancellationToken cancellationToken)
    {
        DbConnection connection = CreateConnection(state.ConnectionString);
        try
        {
            await connection.OpenAsync(cancellationToken).ConfigureAwait(false);
            await OnConnectionOpenedAsync(connection, cancellationToken).ConfigureAwait(false);
            return connection;
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Runs statements on one connection without a transaction. A transient error starts the operation again.</summary>
    private async ValueTask<T> RunAsync<T>(Func<Session, ValueTask<T>> body, CancellationToken cancellationToken)
    {
        State state = GetState();
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                DbConnection connection = await OpenAsync(state, cancellationToken).ConfigureAwait(false);
                await using (connection.ConfigureAwait(false))
                    return await body(new Session(state, connection, null, cancellationToken)).ConfigureAwait(false);
            }
            catch (DbException e) when (attempt < MaxAttempts && IsTransient(e))
            {
                await Task.Delay(Random.Shared.Next(5, 25 * attempt), cancellationToken).ConfigureAwait(false);
            }
        }
    }

    /// <summary>
    /// Runs a change in one transaction: first the increment of the token, then <paramref name="body"/>. The increment locks
    /// the token row until the end of the transaction, so the changes of one store run in sequence.
    /// </summary>
    /// <param name="body">Returns Commit = false if it changed nothing. The transaction is then rolled back and the token keeps its version.</param>
    private async ValueTask<T> WriteAsync<T>(string token, Func<Session, ValueTask<(bool Commit, T Result)>> body, CancellationToken cancellationToken)
    {
        State state = GetState();
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                DbConnection connection = await OpenAsync(state, cancellationToken).ConfigureAwait(false);
                await using (connection.ConfigureAwait(false))
                {
                    DbTransaction transaction = await connection.BeginTransactionAsync(state.Dialect.WriteIsolationLevel, cancellationToken).ConfigureAwait(false);
                    await using (transaction.ConfigureAwait(false))
                    {
                        Session session = new(state, connection, transaction, cancellationToken);
                        if (await session.ExecuteSingleParamAsync(state.Sql.SyncUpdate, state.Sql.ParamName, SqlColumnType.Name, token).ConfigureAwait(false) == 0)
                            await session.ExecuteSingleParamAsync(state.Sql.SyncInsert, state.Sql.ParamName, SqlColumnType.Name, token).ConfigureAwait(false);
                        (bool commit, T result) = await body(session).ConfigureAwait(false);
                        if (commit) await transaction.CommitAsync(cancellationToken).ConfigureAwait(false);
                        else await transaction.RollbackAsync(cancellationToken).ConfigureAwait(false);
                        return result;
                    }
                }
            }
            // A unique violation here is the insert of a new token row at the same time as another writer.
            catch (DbException e) when (attempt < MaxAttempts && (IsUniqueViolation(e) || IsTransient(e)))
            {
                await Task.Delay(Random.Shared.Next(5, 25 * attempt), cancellationToken).ConfigureAwait(false);
            }
        }
    }

    private async ValueTask<long?> TryGetStoreIdAsync(Session session, string store)
    {
        if (session.State.StoreIds.TryGetValue(store, out (long Id, object Boxed) cached)) return cached.Id;
        object? found = await session.ScalarSingleParamAsync(session.Sql.StoreGet, session.Sql.ParamName, SqlColumnType.Name, store).ConfigureAwait(false);
        if (found is null or DBNull) return null;
        long id = Convert.ToInt64(found, CultureInfo.InvariantCulture);
        session.State.StoreIds[store] = (id, id);
        return id;
    }

    private async ValueTask<long> GetOrCreateStoreIdAsync(string store, CancellationToken cancellationToken)
    {
        State state = GetState();
        if (state.StoreIds.TryGetValue(store, out (long Id, object Boxed) cached)) return cached.Id;
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                DbConnection connection = await OpenAsync(state, cancellationToken).ConfigureAwait(false);
                await using (connection.ConfigureAwait(false))
                {
                    Session session = new(state, connection, null, cancellationToken);
                    long? existing = await TryGetStoreIdAsync(session, store).ConfigureAwait(false);
                    if (existing is not null) return existing.Value;
                    await session.ExecuteSingleParamAsync(state.Sql.StoreInsert, state.Sql.ParamName, SqlColumnType.Name, store).ConfigureAwait(false);
                    long id = Convert.ToInt64(await session.ScalarSingleParamAsync(state.Sql.StoreGet, state.Sql.ParamName, SqlColumnType.Name, store).ConfigureAwait(false), CultureInfo.InvariantCulture);
                    state.StoreIds[store] = (id, id);
                    return id;
                }
            }
            catch (DbException e) when (attempt < MaxAttempts && (IsUniqueViolation(e) || IsTransient(e)))
            {
                await Task.Delay(Random.Shared.Next(5, 25 * attempt), cancellationToken).ConfigureAwait(false);
            }
        }
    }

    /// <summary>Upgrades tables from the pre-normalized schema (text <c>store</c> column / text <c>dns_cache.v</c>) in place.</summary>
    private static async ValueTask UpgradeSchemaAsync(Session session, SqlDialect dialect)
    {
        if (await HasColumnAsync(session, dialect, KvTable, "store").ConfigureAwait(false))
        {
            const string staging = "dns_kv_migrate";
            await session.ExecuteAsync(dialect.Format($"DROP TABLE IF EXISTS [{staging}]"), [], BulkCommandTimeoutSeconds).ConfigureAwait(false);
            SqlTable stagingDef = new(staging,
            [
                new("id", SqlColumnType.Identity), new("store_id", SqlColumnType.Int64),
                new("k", SqlColumnType.Name, DnsStoreNames.MaxKeyLength), new("v", SqlColumnType.Text),
            ], [], []);
            foreach (string stmt in dialect.CreateTable(stagingDef))
                await session.ExecuteAsync(stmt, [], BulkCommandTimeoutSeconds).ConfigureAwait(false);
            await session.ExecuteAsync(dialect.Format("INSERT INTO [dns_store] ([name]) SELECT DISTINCT [store] FROM [dns_kv] WHERE [store] NOT IN (SELECT [name] FROM [dns_store])"), [], BulkCommandTimeoutSeconds).ConfigureAwait(false);
            await session.ExecuteAsync(dialect.Format($"INSERT INTO [{staging}] ([store_id], [k], [v]) SELECT s.[id], o.[k], o.[v] FROM [dns_kv] o JOIN [dns_store] s ON s.[name] = o.[store] ORDER BY o.[id]"), [], BulkCommandTimeoutSeconds).ConfigureAwait(false);
            await session.ExecuteAsync(dialect.Format("DROP TABLE [dns_kv]"), [], BulkCommandTimeoutSeconds).ConfigureAwait(false);
            foreach (string stmt in dialect.CreateTable(KvTableDef))
                await session.ExecuteAsync(stmt, [], BulkCommandTimeoutSeconds).ConfigureAwait(false);
            await session.ExecuteAsync(dialect.Format($"INSERT INTO [dns_kv] ([store_id], [k], [v]) SELECT [store_id], [k], [v] FROM [{staging}] ORDER BY [id]"), [], BulkCommandTimeoutSeconds).ConfigureAwait(false);
            await session.ExecuteAsync(dialect.Format($"DROP TABLE [{staging}]"), [], BulkCommandTimeoutSeconds).ConfigureAwait(false);
        }

        if (await HasColumnAsync(session, dialect, ListTable, "store").ConfigureAwait(false))
        {
            const string staging = "dns_list_migrate";
            await session.ExecuteAsync(dialect.Format($"DROP TABLE IF EXISTS [{staging}]"), [], BulkCommandTimeoutSeconds).ConfigureAwait(false);
            SqlTable stagingDef = new(staging,
            [
                new("id", SqlColumnType.Identity), new("store_id", SqlColumnType.Int64), new("v", SqlColumnType.BinaryText),
            ], [], []);
            foreach (string stmt in dialect.CreateTable(stagingDef))
                await session.ExecuteAsync(stmt, [], BulkCommandTimeoutSeconds).ConfigureAwait(false);
            await session.ExecuteAsync(dialect.Format("INSERT INTO [dns_store] ([name]) SELECT DISTINCT [store] FROM [dns_list] WHERE [store] NOT IN (SELECT [name] FROM [dns_store])"), [], BulkCommandTimeoutSeconds).ConfigureAwait(false);
            await session.ExecuteAsync(dialect.Format($"INSERT INTO [{staging}] ([store_id], [v]) SELECT s.[id], o.[v] FROM [dns_list] o JOIN [dns_store] s ON s.[name] = o.[store] ORDER BY o.[id]"), [], BulkCommandTimeoutSeconds).ConfigureAwait(false);
            await session.ExecuteAsync(dialect.Format("DROP TABLE [dns_list]"), [], BulkCommandTimeoutSeconds).ConfigureAwait(false);
            foreach (string stmt in dialect.CreateTable(ListTableDef))
                await session.ExecuteAsync(stmt, [], BulkCommandTimeoutSeconds).ConfigureAwait(false);
            await session.ExecuteAsync(dialect.Format($"INSERT INTO [dns_list] ([store_id], [v]) SELECT [store_id], [v] FROM [{staging}] ORDER BY [id]"), [], BulkCommandTimeoutSeconds).ConfigureAwait(false);
            await session.ExecuteAsync(dialect.Format($"DROP TABLE [{staging}]"), [], BulkCommandTimeoutSeconds).ConfigureAwait(false);
        }

        if (await HasColumnAsync(session, dialect, CacheTable, "store").ConfigureAwait(false)
            || await IsTextColumnAsync(session, dialect, CacheTable, "k").ConfigureAwait(false))
        {
            // Transient response cache: recreate with store_id and binary key/response columns.
            await session.ExecuteAsync(dialect.Format("DROP TABLE [dns_cache]"), [], BulkCommandTimeoutSeconds).ConfigureAwait(false);
            foreach (string stmt in dialect.CreateTable(CacheTableDef))
                await session.ExecuteAsync(stmt, [], BulkCommandTimeoutSeconds).ConfigureAwait(false);
        }
    }

    private static async ValueTask<bool> IsTextColumnAsync(Session session, SqlDialect dialect, string table, string column)
    {
        DbCommand command = session.CreateCommand(dialect.Format($"SELECT [{column}] FROM [{table}] WHERE 1 = 0"));
        await using (command.ConfigureAwait(false))
        {
            DbDataReader reader = await command.ExecuteReaderAsync(System.Data.CommandBehavior.SchemaOnly, session.CancellationToken).ConfigureAwait(false);
            await using (reader.ConfigureAwait(false))
            {
                if (reader.GetFieldType(0) == typeof(string)) return true;
                string typeName = reader.GetDataTypeName(0);
                return typeName.Contains("CHAR", StringComparison.OrdinalIgnoreCase)
                    || typeName.Contains("TEXT", StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    private static async ValueTask<bool> HasColumnAsync(Session session, SqlDialect dialect, string table, string column)
    {
        try
        {
            await session.ScalarAsync(dialect.Format($"SELECT [{column}] FROM [{table}] WHERE 1 = 0"), []).ConfigureAwait(false);
            return true;
        }
        catch (DbException)
        {
            return false;
        }
    }

    private async ValueTask InsertRowsAsync(Session session, string table, long storeId, string[] rowColumns, SqlColumnType[] rowTypes, IReadOnlyList<string>[] rows, bool upsert)
    {
        int total = rows[0].Count;
        if (total == 0) return;
        if (!upsert && total >= BulkInsertThreshold
            && await TryBulkInsertAsync(session.Connection, session.Transaction!, table, storeId, rowColumns, rows, session.CancellationToken).ConfigureAwait(false))
            return;

        SqlDialect dialect = session.State.Dialect;
        int maxRows = Math.Max(1, Math.Min(dialect.MaxRowsPerStatement, (dialect.MaxParameters - 1) / rowColumns.Length));
        int neededRows = Math.Min(maxRows, total);
        string[][] names = new string[rowColumns.Length][];
        for (int column = 0; column < names.Length; column++)
            names[column] = GetFormattedRowParameters(dialect, rowColumns[column], neededRows);
        string storeIdParam = dialect.ParameterName("store_id");
        object boxedStoreId = storeId;

        foreach ((int start, int count) in Chunks(maxRows, rows))
        {
            int pos = start;
            int remaining = count;
            while (remaining > 0)
            {
                int bucket = SelectBucketCount(remaining, maxRows);
                DbCommand command = session.CreateCommand(GetRowStatement(session.State, table, upsert, bucket), BulkCommandTimeoutSeconds);
                await using (command.ConfigureAwait(false))
                {
                    session.AddFormattedParameter(command, storeIdParam, SqlColumnType.Int64, boxedStoreId);
                    for (int row = 0; row < bucket; row++)
                        for (int column = 0; column < rowColumns.Length; column++)
                            session.AddFormattedParameter(command, names[column][row], rowTypes[column], rows[column][pos + row]);
                    await command.ExecuteNonQueryAsync(session.CancellationToken).ConfigureAwait(false);
                }
                pos += bucket;
                remaining -= bucket;
            }
        }
    }

    /// <summary>Splits rows into ranges of at most <paramref name="maxRows"/> rows and about <see cref="MaxCharactersPerStatement"/> characters.</summary>
    private static IEnumerable<(int Start, int Count)> Chunks(int maxRows, IReadOnlyList<string>[] rows)
    {
        int total = rows[0].Count;
        int start = 0;
        while (start < total)
        {
            int count = 0;
            long characters = 0;
            while (start + count < total && count < maxRows)
            {
                long size = 0;
                foreach (IReadOnlyList<string> column in rows) size += column[start + count].Length;
                if (count > 0 && characters + size > MaxCharactersPerStatement) break;
                characters += size;
                count++;
            }
            yield return (start, count);
            start += count;
        }
    }

    private static int SelectBucketCount(int count, int maxRows)
    {
        if (count >= maxRows || count <= 1) return count;
        return (int)(BitOperations.RoundUpToPowerOf2((uint)(count + 1)) >> 1);
    }

    private string[] GetFormattedRowParameters(SqlDialect dialect, string column, int minLength)
    {
        if (_formattedRowParameters.TryGetValue(column, out string[]? cached) && cached.Length >= minLength)
            return cached;
        int target = Math.Max(minLength, cached is null ? 64 : cached.Length * 2);
        string[] next = new string[target];
        int copy = cached?.Length ?? 0;
        if (copy > 0) Array.Copy(cached!, next, copy);
        for (int i = copy; i < target; i++) next[i] = dialect.ParameterName(SqlDialect.RowParameter(column, i));
        _formattedRowParameters[column] = next;
        return next;
    }

    private string GetRowStatement(State state, string table, bool upsert, int rows) => _rowStatements.GetOrAdd((table, upsert, rows), static (key, dialect) =>
    {
        string[] rowColumns = key.Table == KvTable ? KvRowColumns : ListRowColumns;
        return key.Upsert
            ? dialect.Upsert(key.Table, StoreIdColumn, rowColumns, KvKeyColumns, key.Rows)
            : dialect.InsertRows(key.Table, StoreIdColumn, rowColumns, key.Rows);
    }, state.Dialect);

    /// <summary>A statement template that ends with <c>IN </c>, completed with the list of parameter markers.</summary>
    private string GetInStatement(State state, string template, string parameter, int count) => _inStatements.GetOrAdd((template, count), static (key, arguments) =>
    {
        System.Text.StringBuilder sql = new(arguments.Dialect.Format(key.Statement));
        sql.Append('(');
        for (int i = 0; i < key.Count; i++)
        {
            if (i > 0) sql.Append(", ");
            sql.Append(arguments.Dialect.ParameterName(SqlDialect.RowParameter(arguments.Parameter, i)));
        }
        return sql.Append(')').ToString();
    }, (state.Dialect, Parameter: parameter));

    private readonly record struct Parameter(string Name, SqlColumnType Type, object Value);

    /// <summary>The connection string, the statements, and the store-name cache. A new call of <see cref="InitializeAsync"/> replaces the object.</summary>
    private sealed record State(string ConnectionString, SqlDialect Dialect, Statements Sql, ConcurrentDictionary<string, (long Id, object Boxed)> StoreIds);

    /// <summary>The statements that do not depend on the number of rows.</summary>
    private sealed class Statements(SqlDialect dialect)
    {
        public readonly string ParamName = dialect.ParameterName("name");
        public readonly string ParamStoreId = dialect.ParameterName("store_id");
        public readonly string ParamVersion = dialect.ParameterName("version");
        public readonly string ParamAfter = dialect.ParameterName("after");
        public readonly string ParamBefore = dialect.ParameterName("before");

        public readonly string ConfigSelect = dialect.Format("SELECT [k], [v] FROM [dns_config]");
        public readonly string ConfigDelete = dialect.Format("DELETE FROM [dns_config] WHERE [k] = @k");
        public readonly string ConfigUpsert = dialect.Upsert("dns_config", [], ["k", "v"], [new("k", SqlColumnType.Name)], 1);

        public readonly string ScriptSelect = dialect.Format("SELECT [name], [code], [enabled], [sort_order], [read_only], [modified] FROM [dns_script]");
        public readonly string ScriptUpsert = dialect.Upsert("dns_script", [], ["name", "code", "enabled", "sort_order", "read_only", "modified"], [new("name", SqlColumnType.Name)], 1);
        public readonly string ScriptDelete = dialect.Format("DELETE FROM [dns_script] WHERE [name] = @name");

        public readonly string StoreGet = dialect.Format("SELECT [id] FROM [dns_store] WHERE [name] = @name");
        public readonly string StoreInsert = dialect.Format("INSERT INTO [dns_store] ([name]) VALUES (@name)");

        public readonly string KvStores = dialect.Format("SELECT DISTINCT s.[name] FROM [dns_kv] t JOIN [dns_store] s ON s.[id] = t.[store_id] ORDER BY s.[name]");
        public readonly string KvSelect = dialect.Format("SELECT [id], [k], [v] FROM [dns_kv] WHERE [store_id] = @store_id ORDER BY [id]");
        public readonly string KvGet = dialect.Format("SELECT [v] FROM [dns_kv] WHERE [store_id] = @store_id AND [k] = @k");
        public readonly string KvDelete = dialect.Format("DELETE FROM [dns_kv] WHERE [store_id] = @store_id AND [k] = @k");
        public readonly string KvDeleteStore = dialect.Format("DELETE FROM [dns_kv] WHERE [store_id] = @store_id");

        public readonly string ListStores = dialect.Format("SELECT DISTINCT s.[name] FROM [dns_list] t JOIN [dns_store] s ON s.[id] = t.[store_id] ORDER BY s.[name]");
        public readonly string ListSelect = dialect.Format("SELECT [id], [v] FROM [dns_list] WHERE [store_id] = @store_id ORDER BY [id]");
        public readonly string ListCount = dialect.Format("SELECT COUNT(*) FROM [dns_list] WHERE [store_id] = @store_id");
        public readonly string ListDeleteStore = dialect.Format("DELETE FROM [dns_list] WHERE [store_id] = @store_id");

        public readonly string SyncSelect = dialect.Format("SELECT [name], [version] FROM [dns_sync] ORDER BY [name]");
        public readonly string SyncGet = dialect.Format("SELECT [version] FROM [dns_sync] WHERE [name] = @name");
        public readonly string SyncUpdate = dialect.Format("UPDATE [dns_sync] SET [version] = [version] + 1 WHERE [name] = @name");
        public readonly string SyncInsert = dialect.Format("INSERT INTO [dns_sync] ([name], [version]) VALUES (@name, 1)");

        public readonly string QueryLogInsert = dialect.Format("INSERT INTO [dns_querylog] ([written_at], [records], [data]) VALUES (@written_at, @records, @data)");
        // The first condition gives the database a range on the index; the second condition continues after the last row of the previous page.
        public readonly string QueryLogPage = dialect.Limit(dialect.Format(
            "SELECT [id], [written_at], [records], [data] FROM [dns_querylog] WHERE [written_at] >= @after AND ([written_at] > @after OR [id] > @id) ORDER BY [written_at], [id]"), QueryLogPageSize);
        public readonly string QueryLogPurge = dialect.Format("DELETE FROM [dns_querylog] WHERE [written_at] < @before");

        public readonly string CachePage = dialect.Limit(dialect.Format("SELECT c.[store_id], c.[k], c.[stored_at], c.[expires_at], c.[v], c.[version], s.[name] FROM [dns_cache] c JOIN [dns_store] s ON s.[id] = c.[store_id] WHERE c.[version] > @after ORDER BY c.[version]"), CachePageSize);
        public readonly string CacheVersion = dialect.Format("SELECT c.[store_id], c.[k], c.[stored_at], c.[expires_at], c.[v], c.[version], s.[name] FROM [dns_cache] c JOIN [dns_store] s ON s.[id] = c.[store_id] WHERE c.[version] = @version");
        public readonly string CacheDeleteStore = dialect.Format("DELETE FROM [dns_cache] WHERE [store_id] = @store_id");
        public readonly string CachePurge = dialect.Format("DELETE FROM [dns_cache] WHERE [expires_at] < @before");
    }

    /// <summary>One open connection, with or without a transaction.</summary>
    private sealed class Session(State state, DbConnection connection, DbTransaction? transaction, CancellationToken cancellationToken)
    {
        public State State => state;
        public Statements Sql => state.Sql;
        public DbConnection Connection => connection;
        public DbTransaction? Transaction => transaction;
        public CancellationToken CancellationToken => cancellationToken;

        public DbCommand CreateCommand(string sql, int timeoutSeconds = 0)
        {
            DbCommand command = connection.CreateCommand();
            command.CommandText = sql;
            command.Transaction = transaction;
            if (timeoutSeconds > 0) command.CommandTimeout = timeoutSeconds;
            return command;
        }

        public void AddParameter(DbCommand command, Parameter parameter, int size = -1)
            => AddFormattedParameter(command, state.Dialect.ParameterName(parameter.Name), parameter.Type, parameter.Value, size);

        public void AddFormattedParameter(DbCommand command, string formattedName, SqlColumnType type, object value, int size = -1)
            => _ = CreateFormattedParameter(command, formattedName, type, value, size);

        public DbParameter CreateFormattedParameter(DbCommand command, string formattedName, SqlColumnType type, object value, int size = -1)
        {
            DbParameter p = command.CreateParameter();
            p.ParameterName = formattedName;
            p.DbType = type switch
            {
                SqlColumnType.BinaryKey or SqlColumnType.Blob => System.Data.DbType.Binary,
                SqlColumnType.Int32 => System.Data.DbType.Int32,
                SqlColumnType.Int64 or SqlColumnType.Identity => System.Data.DbType.Int64,
                SqlColumnType.Boolean => System.Data.DbType.Boolean,
                _ => System.Data.DbType.String,
            };
            p.Value = value;
            if (size >= 0) p.Size = size;
            state.Dialect.ConfigureParameter(p, type);
            command.Parameters.Add(p);
            return p;
        }

        public async ValueTask<int> ExecuteSingleParamAsync(string sql, string formattedName, SqlColumnType type, object value, int timeoutSeconds = 0)
        {
            DbCommand command = CreateCommand(sql, timeoutSeconds);
            await using (command.ConfigureAwait(false))
            {
                AddFormattedParameter(command, formattedName, type, value);
                return await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        public async ValueTask<object?> ScalarSingleParamAsync(string sql, string formattedName, SqlColumnType type, object value)
        {
            DbCommand command = CreateCommand(sql, 0);
            await using (command.ConfigureAwait(false))
            {
                AddFormattedParameter(command, formattedName, type, value);
                return await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        private DbCommand CreateCommand(string sql, Parameter[] parameters, int timeoutSeconds)
        {
            DbCommand command = CreateCommand(sql, timeoutSeconds);
            foreach (Parameter parameter in parameters) AddParameter(command, parameter);
            return command;
        }

        public async ValueTask<int> ExecuteAsync(string sql, Parameter[] parameters, int timeoutSeconds = 0)
        {
            DbCommand command = CreateCommand(sql, parameters, timeoutSeconds);
            await using (command.ConfigureAwait(false))
                return await command.ExecuteNonQueryAsync(cancellationToken).ConfigureAwait(false);
        }

        public async ValueTask<object?> ScalarAsync(string sql, Parameter[] parameters)
        {
            DbCommand command = CreateCommand(sql, parameters, 0);
            await using (command.ConfigureAwait(false))
                return await command.ExecuteScalarAsync(cancellationToken).ConfigureAwait(false);
        }

        public async ValueTask<List<T>> QueryAsync<T>(string sql, Parameter[] parameters, Func<DbDataReader, T> map)
        {
            List<T> result = [];
            DbCommand command = CreateCommand(sql, parameters, 0);
            await using (command.ConfigureAwait(false))
            {
                DbDataReader reader = await command.ExecuteReaderAsync(cancellationToken).ConfigureAwait(false);
                await using (reader.ConfigureAwait(false))
                    while (await reader.ReadAsync(cancellationToken).ConfigureAwait(false)) result.Add(map(reader));
            }
            return result;
        }
    }

    private sealed class ByteArrayComparer : IEqualityComparer<byte[]>
    {
        public static readonly ByteArrayComparer Instance = new();
        public bool Equals(byte[]? x, byte[]? y) => ReferenceEquals(x, y) || (x is not null && y is not null && x.AsSpan().SequenceEqual(y));
        public int GetHashCode(byte[] obj) { HashCode hc = default; hc.AddBytes(obj); return hc.ToHashCode(); }
    }

    private sealed class CacheKeyComparer : IEqualityComparer<(string Cache, byte[] Key)>
    {
        public static readonly CacheKeyComparer Instance = new();
        public bool Equals((string Cache, byte[] Key) x, (string Cache, byte[] Key) y) =>
            StringComparer.Ordinal.Equals(x.Cache, y.Cache) && ByteArrayComparer.Instance.Equals(x.Key, y.Key);
        public int GetHashCode((string Cache, byte[] Key) obj)
        {
            HashCode hc = default;
            hc.Add(obj.Cache, StringComparer.Ordinal);
            hc.AddBytes(obj.Key);
            return hc.ToHashCode();
        }
    }
}
