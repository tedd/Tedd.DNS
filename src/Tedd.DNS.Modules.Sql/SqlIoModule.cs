using System.Collections.Concurrent;
using System.Data.Common;
using System.Globalization;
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
/// <c>dns_kv(id, store, k, v)</c>, <c>dns_list(id, store, v)</c>, <c>dns_sync(name, version)</c>, and
/// <c>dns_querylog(id, written_at, records, data)</c>.</para>
/// <para>Each operation takes one connection from the pool of the driver. Each change runs in one transaction that first
/// increments the synchronization token of the changed data. The token row is therefore also the lock that puts the writers
/// of one store in sequence, on one server and in a cluster.</para>
/// <para>All values go to the database as parameters.</para>
/// </remarks>
public abstract class SqlIoModule : IDnsIoModule, IDnsCacheStore
{
    private const int QueryLogPageSize = 64;
    private const int MaxAttempts = 8;
    private const int BulkCommandTimeoutSeconds = 600;
    /// <summary>The bulk statements stay below this number of text characters, so that a statement does not exceed a packet limit of the server.</summary>
    private const int MaxCharactersPerStatement = 1 << 20;
    private const int BulkInsertThreshold = 5000;

    private const string KvTable = "dns_kv";
    private const string ListTable = "dns_list";
    private static readonly string[] StoreColumn = ["store"];
    private static readonly string[] KvRowColumns = ["k", "v"];
    private static readonly string[] KvKeyColumns = ["store", "k"];
    private static readonly SqlColumnType[] KvRowTypes = [SqlColumnType.Name, SqlColumnType.Text];
    private static readonly string[] ListRowColumns = ["v"];
    private const string CacheTable = "dns_cache";
    /// <summary>The number of rows of one read of the shared cache.</summary>
    private const int CachePageSize = 10_000;
    private static readonly string[] CacheSharedColumns = ["version"];
    private static readonly string[] CacheRowColumns = ["store", "k", "stored_at", "expires_at", "v"];
    private static readonly SqlColumnType[] CacheRowTypes = [SqlColumnType.Name, SqlColumnType.Name, SqlColumnType.Int64, SqlColumnType.Int64, SqlColumnType.Text];
    private static readonly SqlColumnType[] ListRowTypes = [SqlColumnType.BinaryText];

    /// <summary>The tables of the module. <see cref="SqlDialect.CreateTable"/> gives the statements that create a table.</summary>
    public static IReadOnlyList<SqlTable> Schema => Tables;

    private static readonly SqlTable[] Tables =
    [
        new("dns_config", [new("k", SqlColumnType.Name, DnsStoreNames.MaxKeyLength), new("v", SqlColumnType.Text)], ["k"], []),
        new("dns_script",
        [
            new("name", SqlColumnType.Name, DnsStoreNames.MaxNameLength), new("code", SqlColumnType.Text), new("enabled", SqlColumnType.Boolean),
            new("sort_order", SqlColumnType.Int32), new("read_only", SqlColumnType.Boolean), new("modified", SqlColumnType.Int64),
        ], ["name"], []),
        new(KvTable,
        [
            new("id", SqlColumnType.Identity), new("store", SqlColumnType.Name, DnsStoreNames.MaxNameLength),
            new("k", SqlColumnType.Name, DnsStoreNames.MaxKeyLength), new("v", SqlColumnType.Text),
        ], [], [new("ux_dns_kv", true, "store", "k")]),
        new(ListTable,
        [
            new("id", SqlColumnType.Identity), new("store", SqlColumnType.Name, DnsStoreNames.MaxNameLength), new("v", SqlColumnType.BinaryText),
        ], [], [new("ix_dns_list", false, "store", "id")]),
        // A token name is a store name with the prefix "kv:" or "list:".
        new("dns_sync", [new("name", SqlColumnType.Name, DnsStoreNames.MaxNameLength + 12), new("version", SqlColumnType.Int64)], ["name"], []),
        // The shared response cache: one row for each cache and key. The version is that of the token "cache" at the write.
        new(CacheTable,
        [
            new("store", SqlColumnType.Name, DnsStoreNames.MaxNameLength), new("k", SqlColumnType.Name, DnsStoreNames.MaxKeyLength),
            new("stored_at", SqlColumnType.Int64), new("expires_at", SqlColumnType.Int64), new("v", SqlColumnType.Text), new("version", SqlColumnType.Int64),
        ], ["store", "k"], [new("ix_dns_cache_version", false, "version"), new("ix_dns_cache_expires", false, "expires_at")]),
        new("dns_querylog",
        [
            new("id", SqlColumnType.Identity), new("written_at", SqlColumnType.Int64), new("records", SqlColumnType.Int32), new("data", SqlColumnType.Blob),
        ], [], [new("ix_dns_querylog", false, "written_at")]),
    ];

    private readonly ConcurrentDictionary<(string Table, bool Upsert, int Rows), string> _rowStatements = new();
    private readonly ConcurrentDictionary<(string Statement, int Count), string> _inStatements = new();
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
    /// <param name="rowColumns">The columns after <c>store</c>.</param>
    /// <param name="rows">One list of values for each column of <paramref name="rowColumns"/>.</param>
    /// <returns>False if the module has no fast path. The caller then uses multi-row INSERT statements.</returns>
    protected virtual ValueTask<bool> TryBulkInsertAsync(DbConnection connection, DbTransaction transaction, string table, string store,
        IReadOnlyList<string> rowColumns, IReadOnlyList<IReadOnlyList<string>> rows, CancellationToken cancellationToken) => ValueTask.FromResult(false);

    /// <summary>Runs one time when the module is disposed.</summary>
    protected virtual ValueTask DisposeCoreAsync() => ValueTask.CompletedTask;

    // ----- Life cycle -----

    /// <summary>Creates the tables that do not exist. The call can be repeated.</summary>
    /// <param name="configuration">The connection string.</param>
    public async ValueTask InitializeAsync(string configuration, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(configuration);
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        SqlDialect dialect = Dialect;
        State state = new(GetConnectionString(configuration), dialect, new Statements(dialect));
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
        return RunAsync<IReadOnlyList<KeyValueEntry>>(async session => await session.QueryAsync(session.Sql.KvSelect,
            [new("store", SqlColumnType.Name, store)], r => new KeyValueEntry(r.GetInt64(0), r.GetString(1), r.GetString(2))).ConfigureAwait(false), cancellationToken);
    }

    /// <inheritdoc />
    public ValueTask<string?> GetValueAsync(string store, string key, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        ValidateKey(key);
        return RunAsync(async session =>
        {
            List<string> rows = await session.QueryAsync(session.Sql.KvGet, [new("store", SqlColumnType.Name, store), new("k", SqlColumnType.Name, key)], r => r.GetString(0)).ConfigureAwait(false);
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
        await WriteAsync(DnsSyncTokens.ForKeyValue(store), async session =>
        {
            await session.ExecuteAsync(GetRowStatement(session.State, KvTable, upsert: true, 1),
                [new("store", SqlColumnType.Name, store), new("k0", SqlColumnType.Name, key), new("v0", SqlColumnType.Text, value)]).ConfigureAwait(false);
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

        IReadOnlyList<string>[] rows = [keys, texts];
        await WriteAsync(DnsSyncTokens.ForKeyValue(store), async session =>
        {
            if (replaceStore)
                await session.ExecuteAsync(session.Sql.KvDeleteStore, [new("store", SqlColumnType.Name, store)], BulkCommandTimeoutSeconds).ConfigureAwait(false);
            await InsertRowsAsync(session, KvTable, store, KvRowColumns, KvRowTypes, rows, upsert: !replaceStore).ConfigureAwait(false);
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
            bool deleted = await session.ExecuteAsync(session.Sql.KvDelete, [new("store", SqlColumnType.Name, store), new("k", SqlColumnType.Name, key)]).ConfigureAwait(false) > 0;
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
        return await WriteAsync(DnsSyncTokens.ForKeyValue(store), async session =>
        {
            Parameter[] where = [new("store", SqlColumnType.Name, store), new("k", SqlColumnType.Name, key)];
            List<string> rows = await session.QueryAsync(session.Sql.KvGet, where, r => r.GetString(0)).ConfigureAwait(false);
            string? current = rows.Count > 0 ? rows[0] : null;
            if (!string.Equals(current, expected, StringComparison.Ordinal)) return (false, false);
            // A change to the value that the key has is not a change: the token keeps its version.
            if (string.Equals(current, value, StringComparison.Ordinal)) return (false, true);
            if (value is null) await session.ExecuteAsync(session.Sql.KvDelete, where).ConfigureAwait(false);
            else
                await session.ExecuteAsync(GetRowStatement(session.State, KvTable, upsert: true, 1),
                    [new("store", SqlColumnType.Name, store), new("k0", SqlColumnType.Name, key), new("v0", SqlColumnType.Text, value)]).ConfigureAwait(false);
            return (true, true);
        }, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Removes all keys of the store. The synchronization token of the store remains and changes.</summary>
    public async ValueTask DeleteKeyValueStoreAsync(string store, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        await WriteAsync(DnsSyncTokens.ForKeyValue(store), async session =>
        {
            await session.ExecuteAsync(session.Sql.KvDeleteStore, [new("store", SqlColumnType.Name, store)], BulkCommandTimeoutSeconds).ConfigureAwait(false);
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
        return RunAsync<IReadOnlyList<ListEntry>>(async session => await session.QueryAsync(session.Sql.ListSelect,
            [new("store", SqlColumnType.Name, store)], r => new ListEntry(r.GetInt64(0), r.GetString(1))).ConfigureAwait(false), cancellationToken);
    }

    /// <inheritdoc />
    public ValueTask<long> GetListCountAsync(string store, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        return RunAsync(async session => Convert.ToInt64(
            await session.ScalarAsync(session.Sql.ListCount, [new("store", SqlColumnType.Name, store)]).ConfigureAwait(false), CultureInfo.InvariantCulture), cancellationToken);
    }

    /// <inheritdoc />
    public async ValueTask AddListValuesAsync(string store, IEnumerable<string> values, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        List<string> list = ValidateListValues(values);
        if (list.Count == 0) return;
        await WriteAsync(DnsSyncTokens.ForList(store), async session =>
        {
            await InsertRowsAsync(session, ListTable, store, ListRowColumns, ListRowTypes, [list], upsert: false).ConfigureAwait(false);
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
            int removed = await RemoveListRowsAsync(session, store, wanted, list).ConfigureAwait(false);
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
        List<string> removeList = [.. unwanted];
        return await WriteAsync(DnsSyncTokens.ForList(store), async session =>
        {
            int removed = removeList.Count == 0 ? 0 : await RemoveListRowsAsync(session, store, unwanted, removeList).ConfigureAwait(false);
            await InsertRowsAsync(session, ListTable, store, ListRowColumns, ListRowTypes, [added], upsert: false).ConfigureAwait(false);
            return (removed > 0 || added.Count > 0, new ListChange(removed, added.Count));
        }, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Deletes the rows of the list that are equal (ordinal) to one of the values. Runs in the transaction of the caller.</summary>
    /// <param name="list">The values of <paramref name="wanted"/> as a list.</param>
    private async ValueTask<int> RemoveListRowsAsync(Session session, string store, HashSet<string> wanted, List<string> list)
    {
        // The database selects the candidates and this code compares them ordinal, because the equality of a database
        // can be wider than ordinal equality (SQL Server and MySQL ignore spaces at the end).
        List<long> ids = [];
        int maxValues = Math.Min(500, session.State.Dialect.MaxParameters - 1);
        foreach ((int start, int count) in Chunks(maxValues, [list]))
        {
            Parameter[] parameters = new Parameter[count + 1];
            parameters[0] = new("store", SqlColumnType.Name, store);
            for (int i = 0; i < count; i++) parameters[i + 1] = new(SqlDialect.RowParameter("v", i), SqlColumnType.BinaryText, list[start + i]);
            string sql = GetInStatement(session.State, "SELECT [id], [v] FROM [dns_list] WHERE [store] = @store AND [v] IN ", "v", count);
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
        await WriteAsync(DnsSyncTokens.ForList(store), async session =>
        {
            await session.ExecuteAsync(session.Sql.ListDeleteStore, [new("store", SqlColumnType.Name, store)], BulkCommandTimeoutSeconds).ConfigureAwait(false);
            await InsertRowsAsync(session, ListTable, store, ListRowColumns, ListRowTypes, [list], upsert: false).ConfigureAwait(false);
            return (true, 0);
        }, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Removes all values of the list. The synchronization token of the list remains and changes.</summary>
    public async ValueTask DeleteListAsync(string store, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        await WriteAsync(DnsSyncTokens.ForList(store), async session =>
        {
            await session.ExecuteAsync(session.Sql.ListDeleteStore, [new("store", SqlColumnType.Name, store)], BulkCommandTimeoutSeconds).ConfigureAwait(false);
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
        byte[] octets = MemoryMarshal.TryGetArray(data, out ArraySegment<byte> segment) && segment.Array is not null && segment.Offset == 0 && segment.Count == segment.Array.Length
            ? segment.Array
            : data.ToArray();
        await RunAsync(async session => await session.ExecuteAsync(session.Sql.QueryLogInsert,
        [
            new("written_at", SqlColumnType.Int64, writtenAt), new("records", SqlColumnType.Int32, recordCount), new("data", SqlColumnType.Blob, octets),
        ]).ConfigureAwait(false), cancellationToken).ConfigureAwait(false);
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
        Dictionary<(string, string), int> positions = [];
        List<DnsCacheRow> unique = new(rows.Count);
        foreach (DnsCacheRow row in rows)
        {
            DnsStoreNames.Validate(row.Cache);
            ValidateKey(row.Key);
            ValidateText(row.Response ?? throw new ArgumentException($"The response of the key '{row.Key}' is null.", nameof(rows)));
            if (positions.TryGetValue((row.Cache, row.Key), out int position)) unique[position] = row;
            else
            {
                positions.Add((row.Cache, row.Key), unique.Count);
                unique.Add(row);
            }
        }
        if (unique.Count == 0) return 0;

        return await WriteAsync(DnsSyncTokens.Cache, async session =>
        {
            long version = Convert.ToInt64(await session.ScalarAsync(session.Sql.SyncGet, [new("name", SqlColumnType.Name, DnsSyncTokens.Cache)]).ConfigureAwait(false), CultureInfo.InvariantCulture);
            SqlDialect dialect = session.State.Dialect;
            int maxRows = Math.Max(1, Math.Min(dialect.MaxRowsPerStatement, (dialect.MaxParameters - 1) / CacheRowColumns.Length));
            string[][] names = new string[CacheRowColumns.Length][];
            for (int column = 0; column < names.Length; column++)
            {
                names[column] = new string[Math.Min(maxRows, unique.Count)];
                for (int row = 0; row < names[column].Length; row++) names[column][row] = SqlDialect.RowParameter(CacheRowColumns[column], row);
            }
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
                string sql = _rowStatements.GetOrAdd((CacheTable, true, count), static (key, d) =>
                    d.Upsert(CacheTable, CacheSharedColumns, CacheRowColumns, ["store", "k"], key.Rows), dialect);
                DbCommand command = session.CreateCommand(sql, BulkCommandTimeoutSeconds);
                await using (command.ConfigureAwait(false))
                {
                    session.AddParameter(command, new("version", SqlColumnType.Int64, version));
                    for (int row = 0; row < count; row++)
                    {
                        DnsCacheRow value = unique[start + row];
                        object[] values = [value.Cache, value.Key, value.StoredAt, value.ExpiresAt, value.Response];
                        for (int column = 0; column < values.Length; column++)
                            session.AddParameter(command, new(names[column][row], CacheRowTypes[column], values[column]));
                    }
                    await command.ExecuteNonQueryAsync(session.CancellationToken).ConfigureAwait(false);
                }
                start += count;
            }
            return (true, version);
        }, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Reads at most about <see cref="CachePageSize"/> rows: whole versions only, so that the next call continues after the last version.</summary>
    public ValueTask<IReadOnlyList<DnsCacheRow>> ReadCacheAsync(long afterVersion, CancellationToken cancellationToken = default) =>
        RunAsync<IReadOnlyList<DnsCacheRow>>(async session =>
        {
            static DnsCacheRow Map(DbDataReader r) => new(r.GetString(0), r.GetString(1), r.GetInt64(2), r.GetInt64(3), r.GetString(4), r.GetInt64(5));
            List<DnsCacheRow> rows = await session.QueryAsync(session.Sql.CachePage, [new("after", SqlColumnType.Int64, afterVersion)], Map).ConfigureAwait(false);
            if (rows.Count < CachePageSize) return rows;
            long last = rows[^1].Version;
            // One write with more rows than a page: return that version whole.
            if (rows[0].Version == last) return await session.QueryAsync(session.Sql.CacheVersion, [new("version", SqlColumnType.Int64, last)], Map).ConfigureAwait(false);
            // The page can end inside a version: leave that version for the next call.
            rows.RemoveAll(r => r.Version == last);
            return rows;
        }, cancellationToken);

    /// <inheritdoc />
    public async ValueTask<int> DeleteCacheAsync(string cache, IReadOnlyCollection<string>? keys, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(cache);
        if (keys is null)
            return await RunAsync(async session => await session.ExecuteAsync(session.Sql.CacheDeleteStore, [new("store", SqlColumnType.Name, cache)], BulkCommandTimeoutSeconds).ConfigureAwait(false), cancellationToken).ConfigureAwait(false);
        List<string> list = [.. keys.Distinct(StringComparer.Ordinal)];
        if (list.Count == 0) return 0;
        foreach (string key in list) ValidateKey(key);
        return await RunAsync(async session =>
        {
            int deleted = 0;
            int maxKeys = Math.Min(500, session.State.Dialect.MaxParameters - 1);
            foreach ((int start, int count) in Chunks(maxKeys, [list]))
            {
                Parameter[] parameters = new Parameter[count + 1];
                parameters[0] = new("store", SqlColumnType.Name, cache);
                for (int i = 0; i < count; i++) parameters[i + 1] = new(SqlDialect.RowParameter("k", i), SqlColumnType.Name, list[start + i]);
                string sql = GetInStatement(session.State, "DELETE FROM [dns_cache] WHERE [store] = @store AND [k] IN ", "k", count);
                deleted += await session.ExecuteAsync(sql, parameters, BulkCommandTimeoutSeconds).ConfigureAwait(false);
            }
            return deleted;
        }, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async ValueTask<long> PurgeCacheAsync(long expiredBefore, CancellationToken cancellationToken = default) =>
        await RunAsync(async session => (long)await session.ExecuteAsync(session.Sql.CachePurge,
            [new("before", SqlColumnType.Int64, expiredBefore)], BulkCommandTimeoutSeconds).ConfigureAwait(false), cancellationToken).ConfigureAwait(false);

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
                        Parameter[] name = [new("name", SqlColumnType.Name, token)];
                        if (await session.ExecuteAsync(state.Sql.SyncUpdate, name).ConfigureAwait(false) == 0)
                            await session.ExecuteAsync(state.Sql.SyncInsert, name).ConfigureAwait(false);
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

    private async ValueTask InsertRowsAsync(Session session, string table, string store, string[] rowColumns, SqlColumnType[] rowTypes, IReadOnlyList<string>[] rows, bool upsert)
    {
        int total = rows[0].Count;
        if (total == 0) return;
        if (!upsert && total >= BulkInsertThreshold
            && await TryBulkInsertAsync(session.Connection, session.Transaction!, table, store, rowColumns, rows, session.CancellationToken).ConfigureAwait(false))
            return;

        SqlDialect dialect = session.State.Dialect;
        int maxRows = Math.Max(1, Math.Min(dialect.MaxRowsPerStatement, (dialect.MaxParameters - 1) / rowColumns.Length));
        string[][] names = new string[rowColumns.Length][];
        for (int column = 0; column < names.Length; column++)
        {
            names[column] = new string[Math.Min(maxRows, total)];
            for (int row = 0; row < names[column].Length; row++) names[column][row] = SqlDialect.RowParameter(rowColumns[column], row);
        }

        foreach ((int start, int count) in Chunks(maxRows, rows))
        {
            DbCommand command = session.CreateCommand(GetRowStatement(session.State, table, upsert, count), BulkCommandTimeoutSeconds);
            await using (command.ConfigureAwait(false))
            {
                session.AddParameter(command, new("store", SqlColumnType.Name, store));
                for (int row = 0; row < count; row++)
                    for (int column = 0; column < rowColumns.Length; column++)
                        session.AddParameter(command, new(names[column][row], rowTypes[column], rows[column][start + row]));
                await command.ExecuteNonQueryAsync(session.CancellationToken).ConfigureAwait(false);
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

    private string GetRowStatement(State state, string table, bool upsert, int rows) => _rowStatements.GetOrAdd((table, upsert, rows), static (key, dialect) =>
    {
        string[] rowColumns = key.Table == KvTable ? KvRowColumns : ListRowColumns;
        return key.Upsert
            ? dialect.Upsert(key.Table, StoreColumn, rowColumns, KvKeyColumns, key.Rows)
            : dialect.InsertRows(key.Table, StoreColumn, rowColumns, key.Rows);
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

    /// <summary>The connection string and the statements. A new call of <see cref="InitializeAsync"/> replaces the object.</summary>
    private sealed record State(string ConnectionString, SqlDialect Dialect, Statements Sql);

    /// <summary>The statements that do not depend on the number of rows.</summary>
    private sealed class Statements(SqlDialect dialect)
    {
        public readonly string ConfigSelect = dialect.Format("SELECT [k], [v] FROM [dns_config]");
        public readonly string ConfigDelete = dialect.Format("DELETE FROM [dns_config] WHERE [k] = @k");
        public readonly string ConfigUpsert = dialect.Upsert("dns_config", [], ["k", "v"], ["k"], 1);

        public readonly string ScriptSelect = dialect.Format("SELECT [name], [code], [enabled], [sort_order], [read_only], [modified] FROM [dns_script]");
        public readonly string ScriptUpsert = dialect.Upsert("dns_script", [], ["name", "code", "enabled", "sort_order", "read_only", "modified"], ["name"], 1);
        public readonly string ScriptDelete = dialect.Format("DELETE FROM [dns_script] WHERE [name] = @name");

        public readonly string KvStores = dialect.Format("SELECT DISTINCT [store] FROM [dns_kv] ORDER BY [store]");
        public readonly string KvSelect = dialect.Format("SELECT [id], [k], [v] FROM [dns_kv] WHERE [store] = @store ORDER BY [id]");
        public readonly string KvGet = dialect.Format("SELECT [v] FROM [dns_kv] WHERE [store] = @store AND [k] = @k");
        public readonly string KvDelete = dialect.Format("DELETE FROM [dns_kv] WHERE [store] = @store AND [k] = @k");
        public readonly string KvDeleteStore = dialect.Format("DELETE FROM [dns_kv] WHERE [store] = @store");

        public readonly string ListStores = dialect.Format("SELECT DISTINCT [store] FROM [dns_list] ORDER BY [store]");
        public readonly string ListSelect = dialect.Format("SELECT [id], [v] FROM [dns_list] WHERE [store] = @store ORDER BY [id]");
        public readonly string ListCount = dialect.Format("SELECT COUNT(*) FROM [dns_list] WHERE [store] = @store");
        public readonly string ListDeleteStore = dialect.Format("DELETE FROM [dns_list] WHERE [store] = @store");

        public readonly string SyncSelect = dialect.Format("SELECT [name], [version] FROM [dns_sync] ORDER BY [name]");
        public readonly string SyncGet = dialect.Format("SELECT [version] FROM [dns_sync] WHERE [name] = @name");
        public readonly string SyncUpdate = dialect.Format("UPDATE [dns_sync] SET [version] = [version] + 1 WHERE [name] = @name");
        public readonly string SyncInsert = dialect.Format("INSERT INTO [dns_sync] ([name], [version]) VALUES (@name, 1)");

        public readonly string QueryLogInsert = dialect.Format("INSERT INTO [dns_querylog] ([written_at], [records], [data]) VALUES (@written_at, @records, @data)");
        // The first condition gives the database a range on the index; the second condition continues after the last row of the previous page.
        public readonly string QueryLogPage = dialect.Limit(dialect.Format(
            "SELECT [id], [written_at], [records], [data] FROM [dns_querylog] WHERE [written_at] >= @after AND ([written_at] > @after OR [id] > @id) ORDER BY [written_at], [id]"), QueryLogPageSize);
        public readonly string QueryLogPurge = dialect.Format("DELETE FROM [dns_querylog] WHERE [written_at] < @before");

        public readonly string CachePage = dialect.Limit(dialect.Format("SELECT [store], [k], [stored_at], [expires_at], [v], [version] FROM [dns_cache] WHERE [version] > @after ORDER BY [version]"), CachePageSize);
        public readonly string CacheVersion = dialect.Format("SELECT [store], [k], [stored_at], [expires_at], [v], [version] FROM [dns_cache] WHERE [version] = @version");
        public readonly string CacheDeleteStore = dialect.Format("DELETE FROM [dns_cache] WHERE [store] = @store");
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

        public void AddParameter(DbCommand command, Parameter parameter)
        {
            DbParameter p = command.CreateParameter();
            p.ParameterName = state.Dialect.ParameterName(parameter.Name);
            p.DbType = parameter.Type switch
            {
                SqlColumnType.Blob => System.Data.DbType.Binary,
                SqlColumnType.Int32 => System.Data.DbType.Int32,
                SqlColumnType.Int64 or SqlColumnType.Identity => System.Data.DbType.Int64,
                SqlColumnType.Boolean => System.Data.DbType.Boolean,
                _ => System.Data.DbType.String,
            };
            p.Value = parameter.Value;
            state.Dialect.ConfigureParameter(p, parameter.Type);
            command.Parameters.Add(p);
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
}
