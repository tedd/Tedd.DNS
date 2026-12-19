using System.Collections.Concurrent;
using System.Reflection;

namespace Tedd.DNS.Modular;

/// <summary>A C# script as the storage module holds it.</summary>
/// <param name="Name">The unique name. See <see cref="DnsStoreNames"/> for the permitted characters.</param>
/// <param name="Code">The C# source text.</param>
/// <param name="Enabled">False: the server does not load the script.</param>
/// <param name="Order">The position in the request chain. Lower numbers run first. Scripts with equal numbers run in name order.</param>
/// <param name="ReadOnly">True for a built-in script: user interfaces show it, but refuse a change to its code.</param>
/// <param name="Modified">The time of the last change in Unix milliseconds. The module sets it on save.</param>
public sealed record DnsScriptSource(string Name, string Code, bool Enabled = true, int Order = 100, bool ReadOnly = false, long Modified = 0);

/// <summary>One row of a key-value store: "id, store, key, value" without the store.</summary>
public readonly record struct KeyValueEntry(long Id, string Key, string Value);

/// <summary>One row of a value list: "id, store, value" without the store.</summary>
/// <param name="Id">The row identifier. A module without stable row identifiers (filesystem) gives the position; it is valid until the next change.</param>
public readonly record struct ListEntry(long Id, string Value);

/// <summary>The result of <see cref="IDnsIoModule.ChangeListValuesAsync"/>.</summary>
public readonly record struct ListChange(int Removed, int Added);

/// <summary>A synchronization token: a named version number that changes when the named data changes.</summary>
public readonly record struct SyncToken(string Name, long Version);

/// <summary>A block of query log records in the format of <see cref="DnsQueryLogFormat"/>.</summary>
/// <param name="Key">An identifier that is unique in the store. Readers use it to discard a batch they have already read.</param>
/// <param name="WrittenAt">The flush time in Unix milliseconds.</param>
public sealed record QueryLogBatch(string Key, long WrittenAt, int RecordCount, ReadOnlyMemory<byte> Data);

/// <summary>The names of the synchronization tokens that the storage modules maintain.</summary>
public static class DnsSyncTokens
{
    /// <summary>Changes when a configuration value changes.</summary>
    public const string Config = "config";
    /// <summary>Changes when a script is saved or deleted.</summary>
    public const string Scripts = "scripts";
    /// <summary>Changes when <see cref="IDnsCacheStore.WriteCacheAsync(IReadOnlyList{DnsCacheRow}, CancellationToken)"/> stores responses. Its version is the version of the written rows.</summary>
    public const string Cache = "cache";
    /// <summary>The prefix of the token of a key-value store: <c>kv:&lt;store&gt;</c>.</summary>
    public const string KeyValuePrefix = "kv:";
    /// <summary>The prefix of the token of a value list: <c>list:&lt;store&gt;</c>.</summary>
    public const string ListPrefix = "list:";

    public static string ForKeyValue(string store) => KeyValuePrefix + store;
    public static string ForList(string store) => ListPrefix + store;
}

/// <summary>A delegate that receives one list value as zero-copy UTF-8 bytes from <see cref="IDnsIoModule.ReadListAsync{TState}"/>.</summary>
public delegate void DnsListUtf8Action<in TState>(TState state, ReadOnlySpan<byte> value);

/// <summary>A delegate that receives one list value as a UTF-16 string from <see cref="IDnsIoModule.ReadListAsync{TState}"/>.</summary>
public delegate void DnsListStringAction<in TState>(TState state, string value);

/// <summary>
/// All persistent input and output of the modular server: configuration, scripts, key-value stores, value lists,
/// synchronization tokens, and the query log. A server needs one module and one configuration string (a directory or a
/// connection string), nothing else.
/// </summary>
/// <remarks>
/// <para>Implementations must be safe for concurrent calls and for several servers on the same store (a cluster).</para>
/// <para>Each method that changes data also changes the related synchronization token (<see cref="DnsSyncTokens"/>), so that
/// the other servers of the cluster find the change at their next poll.</para>
/// </remarks>
public interface IDnsIoModule : IAsyncDisposable
{
    /// <summary>The module name, for example "sqlite".</summary>
    string Name { get; }

    /// <summary>Opens the store and creates missing tables or directories.</summary>
    /// <param name="configuration">The directory (filesystem module) or the connection string (database modules).</param>
    ValueTask InitializeAsync(string configuration, CancellationToken cancellationToken = default);

    // ----- Configuration -----

    /// <summary>Reads all configuration values.</summary>
    ValueTask<IReadOnlyDictionary<string, string>> GetConfigAsync(CancellationToken cancellationToken = default);

    /// <summary>Sets a configuration value. Null removes the key.</summary>
    ValueTask SetConfigAsync(string key, string? value, CancellationToken cancellationToken = default);

    // ----- Scripts -----

    ValueTask<IReadOnlyList<DnsScriptSource>> GetScriptsAsync(CancellationToken cancellationToken = default);

    /// <summary>Adds or replaces the script with the same name.</summary>
    ValueTask SaveScriptAsync(DnsScriptSource script, CancellationToken cancellationToken = default);

    /// <returns>False if no script has that name.</returns>
    ValueTask<bool> DeleteScriptAsync(string name, CancellationToken cancellationToken = default);

    // ----- Key-value stores -----

    ValueTask<IReadOnlyList<string>> GetKeyValueStoresAsync(CancellationToken cancellationToken = default);

    ValueTask<IReadOnlyList<KeyValueEntry>> GetKeyValuesAsync(string store, CancellationToken cancellationToken = default);

    ValueTask<string?> GetValueAsync(string store, string key, CancellationToken cancellationToken = default);

    /// <summary>Adds the key or replaces its value.</summary>
    ValueTask SetValueAsync(string store, string key, string value, CancellationToken cancellationToken = default);

    /// <summary>Adds or replaces many keys in one operation.</summary>
    /// <param name="replaceStore">True: keys that are not in <paramref name="values"/> are removed.</param>
    ValueTask SetValuesAsync(string store, IEnumerable<KeyValuePair<string, string>> values, bool replaceStore = false, CancellationToken cancellationToken = default);

    /// <returns>False if the key does not exist.</returns>
    ValueTask<bool> DeleteValueAsync(string store, string key, CancellationToken cancellationToken = default);

    /// <summary>
    /// Changes a key only if its value is the expected value (ordinal). The comparison and the change are one atomic
    /// operation for all servers of a cluster, so that this is the base for a claim that only one server can get.
    /// </summary>
    /// <param name="expected">The value that the key must have. Null: the key must not exist.</param>
    /// <param name="value">The new value. Null removes the key.</param>
    /// <returns>False if the key did not have the expected value. Nothing changes then, and the token keeps its version.</returns>
    ValueTask<bool> CompareAndSetValueAsync(string store, string key, string? expected, string? value, CancellationToken cancellationToken = default);

    /// <summary>Removes all keys of the store.</summary>
    ValueTask DeleteKeyValueStoreAsync(string store, CancellationToken cancellationToken = default);

    // ----- Value lists -----

    ValueTask<IReadOnlyList<string>> GetListStoresAsync(CancellationToken cancellationToken = default);

    ValueTask<IReadOnlyList<ListEntry>> GetListAsync(string store, CancellationToken cancellationToken = default);

    /// <summary>
    /// Streams all values of the list in insertion order without materializing a <see cref="ListEntry"/> array
    /// or per-row <see cref="string"/> objects when supported by the module.
    /// </summary>
    async ValueTask ReadListAsync<TState>(string store, TState state, DnsListUtf8Action<TState> onUtf8, DnsListStringAction<TState> onString, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(onUtf8);
        ArgumentNullException.ThrowIfNull(onString);
        IReadOnlyList<ListEntry> entries = await GetListAsync(store, cancellationToken).ConfigureAwait(false);
        for (int i = 0; i < entries.Count; i++) onString(state, entries[i].Value);
    }

    ValueTask<long> GetListCountAsync(string store, CancellationToken cancellationToken = default);

    /// <summary>Appends values. A list can hold the same value more than once.</summary>
    ValueTask AddListValuesAsync(string store, IEnumerable<string> values, CancellationToken cancellationToken = default);

    /// <summary>Removes all rows that are equal (ordinal) to one of the values.</summary>
    /// <returns>The number of removed rows.</returns>
    ValueTask<int> RemoveListValuesAsync(string store, IEnumerable<string> values, CancellationToken cancellationToken = default);

    /// <summary>
    /// Removes and appends values in one atomic operation with one change of the token: another server sees the list
    /// before the change or after it, not between. First all rows that are equal (ordinal) to a value of
    /// <paramref name="remove"/> are removed, then the values of <paramref name="add"/> are appended.
    /// </summary>
    /// <returns>The number of removed rows and of added rows. If both are 0, the token keeps its version.</returns>
    ValueTask<ListChange> ChangeListValuesAsync(string store, IEnumerable<string> remove, IEnumerable<string> add, CancellationToken cancellationToken = default);

    /// <summary>Replaces the full content of the list in one operation.</summary>
    ValueTask ReplaceListAsync(string store, IEnumerable<string> values, CancellationToken cancellationToken = default);

    /// <summary>Removes all values of the list.</summary>
    ValueTask DeleteListAsync(string store, CancellationToken cancellationToken = default);

    // ----- Synchronization tokens -----

    ValueTask<IReadOnlyList<SyncToken>> GetSyncTokensAsync(CancellationToken cancellationToken = default);

    /// <summary>Changes the version of a token, and creates the token if it does not exist. Scripts use this for custom tokens.</summary>
    /// <returns>The new version.</returns>
    ValueTask<long> TouchSyncTokenAsync(string name, CancellationToken cancellationToken = default);

    // ----- Query log -----

    /// <summary>Stores one block of query log records.</summary>
    /// <param name="writtenAt">The flush time in Unix milliseconds.</param>
    ValueTask AppendQueryLogAsync(long writtenAt, int recordCount, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default);

    /// <summary>Reads the blocks with a flush time later than <paramref name="writtenAfter"/> (Unix milliseconds), oldest first.</summary>
    IAsyncEnumerable<QueryLogBatch> ReadQueryLogAsync(long writtenAfter, CancellationToken cancellationToken = default);

    /// <summary>Deletes the blocks with a flush time earlier than <paramref name="writtenBefore"/> (Unix milliseconds).</summary>
    /// <returns>The number of deleted blocks.</returns>
    ValueTask<long> PurgeQueryLogAsync(long writtenBefore, CancellationToken cancellationToken = default);
}

/// <summary>One cached DNS response in the shared response cache of <see cref="IDnsCacheStore"/>.</summary>
/// <param name="Cache">The cache that the response belongs to, for example "forward". A valid store name.</param>
/// <param name="Key">The cache key in binary form: wire-format lower-case question name, type, class, and flags.</param>
/// <param name="StoredAt">The time the response was received, in Unix milliseconds.</param>
/// <param name="ExpiresAt">The time the response expires, in Unix milliseconds.</param>
/// <param name="Response">The response message in DNS wire format.</param>
/// <param name="Version">The version of the <see cref="DnsSyncTokens.Cache"/> token of the write that stored the row. The module sets it.</param>
public readonly record struct DnsCacheRow(string Cache, byte[] Key, long StoredAt, long ExpiresAt, byte[] Response, long Version = 0);

/// <summary>A delegate that receives one cached row as zero-copy spans from <see cref="IDnsCacheStore.ReadCacheAsync{TState}"/>.</summary>
public delegate void DnsCacheRowAction<in TState>(TState state, string cache, ReadOnlySpan<byte> key, long storedAt, long expiresAt, ReadOnlySpan<byte> response, long version);

/// <summary>Zero-copy view of one cached DNS response row for <see cref="IDnsCacheWriteBatch"/>.</summary>
public readonly ref struct DnsCacheWriteRow(string cache, ReadOnlySpan<byte> key, long storedAt, long expiresAt, ReadOnlySpan<byte> response)
{
    public readonly string Cache = cache;
    public readonly ReadOnlySpan<byte> Key = key;
    public readonly long StoredAt = storedAt;
    public readonly long ExpiresAt = expiresAt;
    public readonly ReadOnlySpan<byte> Response = response;
}

/// <summary>Zero-copy indexed batch of cache rows passed to <see cref="IDnsCacheStore.WriteCacheAsync(IDnsCacheWriteBatch, CancellationToken)"/>.</summary>
public interface IDnsCacheWriteBatch
{
    /// <summary>The number of rows in the batch.</summary>
    int Count { get; }

    /// <summary>True when the caller guarantees that no two rows in the batch have the same cache and key.</summary>
    bool KeysAreUnique { get; }

    /// <summary>Returns the row at <paramref name="index"/> as zero-copy spans.</summary>
    DnsCacheWriteRow GetRow(int index);
}

/// <summary>Zero-copy indexed batch of binary cache keys passed to <see cref="IDnsCacheStore.DeleteCacheBatchAsync"/>.</summary>
public interface IDnsCacheKeyBatch
{
    /// <summary>The number of keys in the batch.</summary>
    int Count { get; }

    /// <summary>True when the caller guarantees that all keys in the batch are distinct.</summary>
    bool KeysAreUnique { get; }

    /// <summary>Returns the binary key at <paramref name="index"/> as a zero-copy span.</summary>
    ReadOnlySpan<byte> GetKey(int index);
}

/// <summary>
/// A shared store for the response cache of the servers of a cluster. A storage module that implements this interface in
/// addition to <see cref="IDnsIoModule"/> lets the servers keep their cached responses over a restart and share them.
/// </summary>
/// <remarks>
/// <para>The servers keep the cache in memory and write the changed responses in batches. A write changes the token
/// <see cref="DnsSyncTokens.Cache"/>; the other servers then read the rows with a later version (a delta) at their next poll.</para>
/// <para>The writes of all servers must get ascending versions in the order of their commits, so that a reader that has read
/// up to a version never misses a row with a lower version.</para>
/// </remarks>
public interface IDnsCacheStore
{
    /// <summary>
    /// Adds the rows, or replaces the row with the same cache and key (an upsert: one row per cache and key, also when
    /// several servers write the same response). All rows of one call get one new version of the token.
    /// </summary>
    /// <param name="rows">Rows with different cache and key. <see cref="DnsCacheRow.Version"/> is ignored.</param>
    /// <returns>The version of the written rows, or 0 if <paramref name="rows"/> is empty.</returns>
    ValueTask<long> WriteCacheAsync(IReadOnlyList<DnsCacheRow> rows, CancellationToken cancellationToken = default);

    /// <summary>
    /// Adds or replaces a batch of rows provided as zero-copy spans without allocating per-row arrays.
    /// </summary>
    /// <returns>The version of the written rows, or 0 if <paramref name="rows"/> is empty.</returns>
    ValueTask<long> WriteCacheAsync(IDnsCacheWriteBatch rows, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(rows);
        int count = rows.Count;
        if (count == 0) return new(0L);
        var materialized = new DnsCacheRow[count];
        for (int i = 0; i < count; i++)
        {
            DnsCacheWriteRow row = rows.GetRow(i);
            materialized[i] = new DnsCacheRow(row.Cache, row.Key.ToArray(), row.StoredAt, row.ExpiresAt, row.Response.ToArray());
        }
        return WriteCacheAsync(materialized, cancellationToken);
    }

    /// <summary>
    /// Reads rows with a version later than <paramref name="afterVersion"/>, in ascending version order. A module can return
    /// a part: then it returns all rows of each version in the part. Call again with the last version of the part until the
    /// result is empty.
    /// </summary>
    ValueTask<IReadOnlyList<DnsCacheRow>> ReadCacheAsync(long afterVersion, CancellationToken cancellationToken = default);

    /// <summary>
    /// Streams rows with a version later than <paramref name="afterVersion"/> as zero-copy spans to <paramref name="consumer"/>.
    /// Returns the number of rows delivered in this part (0 when caught up).
    /// </summary>
    async ValueTask<int> ReadCacheAsync<TState>(long afterVersion, TState state, DnsCacheRowAction<TState> consumer, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(consumer);
        IReadOnlyList<DnsCacheRow> rows = await ReadCacheAsync(afterVersion, cancellationToken).ConfigureAwait(false);
        for (int i = 0; i < rows.Count; i++)
        {
            DnsCacheRow row = rows[i];
            consumer(state, row.Cache, row.Key, row.StoredAt, row.ExpiresAt, row.Response, row.Version);
        }
        return rows.Count;
    }

    /// <summary>Deletes rows of one cache. The token keeps its version.</summary>
    /// <param name="keys">The keys to delete, or null for all rows of the cache.</param>
    /// <returns>The number of deleted rows.</returns>
    ValueTask<int> DeleteCacheAsync(string cache, IReadOnlyCollection<byte[]>? keys, CancellationToken cancellationToken = default);

    /// <summary>Deletes rows of one cache whose keys are provided as zero-copy spans. The token keeps its version.</summary>
    /// <returns>The number of deleted rows.</returns>
    ValueTask<int> DeleteCacheBatchAsync(string cache, IDnsCacheKeyBatch keys, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(keys);
        int count = keys.Count;
        if (count == 0)
        {
            DnsStoreNames.Validate(cache);
            return new(0);
        }
        var materialized = new byte[count][];
        for (int i = 0; i < count; i++)
            materialized[i] = keys.GetKey(i).ToArray();
        return DeleteCacheAsync(cache, materialized, cancellationToken);
    }

    /// <summary>Deletes the rows that expired before <paramref name="expiredBefore"/> (Unix milliseconds). The token keeps its version.</summary>
    /// <returns>The number of deleted rows.</returns>
    ValueTask<long> PurgeCacheAsync(long expiredBefore, CancellationToken cancellationToken = default);
}

/// <summary>How often the server runs periodic storage maintenance (vacuum, index rebuild, statistics update, or journal compaction).</summary>
public enum StorageMaintenanceInterval
{
    Never = 0,
    Daily = 1,
    Weekly = 2,
    Monthly = 3,
    Yearly = 4,
}

/// <summary>Parsing, formatting, and due-date calculation for <see cref="StorageMaintenanceInterval"/>.</summary>
public static class StorageMaintenanceSchedule
{
    public const StorageMaintenanceInterval Default = StorageMaintenanceInterval.Monthly;

    /// <summary>Parses a configuration value ("never", "daily", "weekly", "monthly", "yearly"). Returns <paramref name="fallback"/> for null, empty, or unknown text.</summary>
    public static StorageMaintenanceInterval Parse(string? value, StorageMaintenanceInterval fallback = Default) =>
        TryParse(value, out StorageMaintenanceInterval interval) ? interval : fallback;

    /// <summary>Tries to parse a configuration value ("never", "daily", "weekly", "monthly", "yearly", case-insensitive).</summary>
    public static bool TryParse(string? value, out StorageMaintenanceInterval interval)
    {
        switch (value?.Trim().ToLowerInvariant())
        {
            case "never": interval = StorageMaintenanceInterval.Never; return true;
            case "daily": interval = StorageMaintenanceInterval.Daily; return true;
            case "weekly": interval = StorageMaintenanceInterval.Weekly; return true;
            case "monthly": interval = StorageMaintenanceInterval.Monthly; return true;
            case "yearly": interval = StorageMaintenanceInterval.Yearly; return true;
            default: interval = default; return false;
        }
    }

    /// <summary>The canonical lower-case configuration value.</summary>
    public static string ToConfigValue(StorageMaintenanceInterval interval) => interval switch
    {
        StorageMaintenanceInterval.Never => "never",
        StorageMaintenanceInterval.Daily => "daily",
        StorageMaintenanceInterval.Weekly => "weekly",
        StorageMaintenanceInterval.Monthly => "monthly",
        StorageMaintenanceInterval.Yearly => "yearly",
        _ => "monthly",
    };

    /// <summary>The time at which the next run is due after <paramref name="since"/>, or null for <see cref="StorageMaintenanceInterval.Never"/>.</summary>
    public static DateTimeOffset? NextDue(DateTimeOffset since, StorageMaintenanceInterval interval) => interval switch
    {
        StorageMaintenanceInterval.Never => null,
        StorageMaintenanceInterval.Daily => since.AddDays(1),
        StorageMaintenanceInterval.Weekly => since.AddDays(7),
        StorageMaintenanceInterval.Monthly => since.AddMonths(1),
        StorageMaintenanceInterval.Yearly => since.AddYears(1),
        _ => since.AddMonths(1),
    };
}

/// <summary>
/// Periodic maintenance for a storage module whose underlying files or tables accumulate free space, dead rows, or index
/// fragmentation from repeated inserts and deletes (for example VACUUM, index rebuild, statistics update, or journal compaction).
/// </summary>
public interface IDnsMaintenanceStore
{
    /// <summary>A short description of what maintenance performs for this storage type.</summary>
    string MaintenanceDescription { get; }

    /// <summary>Runs maintenance on the store.</summary>
    ValueTask RunMaintenanceAsync(CancellationToken cancellationToken = default);
}

/// <summary>Validation of store, script, token, and configuration key names. One rule set makes a name valid in every module.</summary>
public static class DnsStoreNames
{
    /// <summary>The maximum length of a store, script, or token name.</summary>
    public const int MaxNameLength = 128;
    /// <summary>The maximum length of a key in a key-value store and of a configuration key.</summary>
    public const int MaxKeyLength = 400;

    /// <summary>True for 1 to 128 characters from <c>A-Z a-z 0-9 . _ -</c> that do not start with a period.</summary>
    public static bool IsValid(ReadOnlySpan<char> name)
    {
        if (name.Length is 0 or > MaxNameLength || name[0] == '.') return false;
        foreach (char c in name)
            if (!(char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-')) return false;
        return true;
    }

    /// <summary>Throws <see cref="ArgumentException"/> for a name that <see cref="IsValid"/> rejects.</summary>
    public static string Validate(string name, string kind = "store")
    {
        ArgumentNullException.ThrowIfNull(name);
        if (!IsValid(name))
            throw new ArgumentException($"'{name}' is not a valid {kind} name. Use 1 to {MaxNameLength} characters from A-Z, a-z, 0-9, '.', '_', '-'; the first character must not be '.'.");
        return name;
    }

    /// <summary>Throws for a key that is empty, too long, or has a control character.</summary>
    public static string ValidateKey(string key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length is 0 or > MaxKeyLength) throw new ArgumentException($"A key must have 1 to {MaxKeyLength} characters.");
        foreach (char c in key)
            if (char.IsControl(c)) throw new ArgumentException("A key must not contain control characters.");
        return key;
    }

    /// <summary>Throws for a binary key that is empty or too long.</summary>
    public static byte[] ValidateBinaryKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        ValidateBinaryKey(key.AsSpan());
        return key;
    }

    /// <summary>Throws for a binary key that is empty or too long.</summary>
    public static void ValidateBinaryKey(ReadOnlySpan<byte> key)
    {
        if (key.Length is 0 or > MaxKeyLength) throw new ArgumentException($"A key must have 1 to {MaxKeyLength} octets.");
    }

    /// <summary>Throws for a list value that has a line break. Line breaks separate the values in the filesystem module.</summary>
    public static string ValidateListValue(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.AsSpan().IndexOfAny('\r', '\n') >= 0) throw new ArgumentException("A list value must not contain a line break.");
        return value;
    }
}

/// <summary>Gives a storage module its names for <see cref="DnsIoModules"/>.</summary>
[AttributeUsage(AttributeTargets.Class)]
public sealed class DnsIoModuleAttribute(params string[] names) : Attribute
{
    public string[] Names { get; } = names;
}

/// <summary>The registry of storage modules by name.</summary>
public static class DnsIoModules
{
    private static readonly ConcurrentDictionary<string, Func<IDnsIoModule>> Factories = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The registered names.</summary>
    public static IReadOnlyCollection<string> Names => (IReadOnlyCollection<string>)Factories.Keys;

    public static void Register(string name, Func<IDnsIoModule> factory) => Factories[name] = factory;

    /// <summary>Registers each public class of the assembly that implements <see cref="IDnsIoModule"/> and has a <see cref="DnsIoModuleAttribute"/>.</summary>
    /// <returns>The number of registered modules.</returns>
    public static int RegisterAssembly(Assembly assembly)
    {
        int count = 0;
        foreach (Type type in assembly.GetExportedTypes())
        {
            if (type.IsAbstract || !typeof(IDnsIoModule).IsAssignableFrom(type) || type.GetConstructor(Type.EmptyTypes) is null) continue;
            DnsIoModuleAttribute? attribute = type.GetCustomAttribute<DnsIoModuleAttribute>();
            if (attribute is null) continue;
            foreach (string name in attribute.Names) Register(name, () => (IDnsIoModule)Activator.CreateInstance(type)!);
            count++;
        }
        return count;
    }

    /// <summary>
    /// Loads and registers each module assembly (<c>Tedd.DNS.Modules.*.dll</c>) of a directory, so that the aliases of the
    /// modules are known. A host calls this one time with its own directory.
    /// </summary>
    /// <returns>The number of registered modules.</returns>
    public static int RegisterFromDirectory(string directory)
    {
        int count = 0;
        foreach (string file in Directory.EnumerateFiles(directory, "Tedd.DNS.Modules.*.dll"))
        {
            try
            {
                count += RegisterAssembly(Assembly.Load(new AssemblyName(Path.GetFileNameWithoutExtension(file))));
            }
            catch (Exception e) when (e is FileNotFoundException or FileLoadException or BadImageFormatException)
            {
                // Not a loadable module assembly (for example a shared base library without module classes): skip it.
            }
        }
        return count;
    }

    /// <summary>
    /// Creates a module by name. For a name that is not registered, the assembly <c>Tedd.DNS.Modules.&lt;name&gt;</c> is loaded
    /// and registered first, so that a deployment can add a module as a file.
    /// </summary>
    public static IDnsIoModule Create(string name)
    {
        if (Factories.TryGetValue(name, out Func<IDnsIoModule>? factory)) return factory();
        try
        {
            RegisterAssembly(Assembly.Load(new AssemblyName("Tedd.DNS.Modules." + name)));
        }
        catch (Exception e) when (e is FileNotFoundException or FileLoadException or BadImageFormatException)
        {
            // Reported below with the list of known names.
        }
        if (Factories.TryGetValue(name, out factory)) return factory();
        throw new ArgumentException($"The storage module '{name}' is not known. Known modules: {string.Join(", ", Factories.Keys.Order())}.");
    }

    /// <summary>Creates a module and opens its store.</summary>
    public static async ValueTask<IDnsIoModule> OpenAsync(string name, string configuration, CancellationToken cancellationToken = default)
    {
        IDnsIoModule module = Create(name);
        try
        {
            await module.InitializeAsync(configuration, cancellationToken).ConfigureAwait(false);
            return module;
        }
        catch
        {
            await module.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }
}
