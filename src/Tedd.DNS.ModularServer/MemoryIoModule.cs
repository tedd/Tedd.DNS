using System.Runtime.CompilerServices;

namespace Tedd.DNS.Modular;

/// <summary>
/// A storage module that keeps all data in memory. For tests, for demonstrations, and as the reference for the
/// behaviour of <see cref="IDnsIoModule"/>. The data is lost when the process ends.
/// </summary>
[DnsIoModule("memory")]
public sealed class MemoryIoModule : IDnsIoModule, IDnsCacheStore
{
    private readonly Lock _lock = new();
    private readonly Dictionary<string, string> _config = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DnsScriptSource> _scripts = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Dictionary<string, KeyValueEntry>> _stores = new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<ListEntry>> _lists = new(StringComparer.Ordinal);
    private readonly Dictionary<string, long> _tokens = new(StringComparer.Ordinal);
    private readonly List<QueryLogBatch> _log = [];
    private readonly Dictionary<(string Cache, byte[] Key), DnsCacheRow> _cache = new(CacheKeyComparer.Instance);
    private long _nextId;

    public string Name => "memory";

    public ValueTask InitializeAsync(string configuration, CancellationToken cancellationToken = default) => default;

    private long Touch(string token)
    {
        long version = _tokens.GetValueOrDefault(token) + 1;
        _tokens[token] = version;
        return version;
    }

    public ValueTask<IReadOnlyDictionary<string, string>> GetConfigAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock) return new(new Dictionary<string, string>(_config, StringComparer.Ordinal));
    }

    public ValueTask SetConfigAsync(string key, string? value, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.ValidateKey(key);
        lock (_lock)
        {
            if (value is null) _config.Remove(key);
            else _config[key] = value;
            Touch(DnsSyncTokens.Config);
        }
        return default;
    }

    public ValueTask<IReadOnlyList<DnsScriptSource>> GetScriptsAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock) return new([.. _scripts.Values.OrderBy(s => s.Name, StringComparer.Ordinal)]);
    }

    public ValueTask SaveScriptAsync(DnsScriptSource script, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(script);
        DnsStoreNames.Validate(script.Name, "script");
        lock (_lock)
        {
            _scripts[script.Name] = script with { Modified = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() };
            Touch(DnsSyncTokens.Scripts);
        }
        return default;
    }

    public ValueTask<bool> DeleteScriptAsync(string name, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(name, "script");
        lock (_lock)
        {
            if (!_scripts.Remove(name)) return new(false);
            Touch(DnsSyncTokens.Scripts);
            return new(true);
        }
    }

    public ValueTask<IReadOnlyList<string>> GetKeyValueStoresAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock) return new([.. _stores.Where(s => s.Value.Count > 0).Select(s => s.Key).Order(StringComparer.Ordinal)]);
    }

    public ValueTask<IReadOnlyList<KeyValueEntry>> GetKeyValuesAsync(string store, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        lock (_lock) return new(_stores.TryGetValue(store, out Dictionary<string, KeyValueEntry>? map) ? [.. map.Values.OrderBy(e => e.Id)] : []);
    }

    public ValueTask<string?> GetValueAsync(string store, string key, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        DnsStoreNames.ValidateKey(key);
        lock (_lock) return new(_stores.TryGetValue(store, out Dictionary<string, KeyValueEntry>? map) && map.TryGetValue(key, out KeyValueEntry entry) ? entry.Value : null);
    }

    private void SetLocked(Dictionary<string, KeyValueEntry> map, string key, string value)
    {
        DnsStoreNames.ValidateKey(key);
        ArgumentNullException.ThrowIfNull(value);
        map[key] = new KeyValueEntry(map.TryGetValue(key, out KeyValueEntry old) ? old.Id : ++_nextId, key, value);
    }

    private Dictionary<string, KeyValueEntry> StoreLocked(string store)
    {
        if (!_stores.TryGetValue(store, out Dictionary<string, KeyValueEntry>? map)) _stores[store] = map = new Dictionary<string, KeyValueEntry>(StringComparer.Ordinal);
        return map;
    }

    public ValueTask SetValueAsync(string store, string key, string value, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        lock (_lock)
        {
            SetLocked(StoreLocked(store), key, value);
            Touch(DnsSyncTokens.ForKeyValue(store));
        }
        return default;
    }

    public ValueTask SetValuesAsync(string store, IEnumerable<KeyValuePair<string, string>> values, bool replaceStore = false, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        KeyValuePair<string, string>[] pairs = [.. values];
        foreach (KeyValuePair<string, string> pair in pairs) DnsStoreNames.ValidateKey(pair.Key);
        lock (_lock)
        {
            Dictionary<string, KeyValueEntry> map = StoreLocked(store);
            if (replaceStore)
            {
                var keep = new HashSet<string>(pairs.Select(p => p.Key), StringComparer.Ordinal);
                foreach (string key in map.Keys.Where(k => !keep.Contains(k)).ToArray()) map.Remove(key);
            }
            foreach (KeyValuePair<string, string> pair in pairs) SetLocked(map, pair.Key, pair.Value);
            Touch(DnsSyncTokens.ForKeyValue(store));
        }
        return default;
    }

    public ValueTask<bool> DeleteValueAsync(string store, string key, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        DnsStoreNames.ValidateKey(key);
        lock (_lock)
        {
            if (!_stores.TryGetValue(store, out Dictionary<string, KeyValueEntry>? map) || !map.Remove(key)) return new(false);
            Touch(DnsSyncTokens.ForKeyValue(store));
            return new(true);
        }
    }

    public ValueTask<bool> CompareAndSetValueAsync(string store, string key, string? expected, string? value, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        DnsStoreNames.ValidateKey(key);
        lock (_lock)
        {
            string? current = _stores.TryGetValue(store, out Dictionary<string, KeyValueEntry>? map) && map.TryGetValue(key, out KeyValueEntry entry) ? entry.Value : null;
            if (!string.Equals(current, expected, StringComparison.Ordinal)) return new(false);
            // A change to the value that the key has is not a change.
            if (string.Equals(current, value, StringComparison.Ordinal)) return new(true);
            if (value is null) map!.Remove(key);
            else SetLocked(StoreLocked(store), key, value);
            Touch(DnsSyncTokens.ForKeyValue(store));
            return new(true);
        }
    }

    public ValueTask DeleteKeyValueStoreAsync(string store, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        lock (_lock)
        {
            _stores.Remove(store);
            Touch(DnsSyncTokens.ForKeyValue(store));
        }
        return default;
    }

    public ValueTask<IReadOnlyList<string>> GetListStoresAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock) return new([.. _lists.Where(l => l.Value.Count > 0).Select(l => l.Key).Order(StringComparer.Ordinal)]);
    }

    public ValueTask<IReadOnlyList<ListEntry>> GetListAsync(string store, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        lock (_lock) return new(_lists.TryGetValue(store, out List<ListEntry>? list) ? [.. list] : []);
    }

    public ValueTask ReadListAsync<TState>(string store, TState state, DnsListUtf8Action<TState> onUtf8, DnsListStringAction<TState> onString, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        ArgumentNullException.ThrowIfNull(onUtf8);
        ArgumentNullException.ThrowIfNull(onString);
        lock (_lock)
        {
            if (_lists.TryGetValue(store, out List<ListEntry>? list))
                for (int i = 0; i < list.Count; i++) onString(state, list[i].Value);
        }
        return default;
    }

    public ValueTask<long> GetListCountAsync(string store, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        lock (_lock) return new(_lists.TryGetValue(store, out List<ListEntry>? list) ? list.Count : 0L);
    }

    public ValueTask AddListValuesAsync(string store, IEnumerable<string> values, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        string[] added = [.. values];
        foreach (string value in added) DnsStoreNames.ValidateListValue(value);
        lock (_lock)
        {
            if (!_lists.TryGetValue(store, out List<ListEntry>? list)) _lists[store] = list = [];
            foreach (string value in added) list.Add(new ListEntry(++_nextId, value));
            Touch(DnsSyncTokens.ForList(store));
        }
        return default;
    }

    public ValueTask<int> RemoveListValuesAsync(string store, IEnumerable<string> values, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        var remove = new HashSet<string>(values, StringComparer.Ordinal);
        lock (_lock)
        {
            int removed = _lists.TryGetValue(store, out List<ListEntry>? list) ? list.RemoveAll(e => remove.Contains(e.Value)) : 0;
            if (removed > 0) Touch(DnsSyncTokens.ForList(store));
            return new(removed);
        }
    }

    public ValueTask<ListChange> ChangeListValuesAsync(string store, IEnumerable<string> remove, IEnumerable<string> add, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        ArgumentNullException.ThrowIfNull(remove);
        ArgumentNullException.ThrowIfNull(add);
        var unwanted = new HashSet<string>(StringComparer.Ordinal);
        foreach (string value in remove) unwanted.Add(DnsStoreNames.ValidateListValue(value));
        string[] added = [.. add];
        foreach (string value in added) DnsStoreNames.ValidateListValue(value);
        lock (_lock)
        {
            _lists.TryGetValue(store, out List<ListEntry>? list);
            int removed = list is null || unwanted.Count == 0 ? 0 : list.RemoveAll(e => unwanted.Contains(e.Value));
            if (added.Length > 0)
            {
                if (list is null) _lists[store] = list = [];
                foreach (string value in added) list.Add(new ListEntry(++_nextId, value));
            }
            if (removed > 0 || added.Length > 0) Touch(DnsSyncTokens.ForList(store));
            return new(new ListChange(removed, added.Length));
        }
    }

    public ValueTask ReplaceListAsync(string store, IEnumerable<string> values, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        string[] replacement = [.. values];
        foreach (string value in replacement) DnsStoreNames.ValidateListValue(value);
        lock (_lock)
        {
            var list = new List<ListEntry>(replacement.Length);
            foreach (string value in replacement) list.Add(new ListEntry(++_nextId, value));
            _lists[store] = list;
            Touch(DnsSyncTokens.ForList(store));
        }
        return default;
    }

    public ValueTask DeleteListAsync(string store, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        lock (_lock)
        {
            _lists.Remove(store);
            Touch(DnsSyncTokens.ForList(store));
        }
        return default;
    }

    public ValueTask<IReadOnlyList<SyncToken>> GetSyncTokensAsync(CancellationToken cancellationToken = default)
    {
        lock (_lock) return new([.. _tokens.Select(t => new SyncToken(t.Key, t.Value)).OrderBy(t => t.Name, StringComparer.Ordinal)]);
    }

    public ValueTask<long> TouchSyncTokenAsync(string name, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        lock (_lock) return new(Touch(name));
    }

    public ValueTask AppendQueryLogAsync(long writtenAt, int recordCount, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        // The caller reuses its buffer, so the batch needs its own copy.
        byte[] copy = data.ToArray();
        lock (_lock) _log.Add(new QueryLogBatch((++_nextId).ToString(System.Globalization.CultureInfo.InvariantCulture), writtenAt, recordCount, copy));
        return default;
    }

    public async IAsyncEnumerable<QueryLogBatch> ReadQueryLogAsync(long writtenAfter, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        QueryLogBatch[] batches;
        lock (_lock) batches = [.. _log.Where(b => b.WrittenAt > writtenAfter).OrderBy(b => b.WrittenAt)];
        foreach (QueryLogBatch batch in batches)
        {
            cancellationToken.ThrowIfCancellationRequested();
            yield return batch;
        }
        await Task.CompletedTask.ConfigureAwait(false);
    }

    public ValueTask<long> PurgeQueryLogAsync(long writtenBefore, CancellationToken cancellationToken = default)
    {
        lock (_lock) return new((long)_log.RemoveAll(b => b.WrittenAt < writtenBefore));
    }

    public ValueTask<long> WriteCacheAsync(IReadOnlyList<DnsCacheRow> rows, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(rows);
        if (rows.Count == 0) return new(0L);
        foreach (DnsCacheRow row in rows)
        {
            DnsStoreNames.Validate(row.Cache);
            DnsStoreNames.ValidateBinaryKey(row.Key);
            ArgumentNullException.ThrowIfNull(row.Response);
        }
        lock (_lock)
        {
            long version = Touch(DnsSyncTokens.Cache);
            foreach (DnsCacheRow row in rows) _cache[(row.Cache, row.Key)] = row with { Version = version };
            return new(version);
        }
    }

    public ValueTask<IReadOnlyList<DnsCacheRow>> ReadCacheAsync(long afterVersion, CancellationToken cancellationToken = default)
    {
        lock (_lock) return new([.. _cache.Values.Where(r => r.Version > afterVersion).OrderBy(r => r.Version)]);
    }

    public ValueTask<int> DeleteCacheAsync(string cache, IReadOnlyCollection<byte[]>? keys, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(cache);
        lock (_lock)
        {
            if (keys is not null) return new(keys.Distinct(ByteArrayComparer.Instance).Count(k => _cache.Remove((cache, k))));
            int removed = 0;
            foreach ((string, byte[]) key in _cache.Keys.Where(k => k.Cache == cache).ToArray())
                if (_cache.Remove(key)) removed++;
            return new(removed);
        }
    }

    public ValueTask<long> PurgeCacheAsync(long expiredBefore, CancellationToken cancellationToken = default)
    {
        lock (_lock)
        {
            long removed = 0;
            foreach (KeyValuePair<(string, byte[]), DnsCacheRow> pair in _cache.Where(p => p.Value.ExpiresAt < expiredBefore).ToArray())
                if (_cache.Remove(pair.Key)) removed++;
            return new(removed);
        }
    }

    public ValueTask DisposeAsync() => default;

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
