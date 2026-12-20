using System.Buffers;
using System.Collections.Concurrent;
using System.Collections.Frozen;
using System.Globalization;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace Tedd.DNS.Modular;

/// <summary>The local copy of the configuration values.</summary>
internal sealed class ServerConfig(IDnsIoModule io) : IDnsScriptConfig
{
    private volatile FrozenDictionary<string, string> _values = FrozenDictionary<string, string>.Empty;

    public string? this[string key] => _values.GetValueOrDefault(key);

    public string Get(string key, string defaultValue) => _values.TryGetValue(key, out string? value) && !string.IsNullOrWhiteSpace(value) ? value : defaultValue;

    // A key of a duration ("...Seconds", "...Ttl", "...Days") also accepts text such as "1h 30m" (DnsDuration), and a key of
    // a count ("...Entries", "...Count") text such as "125k" (DnsCount).
    public int GetInt32(string key, int defaultValue) =>
        _values.TryGetValue(key, out string? value) && DnsDuration.TryParseConfigValue(key, value, out long result) && result is >= int.MinValue and <= int.MaxValue ? (int)result : defaultValue;

    public long GetInt64(string key, long defaultValue) =>
        _values.TryGetValue(key, out string? value) && DnsDuration.TryParseConfigValue(key, value, out long result) ? result : defaultValue;

    public bool GetBoolean(string key, bool defaultValue)
    {
        if (!_values.TryGetValue(key, out string? value)) return defaultValue;
        ReadOnlySpan<char> trimmed = value.AsSpan().Trim();
        if (trimmed.Equals("true", StringComparison.OrdinalIgnoreCase) || trimmed.Equals("1", StringComparison.Ordinal) || trimmed.Equals("on", StringComparison.OrdinalIgnoreCase) || trimmed.Equals("yes", StringComparison.OrdinalIgnoreCase)) return true;
        if (trimmed.Equals("false", StringComparison.OrdinalIgnoreCase) || trimmed.Equals("0", StringComparison.Ordinal) || trimmed.Equals("off", StringComparison.OrdinalIgnoreCase) || trimmed.Equals("no", StringComparison.OrdinalIgnoreCase)) return false;
        return defaultValue;
    }

    public IReadOnlyDictionary<string, string> GetAll() => _values;

    public async ValueTask SetAsync(string key, string? value, CancellationToken cancellationToken = default)
    {
        await io.SetConfigAsync(key, value, cancellationToken).ConfigureAwait(false);
        var copy = new Dictionary<string, string>(_values, StringComparer.Ordinal);
        if (value is null) copy.Remove(key);
        else copy[key] = value;
        _values = copy.ToFrozenDictionary(StringComparer.Ordinal);
    }

    public async ValueTask ReloadAsync(CancellationToken cancellationToken)
    {
        IReadOnlyDictionary<string, string> values = await io.GetConfigAsync(cancellationToken).ConfigureAwait(false);
        _values = values.ToFrozenDictionary(StringComparer.Ordinal);
    }
}

/// <summary>
/// A key-value store with a local copy. The base snapshot stores all keys and values as UTF-8 bytes in one
/// <see cref="Utf8StringStore"/> with an unmanaged open-addressed bucket table (zero per-entry managed strings in Gen2).
/// Incremental writes (<see cref="SetAsync"/>/<see cref="RemoveAsync"/>) land in a small overlay until the next reload.
/// </summary>
internal sealed class CachedKeyValueStore(IDnsIoModule io, string name) : IKeyValueStore
{
    [StructLayout(LayoutKind.Sequential)]
    private struct Bucket
    {
        public int Hash;
        public Utf8StringHandle Key;
        public Utf8StringHandle Value;
    }

    private sealed class Overlay
    {
        public readonly ConcurrentDictionary<string, string?> Map = new(StringComparer.Ordinal);
        public readonly ConcurrentDictionary<string, string?>.AlternateLookup<ReadOnlySpan<char>> Lookup;
        public Overlay() => Lookup = Map.GetAlternateLookup<ReadOnlySpan<char>>();
    }

    private sealed class Snapshot
    {
        private readonly Utf8StringStore? _store;
        private readonly Bucket[] _buckets;
        private readonly int _count;
        private readonly Dictionary<string, string>? _unencodable;
        private volatile Overlay? _overlay;

        public Snapshot()
        {
            _buckets = [];
        }

        private Snapshot(Utf8StringStore store, Bucket[] buckets, int count, Dictionary<string, string>? unencodable)
        {
            _store = store;
            _buckets = buckets;
            _count = count;
            _unencodable = unencodable;
        }

        public static Snapshot Build(IReadOnlyList<KeyValueEntry> entries)
        {
            if (entries.Count == 0) return new Snapshot();
            long bytes = 0;
            for (int i = 0; i < entries.Count; i++)
                bytes += Encoding.UTF8.GetByteCount(entries[i].Key) + Encoding.UTF8.GetByteCount(entries[i].Value);
            int chunkSize = (int)Math.Clamp(bytes, 1, Utf8ValueList.MaxChunkSize);
            var store = new Utf8StringStore(chunkSize, entries.Count * 2);
            int bucketCount = (int)BitOperations.RoundUpToPowerOf2((uint)Math.Max(entries.Count * 2, 4));
            var buckets = new Bucket[bucketCount];
            int mask = bucketCount - 1;
            int count = 0;
            Dictionary<string, string>? unencodable = null;

            for (int i = 0; i < entries.Count; i++)
            {
                string key = entries[i].Key;
                string value = entries[i].Value;
                Utf8StringHandle keyHandle, valHandle;
                try
                {
                    keyHandle = store.Add(key.AsSpan());
                    try
                    {
                        valHandle = store.Add(value.AsSpan());
                    }
                    catch (ArgumentException)
                    {
                        store.Remove(keyHandle);
                        (unencodable ??= new Dictionary<string, string>(StringComparer.Ordinal))[key] = value;
                        continue;
                    }
                }
                catch (ArgumentException)
                {
                    (unencodable ??= new Dictionary<string, string>(StringComparer.Ordinal))[key] = value;
                    continue;
                }

                ReadOnlySpan<byte> keyUtf8 = store.GetUtf8(keyHandle);
                int hash = HashOrdinal(keyUtf8);
                int slot = hash & mask;
                while (true)
                {
                    ref Bucket b = ref buckets[slot];
                    if (b.Key.IsDefault)
                    {
                        b = new Bucket { Hash = hash, Key = keyHandle, Value = valHandle };
                        count++;
                        break;
                    }
                    if (b.Hash == hash && store.GetUtf8(b.Key).SequenceEqual(keyUtf8))
                    {
                        store.Remove(b.Key);
                        store.Remove(b.Value);
                        b.Key = keyHandle;
                        b.Value = valHandle;
                        break;
                    }
                    slot = (slot + 1) & mask;
                }
            }
            return new Snapshot(store, buckets, count, unencodable);
        }

        public int Count
        {
            get
            {
                Overlay? overlay = _overlay;
                int baseCount = _count + (_unencodable?.Count ?? 0);
                if (overlay is null || overlay.Map.IsEmpty) return baseCount;
                int delta = 0;
                foreach (KeyValuePair<string, string?> pair in overlay.Map)
                {
                    bool inBase = ContainsBase(pair.Key.AsSpan());
                    if (pair.Value is null)
                    {
                        if (inBase) delta--;
                    }
                    else if (!inBase)
                    {
                        delta++;
                    }
                }
                return baseCount + delta;
            }
        }

        public void SetOverlay(string key, string? value)
        {
            EnsureOverlay().Map[key] = value;
        }

        private Overlay EnsureOverlay()
        {
            Overlay? overlay = _overlay;
            if (overlay is not null) return overlay;
            var created = new Overlay();
            return Interlocked.CompareExchange(ref _overlay, created, null) ?? created;
        }

        public bool TryGetValue(string key, out string value)
        {
            Overlay? overlay = _overlay;
            if (overlay is not null && overlay.Map.TryGetValue(key, out string? ov))
            {
                value = ov!;
                return ov is not null;
            }
            return TryGetBase(key.AsSpan(), out value);
        }

        public bool TryGetValue(ReadOnlySpan<char> key, out string value)
        {
            Overlay? overlay = _overlay;
            if (overlay is not null && overlay.Lookup.TryGetValue(key, out string? ov))
            {
                value = ov!;
                return ov is not null;
            }
            return TryGetBase(key, out value);
        }

        public bool ContainsKey(ReadOnlySpan<char> key)
        {
            Overlay? overlay = _overlay;
            if (overlay is not null && overlay.Lookup.TryGetValue(key, out string? ov))
                return ov is not null;
            return ContainsBase(key);
        }

        public KeyValuePair<string, string>[] GetAll()
        {
            Overlay? overlay = _overlay;
            if (overlay is null || overlay.Map.IsEmpty)
            {
                int total = _count + (_unencodable?.Count ?? 0);
                if (total == 0) return [];
                var result = new KeyValuePair<string, string>[total];
                int n = 0;
                for (int i = 0; i < _buckets.Length; i++)
                {
                    ref readonly Bucket b = ref _buckets[i];
                    if (!b.Key.IsDefault)
                        result[n++] = new KeyValuePair<string, string>(_store!.GetString(b.Key), _store.GetString(b.Value));
                }
                if (_unencodable is not null)
                    foreach (KeyValuePair<string, string> pair in _unencodable)
                        result[n++] = pair;
                return result;
            }

            ConcurrentDictionary<string, string?> map = overlay.Map;
            var merged = new List<KeyValuePair<string, string>>(_count + map.Count);
            for (int i = 0; i < _buckets.Length; i++)
            {
                ref readonly Bucket b = ref _buckets[i];
                if (b.Key.IsDefault) continue;
                string k = _store!.GetString(b.Key);
                if (map.ContainsKey(k)) continue;
                merged.Add(new KeyValuePair<string, string>(k, _store.GetString(b.Value)));
            }
            if (_unencodable is not null)
                foreach (KeyValuePair<string, string> pair in _unencodable)
                    if (!map.ContainsKey(pair.Key)) merged.Add(pair);
            foreach (KeyValuePair<string, string?> pair in map)
                if (pair.Value is not null) merged.Add(new KeyValuePair<string, string>(pair.Key, pair.Value));
            return [.. merged];
        }

        [SkipLocalsInit]
        private bool TryGetBase(ReadOnlySpan<char> key, out string value)
        {
            if (_count > 0)
            {
                int max = Utf8Text.MaxBytes(key.Length);
                byte[]? rented = null;
                Span<byte> buf = max <= Utf8Text.StackBytes ? stackalloc byte[max] : (rented = ArrayPool<byte>.Shared.Rent(max));
                try
                {
                    if (Utf8Text.TryEncode(key, buf, out int written))
                    {
                        int slot = FindBucket(buf[..written]);
                        if (slot >= 0)
                        {
                            value = _store!.GetString(_buckets[slot].Value);
                            return true;
                        }
                        value = null!;
                        return false;
                    }
                }
                finally
                {
                    if (rented is not null) ArrayPool<byte>.Shared.Return(rented);
                }
            }
            if (_unencodable is not null && _unencodable.GetAlternateLookup<ReadOnlySpan<char>>().TryGetValue(key, out string? found))
            {
                value = found;
                return true;
            }
            value = null!;
            return false;
        }

        [SkipLocalsInit]
        private bool ContainsBase(ReadOnlySpan<char> key)
        {
            if (_count > 0)
            {
                int max = Utf8Text.MaxBytes(key.Length);
                byte[]? rented = null;
                Span<byte> buf = max <= Utf8Text.StackBytes ? stackalloc byte[max] : (rented = ArrayPool<byte>.Shared.Rent(max));
                try
                {
                    if (Utf8Text.TryEncode(key, buf, out int written))
                        return FindBucket(buf[..written]) >= 0;
                }
                finally
                {
                    if (rented is not null) ArrayPool<byte>.Shared.Return(rented);
                }
            }
            return _unencodable is not null && _unencodable.GetAlternateLookup<ReadOnlySpan<char>>().ContainsKey(key);
        }

        private int FindBucket(ReadOnlySpan<byte> keyUtf8)
        {
            Bucket[] buckets = _buckets;
            int mask = buckets.Length - 1;
            int hash = HashOrdinal(keyUtf8);
            int slot = hash & mask;
            while (true)
            {
                ref readonly Bucket b = ref buckets[slot];
                if (b.Key.IsDefault) return -1;
                if (b.Hash == hash && _store!.GetUtf8(b.Key).SequenceEqual(keyUtf8)) return slot;
                slot = (slot + 1) & mask;
            }
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static int HashOrdinal(ReadOnlySpan<byte> bytes)
        {
            uint hash = 2166136261u;
            for (int i = 0; i < bytes.Length; i++)
                hash = (hash ^ bytes[i]) * 16777619u;
            return (int)hash;
        }
    }

    private volatile Snapshot _snapshot = new();

    public string Name => name;
    public int Count => _snapshot.Count;
    public string? this[string key] => _snapshot.TryGetValue(key, out string value) ? value : null;

    public bool TryGetValue(string key, out string value) => _snapshot.TryGetValue(key, out value);
    public bool TryGetValue(ReadOnlySpan<char> key, out string value) => _snapshot.TryGetValue(key, out value);
    public bool ContainsKey(ReadOnlySpan<char> key) => _snapshot.ContainsKey(key);
    public IReadOnlyCollection<KeyValuePair<string, string>> GetAll() => _snapshot.GetAll();

    public async ValueTask SetAsync(string key, string value, CancellationToken cancellationToken = default)
    {
        await io.SetValueAsync(name, key, value, cancellationToken).ConfigureAwait(false);
        _snapshot.SetOverlay(key, value);
    }

    public async ValueTask<bool> RemoveAsync(string key, CancellationToken cancellationToken = default)
    {
        bool removed = await io.DeleteValueAsync(name, key, cancellationToken).ConfigureAwait(false);
        _snapshot.SetOverlay(key, null);
        return removed;
    }

    public async ValueTask ReloadAsync(CancellationToken cancellationToken = default)
    {
        IReadOnlyList<KeyValueEntry> entries = await io.GetKeyValuesAsync(name, cancellationToken).ConfigureAwait(false);
        _snapshot = Snapshot.Build(entries);
    }
}

/// <summary>
/// A value list with a local copy. The copy is an immutable snapshot; the set view, the regular expression view, and the
/// wildcard view are built at first use, so a list that is used only one way pays only for that way.
/// </summary>
/// <remarks>
/// The snapshot keeps the values as UTF-8 bytes in one <see cref="Utf8StringStore"/> (<see cref="Utf8ValueList"/>), not as
/// one string per value. The set view and the wildcard view refer to byte ranges of that store, so a list of 100,000
/// domains holds a few large arrays instead of hundreds of thousands of objects. A change builds a new snapshot and
/// never changes a published one, so readers take no lock.
/// </remarks>
internal sealed class CachedValueList(IDnsIoModule io, string name) : IValueList
{
    private sealed class Snapshot(Utf8ValueList values)
    {
        public readonly Utf8ValueList Values = values;
        private readonly Lazy<Utf8SliceSet> _set = new(() => BuildSet(values));
        private readonly Lazy<(Regex[] Expressions, string[] Invalid)> _regex = new(() => BuildRegex(values));
        private readonly Lazy<DnsWildcardSet> _wildcards = new(() => new DnsWildcardSet(values));

        public Utf8SliceSet Set => _set.Value;
        public Regex[] Expressions => _regex.Value.Expressions;
        public IReadOnlyList<string> Invalid => _regex.IsValueCreated ? _regex.Value.Invalid : [];
        public DnsWildcardSet Wildcards => _wildcards.Value;
    }

    private static readonly TimeSpan BacktrackingTimeout = TimeSpan.FromMilliseconds(100);
    private volatile Snapshot _snapshot = new(Utf8ValueList.Empty);
    private readonly SemaphoreSlim _writeLock = new(1, 1);

    public string Name => name;
    public int Count => _snapshot.Values.Count;
    public IReadOnlyList<string> Values => _snapshot.Values;
    public IReadOnlyList<string> InvalidPatterns => _snapshot.Invalid;

    /// <summary>
    /// The form of a value in the set view: no surrounding white space, no last period, no "*." prefix. Empty for a blank
    /// line or a comment line, so that hand-made list files work.
    /// </summary>
    private static ReadOnlySpan<char> Normalize(ReadOnlySpan<char> value)
    {
        value = value.Trim();
        if (value.IsEmpty || value[0] == '#') return default;
        if (value.StartsWith("*.")) value = value[2..];
        if (value.Length > 1 && value[^1] == '.') value = value[..^1];
        return value;
    }

    /// <summary>The set view: the normalized form of each value is a byte range of the value, so the set copies no bytes.</summary>
    private static Utf8SliceSet BuildSet(Utf8ValueList values)
    {
        var set = new Utf8SliceSet(values, values.Count);
        Utf8Text.ForEachDecoded(values, (handle, value) =>
        {
            ReadOnlySpan<char> normal = Normalize(value);
            if (normal.IsEmpty) return;
            (int offset, int length) = Utf8Text.ByteRange(value, Utf8Text.CharOffset(value, normal), normal.Length);
            set.Add(handle, offset, length);
        });
        set.TrimBuildData();
        return set;
    }

    private static (Regex[], string[]) BuildRegex(Utf8ValueList values)
    {
        var expressions = new List<Regex>(values.Count);
        var invalid = new List<string>();
        foreach (string value in values)
        {
            string pattern = value.Trim();
            if (pattern.Length == 0 || pattern[0] == '#') continue;
            try
            {
                // The non-backtracking engine has a linear worst case, so a hostile query name cannot stall the server.
                expressions.Add(new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking));
            }
            catch (NotSupportedException)
            {
                // Lookarounds and backreferences need the backtracking engine; a time limit bounds its worst case.
                try
                {
                    expressions.Add(new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled, BacktrackingTimeout));
                }
                catch (ArgumentException)
                {
                    invalid.Add(value);
                }
            }
            catch (ArgumentException)
            {
                invalid.Add(value);
            }
        }
        return ([.. expressions], [.. invalid]);
    }

    [System.Runtime.CompilerServices.SkipLocalsInit]
    public bool Contains(ReadOnlySpan<char> value)
    {
        value = Normalize(value);
        if (value.IsEmpty) return false;
        Utf8SliceSet set = _snapshot.Set;
        // A UTF-8 value has at least as many bytes as chars.
        if (set.Count == 0 || value.Length > set.MaxByteLength) return false;
        byte[]? rented = null;
        int max = Utf8Text.MaxBytes(value.Length);
        Span<byte> buffer = max <= Utf8Text.StackBytes ? stackalloc byte[max] : (rented = ArrayPool<byte>.Shared.Rent(max));
        try
        {
            return Utf8Text.TryEncode(value, buffer, out int written) && set.Contains(buffer[..written]);
        }
        finally
        {
            if (rented is not null) ArrayPool<byte>.Shared.Return(rented);
        }
    }

    [System.Runtime.CompilerServices.SkipLocalsInit]
    public bool ContainsDomain(ReadOnlySpan<char> name)
    {
        if (name.Length > 1 && name[^1] == '.') name = name[..^1];
        if (name.IsEmpty) return false;
        Utf8SliceSet set = _snapshot.Set;
        if (set.Count == 0) return false;
        byte[]? rented = null;
        int max = Utf8Text.MaxBytes(name.Length);
        Span<byte> buffer = max <= Utf8Text.StackBytes ? stackalloc byte[max] : (rented = ArrayPool<byte>.Shared.Rent(max));
        try
        {
            if (!Utf8Text.TryEncode(name, buffer, out int written)) return false;
            // The name is converted one time; each parent domain is a byte range of it ('.' is one byte in UTF-8).
            ReadOnlySpan<byte> rest = buffer[..written];
            while (true)
            {
                if (set.Contains(rest)) return true;
                int dot = rest.IndexOf((byte)'.');
                if (dot < 0 || dot == rest.Length - 1) return false;
                rest = rest[(dot + 1)..];
            }
        }
        finally
        {
            if (rented is not null) ArrayPool<byte>.Shared.Return(rented);
        }
    }

    public bool IsRegexMatch(ReadOnlySpan<char> input)
    {
        foreach (Regex expression in _snapshot.Expressions)
        {
            try
            {
                if (expression.IsMatch(input)) return true;
            }
            catch (RegexMatchTimeoutException)
            {
                // A pattern that exceeds its time limit does not match.
            }
        }
        return false;
    }

    public bool IsWildcardMatch(ReadOnlySpan<char> input) => _snapshot.Wildcards.IsMatch(input);

    public ValueTask AddAsync(string value, CancellationToken cancellationToken = default) => AddRangeAsync([value], cancellationToken);

    public async ValueTask AddRangeAsync(IEnumerable<string> values, CancellationToken cancellationToken = default)
    {
        string[] added = [.. values];
        if (added.Length == 0) return;
        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await io.AddListValuesAsync(name, added, cancellationToken).ConfigureAwait(false);
            _snapshot = new Snapshot(Utf8ValueList.Concat(_snapshot.Values, added));
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async ValueTask<int> RemoveAsync(string value, CancellationToken cancellationToken = default)
    {
        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            int removed = await io.RemoveListValuesAsync(name, [value], cancellationToken).ConfigureAwait(false);
            _snapshot = new Snapshot(_snapshot.Values.Without(value));
            return removed;
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async ValueTask ReplaceAsync(IEnumerable<string> values, CancellationToken cancellationToken = default)
    {
        string[] replacement = [.. values];
        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await io.ReplaceListAsync(name, replacement, cancellationToken).ConfigureAwait(false);
            _snapshot = new Snapshot(Utf8ValueList.Create(replacement));
        }
        finally
        {
            _writeLock.Release();
        }
    }

    public async ValueTask ReloadAsync(CancellationToken cancellationToken = default)
    {
        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var builder = new Utf8ValueList.Builder();
            await io.ReadListAsync(name, builder,
                static (b, utf8) => b.AddUtf8(utf8),
                static (b, s) => b.AddString(s),
                cancellationToken).ConfigureAwait(false);
            _snapshot = new Snapshot(builder.Build());
        }
        finally
        {
            _writeLock.Release();
        }
    }
}
