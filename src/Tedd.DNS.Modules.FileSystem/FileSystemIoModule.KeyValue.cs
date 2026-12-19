using System.Buffers;
using System.Collections.Concurrent;
using System.Text.Json;
using Tedd.DNS.Modular;

namespace Tedd.DNS.Modules.FileSystem;

public sealed partial class FileSystemIoModule
{
    private const string KvExtension = ".jsonl";

    /// <summary>A journal is written again with only its live keys when it has more dead lines than live keys and more dead lines than this number.</summary>
    private const int CompactionDeadLines = 1000;

    /// <summary>The loaded journals by file path. An entry is valid while the modification time and the length of the file are the same.</summary>
    private readonly ConcurrentDictionary<string, KvState> _kv = new(StringComparer.Ordinal);

    /// <summary>The content of one journal. All access is inside <c>lock (state)</c>.</summary>
    private sealed class KvState
    {
        /// <summary>The modification time of the file that this content was read from, or -1 if the content must not be used again.</summary>
        public long Ticks;
        public long Length;
        /// <summary>The live keys. The sequence number gives the order of the first set of the key.</summary>
        public readonly Dictionary<string, (long Sequence, string Value)> Live = new(StringComparer.Ordinal);
        public long NextSequence = 1;
        /// <summary>The number of lines in the file, live and dead.</summary>
        public int Lines;
        /// <summary>True if the file ends with a line that has no line feed (an append that was interrupted).</summary>
        public bool Damaged;

        public void Set(string key, string? value)
        {
            if (value is null) Live.Remove(key);
            else if (Live.TryGetValue(key, out (long Sequence, string Value) entry)) Live[key] = (entry.Sequence, value);
            else Live.Add(key, (NextSequence++, value));
        }
    }

    /// <summary>The names of the journals that have one live key or more, in ordinal order.</summary>
    public async ValueTask<IReadOnlyList<string>> GetKeyValueStoresAsync(CancellationToken cancellationToken = default)
    {
        string directory = Path.Combine(Root, KvDirectory);
        List<string> stores = [];
        foreach (string name in EnumerateNames(directory, KvExtension))
        {
            KvState state = await GetKvStateAsync(Path.Combine(directory, name + KvExtension), cancellationToken).ConfigureAwait(false);
            lock (state)
            {
                if (state.Live.Count > 0) stores.Add(name);
            }
        }
        return stores;
    }

    /// <summary>
    /// Reads all keys of the store. <see cref="KeyValueEntry.Id"/> is the position (from 1) in the order of the journal. It
    /// is not stable: it changes when a key before it is removed.
    /// </summary>
    public async ValueTask<IReadOnlyList<KeyValueEntry>> GetKeyValuesAsync(string store, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        KvState state = await GetKvStateAsync(StorePath(KvDirectory, store, KvExtension), cancellationToken).ConfigureAwait(false);
        KeyValueEntry[] entries;
        lock (state)
        {
            int count = state.Live.Count;
            if (count == 0) return [];
            entries = new KeyValueEntry[count];
            int i = 0;
            foreach ((string key, (long sequence, string value)) in state.Live)
                entries[i++] = new KeyValueEntry(sequence, key, value);
        }
        Array.Sort(entries, static (a, b) => a.Id.CompareTo(b.Id));
        for (int i = 0; i < entries.Length; i++)
            entries[i] = new KeyValueEntry(i + 1, entries[i].Key, entries[i].Value);
        return entries;
    }

    /// <inheritdoc />
    public async ValueTask<string?> GetValueAsync(string store, string key, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        DnsStoreNames.ValidateKey(key);
        KvState state = await GetKvStateAsync(StorePath(KvDirectory, store, KvExtension), cancellationToken).ConfigureAwait(false);
        lock (state) return state.Live.TryGetValue(key, out (long Sequence, string Value) entry) ? entry.Value : null;
    }

    /// <summary>Appends one line to the journal of the store.</summary>
    public async ValueTask SetValueAsync(string store, string key, string value, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        DnsStoreNames.ValidateKey(key);
        ArgumentNullException.ThrowIfNull(value);
        string path = StorePath(KvDirectory, store, KvExtension);
        using FileLock fileLock = await LockAsync("kv", store, cancellationToken).ConfigureAwait(false);
        await ChangeKvAsync(path, [new(key, value)], cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Adds or replaces many keys. For a key that occurs more than one time, the last value is stored.
    /// </summary>
    /// <param name="replaceStore">True: the journal is replaced in one step by a journal with exactly the given keys.
    /// False: the lines are appended in one write; a reader in another process can see a part of them for a short time.</param>
    public async ValueTask SetValuesAsync(string store, IEnumerable<KeyValuePair<string, string>> values, bool replaceStore = false, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        ArgumentNullException.ThrowIfNull(values);
        List<KeyValuePair<string, string?>> pairs = [];
        Dictionary<string, int> positions = new(StringComparer.Ordinal);
        foreach ((string key, string value) in values)
        {
            DnsStoreNames.ValidateKey(key);
            if (value is null) throw new ArgumentException($"The value of the key '{key}' is null.", nameof(values));
            if (positions.TryGetValue(key, out int position)) pairs[position] = new(key, value);
            else
            {
                positions.Add(key, pairs.Count);
                pairs.Add(new(key, value));
            }
        }
        if (pairs.Count == 0 && !replaceStore) return;

        string path = StorePath(KvDirectory, store, KvExtension);
        using FileLock fileLock = await LockAsync("kv", store, cancellationToken).ConfigureAwait(false);
        if (replaceStore) await ReplaceKvAsync(path, pairs, cancellationToken).ConfigureAwait(false);
        else await ChangeKvAsync(path, pairs, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async ValueTask<bool> DeleteValueAsync(string store, string key, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        DnsStoreNames.ValidateKey(key);
        string path = StorePath(KvDirectory, store, KvExtension);
        using FileLock fileLock = await LockAsync("kv", store, cancellationToken).ConfigureAwait(false);
        KvState state = await GetKvStateAsync(path, cancellationToken).ConfigureAwait(false);
        lock (state)
        {
            if (!state.Live.ContainsKey(key)) return false;
        }
        await ChangeKvAsync(path, [new(key, null)], cancellationToken).ConfigureAwait(false);
        return true;
    }

    /// <summary>Compares and changes the key while this module holds the lock file of the store, which only one process can have open.</summary>
    public async ValueTask<bool> CompareAndSetValueAsync(string store, string key, string? expected, string? value, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        DnsStoreNames.ValidateKey(key);
        string path = StorePath(KvDirectory, store, KvExtension);
        using FileLock fileLock = await LockAsync("kv", store, cancellationToken).ConfigureAwait(false);
        KvState state = await GetKvStateAsync(path, cancellationToken).ConfigureAwait(false);
        string? current;
        lock (state) current = state.Live.TryGetValue(key, out (long Sequence, string Value) entry) ? entry.Value : null;
        if (!string.Equals(current, expected, StringComparison.Ordinal)) return false;
        // A change to the value that the key has is not a change.
        if (!string.Equals(current, value, StringComparison.Ordinal)) await ChangeKvAsync(path, [new(key, value)], cancellationToken).ConfigureAwait(false);
        return true;
    }

    /// <summary>Makes the journal of the store an empty file. The file stays, so the synchronization token of the store remains and changes.</summary>
    public async ValueTask DeleteKeyValueStoreAsync(string store, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        string path = StorePath(KvDirectory, store, KvExtension);
        using FileLock fileLock = await LockAsync("kv", store, cancellationToken).ConfigureAwait(false);
        await ReplaceKvAsync(path, [], cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Returns the content of a journal: from the cache if the file has the modification time and the length of the cached
    /// content, else from the file.
    /// </summary>
    private async ValueTask<KvState> GetKvStateAsync(string path, CancellationToken cancellationToken)
    {
        KvState? state = null;
        for (int attempt = 0; attempt < 5; attempt++)
        {
            (long Ticks, long Length) stamp = FileIo.GetStamp(path);
            if (_kv.TryGetValue(path, out KvState? cached))
            {
                lock (cached)
                {
                    if (cached.Ticks == stamp.Ticks && cached.Length == stamp.Length) return cached;
                }
            }

            byte[] content = await FileIo.ReadAsync(path, cancellationToken).ConfigureAwait(false) ?? [];
            state = ParseJournal(content);
            // The content belongs to the stamp only if the file did not change during the read.
            if (stamp == FileIo.GetStamp(path) && content.LongLength == stamp.Length)
            {
                state.Ticks = stamp.Ticks;
                state.Length = stamp.Length;
                _kv[path] = state;
                return state;
            }
        }
        // The file changed during each read. The last content is a correct state of the store, but it has no stamp.
        state!.Ticks = -1;
        return state;
    }

    /// <summary>After a touch of the journal file: the cached content stays valid, with the new modification time.</summary>
    private void KeepKvStateAfterTouch(string path, long oldTicks, long length, long newTicks)
    {
        if (!_kv.TryGetValue(path, out KvState? state)) return;
        lock (state)
        {
            if (state.Ticks == oldTicks && state.Length == length) state.Ticks = newTicks;
        }
    }

    /// <summary>Appends the changes to the journal, or writes the journal again without its dead lines. The caller holds the lock of the file.</summary>
    /// <param name="changes">Keys with their new values. A null value removes the key. Each key occurs one time.</param>
    private async ValueTask ChangeKvAsync(string path, List<KeyValuePair<string, string?>> changes, CancellationToken cancellationToken)
    {
        KvState state = await GetKvStateAsync(path, cancellationToken).ConfigureAwait(false);
        long oldTicks;
        int lines;
        bool rewrite;
        lock (state)
        {
            int live = state.Live.Count;
            foreach ((string key, string? value) in changes)
            {
                bool exists = state.Live.ContainsKey(key);
                if (value is null && exists) live--;
                else if (value is not null && !exists) live++;
            }
            lines = state.Lines + changes.Count;
            int dead = lines - live;
            oldTicks = state.Ticks;
            rewrite = state.Damaged || oldTicks < 0 || (dead > live && dead > CompactionDeadLines);
        }

        if (rewrite)
        {
            await ReplaceKvAsync(path, Snapshot(state, changes), cancellationToken).ConfigureAwait(false);
            return;
        }

        try
        {
            long ticks = await FileIo.AppendAsync(path, SerializeJournal(changes), oldTicks, lineStart: false, cancellationToken).ConfigureAwait(false);
            (long Ticks, long Length) stamp = FileIo.GetStamp(path);
            lock (state)
            {
                foreach ((string key, string? value) in changes) state.Set(key, value);
                state.Lines = lines;
                // A stamp that is not the time of this append means that the file changed again; the content is then read again.
                state.Ticks = stamp.Ticks == ticks ? ticks : -1;
                state.Length = stamp.Length;
            }
            _kv[path] = state;
        }
        catch
        {
            _kv.TryRemove(path, out _);
            throw;
        }
    }

    /// <summary>Replaces the journal in one step by a journal with the given keys. The caller holds the lock of the file.</summary>
    private async ValueTask ReplaceKvAsync(string path, List<KeyValuePair<string, string?>> pairs, CancellationToken cancellationToken)
    {
        await FileIo.ReplaceAsync(path, SerializeJournal(pairs), FileIo.GetTicks(path), durable: true, cancellationToken).ConfigureAwait(false);
        _kv.TryRemove(path, out _);
    }

    /// <summary>The live keys in the order of the journal, with the changes applied.</summary>
    private static List<KeyValuePair<string, string?>> Snapshot(KvState state, List<KeyValuePair<string, string?>> changes)
    {
        Dictionary<string, string?> changed = new(StringComparer.Ordinal);
        foreach ((string key, string? value) in changes) changed[key] = value;
        List<KeyValuePair<string, string?>> result;
        lock (state)
        {
            KeyValuePair<string, (long Sequence, string Value)>[] live = [.. state.Live];
            Array.Sort(live, static (a, b) => a.Value.Sequence.CompareTo(b.Value.Sequence));
            result = new(live.Length + changes.Count);
            foreach ((string key, (long _, string value)) in live)
            {
                if (!changed.TryGetValue(key, out string? newValue)) result.Add(new(key, value));
                else if (newValue is not null) result.Add(new(key, newValue));
            }
            foreach ((string key, string? value) in changes)
                if (value is not null && !state.Live.ContainsKey(key)) result.Add(new(key, value));
        }
        return result;
    }

    /// <summary>One JSON array and a line feed for each pair: <c>["key","value"]</c>, or <c>["key"]</c> for a null value.</summary>
    private static ReadOnlyMemory<byte> SerializeJournal(List<KeyValuePair<string, string?>> pairs)
    {
        ArrayBufferWriter<byte> buffer = new();
        using Utf8JsonWriter writer = new(buffer, CompactJson);
        foreach ((string key, string? value) in pairs)
        {
            writer.WriteStartArray();
            writer.WriteStringValue(key);
            if (value is not null) writer.WriteStringValue(value);
            writer.WriteEndArray();
            writer.Flush();
            writer.Reset();
            buffer.Write("\n"u8);
        }
        return buffer.WrittenMemory;
    }

    /// <summary>Replays a journal. Empty lines and lines that are not valid are skipped; a last line without a line feed is not used.</summary>
    private static KvState ParseJournal(byte[] content)
    {
        KvState state = new();
        ReadOnlySpan<byte> data = WithoutByteOrderMark(content);
        while (!data.IsEmpty)
        {
            int end = data.IndexOf((byte)'\n');
            if (end < 0)
            {
                state.Damaged = !IsBlank(data);
                break;
            }
            ReadOnlySpan<byte> line = data[..end].Trim(" \t\r"u8);
            data = data[(end + 1)..];
            if (line.IsEmpty) continue;
            state.Lines++;
            if (TryParseJournalLine(line, out string? key, out string? value)) state.Set(key, value);
        }
        return state;
    }

    private static bool TryParseJournalLine(ReadOnlySpan<byte> line, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out string? key, out string? value)
    {
        key = null;
        value = null;
        try
        {
            Utf8JsonReader reader = new(line);
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartArray) return false;
            if (!reader.Read() || reader.TokenType != JsonTokenType.String) return false;
            key = reader.GetString()!;
            if (!reader.Read()) return false;
            if (reader.TokenType == JsonTokenType.String)
            {
                value = reader.GetString();
                if (!reader.Read()) return false;
            }
            return reader.TokenType == JsonTokenType.EndArray && !reader.Read();
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException)
        {
            return false;
        }
    }
}
