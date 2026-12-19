using System.Buffers;
using Tedd.DNS.Modular;

namespace Tedd.DNS.Modules.FileSystem;

public sealed partial class FileSystemIoModule
{
    private const string ListExtension = ".txt";

    /// <summary>The names of the list files that are not empty, in ordinal order.</summary>
    public ValueTask<IReadOnlyList<string>> GetListStoresAsync(CancellationToken cancellationToken = default)
    {
        string directory = Path.Combine(Root, ListsDirectory);
        List<string> stores = EnumerateNames(directory, ListExtension);
        stores.RemoveAll(name => FileIo.GetStamp(Path.Combine(directory, name + ListExtension)).Length == 0);
        return ValueTask.FromResult<IReadOnlyList<string>>(stores);
    }

    /// <summary>
    /// Reads the lines of <c>lists/&lt;store&gt;.txt</c>. <see cref="ListEntry.Id"/> is the line number (from 1); it is valid
    /// until the next change of the list.
    /// </summary>
    /// <remarks>A file that a person made can have CR LF line ends, a byte order mark, and a last line without a line end.</remarks>
    public async ValueTask<IReadOnlyList<ListEntry>> GetListAsync(string store, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        List<string> values = ParseLines(await FileIo.ReadAsync(StorePath(ListsDirectory, store, ListExtension), cancellationToken).ConfigureAwait(false));
        ListEntry[] entries = new ListEntry[values.Count];
        for (int i = 0; i < entries.Length; i++) entries[i] = new ListEntry(i + 1, values[i]);
        return entries;
    }

    /// <summary>Streams UTF-8 lines directly from disk in 64 KiB pooled chunks without allocating per-line strings or a full-file array.</summary>
    public async ValueTask ReadListAsync<TState>(string store, TState state, DnsListUtf8Action<TState> onUtf8, DnsListStringAction<TState> onString, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        ArgumentNullException.ThrowIfNull(onUtf8);
        ArgumentNullException.ThrowIfNull(onString);
        string path = StorePath(ListsDirectory, store, ListExtension);
        if (!File.Exists(path)) return;

        byte[] buffer = ArrayPool<byte>.Shared.Rent(64 * 1024);
        byte[]? carry = null;
        int carryLen = 0;
        try
        {
            await using FileStream stream = new(path, new FileStreamOptions
            {
                Mode = FileMode.Open,
                Access = FileAccess.Read,
                Share = FileShare.ReadWrite | FileShare.Delete,
                Options = FileOptions.Asynchronous | FileOptions.SequentialScan,
            });
            bool firstChunk = true;
            while (true)
            {
                int read = await stream.ReadAsync(buffer.AsMemory(), cancellationToken).ConfigureAwait(false);
                if (read == 0) break;
                int pos = 0;
                if (firstChunk)
                {
                    firstChunk = false;
                    if (read >= 3 && buffer[0] == 0xEF && buffer[1] == 0xBB && buffer[2] == 0xBF)
                        pos = 3;
                }
                while (pos < read)
                {
                    int relEnd = buffer.AsSpan(pos, read - pos).IndexOf((byte)'\n');
                    if (relEnd < 0)
                    {
                        int rem = read - pos;
                        EnsureCarry(ref carry, carryLen + rem);
                        Buffer.BlockCopy(buffer, pos, carry!, carryLen, rem);
                        carryLen += rem;
                        break;
                    }
                    int end = pos + relEnd;
                    if (carryLen > 0)
                    {
                        int piece = end - pos;
                        if (piece > 0)
                        {
                            EnsureCarry(ref carry, carryLen + piece);
                            Buffer.BlockCopy(buffer, pos, carry!, carryLen, piece);
                            carryLen += piece;
                        }
                        int stop = carryLen > 0 && carry![carryLen - 1] == (byte)'\r' ? carryLen - 1 : carryLen;
                        onUtf8(state, carry.AsSpan(0, stop));
                        carryLen = 0;
                    }
                    else
                    {
                        int stop = end > pos && buffer[end - 1] == (byte)'\r' ? end - 1 : end;
                        onUtf8(state, buffer.AsSpan(pos, stop - pos));
                    }
                    pos = end + 1;
                }
            }
            if (carryLen > 0)
            {
                int stop = carry![carryLen - 1] == (byte)'\r' ? carryLen - 1 : carryLen;
                onUtf8(state, carry.AsSpan(0, stop));
            }
        }
        catch (FileNotFoundException)
        {
        }
        catch (DirectoryNotFoundException)
        {
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
            if (carry is not null) ArrayPool<byte>.Shared.Return(carry);
        }
    }

    private static void EnsureCarry(ref byte[]? carry, int required)
    {
        if (carry is not null && carry.Length >= required) return;
        byte[] next = ArrayPool<byte>.Shared.Rent(Math.Max(required, 1024));
        if (carry is not null)
        {
            Buffer.BlockCopy(carry, 0, next, 0, carry.Length);
            ArrayPool<byte>.Shared.Return(carry);
        }
        carry = next;
    }

    /// <summary>Counts the lines of the list file by streaming in pooled chunks without loading the whole file.</summary>
    public async ValueTask<long> GetListCountAsync(string store, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        string path = StorePath(ListsDirectory, store, ListExtension);
        if (!File.Exists(path)) return 0;

        byte[] buffer = ArrayPool<byte>.Shared.Rent(64 * 1024);
        try
        {
            await using FileStream stream = new(path, new FileStreamOptions
            {
                Mode = FileMode.Open,
                Access = FileAccess.Read,
                Share = FileShare.ReadWrite | FileShare.Delete,
                Options = FileOptions.Asynchronous | FileOptions.SequentialScan,
            });
            long newlines = 0;
            bool anyBytes = false;
            byte lastByte = 0;
            bool firstChunk = true;
            while (true)
            {
                int read = await stream.ReadAsync(buffer.AsMemory(), cancellationToken).ConfigureAwait(false);
                if (read == 0) break;
                ReadOnlySpan<byte> span = buffer.AsSpan(0, read);
                if (firstChunk)
                {
                    firstChunk = false;
                    if (span.Length >= 3 && span[0] == 0xEF && span[1] == 0xBB && span[2] == 0xBF)
                        span = span[3..];
                }
                if (span.IsEmpty) continue;
                anyBytes = true;
                newlines += span.Count((byte)'\n');
                lastByte = span[^1];
            }
            if (!anyBytes) return 0;
            return newlines + (lastByte == (byte)'\n' ? 0 : 1);
        }
        catch (FileNotFoundException)
        {
            return 0;
        }
        catch (DirectoryNotFoundException)
        {
            return 0;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    /// <summary>Appends the values to the list file in one write.</summary>
    public async ValueTask AddListValuesAsync(string store, IEnumerable<string> values, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        List<string> list = ValidateListValues(values);
        if (list.Count == 0) return;
        string path = StorePath(ListsDirectory, store, ListExtension);
        using FileLock fileLock = await LockAsync("list", store, cancellationToken).ConfigureAwait(false);
        await FileIo.AppendAsync(path, SerializeLines(list), FileIo.GetTicks(path), lineStart: true, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Removes all lines that are equal (ordinal) to one of the values, and replaces the list file in one step.</summary>
    /// <returns>The number of removed lines.</returns>
    public async ValueTask<int> RemoveListValuesAsync(string store, IEnumerable<string> values, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        HashSet<string> unwanted = new(ValidateListValues(values), StringComparer.Ordinal);
        if (unwanted.Count == 0) return 0;
        string path = StorePath(ListsDirectory, store, ListExtension);
        using FileLock fileLock = await LockAsync("list", store, cancellationToken).ConfigureAwait(false);
        long oldTicks = FileIo.GetTicks(path);
        List<string> lines = ParseLines(await FileIo.ReadAsync(path, cancellationToken).ConfigureAwait(false));
        int removed = lines.RemoveAll(unwanted.Contains);
        if (removed > 0) await FileIo.ReplaceAsync(path, SerializeLines(lines), oldTicks, durable: true, cancellationToken).ConfigureAwait(false);
        return removed;
    }

    /// <summary>
    /// Removes all lines that are equal (ordinal) to a value of <paramref name="remove"/>, appends the values of
    /// <paramref name="add"/>, and replaces the list file in one step. A reader sees the old file or the new file.
    /// </summary>
    public async ValueTask<ListChange> ChangeListValuesAsync(string store, IEnumerable<string> remove, IEnumerable<string> add, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        HashSet<string> unwanted = new(ValidateListValues(remove), StringComparer.Ordinal);
        List<string> added = ValidateListValues(add);
        if (unwanted.Count == 0 && added.Count == 0) return default;
        string path = StorePath(ListsDirectory, store, ListExtension);
        using FileLock fileLock = await LockAsync("list", store, cancellationToken).ConfigureAwait(false);
        long oldTicks = FileIo.GetTicks(path);
        List<string> lines = ParseLines(await FileIo.ReadAsync(path, cancellationToken).ConfigureAwait(false));
        int removed = unwanted.Count == 0 ? 0 : lines.RemoveAll(unwanted.Contains);
        if (removed == 0 && added.Count == 0) return default;
        lines.AddRange(added);
        await FileIo.ReplaceAsync(path, SerializeLines(lines), oldTicks, durable: true, cancellationToken).ConfigureAwait(false);
        return new ListChange(removed, added.Count);
    }

    /// <summary>Replaces the list file in one step by a file with the given values in the given order.</summary>
    public async ValueTask ReplaceListAsync(string store, IEnumerable<string> values, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        List<string> list = ValidateListValues(values);
        string path = StorePath(ListsDirectory, store, ListExtension);
        using FileLock fileLock = await LockAsync("list", store, cancellationToken).ConfigureAwait(false);
        await FileIo.ReplaceAsync(path, SerializeLines(list), FileIo.GetTicks(path), durable: true, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Makes the list file an empty file. The file stays, so the synchronization token of the list remains and changes.</summary>
    public async ValueTask DeleteListAsync(string store, CancellationToken cancellationToken = default)
    {
        DnsStoreNames.Validate(store);
        string path = StorePath(ListsDirectory, store, ListExtension);
        using FileLock fileLock = await LockAsync("list", store, cancellationToken).ConfigureAwait(false);
        await FileIo.ReplaceAsync(path, ReadOnlyMemory<byte>.Empty, FileIo.GetTicks(path), durable: true, cancellationToken).ConfigureAwait(false);
    }

    private static List<string> ValidateListValues(IEnumerable<string> values)
    {
        ArgumentNullException.ThrowIfNull(values);
        List<string> list = [];
        foreach (string value in values) list.Add(DnsStoreNames.ValidateListValue(value));
        return list;
    }

    /// <summary>Each value as UTF-8 with a line feed after it. An empty list is an empty file; a list with one empty value is one line feed.</summary>
    private static byte[] SerializeLines(List<string> values)
    {
        int size = values.Count;
        foreach (string value in values) size += Utf8.GetByteCount(value);
        byte[] content = new byte[size];
        int position = 0;
        foreach (string value in values)
        {
            position += Utf8.GetBytes(value, content.AsSpan(position));
            content[position++] = (byte)'\n';
        }
        return content;
    }

    /// <summary>Splits the UTF-8 content at line feeds without allocating a single full-file UTF-16 string.</summary>
    private static List<string> ParseLines(byte[]? content)
    {
        ReadOnlySpan<byte> span = WithoutByteOrderMark(content);
        if (span.IsEmpty) return [];
        int estimatedLines = span.Count((byte)'\n') + (span[^1] == (byte)'\n' ? 0 : 1);
        List<string> lines = new(estimatedLines);
        int start = 0;
        while (start < span.Length)
        {
            int relEnd = span[start..].IndexOf((byte)'\n');
            int end = relEnd < 0 ? span.Length : start + relEnd;
            int stop = end > start && span[end - 1] == (byte)'\r' ? end - 1 : end;
            lines.Add(stop == start ? "" : Utf8.GetString(span.Slice(start, stop - start)));
            start = end + 1;
        }
        return lines;
    }
}
