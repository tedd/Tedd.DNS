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
