using System.Globalization;
using System.Runtime.CompilerServices;
using Tedd.DNS.Modular;

namespace Tedd.DNS.Modules.FileSystem;

public sealed partial class FileSystemIoModule
{
    private const string QueryLogExtension = ".tql";
    private const string HourFormat = "yyyyMMddHH";
    private const long MillisecondsPerHour = 3_600_000;
    /// <summary>The last flush time that has a directory name: the end of the year 9999.</summary>
    private const long MaxWrittenAt = 253_402_300_799_999;

    /// <summary>A short random identifier of this module instance. It makes the file names of two servers different.</summary>
    private readonly string _node = Guid.NewGuid().ToString("N")[..8];
    private long _sequence;

    /// <summary>
    /// Writes the block as the file <c>querylog/&lt;yyyyMMddHH&gt;/&lt;unixMs&gt;-&lt;node&gt;-&lt;sequence&gt;-&lt;records&gt;.tql</c>.
    /// The directory is the hour (UTC) of <paramref name="writtenAt"/>. The file has only the octets of the block, so files
    /// can be joined.
    /// </summary>
    public async ValueTask AppendQueryLogAsync(long writtenAt, int recordCount, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(writtenAt);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(writtenAt, MaxWrittenAt);
        ArgumentOutOfRangeException.ThrowIfNegative(recordCount);
        string hour = DateTimeOffset.FromUnixTimeMilliseconds(writtenAt).UtcDateTime.ToString(HourFormat, CultureInfo.InvariantCulture);
        string directory = Path.Combine(Root, QueryLogDirectory, hour);
        string name = string.Create(CultureInfo.InvariantCulture, $"{writtenAt}-{_node}-{Interlocked.Increment(ref _sequence):x8}-{recordCount}{QueryLogExtension}");
        string path = Path.Combine(directory, name);
        string temporary = path + TemporaryExtension;

        for (int attempt = 1; ; attempt++)
        {
            try
            {
                Directory.CreateDirectory(directory);
                using (FileStream stream = new(temporary, FileMode.Create, FileAccess.Write, FileShare.None, 1))
                    stream.Write(data.Span);
                // A reader sees only complete files: the file gets its name after the content is written.
                File.Move(temporary, path);
                return;
            }
            // A purge can remove the empty directory between the two steps.
            catch (DirectoryNotFoundException) when (attempt < 5)
            {
                await Task.Yield();
            }
        }
    }

    /// <summary>
    /// Reads the blocks with a flush time later than <paramref name="writtenAfter"/>, in the order of the flush time and then
    /// of the file name. <see cref="QueryLogBatch.Key"/> is the path of the file below <c>querylog</c>, with <c>/</c>.
    /// </summary>
    /// <remarks>The files are listed one hour directory at a time. No file is open while the caller handles a block.</remarks>
    public async IAsyncEnumerable<QueryLogBatch> ReadQueryLogAsync(long writtenAfter, [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        string root = Path.Combine(Root, QueryLogDirectory);
        foreach ((string hour, long start) in EnumerateHours(root))
        {
            // The last millisecond of the hour must be after the limit.
            if (start + MillisecondsPerHour - 1 <= writtenAfter) continue;
            string directory = Path.Combine(root, hour);
            foreach ((string name, long writtenAt, int records) in EnumerateBatches(directory))
            {
                if (writtenAt <= writtenAfter) continue;
                cancellationToken.ThrowIfCancellationRequested();
                // Null: a purge deleted the file after the directory was read.
                if (await FileIo.ReadAsync(Path.Combine(directory, name), cancellationToken).ConfigureAwait(false) is { } data)
                    yield return new QueryLogBatch($"{hour}/{name}", writtenAt, records, data);
            }
        }
    }

    /// <summary>Deletes the files with a flush time earlier than <paramref name="writtenBefore"/>, and then the hour directories that are empty.</summary>
    /// <returns>The number of deleted files.</returns>
    public async ValueTask<long> PurgeQueryLogAsync(long writtenBefore, CancellationToken cancellationToken = default)
    {
        string root = Path.Combine(Root, QueryLogDirectory);
        long deleted = 0;
        foreach ((string hour, long start) in EnumerateHours(root))
        {
            if (start >= writtenBefore) continue;
            string directory = Path.Combine(root, hour);
            foreach ((string name, long writtenAt, _) in EnumerateBatches(directory))
            {
                if (writtenAt >= writtenBefore) continue;
                cancellationToken.ThrowIfCancellationRequested();
                if (await FileIo.DeleteAsync(Path.Combine(directory, name), cancellationToken).ConfigureAwait(false)) deleted++;
            }
            RemoveHourIfEmpty(directory, expired: start + MillisecondsPerHour <= writtenBefore);
        }
        return deleted;
    }

    private static void RemoveHourIfEmpty(string directory, bool expired)
    {
        try
        {
            if (expired)
            {
                // A temporary file that is still here after ten minutes is from a writer that stopped.
                foreach (string file in Directory.EnumerateFiles(directory, "*" + TemporaryExtension))
                    if (File.GetLastWriteTimeUtc(file) < DateTime.UtcNow.AddMinutes(-10)) File.Delete(file);
            }
            if (!Directory.EnumerateFileSystemEntries(directory).Any()) Directory.Delete(directory);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // A writer added a file at this moment, or a reader has the directory open. The next purge removes the directory.
        }
    }

    /// <summary>The hour directories in the order of time, each with its start in Unix milliseconds.</summary>
    private static List<(string Hour, long Start)> EnumerateHours(string root)
    {
        List<(string Hour, long Start)> hours = [];
        try
        {
            foreach (string directory in Directory.EnumerateDirectories(root))
            {
                string hour = Path.GetFileName(directory);
                if (hour.Length == HourFormat.Length && DateTime.TryParseExact(hour, HourFormat, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out DateTime time))
                    hours.Add((hour, new DateTimeOffset(time, TimeSpan.Zero).ToUnixTimeMilliseconds()));
            }
        }
        catch (DirectoryNotFoundException)
        {
            // No query log.
        }
        hours.Sort(static (a, b) => a.Start.CompareTo(b.Start));
        return hours;
    }

    /// <summary>The block files of one hour in the order of the flush time and then of the name.</summary>
    private static List<(string Name, long WrittenAt, int Records)> EnumerateBatches(string directory)
    {
        List<(string Name, long WrittenAt, int Records)> batches = [];
        try
        {
            foreach (string file in Directory.EnumerateFiles(directory, "*" + QueryLogExtension))
            {
                string name = Path.GetFileName(file);
                if (!name.EndsWith(QueryLogExtension, StringComparison.OrdinalIgnoreCase)) continue;
                ReadOnlySpan<char> stem = name.AsSpan(0, name.Length - QueryLogExtension.Length);
                int first = stem.IndexOf('-');
                int last = stem.LastIndexOf('-');
                if (first <= 0 || last <= first) continue;
                if (long.TryParse(stem[..first], NumberStyles.None, CultureInfo.InvariantCulture, out long writtenAt)
                    && int.TryParse(stem[(last + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out int records))
                    batches.Add((name, writtenAt, records));
            }
        }
        catch (DirectoryNotFoundException)
        {
            // A purge removed the directory.
        }
        batches.Sort(static (a, b) => a.WrittenAt != b.WrittenAt ? a.WrittenAt.CompareTo(b.WrittenAt) : string.CompareOrdinal(a.Name, b.Name));
        return batches;
    }
}
