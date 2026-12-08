using Microsoft.Win32.SafeHandles;

namespace Tedd.DNS.Modules.FileSystem;

/// <summary>
/// File operations that are safe with other readers and writers of the same files: retry on a sharing violation, atomic
/// replacement of a file, and modification times that only increase.
/// </summary>
internal static class FileIo
{
    /// <summary>The time after which an operation on a file that another process holds open fails.</summary>
    private const int RetryMilliseconds = 10_000;

    private const byte LineFeed = 0x0A;

    private static readonly long[] CoarseTimeSteps = [TimeSpan.TicksPerMillisecond, TimeSpan.TicksPerSecond, 2 * TimeSpan.TicksPerSecond, 4 * TimeSpan.TicksPerSecond];

    /// <summary>One read share for all handles of this module. Delete permits the replacement of a file that a reader has open.</summary>
    private const FileShare ReadShare = FileShare.ReadWrite | FileShare.Delete;

    /// <summary>
    /// True for an error that goes away when the other process closes the file. A blocked move, delete, or change of the
    /// time gives <see cref="UnauthorizedAccessException"/> on Windows, not <see cref="IOException"/>.
    /// </summary>
    private static bool IsSharingViolation(Exception e) =>
        e is UnauthorizedAccessException || (e is IOException and not FileNotFoundException and not DirectoryNotFoundException and not PathTooLongException and not DriveNotFoundException);

    /// <summary>Runs <paramref name="action"/> again, with a short growing delay, while another process holds the file.</summary>
    public static async ValueTask<T> RetryAsync<T>(Func<T> action, CancellationToken cancellationToken)
    {
        long start = Environment.TickCount64;
        int delay = 1;
        while (true)
        {
            try
            {
                return action();
            }
            catch (Exception e) when (IsSharingViolation(e) && Environment.TickCount64 - start < RetryMilliseconds)
            {
                await Task.Delay(delay + Random.Shared.Next(delay + 1), cancellationToken).ConfigureAwait(false);
                delay = Math.Min(delay * 2, 40);
            }
        }
    }

    /// <summary>The modification time in ticks (UTC) and the length of a file, or (0, 0) if the file does not exist.</summary>
    public static (long Ticks, long Length) GetStamp(string path)
    {
        FileInfo info = new(path);
        return info.Exists ? (info.LastWriteTimeUtc.Ticks, info.Length) : (0, 0);
    }

    /// <summary>The modification time of a file in ticks (UTC), or 0 if the file does not exist.</summary>
    public static long GetTicks(string path) => GetStamp(path).Ticks;

    /// <summary>The modification time of a directory in ticks (UTC), or 0 if the directory does not exist.</summary>
    public static long GetDirectoryTicks(string path)
    {
        DirectoryInfo info = new(path);
        return info.Exists ? info.LastWriteTimeUtc.Ticks : 0;
    }

    /// <summary>The next modification time after <paramref name="oldTicks"/>: the current time, or one tick later than the old time if the clock is not ahead of it.</summary>
    public static long NextTicks(long oldTicks) => Math.Max(DateTime.UtcNow.Ticks, oldTicks + 1);

    /// <summary>Reads a file. A reader does not block a writer.</summary>
    /// <returns>Null if the file does not exist.</returns>
    public static ValueTask<byte[]?> ReadAsync(string path, CancellationToken cancellationToken) => RetryAsync(() =>
    {
        try
        {
            using FileStream stream = new(path, FileMode.Open, FileAccess.Read, ReadShare, 1, FileOptions.SequentialScan);
            byte[] content = new byte[stream.Length];
            int read = 0;
            while (read < content.Length)
            {
                int count = stream.Read(content, read, content.Length - read);
                if (count == 0) break;
                read += count;
            }
            return read == content.Length ? content : content.AsSpan(0, read).ToArray();
        }
        catch (FileNotFoundException)
        {
            return null;
        }
        catch (DirectoryNotFoundException)
        {
            return null;
        }
    }, cancellationToken);

    /// <summary>
    /// Replaces a file in one step: the content goes to a temporary file in the same directory, which then takes the name of
    /// the file. A reader sees the old content or the new content, never a part.
    /// </summary>
    /// <param name="oldTicks">The modification time before the call (0 for a new file). The new time is later.</param>
    /// <param name="durable">True: the content is on the disk before the file is replaced.</param>
    /// <returns>The new modification time in ticks.</returns>
    public static async ValueTask<long> ReplaceAsync(string path, ReadOnlyMemory<byte> content, long oldTicks, bool durable, CancellationToken cancellationToken)
    {
        string temporary = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            using (FileStream stream = new(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1))
            {
                stream.Write(content.Span);
                if (durable) stream.Flush(flushToDisk: true);
            }
            // The time is set before the move: the name then gets the new content and the new time in the same step,
            // and the time that an observer sees never goes back.
            File.SetLastWriteTimeUtc(temporary, new DateTime(NextTicks(oldTicks), DateTimeKind.Utc));
            await RetryAsync(() =>
            {
                File.Move(temporary, path, overwrite: true);
                return 0;
            }, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            try
            {
                File.Delete(temporary);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // The temporary file stays. It does not have the name of a data file.
            }
            throw;
        }
        return await EnsureNewerAsync(path, oldTicks, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Appends to a file. The modification time changes only after the data is in the file, and to a time later than
    /// <paramref name="oldTicks"/>.
    /// </summary>
    /// <param name="lineStart">True: if the file does not end with a line feed, one is written before the data.</param>
    /// <returns>The new modification time in ticks.</returns>
    public static async ValueTask<long> AppendAsync(string path, ReadOnlyMemory<byte> data, long oldTicks, bool lineStart, CancellationToken cancellationToken)
    {
        // Only the open is repeated: a repeat after the write would append the data two times.
        using (FileStream stream = await RetryAsync(() => new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.Read, 1), cancellationToken).ConfigureAwait(false))
        {
            SafeFileHandle handle = stream.SafeFileHandle;
            // A time that was set through a handle is not changed by the later writes through the same handle (NTFS).
            // So the old time stays visible until the new time is set, and the time never goes back to the clock of the
            // file system, which can be behind the time of an earlier change.
            if (oldTicks > 0) File.SetLastWriteTimeUtc(handle, new DateTime(oldTicks, DateTimeKind.Utc));
            long length = stream.Length;
            bool addLineFeed = false;
            if (lineStart && length > 0)
            {
                stream.Position = length - 1;
                addLineFeed = stream.ReadByte() != LineFeed;
            }
            stream.Position = length;
            if (addLineFeed) stream.WriteByte(LineFeed);
            stream.Write(data.Span);
            stream.Flush();
            File.SetLastWriteTimeUtc(handle, new DateTime(NextTicks(oldTicks), DateTimeKind.Utc));
        }
        return await EnsureNewerAsync(path, oldTicks, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Sets the modification time of an existing file to a time later than <paramref name="oldTicks"/>.</summary>
    /// <returns>The new modification time in ticks.</returns>
    public static async ValueTask<long> TouchAsync(string path, long oldTicks, CancellationToken cancellationToken)
    {
        long ticks = NextTicks(oldTicks);
        await RetryAsync(() =>
        {
            File.SetLastWriteTimeUtc(path, new DateTime(ticks, DateTimeKind.Utc));
            return 0;
        }, cancellationToken).ConfigureAwait(false);
        return await EnsureNewerAsync(path, oldTicks, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Reads the modification time back. On a file system that stores a coarser time than was set, the time is set again
    /// with a larger step until it is later than <paramref name="oldTicks"/>.
    /// </summary>
    private static async ValueTask<long> EnsureNewerAsync(string path, long oldTicks, CancellationToken cancellationToken)
    {
        long ticks = GetTicks(path);
        foreach (long step in CoarseTimeSteps)
        {
            if (ticks > oldTicks) break;
            long target = Math.Max(DateTime.UtcNow.Ticks, oldTicks + step);
            await RetryAsync(() =>
            {
                File.SetLastWriteTimeUtc(path, new DateTime(target, DateTimeKind.Utc));
                return 0;
            }, cancellationToken).ConfigureAwait(false);
            ticks = GetTicks(path);
        }
        return ticks;
    }

    /// <summary>Deletes a file.</summary>
    /// <returns>False if the file does not exist.</returns>
    public static ValueTask<bool> DeleteAsync(string path, CancellationToken cancellationToken) => RetryAsync(() =>
    {
        if (!File.Exists(path)) return false;
        File.Delete(path);
        return true;
    }, cancellationToken);
}
