namespace Tedd.DNS.Modules.FileSystem;

/// <summary>
/// The exclusive lock of one data file for a read-modify-write sequence. Inside the process it is a semaphore for each lock
/// file; between processes it is the lock file itself, which only one process can have open.
/// </summary>
/// <remarks>The lock files stay in the <c>locks</c> directory. A deleted lock file could be open in one process and created again by another.</remarks>
internal sealed class FileLock : IDisposable
{
    /// <summary>The time after which the wait for the lock of another process fails.</summary>
    private const int TimeoutMilliseconds = 30_000;

    // The file systems of Windows and macOS do not distinguish case; a lock on the wider key is always correct.
    private static readonly Dictionary<string, Entry> Entries = new(StringComparer.OrdinalIgnoreCase);

    private readonly string _path;
    private readonly Entry _entry;
    private FileStream? _stream;

    private FileLock(string path, Entry entry, FileStream stream)
    {
        _path = path;
        _entry = entry;
        _stream = stream;
    }

    public static async ValueTask<FileLock> AcquireAsync(string lockFile, CancellationToken cancellationToken)
    {
        Entry? entry;
        lock (Entries)
        {
            if (!Entries.TryGetValue(lockFile, out entry)) Entries.Add(lockFile, entry = new Entry());
            entry.Users++;
        }

        bool entered = false;
        try
        {
            await entry.Semaphore.WaitAsync(cancellationToken).ConfigureAwait(false);
            entered = true;
            return new FileLock(lockFile, entry, await OpenAsync(lockFile, cancellationToken).ConfigureAwait(false));
        }
        catch
        {
            Release(lockFile, entry, entered);
            throw;
        }
    }

    private static async ValueTask<FileStream> OpenAsync(string lockFile, CancellationToken cancellationToken)
    {
        long start = Environment.TickCount64;
        int delay = 1;
        while (true)
        {
            try
            {
                return new FileStream(lockFile, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1);
            }
            catch (DirectoryNotFoundException)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(lockFile)!);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                if (Environment.TickCount64 - start > TimeoutMilliseconds)
                    throw new IOException($"The lock file '{lockFile}' is in use by another process for more than {TimeoutMilliseconds / 1000} seconds.", e);
                await Task.Delay(delay + Random.Shared.Next(delay + 1), cancellationToken).ConfigureAwait(false);
                delay = Math.Min(delay * 2, 25);
            }
        }
    }

    public void Dispose()
    {
        FileStream? stream = Interlocked.Exchange(ref _stream, null);
        if (stream is null) return;
        stream.Dispose();
        Release(_path, _entry, entered: true);
    }

    private static void Release(string lockFile, Entry entry, bool entered)
    {
        if (entered) entry.Semaphore.Release();
        lock (Entries)
        {
            if (--entry.Users == 0) Entries.Remove(lockFile);
        }
    }

    private sealed class Entry
    {
        public readonly SemaphoreSlim Semaphore = new(1, 1);
        public int Users;
    }
}
