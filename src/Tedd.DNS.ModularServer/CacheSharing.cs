using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;
using Tedd.DNS.Client;

namespace Tedd.DNS.Modular;

/// <summary>
/// Keeps the response caches of a server in the shared cache store of the storage module: the caches stay over a restart,
/// and the servers of a cluster share them.
/// </summary>
/// <remarks>
/// <para>The caches stay in memory; a DNS answer never waits for the store. A background task writes the responses that the
/// caches stored since the last write, in one batch for each interval. A response that came from the store is not written back.</para>
/// <para>A write changes the token <see cref="DnsSyncTokens.Cache"/>. At the next poll, each server reads the rows with a
/// later version (a delta) and adds the responses that are newer than its own.</para>
/// <para>A flush and the replacement of a cache delete the rows, so that a restart does not bring back removed responses.</para>
/// </remarks>
internal sealed class CacheSharing : IAsyncDisposable
{
    /// <summary>The cache of the upstream servers.</summary>
    public const string Forward = "forward";
    /// <summary>The cache of the resolution from the root servers without DNSSEC validation.</summary>
    public const string Root = "root";
    /// <summary>The cache of the resolution from the root servers with DNSSEC validation.</summary>
    public const string RootDnssec = "root.dnssec";

    /// <summary>The most rows that wait for a write after failed writes. More are dropped: the store is down too long.</summary>
    private const int MaxPending = 1_000_000;

    /// <summary>The interval of the deletion of rows past their grace period, in milliseconds.</summary>
    private const long PurgeIntervalMilliseconds = 600_000;

    private readonly IDnsCacheStore _store;
    private readonly ILogger _logger;
    private readonly Func<TimeSpan> _writeInterval;
    private readonly Lock _lock = new();
    private readonly Dictionary<string, CachingDnsClient> _caches = new(StringComparer.Ordinal);
    /// <summary>For each cache: responses stored before this time (Unix milliseconds) are not read, because a flush of all answers removed them.</summary>
    private readonly ConcurrentDictionary<string, long> _floors = new(StringComparer.Ordinal);
    private readonly ConcurrentQueue<(string Cache, byte[][]? Keys)> _deletes = new();
    private readonly SemaphoreSlim _ioLock = new(1, 1);
    private readonly SemaphoreSlim _signal = new(0, 1);
    private readonly CancellationTokenSource _stop = new();
    /// <summary>The rows of the changed responses that are not written yet, one for each cache and key. Only the writer uses it.</summary>
    private readonly Dictionary<(string Cache, byte[] Key), DnsCacheRow> _pending = new(CacheKeyComparer.Instance);
    private Task? _loop;
    private long _readVersion;
    private long _nextPurge;
    private long _written, _read, _imported;

    public CacheSharing(IDnsCacheStore store, ILogger logger, Func<TimeSpan> writeInterval)
    {
        _store = store;
        _logger = logger;
        _writeInterval = writeInterval;
    }

    /// <summary>Responses written to the store.</summary>
    public long Written => Interlocked.Read(ref _written);
    /// <summary>Rows read from the store.</summary>
    public long Read => Interlocked.Read(ref _read);
    /// <summary>Rows read from the store that were newer than the cached response and were added.</summary>
    public long Imported => Interlocked.Read(ref _imported);

    /// <summary>
    /// Sets the cache of a name, or removes it (null). The rows of a replaced or removed cache are deleted: its responses
    /// were removed on purpose, for example after a change of the upstream servers.
    /// </summary>
    public void Attach(string name, CachingDnsClient? cache)
    {
        lock (_lock)
        {
            _caches.TryGetValue(name, out CachingDnsClient? old);
            if (ReferenceEquals(old, cache)) return;
            if (cache is null) _caches.Remove(name);
            else
            {
                _caches[name] = cache;
                cache.TrackChanges = true;
            }
            if (old is not null)
            {
                old.TrackChanges = false;
                _floors[name] = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                _deletes.Enqueue((name, null));
            }
        }
    }

    /// <summary>Removes the cached answers of the names that match the pattern from a cache, and later from the store.</summary>
    /// <returns>The number of removed answers.</returns>
    public int Remove(string name, CachingDnsClient? cache, DnsNamePattern pattern)
    {
        if (cache is null) return 0;
        if (pattern.MatchesAll)
        {
            _floors[name] = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            int count = cache.Remove(pattern);
            _deletes.Enqueue((name, null));
            return count;
        }
        var keys = new List<byte[]>();
        int removed = cache.Remove(pattern, keys);
        if (keys.Count != 0) _deletes.Enqueue((name, [.. keys]));
        return removed;
    }

    /// <summary>Starts the background writer.</summary>
    public void Start() => _loop ??= Task.Run(LoopAsync);

    private async Task LoopAsync()
    {
        CancellationToken stop = _stop.Token;
        while (!stop.IsCancellationRequested)
        {
            try
            {
                await _signal.WaitAsync(_writeInterval(), stop).ConfigureAwait(false);
                await WriteAsync(stop).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested)
            {
                break;
            }
            catch (Exception e)
            {
                // A store failure never stops DNS: the caches keep working in memory, and the next write tries again.
                _logger.LogWarning(e, "The write of the response cache to the storage module failed.");
            }
        }
    }

    /// <summary>Asks the writer to write soon.</summary>
    public void RequestWrite()
    {
        if (_signal.CurrentCount == 0) _signal.Release();
    }

    /// <summary>Writes the pending deletions and the changed responses now, and deletes old rows at most every 10 minutes.</summary>
    public async Task WriteAsync(CancellationToken cancellationToken)
    {
        await _ioLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            while (_deletes.TryPeek(out (string Cache, byte[][]? Keys) delete))
            {
                await _store.DeleteCacheAsync(delete.Cache, delete.Keys, cancellationToken).ConfigureAwait(false);
                _deletes.TryDequeue(out _);
                // A row that waits from a failed write must not bring a removed response back.
                if (delete.Keys is null)
                {
                    foreach ((string, byte[]) key in _pending.Keys.Where(k => k.Cache == delete.Cache).ToArray()) _pending.Remove(key);
                }
                else
                    foreach (byte[] key in delete.Keys) _pending.Remove((delete.Cache, key));
            }

            KeyValuePair<string, CachingDnsClient>[] caches;
            lock (_lock) caches = [.. _caches];
            var changes = new List<DnsCachedResponse>();
            long retention = 0;
            foreach ((string name, CachingDnsClient cache) in caches)
            {
                retention = Math.Max(retention, cache.RetentionMilliseconds);
                changes.Clear();
                cache.TakeChanges(changes);
                foreach (DnsCachedResponse change in changes)
                {
                    _pending[(name, change.Key)] = new DnsCacheRow(name, change.Key, change.StoredAt, change.ExpiresAt, change.Response);
                }
            }
            if (_pending.Count > MaxPending)
            {
                _logger.LogWarning("{Count} cached responses could not be written to the storage module and are dropped.", _pending.Count);
                _pending.Clear();
            }
            if (_pending.Count != 0)
            {
                DnsCacheRow[] rows = [.. _pending.Values];
                // A failure keeps the rows for the next write.
                long version = await _store.WriteCacheAsync(rows, cancellationToken).ConfigureAwait(false);
                _pending.Clear();
                Interlocked.Add(ref _written, rows.Length);
                // No other server wrote between the last read and this write: the delta of this write is known.
                Interlocked.CompareExchange(ref _readVersion, version, version - 1);
            }

            long now = Environment.TickCount64;
            if (caches.Length != 0 && now >= _nextPurge)
            {
                _nextPurge = now + PurgeIntervalMilliseconds;
                long before = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - retention;
                long purged = await _store.PurgeCacheAsync(before, cancellationToken).ConfigureAwait(false);
                if (purged > 0) _logger.LogDebug("Deleted {Count} cached responses past their grace period from the storage module.", purged);
            }
        }
        finally
        {
            _ioLock.Release();
        }
    }

    /// <summary>Reads the rows that changed since the last read and adds the newer responses to the caches.</summary>
    /// <returns>The number of added responses.</returns>
    public async Task<int> ReadAsync(CancellationToken cancellationToken)
    {
        await _ioLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            Dictionary<string, CachingDnsClient> caches;
            lock (_lock) caches = new(_caches, StringComparer.Ordinal);
            int added = 0;
            // The module can return the delta in parts; each part ends with a whole version.
            while (true)
            {
                long after = Interlocked.Read(ref _readVersion);
                IReadOnlyList<DnsCacheRow> rows = await _store.ReadCacheAsync(after, cancellationToken).ConfigureAwait(false);
                if (rows.Count == 0) break;
                long last = after;
                foreach (DnsCacheRow row in rows)
                {
                    last = Math.Max(last, row.Version);
                    if (!caches.TryGetValue(row.Cache, out CachingDnsClient? cache)) continue;
                    if (_floors.TryGetValue(row.Cache, out long floor) && row.StoredAt < floor) continue;
                    if (cache.Import(new DnsCachedResponse(row.Key, row.Response, row.StoredAt, row.ExpiresAt))) added++;
                }
                Interlocked.Add(ref _read, rows.Count);
                Volatile.Write(ref _readVersion, last);
                if (last == after) break;
            }
            Interlocked.Add(ref _imported, added);
            return added;
        }
        finally
        {
            _ioLock.Release();
        }
    }

    /// <summary>Stops the writer, then writes what is pending, within the time limit.</summary>
    public async Task StopAsync(TimeSpan timeLimit)
    {
        if (_stop.IsCancellationRequested) return;
        await _stop.CancelAsync().ConfigureAwait(false);
        if (_loop is not null)
        {
            try
            {
                await _loop.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }
        using var limit = new CancellationTokenSource(timeLimit);
        try
        {
            await WriteAsync(limit.Token).ConfigureAwait(false);
        }
        catch (Exception e)
        {
            _logger.LogWarning(e, "The last write of the response cache to the storage module failed.");
        }
    }

    public async ValueTask DisposeAsync() => await StopAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);

    private sealed class CacheKeyComparer : IEqualityComparer<(string Cache, byte[] Key)>
    {
        public static readonly CacheKeyComparer Instance = new();

        public bool Equals((string Cache, byte[] Key) x, (string Cache, byte[] Key) y) =>
            StringComparer.Ordinal.Equals(x.Cache, y.Cache) && x.Key.AsSpan().SequenceEqual(y.Key);

        public int GetHashCode((string Cache, byte[] Key) obj)
        {
            HashCode hc = default;
            hc.Add(obj.Cache, StringComparer.Ordinal);
            hc.AddBytes(obj.Key);
            return hc.ToHashCode();
        }
    }
}
