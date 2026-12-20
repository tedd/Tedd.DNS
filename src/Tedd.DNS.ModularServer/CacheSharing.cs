using System.Collections.Concurrent;
using System.Collections.Frozen;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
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

    /// <summary>The most rows flushed in one <see cref="IDnsCacheStore.WriteCacheAsync(IDnsCacheWriteBatch, CancellationToken)"/> call.</summary>
    private const int WriteBatchSize = 2_000;

    /// <summary>The interval of the deletion of rows past their grace period, in milliseconds.</summary>
    private const long PurgeIntervalMilliseconds = 600_000;

    /// <summary>The most flush requests for a name pattern that are remembered for the read of the store.</summary>
    private const int MaxPatternFloors = 64;

    /// <summary>
    /// A deletion in the store: all rows of a cache (<paramref name="Keys"/> and <paramref name="Pattern"/> null), the rows
    /// of the keys, or the rows of all caches for the names of the pattern that were stored before a time.
    /// </summary>
    private readonly record struct DeleteRequest(string Cache, ChunkedByteStore? Keys, DnsNamePattern? Pattern = null, long Before = 0);

    /// <summary>Responses for the names of the pattern that were stored before the time (Unix milliseconds) are not read.</summary>
    private readonly record struct PatternFloor(DnsNamePattern Pattern, long Before);

    private readonly IDnsCacheStore _store;
    private readonly ILogger _logger;
    private readonly Func<TimeSpan> _writeInterval;
    private readonly Lock _lock = new();
    private readonly Dictionary<string, CachingDnsClient> _caches = new(StringComparer.Ordinal);
    private volatile FrozenDictionary<string, CachingDnsClient> _cachesSnapshot = FrozenDictionary<string, CachingDnsClient>.Empty;
    /// <summary>For each cache: responses stored before this time (Unix milliseconds) are not read, because a flush of all answers removed them.</summary>
    private readonly ConcurrentDictionary<string, long> _floors = new(StringComparer.Ordinal);
    /// <summary>The flush requests for a name pattern, oldest first. A new array replaces it; a reader uses the array that it got.</summary>
    private volatile PatternFloor[] _patternFloors = [];
    private readonly ConcurrentQueue<DeleteRequest> _deletes = new();
    private readonly SemaphoreSlim _ioLock = new(1, 1);
    private readonly SemaphoreSlim _signal = new(0, 1);
    private readonly CancellationTokenSource _stop = new();
    /// <summary>The rows of the changed responses that are not written yet, one for each cache and key. Only the writer uses it.</summary>
    private readonly PendingStore _pending = new();
    private readonly PendingStore.WriteBatch _writeBatch;
    private readonly DeleteKeyBatch _deleteBatch = new(WriteBatchSize);
    private readonly ReadState _readState;
    private Task? _loop;
    private long _readVersion;
    private long _nextPurge;
    private long _written, _read, _imported;

    public CacheSharing(IDnsCacheStore store, ILogger logger, Func<TimeSpan> writeInterval)
    {
        _store = store;
        _logger = logger;
        _writeInterval = writeInterval;
        _writeBatch = new PendingStore.WriteBatch(_pending, WriteBatchSize);
        _readState = new ReadState(_floors);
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
                _deletes.Enqueue(new DeleteRequest(name, null));
            }
            _cachesSnapshot = _caches.Count == 0
                ? FrozenDictionary<string, CachingDnsClient>.Empty
                : _caches.ToFrozenDictionary(StringComparer.Ordinal);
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
            _deletes.Enqueue(new DeleteRequest(name, null));
            return count;
        }
        var keys = new ChunkedByteStore(chunkSize: 64 * 1024, maxPooledChunks: 2, synchronized: false);
        int removed = cache.Remove(pattern, keys, static (store, key) => store.Add(key));
        if (keys.Count != 0) _deletes.Enqueue(new DeleteRequest(name, keys));
        else keys.Dispose();
        return removed;
    }

    /// <summary>
    /// Records a flush request of the cluster. The responses for the names of the pattern that were stored before the
    /// time are not read from the store: a server that did not read the request yet can still write such a response,
    /// and without this a removed answer comes back.
    /// </summary>
    /// <param name="pattern">The names of the request.</param>
    /// <param name="before">The time of the request, in Unix milliseconds.</param>
    /// <param name="deleteRows">
    /// True to delete such rows from the store too. <see cref="Remove"/> deletes only the rows of the answers that this
    /// server had in memory; a row that no server has in memory (the answer left the caches when they were full) stays
    /// without this, and a server that starts reads it.
    /// </param>
    public void AddFloor(DnsNamePattern pattern, long before, bool deleteRows)
    {
        if (pattern.MatchesAll)
        {
            // Remove deleted all rows of each cache. The time of the request is the floor of a cache that is not in use here.
            _floors.AddOrUpdate(Forward, before, (_, old) => Math.Max(old, before));
            _floors.AddOrUpdate(Root, before, (_, old) => Math.Max(old, before));
            _floors.AddOrUpdate(RootDnssec, before, (_, old) => Math.Max(old, before));
            return;
        }
        lock (_lock)
        {
            var next = new List<PatternFloor>(_patternFloors.Length + 1);
            foreach (PatternFloor floor in _patternFloors)
            {
                if (!string.Equals(floor.Pattern.Text, pattern.Text, StringComparison.Ordinal)) next.Add(floor);
                else before = Math.Max(before, floor.Before);
            }
            next.Add(new PatternFloor(pattern, before));
            // The rows of an old request are deleted long ago: only the last requests need a floor.
            if (next.Count > MaxPatternFloors) next.RemoveRange(0, next.Count - MaxPatternFloors);
            _patternFloors = [.. next];
        }
        if (!deleteRows) return;
        _deletes.Enqueue(new DeleteRequest("", null, pattern, before));
        RequestWrite();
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
                // The interval has no upper limit, and a shorter value applies during a long wait.
                await LongWait.WaitAsync(_signal, _writeInterval, stop).ConfigureAwait(false);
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

    /// <summary>Asks the writer to write soon. Safe from more than one thread at the same time.</summary>
    public void RequestWrite()
    {
        if (_signal.CurrentCount != 0) return;
        try
        {
            _signal.Release();
        }
        catch (SemaphoreFullException)
        {
            // Another caller gave the signal between the test and the release: the writer has its signal.
        }
    }

    /// <summary>Takes the signal of <see cref="RequestWrite"/> if it is set, as the writer does. For tests without a writer.</summary>
    internal bool TakeSignalForTest() => _signal.Wait(0);

    /// <summary>
    /// Asks the writer to delete the rows past the grace period at its next write, which starts soon. Without this, a
    /// shorter grace period applies to the store only at the next deletion, up to 10 minutes later.
    /// </summary>
    public void RequestPurge()
    {
        Volatile.Write(ref _nextPurge, 0);
        RequestWrite();
    }

    /// <summary>Writes the pending deletions and the changed responses now, and deletes old rows at most every 10 minutes.</summary>
    public async Task WriteAsync(CancellationToken cancellationToken)
    {
        await _ioLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            while (_deletes.TryPeek(out DeleteRequest delete))
            {
                if (delete.Pattern is not null)
                {
                    // A failure keeps the request for the next write.
                    await DeleteMatchingRowsAsync(delete.Pattern, delete.Before, cancellationToken).ConfigureAwait(false);
                    _deletes.TryDequeue(out _);
                    continue;
                }
                if (delete.Keys is null)
                {
                    await _store.DeleteCacheAsync(delete.Cache, null, cancellationToken).ConfigureAwait(false);
                    _deletes.TryDequeue(out _);
                    // A row that waits from a failed write must not bring a removed response back.
                    _pending.RemoveCache(delete.Cache);
                    continue;
                }

                ChunkedByteStore keyStore = delete.Keys;
                try
                {
                    while (keyStore.Count > 0)
                    {
                        _deleteBatch.Fill(keyStore, WriteBatchSize);
                        await _store.DeleteCacheBatchAsync(delete.Cache, _deleteBatch, cancellationToken).ConfigureAwait(false);
                        int n = _deleteBatch.Count;
                        for (int i = 0; i < n; i++)
                        {
                            ChunkHandle handle = _deleteBatch.GetHandle(i);
                            _pending.Remove(delete.Cache, keyStore.GetSpan(handle), compact: false);
                            keyStore.Remove(handle);
                        }
                    }
                }
                finally
                {
                    _deleteBatch.Reset();
                    _pending.CompactIfNeeded();
                }
                _deletes.TryDequeue(out _);
                keyStore.Dispose();
            }

            FrozenDictionary<string, CachingDnsClient> caches = _cachesSnapshot;
            long retention = 0;
            foreach ((string name, CachingDnsClient cache) in caches)
            {
                retention = Math.Max(retention, cache.RetentionMilliseconds);
                cache.TakeChanges((Pending: _pending, Name: name), static (state, key, response, storedAt, expiresAt) =>
                    state.Pending.Upsert(state.Name, key, response, storedAt, expiresAt));
            }
            if (_pending.Count > MaxPending)
            {
                _logger.LogWarning("{Count} cached responses could not be written to the storage module and are dropped.", _pending.Count);
                _pending.Clear();
            }
            try
            {
                while (_pending.Count != 0)
                {
                    _pending.FillBatch(WriteBatchSize, _writeBatch);
                    // A failure keeps the remaining rows for the next write.
                    long version = await _store.WriteCacheAsync(_writeBatch, cancellationToken).ConfigureAwait(false);
                    int writtenCount = _writeBatch.Count;
                    _pending.RemoveWritten(_writeBatch.TakenSpan);
                    Interlocked.Add(ref _written, writtenCount);
                    // No other server wrote between the last read and this write: the delta of this write is known.
                    Interlocked.CompareExchange(ref _readVersion, version, version - 1);
                }
            }
            finally
            {
                _pending.CompactIfNeeded();
            }

            long now = Environment.TickCount64;
            if (caches.Count != 0 && now >= Volatile.Read(ref _nextPurge))
            {
                Volatile.Write(ref _nextPurge, now + PurgeIntervalMilliseconds);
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

    /// <summary>
    /// Deletes the rows of all caches for the names of a pattern that were stored before a time. The store has no search
    /// by name (a key is binary), so this reads all rows. A flush for a pattern is a rare action of an administrator.
    /// </summary>
    private async Task DeleteMatchingRowsAsync(DnsNamePattern pattern, long before, CancellationToken cancellationToken)
    {
        var state = new ScanState(pattern, before);
        try
        {
            long after = 0;
            while (true)
            {
                state.LastVersion = after;
                int count = await _store.ReadCacheAsync(after, state, static (s, cacheName, key, storedAt, expiresAt, response, version) =>
                {
                    if (version > s.LastVersion) s.LastVersion = version;
                    if (storedAt < s.Before && CachingDnsClient.KeyMatches(key, s.Pattern)) s.KeysOf(cacheName).Add(key);
                }, cancellationToken).ConfigureAwait(false);
                if (count == 0 || state.LastVersion == after) break;
                after = state.LastVersion;
            }
            // A row that another server wrote again during the read is in the list two times.
            _deleteBatch.KeysAreUnique = false;
            foreach ((string cache, ChunkedByteStore keys) in state.Keys)
            {
                while (keys.Count > 0)
                {
                    _deleteBatch.Fill(keys, WriteBatchSize);
                    await _store.DeleteCacheBatchAsync(cache, _deleteBatch, cancellationToken).ConfigureAwait(false);
                    int n = _deleteBatch.Count;
                    for (int i = 0; i < n; i++)
                    {
                        ChunkHandle handle = _deleteBatch.GetHandle(i);
                        // A row that waits from a failed write must not bring a removed response back.
                        _pending.Remove(cache, keys.GetSpan(handle), compact: false);
                        keys.Remove(handle);
                    }
                }
            }
        }
        finally
        {
            _deleteBatch.Reset();
            _pending.CompactIfNeeded();
            foreach (ChunkedByteStore keys in state.Keys.Values) keys.Dispose();
        }
    }

    /// <summary>Reads the rows that changed since the last read and adds the newer responses to the caches.</summary>
    /// <returns>The number of added responses.</returns>
    public async Task<int> ReadAsync(CancellationToken cancellationToken)
    {
        await _ioLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ReadState state = _readState;
            state.Caches = _cachesSnapshot;
            state.PatternFloors = _patternFloors;
            state.Added = 0;
            // The module can return the delta in parts; each part ends with a whole version.
            while (true)
            {
                long after = Interlocked.Read(ref _readVersion);
                state.LastVersion = after;
                int count = await _store.ReadCacheAsync(after, state, static (s, cacheName, key, storedAt, expiresAt, response, version) =>
                {
                    if (version > s.LastVersion) s.LastVersion = version;
                    if (!s.Caches.TryGetValue(cacheName, out CachingDnsClient? cache)) return;
                    if (s.Floors.TryGetValue(cacheName, out long floor) && storedAt < floor) return;
                    foreach (PatternFloor flushed in s.PatternFloors)
                        if (storedAt < flushed.Before && CachingDnsClient.KeyMatches(key, flushed.Pattern)) return;
                    if (cache.Import(key, response, storedAt, expiresAt)) s.Added++;
                }, cancellationToken).ConfigureAwait(false);
                if (count == 0) break;
                Interlocked.Add(ref _read, count);
                Volatile.Write(ref _readVersion, state.LastVersion);
                if (state.LastVersion == after) break;
            }
            Interlocked.Add(ref _imported, state.Added);
            return state.Added;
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

    private sealed class ReadState(ConcurrentDictionary<string, long> floors)
    {
        public FrozenDictionary<string, CachingDnsClient> Caches = FrozenDictionary<string, CachingDnsClient>.Empty;
        public readonly ConcurrentDictionary<string, long> Floors = floors;
        public PatternFloor[] PatternFloors = [];
        public long LastVersion;
        public int Added;
    }

    /// <summary>The state of one read of all rows for <see cref="DeleteMatchingRowsAsync"/>: the keys to delete, for each cache.</summary>
    private sealed class ScanState(DnsNamePattern pattern, long before)
    {
        public readonly DnsNamePattern Pattern = pattern;
        public readonly long Before = before;
        public readonly Dictionary<string, ChunkedByteStore> Keys = new(StringComparer.Ordinal);
        public long LastVersion;

        public ChunkedByteStore KeysOf(string cache)
        {
            if (!Keys.TryGetValue(cache, out ChunkedByteStore? keys))
                Keys[cache] = keys = new ChunkedByteStore(chunkSize: 64 * 1024, maxPooledChunks: 2, synchronized: false);
            return keys;
        }
    }

    /// <summary>Reusable zero-copy key batch over a <see cref="ChunkedByteStore"/> for <see cref="IDnsCacheStore.DeleteCacheBatchAsync"/>.</summary>
    private sealed class DeleteKeyBatch(int capacity) : IDnsCacheKeyBatch
    {
        private readonly ChunkHandle[] _handles = new ChunkHandle[capacity];
        private ChunkedByteStore? _store;
        private int _count;

        public int Count => _count;
        /// <summary>True, until a caller with a list that can have a key two times sets it to false. <see cref="Reset"/> sets it to true again.</summary>
        public bool KeysAreUnique { get; set; } = true;

        public void Fill(ChunkedByteStore store, int maxCount)
        {
            _store = store;
            int take = Math.Min(store.Count, Math.Min(maxCount, _handles.Length));
            int n = 0;
            foreach (ChunkHandle handle in store)
            {
                _handles[n++] = handle;
                if (n == take) break;
            }
            _count = n;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public ChunkHandle GetHandle(int index) => _handles[index];

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public ReadOnlySpan<byte> GetKey(int index) => _store!.GetSpan(_handles[index]);

        public void Reset()
        {
            _store = null;
            _count = 0;
            KeysAreUnique = true;
        }
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        while (_deletes.TryDequeue(out DeleteRequest delete)) delete.Keys?.Dispose();
        _pending.Dispose();
    }

    /// <summary>
    /// Open-addressed map of pending cache writes backed by <see cref="ChunkedByteStore"/>.
    /// Keeps up to <see cref="MaxPending"/> unwritten rows in pooled byte chunks with zero per-entry managed objects
    /// or GC references while waiting for a retry. Accessed only under <see cref="_ioLock"/>.
    /// </summary>
    private sealed class PendingStore : IDisposable
    {
        // Blob layout: [0..2) ushort cacheId, [2..4) ushort keyLen, [4..12) long storedAt, [12..20) long expiresAt,
        //              [20..20+keyLen) key bytes, [20+keyLen..end) response bytes.
        private const int HeaderSize = 20;

        [StructLayout(LayoutKind.Sequential)]
        private struct Bucket
        {
            public uint Hash; // 0 means empty.
            public int Slot;  // Direct slot index into _blobs (live while in _buckets).
        }

        private readonly ref struct BlobParts(ushort cacheId, long storedAt, long expiresAt, ReadOnlySpan<byte> key, ReadOnlySpan<byte> response)
        {
            public readonly ushort CacheId = cacheId;
            public readonly long StoredAt = storedAt;
            public readonly long ExpiresAt = expiresAt;
            public readonly ReadOnlySpan<byte> Key = key;
            public readonly ReadOnlySpan<byte> Response = response;
        }

        private readonly ChunkedByteStore _blobs = new(chunkSize: 1024 * 1024, maxPooledChunks: 4, synchronized: false);
        private readonly List<string> _cacheNames = [];
        private Bucket[] _buckets = [];
        private int _count;
        private int _peekCursor;

        public int Count => _count;

        public void Upsert(string cache, ReadOnlySpan<byte> key, ReadOnlySpan<byte> response, long storedAt, long expiresAt)
        {
            ushort cacheId = GetOrAddCacheId(cache);
            uint hash = HashKey(cacheId, key);
            int blobSize = HeaderSize + key.Length + response.Length;
            var parts = new BlobParts(cacheId, storedAt, expiresAt, key, response);

            int idx = FindBucket(hash, cacheId, key);
            if (idx >= 0)
            {
                ChunkHandle newHandle = _blobs.Add(blobSize, parts, WriteBlob);
                int oldSlot = _buckets[idx].Slot;
                _buckets[idx].Slot = newHandle.SlotIndex;
                _blobs.RemoveBySlot(oldSlot);
                CompactIfNeeded();
            }
            else
            {
                ChunkHandle handle = _blobs.Add(blobSize, parts, WriteBlob);
                InsertBucket(hash, handle.SlotIndex);
            }
        }

        public void Remove(string cache, ReadOnlySpan<byte> key, bool compact = true)
        {
            if (_count == 0 || !TryGetCacheId(cache, out ushort cacheId)) return;
            uint hash = HashKey(cacheId, key);
            int idx = FindBucket(hash, cacheId, key);
            if (idx < 0) return;
            int slot = _buckets[idx].Slot;
            RemoveBucketAt(idx);
            _blobs.RemoveBySlot(slot);
            if (compact) CompactIfNeeded();
        }

        public void RemoveCache(string cache)
        {
            if (_count == 0 || !TryGetCacheId(cache, out ushort cacheId)) return;
            int removed = 0;
            int i = 0;
            while (i < _buckets.Length)
            {
                if (_buckets[i].Hash == 0) { i++; continue; }
                int slot = _buckets[i].Slot;
                ReadOnlySpan<byte> blob = _blobs.GetSpanBySlot(slot);
                ushort storedCacheId = Unsafe.ReadUnaligned<ushort>(ref MemoryMarshal.GetReference(blob));
                if (storedCacheId == cacheId)
                {
                    RemoveBucketAt(i);
                    _blobs.RemoveBySlot(slot);
                    removed++;
                    continue;
                }
                i++;
            }
            if (removed > 0) CompactIfNeeded();
        }

        /// <summary>Reusable zero-copy batch view over <see cref="PendingStore"/> entries.</summary>
        public sealed class WriteBatch(PendingStore owner, int capacity) : IDnsCacheWriteBatch
        {
            internal readonly (uint Hash, int Slot)[] Taken = new (uint Hash, int Slot)[capacity];
            internal int BatchCount;

            public int Count => BatchCount;
            public bool KeysAreUnique => true;
            public ReadOnlySpan<(uint Hash, int Slot)> TakenSpan => Taken.AsSpan(0, BatchCount);

            [MethodImpl(MethodImplOptions.AggressiveInlining)]
            public DnsCacheWriteRow GetRow(int index) => owner.GetRowBySlot(Taken[index].Slot);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private DnsCacheWriteRow GetRowBySlot(int slot)
        {
            ReadOnlySpan<byte> blob = _blobs.GetSpanBySlot(slot);
            ref byte r = ref MemoryMarshal.GetReference(blob);
            ushort cacheId = Unsafe.ReadUnaligned<ushort>(ref r);
            int keyLen = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref r, 2));
            long storedAt = Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref r, 4));
            long expiresAt = Unsafe.ReadUnaligned<long>(ref Unsafe.Add(ref r, 12));
            return new DnsCacheWriteRow(_cacheNames[cacheId], blob.Slice(HeaderSize, keyLen), storedAt, expiresAt, blob[(HeaderSize + keyLen)..]);
        }

        public void FillBatch(int maxCount, WriteBatch batch)
        {
            int take = Math.Min(_count, Math.Min(maxCount, batch.Taken.Length));
            if (take == 0)
            {
                batch.BatchCount = 0;
                return;
            }
            int len = _buckets.Length;
            int mask = len - 1;
            int cursor = _peekCursor & mask;
            int n = 0;
            for (int visited = 0; visited < len && n < take; visited++)
            {
                int i = (cursor + visited) & mask;
                uint h = _buckets[i].Hash;
                if (h == 0) continue;
                batch.Taken[n++] = (h, _buckets[i].Slot);
                if (n == take) _peekCursor = (i + 1) & mask;
            }
            batch.BatchCount = n;
        }

        public void RemoveWritten(ReadOnlySpan<(uint Hash, int Slot)> taken)
        {
            if (taken.IsEmpty) return;
            if (taken.Length >= _count)
            {
                Clear();
                return;
            }
            Bucket[] buckets = _buckets;
            int mask = buckets.Length - 1;
            for (int t = 0; t < taken.Length; t++)
            {
                uint hash = taken[t].Hash;
                int slot = taken[t].Slot;
                int idx = (int)hash & mask;
                while (true)
                {
                    uint bh = buckets[idx].Hash;
                    if (bh == 0) break;
                    if (bh == hash && buckets[idx].Slot == slot)
                    {
                        RemoveBucketAt(idx);
                        _blobs.RemoveBySlot(slot);
                        break;
                    }
                    idx = (idx + 1) & mask;
                }
            }
            if (_count == 0) Clear();
        }

        public void Clear()
        {
            _buckets = [];
            _count = 0;
            _peekCursor = 0;
            _blobs.Clear();
            _blobs.TrimExcess();
        }

        public void Dispose()
        {
            Clear();
            _blobs.Dispose();
        }

        private static void WriteBlob(Span<byte> dst, BlobParts state)
        {
            ref byte r = ref MemoryMarshal.GetReference(dst);
            Unsafe.WriteUnaligned(ref r, state.CacheId);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref r, 2), (ushort)state.Key.Length);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref r, 4), state.StoredAt);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref r, 12), state.ExpiresAt);
            state.Key.CopyTo(dst[HeaderSize..]);
            state.Response.CopyTo(dst[(HeaderSize + state.Key.Length)..]);
        }

        private ushort GetOrAddCacheId(string cache)
        {
            for (int i = 0; i < _cacheNames.Count; i++)
                if (StringComparer.Ordinal.Equals(_cacheNames[i], cache)) return (ushort)i;
            int id = _cacheNames.Count;
            _cacheNames.Add(cache);
            return (ushort)id;
        }

        private bool TryGetCacheId(string cache, out ushort cacheId)
        {
            for (int i = 0; i < _cacheNames.Count; i++)
            {
                if (StringComparer.Ordinal.Equals(_cacheNames[i], cache))
                {
                    cacheId = (ushort)i;
                    return true;
                }
            }
            cacheId = 0;
            return false;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private int FindBucket(uint hash, ushort cacheId, ReadOnlySpan<byte> key)
        {
            Bucket[] buckets = _buckets;
            int len = buckets.Length;
            if (len == 0) return -1;
            int mask = len - 1;
            int idx = (int)hash & mask;
            while (true)
            {
                uint bh = buckets[idx].Hash;
                if (bh == 0) return -1;
                if (bh == hash)
                {
                    ReadOnlySpan<byte> blob = _blobs.GetSpanBySlot(buckets[idx].Slot);
                    ref byte r = ref MemoryMarshal.GetReference(blob);
                    ushort storedCacheId = Unsafe.ReadUnaligned<ushort>(ref r);
                    int keyLen = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref r, 2));
                    if (storedCacheId == cacheId && keyLen == key.Length && blob.Slice(HeaderSize, keyLen).SequenceEqual(key))
                        return idx;
                }
                idx = (idx + 1) & mask;
            }
        }

        private void InsertBucket(uint hash, int slot)
        {
            if (_buckets.Length == 0 || (_count + 1) * 10 >= _buckets.Length * 7)
                GrowBuckets();
            int mask = _buckets.Length - 1;
            int idx = (int)hash & mask;
            while (_buckets[idx].Hash != 0) idx = (idx + 1) & mask;
            _buckets[idx] = new Bucket { Hash = hash, Slot = slot };
            _count++;
        }

        /// <summary>Removes the bucket at <paramref name="index"/> using Knuth Algorithm R backward-shift (no tombstones).</summary>
        private void RemoveBucketAt(int index)
        {
            Bucket[] buckets = _buckets;
            int mask = buckets.Length - 1;
            int hole = index;
            int scan = (hole + 1) & mask;
            while (buckets[scan].Hash != 0)
            {
                int home = (int)buckets[scan].Hash & mask;
                if (((hole - home) & mask) < ((scan - home) & mask))
                {
                    buckets[hole] = buckets[scan];
                    hole = scan;
                }
                scan = (scan + 1) & mask;
            }
            buckets[hole] = default;
            _count--;
        }

        private void GrowBuckets()
        {
            int newCap = _buckets.Length == 0 ? 64 : _buckets.Length * 2;
            var next = new Bucket[newCap];
            int mask = newCap - 1;
            for (int i = 0; i < _buckets.Length; i++)
            {
                uint h = _buckets[i].Hash;
                if (h == 0) continue;
                int idx = (int)h & mask;
                while (next[idx].Hash != 0) idx = (idx + 1) & mask;
                next[idx] = _buckets[i];
            }
            _buckets = next;
            _peekCursor = 0;
        }

        public void CompactIfNeeded()
        {
            long alloc = _blobs.AllocatedBytes;
            if (alloc > 0 && _blobs.DeadBytes * 4 >= alloc)
                _blobs.Compact(0.25);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static uint HashKey(ushort cacheId, ReadOnlySpan<byte> key)
        {
            HashCode hc = default;
            hc.Add(cacheId);
            hc.AddBytes(key);
            uint h = (uint)hc.ToHashCode();
            return h == 0 ? 1u : h;
        }
    }
}
