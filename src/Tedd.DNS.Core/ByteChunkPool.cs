namespace Tedd.DNS;

/// <summary>
/// A bounded, thread-safe pool of fixed-size <see cref="byte"/> arrays ("chunks") shared by one or more
/// <see cref="ChunkedByteStore"/>, <see cref="ChunkedStructStore{T}"/>, or <see cref="Utf8StringStore"/> instances.
/// Compaction copies live data into a fresh chunk and releases the old chunk; pooling keeps those large arrays out of
/// the LOH allocator and GC cycle.
/// </summary>
public sealed class ByteChunkPool
{
    /// <summary>The default chunk size: 8 MiB.</summary>
    public const int DefaultChunkSize = 8 * 1024 * 1024;

    /// <summary>The default number of released chunks kept for reuse.</summary>
    public const int DefaultMaxPooled = 4;

    private readonly Lock _lock = new();
    private readonly byte[]?[] _items;
    private int _count;
    private long _rentHits;
    private long _rentMisses;
    private long _returns;
    private long _dropped;

    /// <summary>Creates a pool for chunks of <paramref name="chunkSize"/> bytes.</summary>
    /// <param name="chunkSize">The exact length of every pooled chunk, in bytes.</param>
    /// <param name="maxPooled">The maximum number of chunks kept in the pool. 0 disables pooling.</param>
    public ByteChunkPool(int chunkSize = DefaultChunkSize, int maxPooled = DefaultMaxPooled)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(chunkSize, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(chunkSize, Array.MaxLength);
        ArgumentOutOfRangeException.ThrowIfNegative(maxPooled);
        ChunkSize = chunkSize;
        MaxPooled = maxPooled;
        _items = maxPooled == 0 ? [] : new byte[]?[maxPooled];
    }

    /// <summary>The exact size of every chunk in this pool, in bytes.</summary>
    public int ChunkSize { get; }

    /// <summary>The maximum number of chunks this pool retains.</summary>
    public int MaxPooled { get; }

    /// <summary>The number of chunks currently sitting in the pool.</summary>
    public int PooledCount
    {
        get { lock (_lock) return _count; }
    }

    /// <summary>Total bytes currently held in the pool.</summary>
    public long PooledBytes => (long)PooledCount * ChunkSize;

    /// <summary>Number of <see cref="Rent"/> calls satisfied from the pool.</summary>
    public long RentHits => Volatile.Read(ref _rentHits);

    /// <summary>Number of <see cref="Rent"/> calls that allocated a new chunk.</summary>
    public long RentMisses => Volatile.Read(ref _rentMisses);

    /// <summary>Number of chunks accepted by <see cref="Return"/>.</summary>
    public long ReturnCount => Volatile.Read(ref _returns);

    /// <summary>Number of chunks dropped by <see cref="Return"/> because the pool was full or the size did not match.</summary>
    public long DroppedCount => Volatile.Read(ref _dropped);

    /// <summary>
    /// Returns a pooled chunk of <see cref="ChunkSize"/> bytes, or allocates a new uninitialized array if the pool is empty.
    /// Callers must overwrite every byte they read.
    /// </summary>
    public byte[] Rent()
    {
        if (MaxPooled > 0)
        {
            lock (_lock)
            {
                if (_count > 0)
                {
                    int idx = --_count;
                    byte[] chunk = _items[idx]!;
                    _items[idx] = null;
                    _rentHits++;
                    return chunk;
                }
                _rentMisses++;
            }
        }
        else
        {
            Interlocked.Increment(ref _rentMisses);
        }
        return GC.AllocateUninitializedArray<byte>(ChunkSize);
    }

    /// <summary>
    /// Returns a chunk to the pool for reuse. Chunks whose length differs from <see cref="ChunkSize"/> or that arrive
    /// when the pool is full are dropped for GC.
    /// </summary>
    /// <returns>True if the chunk was kept in the pool; false if it was dropped.</returns>
    public bool Return(byte[] chunk)
    {
        ArgumentNullException.ThrowIfNull(chunk);
        if (MaxPooled == 0 || chunk.Length != ChunkSize)
        {
            Interlocked.Increment(ref _dropped);
            return false;
        }
        lock (_lock)
        {
            if (_count < MaxPooled)
            {
                _items[_count++] = chunk;
                _returns++;
                return true;
            }
            _dropped++;
            return false;
        }
    }

    /// <summary>Releases all pooled chunks to GC.</summary>
    /// <returns>The number of chunks released.</returns>
    public int Clear()
    {
        if (MaxPooled == 0) return 0;
        lock (_lock)
        {
            int cleared = _count;
            if (cleared > 0)
            {
                Array.Clear(_items, 0, cleared);
                _count = 0;
            }
            return cleared;
        }
    }
}
