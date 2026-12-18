using System.Collections;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;

namespace Tedd.DNS;

/// <summary>
/// A type-safe, stable reference to one <typeparamref name="T"/> struct in a <see cref="ChunkedStructStore{T}"/>.
/// The handle stays valid across <see cref="ChunkedStructStore{T}.Compact(double)"/> and becomes stale after removal.
/// </summary>
[StructLayout(LayoutKind.Auto)]
public readonly struct ChunkHandle<T> : IEquatable<ChunkHandle<T>> where T : unmanaged
{
    internal readonly int Slot;
    internal readonly int Generation;

    internal ChunkHandle(int slot, int generation)
    {
        Slot = slot;
        Generation = generation;
    }

    /// <summary>True for the default value, which never refers to an entry.</summary>
    public bool IsDefault => Generation == 0;

    public bool Equals(ChunkHandle<T> other) => Slot == other.Slot && Generation == other.Generation;
    public override bool Equals(object? obj) => obj is ChunkHandle<T> other && Equals(other);
    public override int GetHashCode() => HashCode.Combine(Slot, Generation);
    public override string ToString() => IsDefault ? $"ChunkHandle<{typeof(T).Name}>(default)" : $"ChunkHandle<{typeof(T).Name}>({Slot}:{Generation})";
    public static bool operator ==(ChunkHandle<T> left, ChunkHandle<T> right) => left.Equals(right);
    public static bool operator !=(ChunkHandle<T> left, ChunkHandle<T> right) => !left.Equals(right);
}

/// <summary>A delegate that mutates a stored <typeparamref name="T"/> struct in place under the write lock.</summary>
public delegate void StructUpdateAction<T>(ref T value) where T : unmanaged;

/// <summary>A delegate that mutates a stored <typeparamref name="T"/> struct in place with state under the write lock.</summary>
public delegate void StructUpdateAction<T, in TState>(ref T value, TState state) where T : unmanaged;

/// <summary>
/// Keeps many fixed-size unmanaged <typeparamref name="T"/> structs in large pooled <see cref="byte"/> arrays ("chunks")
/// rented from <see cref="ByteChunkPool"/>. Freed slots are reused in O(1) via a 64-byte (16-entry) cache-line fast-free
/// stack backed by a per-chunk <see cref="ulong"/> occupancy bitmap scanned with SIMD (<see cref="Vector256{T}"/> /
/// <see cref="Vector128{T}"/>) and <see cref="BitOperations.TrailingZeroCount(ulong)"/>.
/// </summary>
/// <remarks>
/// <para>
/// In steady-state workloads (such as a DNS response cache at capacity), freed slots are immediately reused without
/// fragmentation or compaction. Empty chunks are returned to <see cref="Pool"/> automatically. Optional
/// <see cref="Compact(double)"/> packs sparse chunks after a traffic drop and returns freed chunks to <see cref="Pool"/>.
/// </para>
/// <para>
/// <b>Concurrency and compaction locking:</b> All mutating operations acquire the internal write lock. Copying reads
/// (<see cref="Get"/>, <see cref="TryGet"/>) acquire the read lock automatically. For zero-copy reference reads
/// (<see cref="GetRef"/>, <see cref="TryGetRef"/>) under concurrent mutation or compaction, wrap the read in
/// <c>using (store.EnterReadLock())</c>.
/// </para>
/// </remarks>
public sealed class ChunkedStructStore<T> : IEnumerable<ChunkHandle<T>>, IDisposable where T : unmanaged
{
    private const int NoChunk = -1;
    private const int FastFreeCapacity = 16; // 16 * 4 bytes = 64 bytes (one CPU cache line).

    private static readonly int s_itemSize = Unsafe.SizeOf<T>();
    private static readonly int s_alignment = ComputeAlignment(s_itemSize);
    private static readonly int s_stride = (s_itemSize + s_alignment - 1) & ~(s_alignment - 1);

    [InlineArray(FastFreeCapacity)]
    private struct FastFreeCache
    {
        private int _element0;
    }

    [StructLayout(LayoutKind.Auto)]
    private struct Slot
    {
        public int Chunk;      // NoChunk when free
        public int Index;      // item index within chunk when live; next free slot index when free
        public int Generation; // never 0 for a slot that was used once
    }

    [StructLayout(LayoutKind.Auto)]
    private struct Chunk
    {
        public byte[]? Buffer;   // null when released
        public ulong[]? Bitmap;  // 1 = live, 0 = free; unused tail bits in last word are permanently 1
        public int LiveCount;
        public int HighWater;    // highest allocated index + 1 (for DeadBytes tracking)
        public int FreeHint;     // word index in Bitmap to check first on fallback scan
    }

    private readonly Lock? _lock;
    private bool _writeHeld;
    private readonly ByteChunkPool _pool;
    private readonly int _chunkSize;
    private readonly int _itemsPerChunk;
    private readonly int _bitmapLength;
    private readonly ulong _tailMask;
    private readonly bool _dedicatedChunks;

    private Slot[] _slots;
    private int _slotHighWater;
    private int _freeSlot = -1;
    private Chunk[] _chunks = new Chunk[4];
    private int _chunkHighWater;
    private int _freeChunkCount;
    private int _nonFullHint;

    // One 64-byte cache line of recently freed/prefetched packed locations (0 = empty, packed + 1 = location).
    // Scanned and written lock-free (Roslyn / Tedd.ObjectPool style); the per-chunk bitmap remains the source of truth.
    private FastFreeCache _fastFree;

    private int _count;
    private long _allocatedBytes;
    private int _bufferCount;
    private int _version;
    private int _trimmedGenerationFloor;

    /// <summary>Creates a struct store with its own chunk pool.</summary>
    /// <param name="chunkSize">The size of a normal chunk in bytes.</param>
    /// <param name="initialCapacity">The number of slots to preallocate.</param>
    /// <param name="maxPooledChunks">Maximum released chunks retained for reuse (0 disables pooling).</param>
    public ChunkedStructStore(
        int chunkSize = ByteChunkPool.DefaultChunkSize,
        int initialCapacity = 0,
        int maxPooledChunks = ByteChunkPool.DefaultMaxPooled,
        bool synchronized = true)
        : this(new ByteChunkPool(chunkSize, maxPooledChunks), initialCapacity, synchronized)
    {
    }

    /// <summary>Creates a struct store backed by a shared <see cref="ByteChunkPool"/>.</summary>
    /// <param name="pool">The shared chunk pool.</param>
    /// <param name="initialCapacity">The number of slots to preallocate.</param>
    /// <param name="synchronized">True (default) to guard operations with an internal <see cref="Lock"/>; false when the caller provides external synchronization.</param>
    public ChunkedStructStore(ByteChunkPool pool, int initialCapacity = 0, bool synchronized = true)
    {
        ArgumentNullException.ThrowIfNull(pool);
        ArgumentOutOfRangeException.ThrowIfNegative(initialCapacity);

        _lock = synchronized ? new Lock() : null;
        _pool = pool;
        _chunkSize = pool.ChunkSize;
        if (s_stride > _chunkSize)
        {
            _dedicatedChunks = true;
            _itemsPerChunk = 1;
        }
        else
        {
            _dedicatedChunks = false;
            _itemsPerChunk = _chunkSize / s_stride;
        }
        _bitmapLength = (_itemsPerChunk + 63) >> 6;
        int rem = _itemsPerChunk & 63;
        _tailMask = rem == 0 ? 0UL : ~((1UL << rem) - 1UL);
        _slots = initialCapacity == 0 ? [] : new Slot[initialCapacity];
    }

    private static int ComputeAlignment(int size)
    {
        if (size >= 16 && (size & 15) == 0) return 16;
        if (size >= 8 && (size & 7) == 0) return 8;
        if (size >= 4 && (size & 3) == 0) return 4;
        if (size >= 2 && (size & 1) == 0) return 2;
        return 1;
    }

    /// <summary>The size of <typeparamref name="T"/> in bytes.</summary>
    public int ItemSize => s_itemSize;

    /// <summary>The aligned stride between consecutive structs in a chunk, in bytes.</summary>
    public int Stride => s_stride;

    /// <summary>The byte alignment used for stored structs.</summary>
    public int Alignment => s_alignment;

    /// <summary>The number of structs that fit in a single chunk.</summary>
    public int ItemsPerChunk => _itemsPerChunk;

    /// <summary>The chunk pool shared by this store.</summary>
    public ByteChunkPool Pool => _pool;

    /// <summary>The size of a normal chunk in bytes.</summary>
    public int ChunkSize => _chunkSize;

    /// <summary>The number of live structs in the store.</summary>
    public int Count => Volatile.Read(ref _count);

    /// <summary>The number of active chunk arrays currently held by the store.</summary>
    public int ChunkCount => Volatile.Read(ref _bufferCount);

    /// <summary>Total bytes of active chunk arrays held by the store (excluding chunks in <see cref="Pool"/>).</summary>
    public long AllocatedBytes => Volatile.Read(ref _allocatedBytes);

    /// <summary>Total bytes of live structs in the store.</summary>
    public long LiveBytes => (long)Volatile.Read(ref _count) * s_itemSize;

    /// <summary>
    /// Bytes of freed slots below the high-water mark of active chunks. Reused automatically by subsequent
    /// <see cref="Add"/> calls, or reclaimed via <see cref="Compact(double)"/>.
    /// </summary>
    public long DeadBytes
    {
        get
        {
            _lock?.Enter();
            try { return DeadBytesCore(); }
            finally { _lock?.Exit(); }
        }
    }

    /// <summary>The size of the slot table.</summary>
    public int SlotCapacity
    {
        get
        {
            _lock?.Enter();
            try { return _slots.Length; }
            finally { _lock?.Exit(); }
        }
    }

    /// <summary>Number of free slot locations currently cached in the 64-byte fast-free cache.</summary>
    public int FastFreeCachedCount
    {
        get
        {
            int count = 0;
            for (int i = 0; i < FastFreeCapacity; i++)
                if (Volatile.Read(ref _fastFree[i]) != 0) count++;
            return count;
        }
    }

    // ---- Lock Scopes ----

    /// <summary>Enters the read lock, blocking <see cref="Compact(double)"/> and mutations until disposed.</summary>
    public ChunkedByteStore.ReadLockScope EnterReadLock() => new(_lock);

    /// <summary>Enters the exclusive write lock, blocking readers and other writers until disposed.</summary>
    public ChunkedByteStore.WriteLockScope EnterWriteLock() => new(_lock, ref _writeHeld);

    // ---- Add / Set / Update / Remove ----

    /// <summary>Adds a struct to the store, reusing a cached or bitmap-free slot when available. Thread-safe.</summary>
    public ChunkHandle<T> Add(in T value)
    {
        _lock?.Enter();
        try
        {
            int slot = AllocateSlot();
            AllocateLocation(out int chunk, out int index);
            WriteItem(chunk, index, in value);

            ref Slot s = ref _slots[slot];
            s.Chunk = chunk;
            s.Index = index;
            _count++;
            _version++;
            return new ChunkHandle<T>(slot, s.Generation);
        }
        finally
        {
            _lock?.Exit();
        }
    }

    /// <summary>Replaces the struct at <paramref name="handle"/> in place. Thread-safe.</summary>
    public void Set(ChunkHandle<T> handle, in T value)
    {
        _lock?.Enter();
        try
        {
            ref Slot s = ref GetSlot(handle);
            WriteItem(s.Chunk, s.Index, in value);
            _version++;
        }
        finally
        {
            _lock?.Exit();
        }
    }

    /// <summary>Mutates the struct at <paramref name="handle"/> in place under the write lock. Returns false if stale. Thread-safe.</summary>
    public bool TryUpdate(ChunkHandle<T> handle, StructUpdateAction<T> updater)
    {
        ArgumentNullException.ThrowIfNull(updater);
        _lock?.Enter();
        try
        {
            if (!IsLive(handle)) return false;
            ref Slot s = ref _slots[handle.Slot];
            updater(ref GetItemRef(s.Chunk, s.Index));
            return true;
        }
        finally
        {
            _lock?.Exit();
        }
    }

    /// <summary>Mutates the struct at <paramref name="handle"/> in place with state under the write lock. Returns false if stale. Thread-safe.</summary>
    public bool TryUpdate<TState>(ChunkHandle<T> handle, TState state, StructUpdateAction<T, TState> updater)
    {
        ArgumentNullException.ThrowIfNull(updater);
        _lock?.Enter();
        try
        {
            if (!IsLive(handle)) return false;
            ref Slot s = ref _slots[handle.Slot];
            updater(ref GetItemRef(s.Chunk, s.Index), state);
            return true;
        }
        finally
        {
            _lock?.Exit();
        }
    }

    /// <summary>
    /// Removes the struct at <paramref name="handle"/>, returning its slot to the fast-free cache and bitmap, and
    /// returning the chunk to <see cref="Pool"/> if it becomes empty. Thread-safe.
    /// </summary>
    public bool Remove(ChunkHandle<T> handle)
    {
        _lock?.Enter();
        try
        {
            if (!IsLive(handle)) return false;
            ref Slot s = ref _slots[handle.Slot];
            FreeLocation(s.Chunk, s.Index);
            ReleaseSlot(handle.Slot);
            _count--;
            _version++;
            return true;
        }
        finally
        {
            _lock?.Exit();
        }
    }

    /// <summary>Removes all structs and returns all standard chunks to <see cref="Pool"/>. Thread-safe.</summary>
    public void Clear()
    {
        _lock?.Enter();
        try
        {
            for (int i = 0; i < _slotHighWater; i++)
            {
                ref Slot s = ref _slots[i];
                if (s.Chunk != NoChunk)
                {
                    s.Chunk = NoChunk;
                    s.Index = -1;
                }
            }
            _freeSlot = -1;
            for (int i = _slotHighWater - 1; i >= 0; i--)
            {
                _slots[i].Index = _freeSlot;
                _freeSlot = i;
            }
            for (int i = 0; i < _chunkHighWater; i++)
            {
                byte[]? buf = _chunks[i].Buffer;
                if (buf is not null && !_dedicatedChunks) _pool.Return(buf);
                _chunks[i] = default;
            }
            _chunkHighWater = 0;
            _freeChunkCount = 0;
            _nonFullHint = 0;
            ClearFastFree();
            _count = 0;
            _allocatedBytes = 0;
            _bufferCount = 0;
            _version++;
        }
        finally
        {
            _lock?.Exit();
        }
    }

    // ---- Read ----

    /// <summary>True if <paramref name="handle"/> refers to a live struct. Thread-safe.</summary>
    public bool Contains(ChunkHandle<T> handle)
    {
        _lock?.Enter();
        try { return IsLive(handle); }
        finally { _lock?.Exit(); }
    }

    /// <summary>Returns a copy of the struct at <paramref name="handle"/> under the read lock. Thread-safe.</summary>
    public T Get(ChunkHandle<T> handle)
    {
        _lock?.Enter();
        try
        {
            ref Slot s = ref GetSlot(handle);
            return GetItemRef(s.Chunk, s.Index);
        }
        finally
        {
            _lock?.Exit();
        }
    }

    /// <summary>Copies the struct at <paramref name="handle"/> into <paramref name="value"/> under the read lock. Returns false if stale. Thread-safe.</summary>
    public bool TryGet(ChunkHandle<T> handle, out T value)
    {
        _lock?.Enter();
        try
        {
            if (!IsLive(handle))
            {
                value = default;
                return false;
            }
            ref Slot s = ref _slots[handle.Slot];
            value = GetItemRef(s.Chunk, s.Index);
            return true;
        }
        finally
        {
            _lock?.Exit();
        }
    }

    /// <summary>
    /// Removes a batch of structs in a single lock acquisition to amortize bitmap locking overhead.
    /// </summary>
    /// <returns>The number of live handles that were removed.</returns>
    public int RemoveBatch(ReadOnlySpan<ChunkHandle<T>> handles)
    {
        if (handles.IsEmpty) return 0;
        _lock?.Enter();
        try
        {
            int removed = 0;
            for (int i = 0; i < handles.Length; i++)
            {
                ChunkHandle<T> handle = handles[i];
                if (!IsLive(handle)) continue;
                ref Slot s = ref _slots[handle.Slot];
                FreeLocation(s.Chunk, s.Index);
                ReleaseSlot(handle.Slot);
                _count--;
                removed++;
            }
            if (removed > 0) _version++;
            return removed;
        }
        finally
        {
            _lock?.Exit();
        }
    }

    /// <summary>
    /// Best-effort lock-free read of a struct by handle for heuristic pre-scans (e.g. TTL expiry or popularity).
    /// May observe stale data if mutated concurrently; callers must re-verify under lock before mutating.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool TryPeekUnsynchronized(ChunkHandle<T> handle, out T value)
    {
        if (handle.Generation == 0)
        {
            value = default;
            return false;
        }
        Slot[] slots = Volatile.Read(ref _slots);
        uint slotIdx = (uint)handle.Slot;
        if (slotIdx >= (uint)slots.Length)
        {
            value = default;
            return false;
        }
        Slot s = slots[slotIdx];
        if (s.Generation != handle.Generation || s.Chunk == NoChunk)
        {
            value = default;
            return false;
        }
        Chunk[] chunks = Volatile.Read(ref _chunks);
        uint chunkIdx = (uint)s.Chunk;
        uint itemIdx = (uint)s.Index;
        if (chunkIdx >= (uint)chunks.Length || itemIdx >= (uint)_itemsPerChunk)
        {
            value = default;
            return false;
        }
        byte[]? buf = Volatile.Read(ref chunks[chunkIdx].Buffer);
        int byteOff = (int)itemIdx * s_stride;
        if (buf is null || (uint)(byteOff + s_itemSize) > (uint)buf.Length)
        {
            value = default;
            return false;
        }
        value = Unsafe.As<byte, T>(ref buf[byteOff]);
        return true;
    }

    /// <summary>
    /// Best-effort lock-free scan over all live structs across chunks for heuristic passes (e.g. popularity threshold).
    /// Takes no locks; inaccuracies from concurrent mutations are benign and corrected on the next round.
    /// </summary>
    public void ScanUnsynchronized<TState>(TState state, Action<T, TState> visitor)
    {
        Chunk[] chunks = Volatile.Read(ref _chunks);
        int hw = Math.Min(Volatile.Read(ref _chunkHighWater), chunks.Length);
        int stride = s_stride;
        int itemSize = s_itemSize;
        int itemsPerChunk = _itemsPerChunk;

        for (int c = 0; c < hw; c++)
        {
            byte[]? buf = Volatile.Read(ref chunks[c].Buffer);
            ulong[]? bitmap = Volatile.Read(ref chunks[c].Bitmap);
            if (buf is null || bitmap is null) continue;
            int chHw = Math.Min(Volatile.Read(ref chunks[c].HighWater), itemsPerChunk);
            int maxWords = Math.Min((chHw + 63) >> 6, bitmap.Length);
            for (int w = 0; w < maxWords; w++)
            {
                ulong bits = Volatile.Read(ref bitmap[w]);
                if (bits == 0) continue;
                int baseIdx = w << 6;
                while (bits != 0)
                {
                    int bit = BitOperations.TrailingZeroCount(bits);
                    bits &= bits - 1;
                    int idx = baseIdx + bit;
                    if (idx >= chHw) break;
                    int byteOff = idx * stride;
                    if ((uint)(byteOff + itemSize) > (uint)buf.Length) break;
                    visitor(Unsafe.As<byte, T>(ref buf[byteOff]), state);
                }
            }
        }
    }

    /// <summary>
    /// Returns a zero-copy read-only reference to the stored struct. Caller MUST hold <see cref="EnterReadLock"/> (or
    /// guarantee no concurrent mutations/compaction) for the lifetime of the reference.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public ref readonly T GetRef(ChunkHandle<T> handle)
    {
        ref Slot s = ref GetSlot(handle);
        return ref GetItemRef(s.Chunk, s.Index);
    }

    /// <summary>
    /// Attempts to return a zero-copy read-only reference to the stored struct. Caller MUST hold
    /// <see cref="EnterReadLock"/> (or guarantee no concurrent mutations/compaction) for the lifetime of the reference.
    /// When <paramref name="found"/> is false, the returned reference is a null reference and must not be dereferenced.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public ref readonly T TryGetRef(ChunkHandle<T> handle, out bool found)
    {
        if (IsLive(handle))
        {
            ref Slot s = ref _slots[handle.Slot];
            found = true;
            return ref GetItemRef(s.Chunk, s.Index);
        }
        found = false;
        return ref Unsafe.NullRef<T>();
    }

    /// <summary>
    /// Returns a zero-copy mutable reference to the stored struct. Caller MUST hold <see cref="EnterWriteLock"/> for
    /// the lifetime of the reference.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public ref T GetMutableRef(ChunkHandle<T> handle)
    {
        if (_lock is not null && (!_lock.IsHeldByCurrentThread || !_writeHeld))
            throw new SynchronizationLockException("GetMutableRef requires holding EnterWriteLock().");
        ref Slot s = ref GetSlot(handle);
        return ref GetItemRef(s.Chunk, s.Index);
    }

    // ---- Compact & Maintenance ----

    /// <summary>
    /// Locks exclusively, packs live structs out of sparse chunks whose dead fraction is at least
    /// <paramref name="minDeadFraction"/> into fresh (pooled) chunks, and returns emptied chunks to <see cref="Pool"/>.
    /// All live handles remain valid.
    /// </summary>
    /// <param name="minDeadFraction">0 compacts every chunk with freed slots; 1 releases only empty chunks.</param>
    /// <returns>The number of dead bytes reclaimed.</returns>
    public long Compact(double minDeadFraction = 0.0)
    {
        if (double.IsNaN(minDeadFraction) || minDeadFraction < 0 || minDeadFraction > 1)
            throw new ArgumentOutOfRangeException(nameof(minDeadFraction));

        _lock?.Enter();
        try
        {
            _version++;
            long deadBefore = DeadBytesCore();
            ClearFastFree();

            bool[]? source = null;
            bool any = false;
            for (int i = 0; i < _chunkHighWater; i++)
            {
                ref Chunk c = ref _chunks[i];
                if (c.Buffer is null) continue;
                if (c.LiveCount == 0)
                {
                    ReleaseChunk(i);
                    continue;
                }
                int dead = c.HighWater - c.LiveCount;
                if (dead == 0) continue;
                double denom = c.HighWater == _itemsPerChunk ? _itemsPerChunk : c.HighWater;
                if ((double)dead / denom < minDeadFraction) continue;
                source ??= new bool[_chunkHighWater];
                source[i] = true;
                any = true;
            }

            if (any)
            {
                int dstChunk = NoChunk;
                for (int i = 0; i < _slotHighWater; i++)
                {
                    ref Slot s = ref _slots[i];
                    if (s.Chunk == NoChunk || s.Chunk >= source!.Length || !source[s.Chunk]) continue;

                    // Find or allocate a non-source destination chunk with free space.
                    if (dstChunk == NoChunk || _chunks[dstChunk].LiveCount == _itemsPerChunk)
                    {
                        dstChunk = FindOrCreateNonSourceChunk(source!);
                    }

                    int dstIndex = AllocateInChunk(dstChunk, prefetchFastFree: false);
                    ref Chunk src = ref _chunks[s.Chunk];
                    ref Chunk dst = ref _chunks[dstChunk];
                    Unsafe.CopyBlockUnaligned(
                        ref dst.Buffer![dstIndex * s_stride],
                        ref src.Buffer![s.Index * s_stride],
                        (uint)s_itemSize);

                    ClearBit(src.Bitmap!, s.Index);
                    src.LiveCount--;
                    s.Chunk = dstChunk;
                    s.Index = dstIndex;
                }

                for (int i = 0; i < source!.Length; i++)
                {
                    if (!source[i]) continue;
                    Debug.Assert(_chunks[i].LiveCount == 0);
                    ReleaseChunk(i);
                }
            }

            TrimChunkTable();
            _nonFullHint = 0;
            return deadBefore - DeadBytesCore();
        }
        finally
        {
            _lock?.Exit();
        }
    }

    /// <summary>Shrinks the slot table to the highest slot in use. Thread-safe.</summary>
    public void TrimExcess()
    {
        _lock?.Enter();
        try
        {
            int high = _slotHighWater;
            while (high > 0 && _slots[high - 1].Chunk == NoChunk) high--;
            if (high == _slotHighWater && _slots.Length == high) return;

            int maxTrimmedGeneration = _trimmedGenerationFloor;
            for (int i = high; i < _slotHighWater; i++) maxTrimmedGeneration = Math.Max(maxTrimmedGeneration, _slots[i].Generation);
            _trimmedGenerationFloor = maxTrimmedGeneration;

            Array.Resize(ref _slots, high);
            _slotHighWater = high;
            _freeSlot = -1;
            for (int i = high - 1; i >= 0; i--)
            {
                if (_slots[i].Chunk != NoChunk) continue;
                _slots[i].Index = _freeSlot;
                _freeSlot = i;
            }
            _version++;
        }
        finally
        {
            _lock?.Exit();
        }
    }

    /// <summary>Validates all internal invariants under the read lock.</summary>
    public void Validate()
    {
        _lock?.Enter();
        try
        {
            int count = 0;
            var chunkCount = new int[_chunkHighWater];
            var seenBitmap = new ulong[_chunkHighWater][];
            for (int i = 0; i < _chunkHighWater; i++)
            {
                if (_chunks[i].Buffer is not null)
                    seenBitmap[i] = new ulong[_bitmapLength];
            }

            for (int i = 0; i < _slotHighWater; i++)
            {
                ref Slot s = ref _slots[i];
                if (s.Chunk == NoChunk) continue;
                if (s.Generation == 0) Fail($"Slot {i} is live with generation 0.");
                if ((uint)s.Chunk >= (uint)_chunkHighWater) Fail($"Slot {i} chunk {s.Chunk} out of range.");
                ref Chunk c = ref _chunks[s.Chunk];
                if (c.Buffer is null || c.Bitmap is null) Fail($"Slot {i} refers to released chunk {s.Chunk}.");
                if ((uint)s.Index >= (uint)_itemsPerChunk) Fail($"Slot {i} index {s.Index} out of range.");
                if (s.Index >= c.HighWater) Fail($"Slot {i} index {s.Index} >= HighWater {c.HighWater}.");
                int word = s.Index >> 6;
                ulong bit = 1UL << (s.Index & 63);
                if ((c.Bitmap![word] & bit) == 0) Fail($"Slot {i} bit is not set in chunk {s.Chunk} bitmap.");
                if ((seenBitmap[s.Chunk][word] & bit) != 0) Fail($"Duplicate slot reference to chunk {s.Chunk} index {s.Index}.");
                seenBitmap[s.Chunk][word] |= bit;
                chunkCount[s.Chunk]++;
                count++;
            }

            if (count != _count) Fail($"Count {_count} differs from {count} live slots.");

            long allocated = 0;
            int buffers = 0, released = 0;
            for (int i = 0; i < _chunkHighWater; i++)
            {
                ref Chunk c = ref _chunks[i];
                if (c.Buffer is null)
                {
                    released++;
                    if (chunkCount[i] != 0) Fail($"Released chunk {i} has live slots.");
                    continue;
                }
                buffers++;
                allocated += c.Buffer.Length;
                if (c.LiveCount != chunkCount[i]) Fail($"Chunk {i} LiveCount {c.LiveCount} differs from {chunkCount[i]}.");
                if (c.HighWater < c.LiveCount || c.HighWater > _itemsPerChunk) Fail($"Chunk {i} HighWater {c.HighWater} out of range.");

                // Verify bitmap matches live slots + tail mask exactly.
                for (int w = 0; w < _bitmapLength; w++)
                {
                    ulong expected = seenBitmap[i][w];
                    if (w == _bitmapLength - 1) expected |= _tailMask;
                    if (c.Bitmap![w] != expected) Fail($"Chunk {i} bitmap word {w} mismatch: actual 0x{c.Bitmap[w]:X16}, expected 0x{expected:X16}.");
                }
            }
            for (int i = _chunkHighWater; i < _chunks.Length; i++)
            {
                if (_chunks[i].Buffer is not null) Fail($"Chunk {i} above high-water has a buffer.");
            }
            if (allocated != _allocatedBytes) Fail($"AllocatedBytes {_allocatedBytes} differs from {allocated}.");
            if (buffers != _bufferCount) Fail($"ChunkCount {_bufferCount} differs from {buffers}.");
            if (released != _freeChunkCount) Fail($"FreeChunkCount {_freeChunkCount} differs from {released}.");

            int free = 0;
            var seenFree = new bool[_slotHighWater];
            for (int i = _freeSlot; i != -1; i = _slots[i].Index)
            {
                if ((uint)i >= (uint)_slotHighWater) Fail($"Free slot {i} out of range.");
                if (seenFree[i]) Fail($"Free slot cycle at {i}.");
                seenFree[i] = true;
                if (_slots[i].Chunk != NoChunk) Fail($"Free list entry {i} is live.");
                free++;
            }
            if (free + count != _slotHighWater) Fail($"Free slot count {free} + live {count} != {_slotHighWater}.");

            static void Fail(string message) => throw new InvalidOperationException(message);
        }
        finally
        {
            _lock?.Exit();
        }
    }

    public void Dispose() { }

    // ---- Enumerate ----

    /// <summary>Enumerates all live handles in slot order. Hold <see cref="EnterReadLock"/> during concurrent use.</summary>
    public Enumerator GetEnumerator() => new(this);
    IEnumerator<ChunkHandle<T>> IEnumerable<ChunkHandle<T>>.GetEnumerator() => GetEnumerator();
    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    /// <summary>A struct enumerator over live handles.</summary>
    public struct Enumerator : IEnumerator<ChunkHandle<T>>
    {
        private readonly ChunkedStructStore<T> _store;
        private readonly int _version;
        private int _index;

        internal Enumerator(ChunkedStructStore<T> store)
        {
            _store = store;
            _version = store._version;
            _index = -1;
        }

        public readonly ChunkHandle<T> Current => _current;
        private ChunkHandle<T> _current;
        readonly object IEnumerator.Current => _current;

        public bool MoveNext()
        {
            if (_version != _store._version) throw new InvalidOperationException("The store changed during enumeration.");
            Slot[] slots = _store._slots;
            while (++_index < _store._slotHighWater)
            {
                if (slots[_index].Chunk == NoChunk) continue;
                _current = new ChunkHandle<T>(_index, slots[_index].Generation);
                return true;
            }
            _current = default;
            return false;
        }

        public void Reset()
        {
            _index = -1;
            _current = default;
        }

        public readonly void Dispose() { }
    }

    // ---- Internals: Fast-Free Cache + SIMD Bitmap Allocator ----

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void WriteItem(int chunk, int index, in T value)
    {
        ref byte dst = ref _chunks[chunk].Buffer![index * s_stride];
        Unsafe.As<byte, T>(ref dst) = value;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private ref T GetItemRef(int chunk, int index)
    {
        ref byte ptr = ref _chunks[chunk].Buffer![index * s_stride];
        return ref Unsafe.As<byte, T>(ref ptr);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void ClearFastFree()
    {
        for (int i = 0; i < FastFreeCapacity; i++)
            _fastFree[i] = 0;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private bool TryPopFastFree(out int packed)
    {
        bool sync = _lock is not null;
        for (int i = 0; i < FastFreeCapacity; i++)
        {
            int val = sync ? Volatile.Read(ref _fastFree[i]) : _fastFree[i];
            if (val != 0)
            {
                if (sync)
                {
                    if (Interlocked.CompareExchange(ref _fastFree[i], 0, val) != val) continue;
                }
                else
                {
                    _fastFree[i] = 0;
                }
                packed = val - 1;
                return true;
            }
        }
        packed = 0;
        return false;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void TryPushFastFree(int packed)
    {
        int encoded = packed + 1;
        for (int i = 0; i < FastFreeCapacity; i++)
        {
            if (_fastFree[i] == 0)
            {
                // Single 32-bit write is atomic; a missed hint is benign because the bitmap is the source of truth.
                _fastFree[i] = encoded;
                return;
            }
        }
    }

    private void AllocateLocation(out int chunk, out int index)
    {
        // 1. Hot 64-byte cache-line fast-free scan (Roslyn / Tedd.ObjectPool style).
        while (TryPopFastFree(out int packed))
        {
            int c = packed / _itemsPerChunk;
            int idx = packed - c * _itemsPerChunk;
            if ((uint)c < (uint)_chunkHighWater)
            {
                ref Chunk ch = ref _chunks[c];
                if (ch.Buffer is not null)
                {
                    int word = idx >> 6;
                    ulong bit = 1UL << (idx & 63);
                    if ((ch.Bitmap![word] & bit) == 0)
                    {
                        ch.Bitmap[word] |= bit;
                        ch.LiveCount++;
                        if (idx + 1 > ch.HighWater) ch.HighWater = idx + 1;
                        chunk = c;
                        index = idx;
                        return;
                    }
                }
            }
        }

        // 2. Find an existing chunk with free space and scan its bitmap with SIMD + TZCNT.
        int targetChunk = FindNonFullChunk();
        if (targetChunk == NoChunk) targetChunk = NewChunk();
        chunk = targetChunk;
        index = AllocateInChunk(targetChunk, prefetchFastFree: true);
    }

    private int FindNonFullChunk()
    {
        int hw = _chunkHighWater;
        if (hw == 0) return NoChunk;
        int start = (uint)_nonFullHint < (uint)hw ? _nonFullHint : 0;
        for (int i = start; i < hw; i++)
        {
            ref Chunk c = ref _chunks[i];
            if (c.Buffer is not null && c.LiveCount < _itemsPerChunk)
            {
                _nonFullHint = i;
                return i;
            }
        }
        for (int i = 0; i < start; i++)
        {
            ref Chunk c = ref _chunks[i];
            if (c.Buffer is not null && c.LiveCount < _itemsPerChunk)
            {
                _nonFullHint = i;
                return i;
            }
        }
        return NoChunk;
    }

    private int FindOrCreateNonSourceChunk(bool[] source)
    {
        for (int i = 0; i < _chunkHighWater; i++)
        {
            if (i < source.Length && source[i]) continue;
            ref Chunk c = ref _chunks[i];
            if (c.Buffer is not null && c.LiveCount < _itemsPerChunk) return i;
        }
        return NewChunk();
    }

    private int AllocateInChunk(int chunkIndex, bool prefetchFastFree)
    {
        ref Chunk c = ref _chunks[chunkIndex];
        ulong[] bitmap = c.Bitmap!;
        int wordIdx = FindFreeWord(bitmap, c.FreeHint);
        Debug.Assert(wordIdx >= 0);

        ulong freeBits = ~bitmap[wordIdx];
        int bit = BitOperations.TrailingZeroCount(freeBits);
        bitmap[wordIdx] |= 1UL << bit;
        c.LiveCount++;
        c.FreeHint = wordIdx;

        int index = (wordIdx << 6) + bit;
        if (index + 1 > c.HighWater) c.HighWater = index + 1;

        // Prefetch any additional free bits from the same register word into the 64-byte fast-free cache.
        if (prefetchFastFree)
        {
            long chunkBase = (long)chunkIndex * _itemsPerChunk;
            if (chunkBase + _itemsPerChunk < int.MaxValue)
            {
                freeBits &= freeBits - 1; // clear the bit we just allocated
                int baseIdx = (int)chunkBase + (wordIdx << 6);
                int slot = 0;
                while (freeBits != 0 && slot < FastFreeCapacity)
                {
                    if (_fastFree[slot] == 0)
                    {
                        int nextBit = BitOperations.TrailingZeroCount(freeBits);
                        _fastFree[slot] = baseIdx + nextBit + 1;
                        freeBits &= freeBits - 1;
                    }
                    slot++;
                }
            }
        }

        return index;
    }

    private void FreeLocation(int chunkIndex, int index)
    {
        ref Chunk c = ref _chunks[chunkIndex];
        ulong[] bitmap = c.Bitmap!;
        int word = index >> 6;
        bitmap[word] &= ~(1UL << (index & 63));
        c.LiveCount--;
        if (word < c.FreeHint) c.FreeHint = word;

        if (c.LiveCount == 0)
        {
            ReleaseChunk(chunkIndex);
            return;
        }

        // Trim chunk HighWater if the highest slot was freed.
        if (index + 1 == c.HighWater)
        {
            int hw = index;
            while (hw > 0 && (bitmap[(hw - 1) >> 6] & (1UL << ((hw - 1) & 63))) == 0) hw--;
            c.HighWater = hw;
        }

        if (chunkIndex < _nonFullHint) _nonFullHint = chunkIndex;

        // Cache freed location in the 64-byte fast-free cache for instant reuse.
        long packed = (long)chunkIndex * _itemsPerChunk + index;
        if (packed < int.MaxValue)
            TryPushFastFree((int)packed);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void ClearBit(ulong[] bitmap, int index) => bitmap[index >> 6] &= ~(1UL << (index & 63));

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int FindFreeWord(ulong[] bitmap, int startWord)
    {
        int len = bitmap.Length;
        if ((uint)startWord < (uint)len && bitmap[startWord] != ulong.MaxValue)
            return startWord;

        int found = FindFreeWordRange(bitmap, startWord + 1, len);
        if (found >= 0) return found;
        return FindFreeWordRange(bitmap, 0, Math.Min(startWord, len));
    }

    private static int FindFreeWordRange(ulong[] bitmap, int start, int end)
    {
        int i = start;
        ref ulong r = ref MemoryMarshal.GetArrayDataReference(bitmap);

        if (Vector256.IsHardwareAccelerated)
        {
            Vector256<ulong> allOnes = Vector256<ulong>.AllBitsSet;
            while (i + 4 <= end)
            {
                Vector256<ulong> v = Vector256.LoadUnsafe(ref Unsafe.Add(ref r, (nuint)i));
                if (v != allOnes)
                {
                    if (Unsafe.Add(ref r, (nuint)i) != ulong.MaxValue) return i;
                    if (Unsafe.Add(ref r, (nuint)(i + 1)) != ulong.MaxValue) return i + 1;
                    if (Unsafe.Add(ref r, (nuint)(i + 2)) != ulong.MaxValue) return i + 2;
                    return i + 3;
                }
                i += 4;
            }
        }
        else if (Vector128.IsHardwareAccelerated)
        {
            Vector128<ulong> allOnes = Vector128<ulong>.AllBitsSet;
            while (i + 2 <= end)
            {
                Vector128<ulong> v = Vector128.LoadUnsafe(ref Unsafe.Add(ref r, (nuint)i));
                if (v != allOnes)
                {
                    return Unsafe.Add(ref r, (nuint)i) != ulong.MaxValue ? i : i + 1;
                }
                i += 2;
            }
        }

        while (i < end)
        {
            if (Unsafe.Add(ref r, (nuint)i) != ulong.MaxValue) return i;
            i++;
        }
        return -1;
    }

    private long DeadBytesCore()
    {
        long dead = 0;
        for (int i = 0; i < _chunkHighWater; i++)
        {
            ref Chunk c = ref _chunks[i];
            if (c.Buffer is not null) dead += (long)(c.HighWater - c.LiveCount) * s_itemSize;
        }
        return dead;
    }

    private int NewChunk()
    {
        int index = -1;
        if (_freeChunkCount > 0)
        {
            for (int i = 0; i < _chunkHighWater; i++)
            {
                if (_chunks[i].Buffer is null)
                {
                    index = i;
                    _freeChunkCount--;
                    break;
                }
            }
        }
        if (index == -1)
        {
            if (_chunkHighWater == _chunks.Length) Array.Resize(ref _chunks, _chunks.Length * 2);
            index = _chunkHighWater++;
        }

        byte[] buffer = _dedicatedChunks ? GC.AllocateUninitializedArray<byte>(s_stride) : _pool.Rent();
        var bitmap = new ulong[_bitmapLength];
        if (_tailMask != 0) bitmap[_bitmapLength - 1] = _tailMask;

        _chunks[index] = new Chunk
        {
            Buffer = buffer,
            Bitmap = bitmap,
            LiveCount = 0,
            HighWater = 0,
            FreeHint = 0,
        };
        _allocatedBytes += buffer.Length;
        _bufferCount++;
        return index;
    }

    private void ReleaseChunk(int chunk)
    {
        ref Chunk c = ref _chunks[chunk];
        Debug.Assert(c.LiveCount == 0);
        byte[]? buf = c.Buffer;
        if (buf is null) return;
        _allocatedBytes -= buf.Length;
        _bufferCount--;
        c = default;
        _freeChunkCount++;
        if (!_dedicatedChunks) _pool.Return(buf);
    }

    private void TrimChunkTable()
    {
        while (_chunkHighWater > 0 && _chunks[_chunkHighWater - 1].Buffer is null)
        {
            _chunkHighWater--;
            _freeChunkCount--;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private bool IsLive(ChunkHandle<T> handle)
    {
        uint slot = (uint)handle.Slot;
        if (handle.Generation == 0 || slot >= (uint)_slotHighWater) return false;
        ref Slot s = ref _slots[slot];
        return s.Generation == handle.Generation && s.Chunk != NoChunk;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private ref Slot GetSlot(ChunkHandle<T> handle)
    {
        if (!IsLive(handle)) ThrowStale(handle);
        return ref _slots[handle.Slot];
    }

    [DoesNotReturn]
    private static void ThrowStale(ChunkHandle<T> handle) =>
        throw new ArgumentException(handle.IsDefault ? "The handle is default." : "The handle was removed.", nameof(handle));

    private int AllocateSlot()
    {
        int slot;
        if (_freeSlot != -1)
        {
            slot = _freeSlot;
            _freeSlot = _slots[slot].Index;
        }
        else
        {
            if (_slotHighWater == _slots.Length)
            {
                int newSize = Math.Max(16, _slots.Length * 2);
                if ((uint)newSize > (uint)Array.MaxLength) newSize = Array.MaxLength;
                if (newSize <= _slotHighWater) throw new InvalidOperationException("The store is full.");
                Array.Resize(ref _slots, newSize);
            }
            slot = _slotHighWater++;
            _slots[slot].Generation = _trimmedGenerationFloor;
        }
        ref Slot s = ref _slots[slot];
        int generation = s.Generation + 1;
        if (generation <= 0) generation = 1;
        s.Generation = generation;
        s.Chunk = NoChunk;
        s.Index = 0;
        return slot;
    }

    private void ReleaseSlot(int slot)
    {
        ref Slot s = ref _slots[slot];
        s.Chunk = NoChunk;
        s.Index = _freeSlot;
        _freeSlot = slot;
    }
}
