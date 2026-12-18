using System.Collections;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Tedd.DNS;

/// <summary>
/// A stable reference to one entry in a <see cref="ChunkedByteStore"/>. The handle stays valid across
/// <see cref="ChunkedByteStore.Compact(double)"/>. After <see cref="ChunkedByteStore.Remove"/> or
/// <see cref="ChunkedByteStore.Clear"/> the handle is stale and the store rejects it, even when the slot is reused.
/// The default value is never valid.
/// </summary>
[StructLayout(LayoutKind.Auto)]
public readonly struct ChunkHandle : IEquatable<ChunkHandle>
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

    /// <summary>The underlying slot index of this handle.</summary>
    public int SlotIndex => Slot;

    public bool Equals(ChunkHandle other) => Slot == other.Slot && Generation == other.Generation;
    public override bool Equals(object? obj) => obj is ChunkHandle other && Equals(other);
    public override int GetHashCode() => HashCode.Combine(Slot, Generation);
    public override string ToString() => IsDefault ? "ChunkHandle(default)" : $"ChunkHandle({Slot}:{Generation})";
    public static bool operator ==(ChunkHandle left, ChunkHandle right) => left.Equals(right);
    public static bool operator !=(ChunkHandle left, ChunkHandle right) => !left.Equals(right);
}

/// <summary>A delegate that reads a <see cref="ReadOnlySpan{T}"/> of bytes under a read lock and returns a result.</summary>
public delegate TResult ReadSpanFunc<out TResult>(ReadOnlySpan<byte> data);

/// <summary>A delegate that reads a <see cref="ReadOnlySpan{T}"/> of bytes with state under a read lock and returns a result.</summary>
public delegate TResult ReadSpanFunc<in TState, out TResult>(ReadOnlySpan<byte> data, TState state) where TState : allows ref struct;

/// <summary>A delegate that writes directly into a reserved <see cref="Span{T}"/> of bytes.</summary>
public delegate void WriteSpanAction<in TState>(Span<byte> destination, TState state) where TState : allows ref struct;

/// <summary>
/// Keeps many arbitrary-length binary entries in large shared <see cref="byte"/> arrays ("chunks") instead of one heap
/// object per entry. Each entry is addressed by a stable <see cref="ChunkHandle"/>. The store holds a constant number of
/// managed objects (the chunks and one slot table), independent of the number of entries, keeping Gen2 GC pause times
/// near zero even with millions of entries.
/// </summary>
/// <remarks>
/// <para>
/// Released chunks of standard size are returned to <see cref="Pool"/> so that <see cref="Compact(double)"/> can copy
/// live entries into pooled chunks and release the old chunks without allocating on the Large Object Heap.
/// </para>
/// <para>
/// <b>Concurrency and compaction locking:</b> All mutating operations (<see cref="Add(ReadOnlySpan{byte})"/>,
/// <see cref="Set(ChunkHandle, ReadOnlySpan{byte})"/>, <see cref="Remove"/>, <see cref="Compact(double)"/>,
/// <see cref="Clear"/>, <see cref="TrimExcess"/>) acquire the internal write lock. Copying/delegate reads
/// (<see cref="TryCopyTo"/>, <see cref="ToArray"/>, <see cref="Read{TResult}(ChunkHandle, ReadSpanFunc{TResult})"/>)
/// acquire the internal read lock automatically. For zero-copy span reads (<see cref="GetSpan"/>,
/// <see cref="TryGetSpan"/>) on a store that may be mutated or compacted concurrently, wrap the read in
/// <c>using (store.EnterReadLock())</c>; compaction blocks until all active read scopes exit so pooled chunks are never
/// overwritten while a reader holds a span.
/// </para>
/// </remarks>
public sealed class ChunkedByteStore : IEnumerable<ChunkHandle>, IDisposable
{
    /// <summary>The default chunk size: 8 MiB.</summary>
    public const int DefaultChunkSize = ByteChunkPool.DefaultChunkSize;

    private const int NoChunk = -1;
    private const int FreeMarker = -1;

    [StructLayout(LayoutKind.Auto)]
    private struct Slot
    {
        public int Chunk;      // NoChunk for an empty value or a free slot
        public int Offset;     // next free slot index when the slot is free
        public int Length;     // FreeMarker when the slot is free
        public int Generation; // never 0 for a slot that was used once
    }

    [StructLayout(LayoutKind.Auto)]
    private struct Chunk
    {
        public byte[]? Buffer; // null when the chunk was released
        public int Used;       // append position
        public int LiveBytes;
        public int LiveCount;
        public bool Retired;   // no more appends: dedicated chunk or compaction source
    }

    private readonly Lock? _lock;
    private bool _writeHeld;
    private readonly ByteChunkPool _pool;
    private readonly int _chunkSize;
    private readonly int _alignment;
    private readonly int _alignmentMask;
    private Slot[] _slots;
    private int _slotHighWater;
    private int _freeSlot = -1;
    private Chunk[] _chunks = new Chunk[4];
    private int _chunkHighWater;
    private int _freeChunkCount;
    private int _current = NoChunk;
    private int _count;
    private long _liveBytes;
    private long _allocatedBytes;
    private int _bufferCount;
    private int _version;
    private int _trimmedGenerationFloor;

    /// <summary>Creates a store with its own chunk pool.</summary>
    /// <param name="chunkSize">The size of a normal chunk in bytes.</param>
    /// <param name="initialCapacity">The number of slots to preallocate.</param>
    /// <param name="maxPooledChunks">Maximum released chunks retained for reuse (0 disables pooling).</param>
    /// <param name="alignment">Power-of-two byte alignment for stored entries (1 for unaligned bytes, 8/16 for structs).</param>
    public ChunkedByteStore(
        int chunkSize = DefaultChunkSize,
        int initialCapacity = 0,
        int maxPooledChunks = ByteChunkPool.DefaultMaxPooled,
        int alignment = 1,
        bool synchronized = true)
        : this(new ByteChunkPool(chunkSize, maxPooledChunks), initialCapacity, alignment, synchronized)
    {
    }

    /// <summary>Creates a store that rents and returns chunks from a shared <see cref="ByteChunkPool"/>.</summary>
    /// <param name="pool">The shared chunk pool. Its <see cref="ByteChunkPool.ChunkSize"/> determines the store's chunk size.</param>
    /// <param name="initialCapacity">The number of slots to preallocate.</param>
    /// <param name="alignment">Power-of-two byte alignment for stored entries (1 for unaligned bytes, 8/16 for structs).</param>
    /// <param name="synchronized">True (default) to guard operations with an internal <see cref="Lock"/>; false when the caller provides external synchronization.</param>
    public ChunkedByteStore(ByteChunkPool pool, int initialCapacity = 0, int alignment = 1, bool synchronized = true)
    {
        ArgumentNullException.ThrowIfNull(pool);
        ArgumentOutOfRangeException.ThrowIfNegative(initialCapacity);
        if (alignment < 1 || !BitOperations.IsPow2(alignment))
            throw new ArgumentOutOfRangeException(nameof(alignment), "Alignment must be a positive power of two.");
        if (alignment > pool.ChunkSize)
            throw new ArgumentOutOfRangeException(nameof(alignment), "Alignment cannot exceed ChunkSize.");

        _lock = synchronized ? new Lock() : null;
        _pool = pool;
        _chunkSize = pool.ChunkSize;
        _alignment = alignment;
        _alignmentMask = alignment - 1;
        _slots = initialCapacity == 0 ? [] : new Slot[initialCapacity];
    }

    /// <summary>The chunk pool used by this store.</summary>
    public ByteChunkPool Pool => _pool;

    /// <summary>The size of a normal chunk in bytes.</summary>
    public int ChunkSize => _chunkSize;

    /// <summary>The byte alignment of every non-empty entry.</summary>
    public int Alignment => _alignment;

    /// <summary>The number of live entries in the store.</summary>
    public int Count => Volatile.Read(ref _count);

    /// <summary>The number of active chunk arrays currently held by the store (excluding chunks in <see cref="Pool"/>).</summary>
    public int ChunkCount => Volatile.Read(ref _bufferCount);

    /// <summary>Total size of all active chunk arrays currently held by the store (excluding chunks in <see cref="Pool"/>).</summary>
    public long AllocatedBytes => Volatile.Read(ref _allocatedBytes);

    /// <summary>Total bytes of all live entries in the store.</summary>
    public long LiveBytes => Volatile.Read(ref _liveBytes);

    /// <summary>Bytes of removed, replaced, or alignment-padded space in active chunks that compaction can reclaim.</summary>
    public long DeadBytes
    {
        get
        {
            _lock?.Enter();
            try
            {
                return DeadBytesCore();
            }
            finally
            {
                _lock?.Exit();
            }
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

    // ---- Lock Scopes ----

    /// <summary>
    /// Enters the read lock. Multiple readers may run concurrently; <see cref="Compact(double)"/> and other mutations
    /// wait until all read scopes are disposed. Zero heap allocations.
    /// </summary>
    public ReadLockScope EnterReadLock() => new(_lock);

    /// <summary>
    /// Enters the exclusive write lock. Blocks all readers and other writers until disposed. Zero heap allocations.
    /// Do not call self-locking mutating methods (<see cref="Add(ReadOnlySpan{byte})"/>, <see cref="Compact(double)"/>, etc.)
    /// while holding this scope.
    /// </summary>
    public WriteLockScope EnterWriteLock() => new(_lock, ref _writeHeld);

    /// <summary>A zero-allocation scope holding the store's lock for reading.</summary>
    public readonly ref struct ReadLockScope
    {
        private readonly Lock? _lock;

        internal ReadLockScope(Lock? syncLock)
        {
            syncLock?.Enter();
            _lock = syncLock;
        }

        public void Dispose() => _lock?.Exit();
    }

    /// <summary>A zero-allocation scope holding the store's lock for writing.</summary>
    public readonly ref struct WriteLockScope
    {
        private readonly Lock? _lock;
        private readonly ref bool _writeHeld;

        internal WriteLockScope(Lock? syncLock, ref bool writeHeld)
        {
            if (syncLock is not null)
            {
                syncLock.Enter();
                writeHeld = true;
                _lock = syncLock;
                _writeHeld = ref writeHeld;
            }
        }

        public void Dispose()
        {
            if (_lock is not null)
            {
                _writeHeld = false;
                _lock.Exit();
            }
        }
    }

    // ---- Add ----

    /// <summary>Adds a binary entry by copying <paramref name="data"/> into a chunk. Thread-safe.</summary>
    public ChunkHandle Add(ReadOnlySpan<byte> data)
    {
        _lock?.Enter();
        try
        {
            int slot = AllocateSlot();
            if (data.Length > 0)
            {
                Span<byte> target = Reserve(data.Length, out int chunk, out int offset);
                data.CopyTo(target);
                Commit(ref _slots[slot], chunk, offset, data.Length);
            }
            else
            {
                Commit(ref _slots[slot], NoChunk, 0, 0);
            }
            return new ChunkHandle(slot, _slots[slot].Generation);
        }
        finally
        {
            _lock?.Exit();
        }
    }

    /// <summary>
    /// Reserves <paramref name="byteLength"/> bytes in a chunk and invokes <paramref name="writer"/> to populate them
    /// directly without an intermediate buffer. Thread-safe.
    /// </summary>
    public ChunkHandle Add<TState>(int byteLength, TState state, WriteSpanAction<TState> writer) where TState : allows ref struct
    {
        ArgumentOutOfRangeException.ThrowIfNegative(byteLength);
        ArgumentNullException.ThrowIfNull(writer);
        _lock?.Enter();
        try
        {
            int slot = AllocateSlot();
            int reservedChunk = NoChunk;
            try
            {
                if (byteLength > 0)
                {
                    Span<byte> target = Reserve(byteLength, out reservedChunk, out int offset);
                    writer(target, state);
                    Commit(ref _slots[slot], reservedChunk, offset, byteLength);
                }
                else
                {
                    writer(default, state);
                    Commit(ref _slots[slot], NoChunk, 0, 0);
                }
            }
            catch
            {
                ReleaseSlot(slot);
                if (reservedChunk != NoChunk && _chunks[reservedChunk].LiveCount == 0 && reservedChunk != _current)
                    ReleaseChunk(reservedChunk);
                throw;
            }
            return new ChunkHandle(slot, _slots[slot].Generation);
        }
        finally
        {
            _lock?.Exit();
        }
    }

    // ---- Set ----

    /// <summary>
    /// Replaces the bytes of <paramref name="handle"/>. Writes in place when <paramref name="data"/> fits in the
    /// existing allocation; otherwise moves to new space. Thread-safe.
    /// </summary>
    public void Set(ChunkHandle handle, ReadOnlySpan<byte> data)
    {
        _lock?.Enter();
        try
        {
            ref Slot s = ref GetSlot(handle);
            Span<byte> target = PrepareSet(ref s, data.Length);
            // CopyTo handles overlap if data came from the same chunk.
            data.CopyTo(target);
        }
        finally
        {
            _lock?.Exit();
        }
    }

    /// <summary>
    /// Replaces the bytes of <paramref name="handle"/> by writing <paramref name="byteLength"/> bytes directly into
    /// the reserved destination via <paramref name="writer"/>. Thread-safe.
    /// </summary>
    public void Set<TState>(ChunkHandle handle, int byteLength, TState state, WriteSpanAction<TState> writer) where TState : allows ref struct
    {
        ArgumentOutOfRangeException.ThrowIfNegative(byteLength);
        ArgumentNullException.ThrowIfNull(writer);
        _lock?.Enter();
        try
        {
            ref Slot s = ref GetSlot(handle);
            Span<byte> target = PrepareSet(ref s, byteLength);
            writer(target, state);
        }
        finally
        {
            _lock?.Exit();
        }
    }

    private Span<byte> PrepareSet(ref Slot s, int byteCount)
    {
        _version++;
        if (byteCount == 0)
        {
            ReleaseBytes(ref s);
            s.Chunk = NoChunk;
            s.Offset = 0;
            s.Length = 0;
            return default;
        }

        if (byteCount <= s.Length)
        {
            ref Chunk c = ref _chunks[s.Chunk];
            c.LiveBytes -= s.Length - byteCount;
            _liveBytes -= s.Length - byteCount;
            s.Length = byteCount;
            return c.Buffer.AsSpan(s.Offset, byteCount);
        }

        Span<byte> target = Reserve(byteCount, out int chunk, out int offset);
        ReleaseBytes(ref s);
        s.Chunk = chunk;
        s.Offset = offset;
        s.Length = byteCount;
        ref Chunk nc = ref _chunks[chunk];
        nc.LiveBytes += byteCount;
        nc.LiveCount++;
        _liveBytes += byteCount;
        return target;
    }

    // ---- Remove & Clear ----

    /// <summary>Removes an entry. Returns false if the handle is default or stale. Thread-safe.</summary>
    public bool Remove(ChunkHandle handle)
    {
        _lock?.Enter();
        try
        {
            if (!IsLive(handle)) return false;
            ref Slot s = ref _slots[handle.Slot];
            ReleaseBytes(ref s);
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

    /// <summary>
    /// Removes the entry at <paramref name="slot"/> directly without a generation check. Intended for callers that
    /// maintain an exclusive index over live slots (such as a lock-guarded hash table). Thread-safe.
    /// </summary>
    public bool RemoveBySlot(int slot)
    {
        _lock?.Enter();
        try
        {
            if ((uint)slot >= (uint)_slotHighWater) return false;
            ref Slot s = ref _slots[slot];
            if (s.Length == FreeMarker) return false;
            ReleaseBytes(ref s);
            ReleaseSlot(slot);
            _count--;
            _version++;
            return true;
        }
        finally
        {
            _lock?.Exit();
        }
    }

    /// <summary>Removes all entries and returns all standard chunks to <see cref="Pool"/>. Thread-safe.</summary>
    public void Clear()
    {
        _lock?.Enter();
        try
        {
            for (int i = 0; i < _slotHighWater; i++)
            {
                ref Slot s = ref _slots[i];
                if (s.Length != FreeMarker) ReleaseSlotNoChain(ref s);
            }
            _freeSlot = -1;
            for (int i = _slotHighWater - 1; i >= 0; i--)
            {
                _slots[i].Offset = _freeSlot;
                _freeSlot = i;
            }
            for (int i = 0; i < _chunkHighWater; i++)
            {
                byte[]? buf = _chunks[i].Buffer;
                if (buf is not null && buf.Length == _chunkSize) _pool.Return(buf);
                _chunks[i] = default;
            }
            _chunkHighWater = 0;
            _freeChunkCount = 0;
            _current = NoChunk;
            _count = 0;
            _liveBytes = 0;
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

    /// <summary>True if <paramref name="handle"/> refers to a live entry. Thread-safe.</summary>
    public bool Contains(ChunkHandle handle)
    {
        _lock?.Enter();
        try { return IsLive(handle); }
        finally { _lock?.Exit(); }
    }

    /// <summary>The byte length of a live entry. Thread-safe.</summary>
    public int GetLength(ChunkHandle handle)
    {
        _lock?.Enter();
        try { return GetSlot(handle).Length; }
        finally { _lock?.Exit(); }
    }

    /// <summary>
    /// Copies the entry's bytes into <paramref name="destination"/> under the read lock.
    /// Returns false if the handle is stale or <paramref name="destination"/> is too small. Thread-safe.
    /// </summary>
    public bool TryCopyTo(ChunkHandle handle, Span<byte> destination, out int bytesWritten)
    {
        _lock?.Enter();
        try
        {
            if (!IsLive(handle))
            {
                bytesWritten = 0;
                return false;
            }
            ref Slot s = ref _slots[handle.Slot];
            if (s.Length > destination.Length)
            {
                bytesWritten = 0;
                return false;
            }
            if (s.Length > 0) new ReadOnlySpan<byte>(_chunks[s.Chunk].Buffer, s.Offset, s.Length).CopyTo(destination);
            bytesWritten = s.Length;
            return true;
        }
        finally
        {
            _lock?.Exit();
        }
    }

    /// <summary>Allocates a copy of the entry's bytes under the read lock. Thread-safe.</summary>
    public byte[] ToArray(ChunkHandle handle)
    {
        _lock?.Enter();
        try
        {
            ref Slot s = ref GetSlot(handle);
            return s.Length == 0 ? [] : new ReadOnlySpan<byte>(_chunks[s.Chunk].Buffer, s.Offset, s.Length).ToArray();
        }
        finally
        {
            _lock?.Exit();
        }
    }

    /// <summary>Reads an entry's bytes via a delegate while holding the read lock. Thread-safe and zero-copy.</summary>
    public TResult Read<TResult>(ChunkHandle handle, ReadSpanFunc<TResult> reader)
    {
        ArgumentNullException.ThrowIfNull(reader);
        _lock?.Enter();
        try
        {
            return reader(GetSpanUnlocked(handle));
        }
        finally
        {
            _lock?.Exit();
        }
    }

    /// <summary>Reads an entry's bytes via a stateful delegate while holding the read lock. Thread-safe and zero-copy.</summary>
    public TResult Read<TState, TResult>(ChunkHandle handle, TState state, ReadSpanFunc<TState, TResult> reader) where TState : allows ref struct
    {
        ArgumentNullException.ThrowIfNull(reader);
        _lock?.Enter();
        try
        {
            return reader(GetSpanUnlocked(handle), state);
        }
        finally
        {
            _lock?.Exit();
        }
    }

    /// <summary>
    /// Attempts to read an entry's bytes via a stateful delegate under the read lock. Returns false if the handle is
    /// default or stale. Thread-safe and zero-copy.
    /// </summary>
    public bool TryRead<TState, TResult>(ChunkHandle handle, TState state, ReadSpanFunc<TState, TResult> reader, [MaybeNullWhen(false)] out TResult result) where TState : allows ref struct
    {
        ArgumentNullException.ThrowIfNull(reader);
        _lock?.Enter();
        try
        {
            if (!IsLive(handle))
            {
                result = default;
                return false;
            }
            ref Slot s = ref _slots[handle.Slot];
            ReadOnlySpan<byte> span = s.Length == 0 ? default : new ReadOnlySpan<byte>(_chunks[s.Chunk].Buffer, s.Offset, s.Length);
            result = reader(span, state);
            return true;
        }
        finally
        {
            _lock?.Exit();
        }
    }

    /// <summary>
    /// Returns a zero-copy span to the entry's bytes. Caller MUST hold <see cref="EnterReadLock"/> (or guarantee no
    /// concurrent mutations/compaction) for the lifetime of the span.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public ReadOnlySpan<byte> GetSpan(ChunkHandle handle) => GetSpanUnlocked(handle);

    /// <summary>
    /// Attempts to return a zero-copy span to the entry's bytes. Caller MUST hold <see cref="EnterReadLock"/> (or
    /// guarantee no concurrent mutations/compaction) for the lifetime of the span.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool TryGetSpan(ChunkHandle handle, out ReadOnlySpan<byte> data)
    {
        if (!IsLive(handle))
        {
            data = default;
            return false;
        }
        ref Slot s = ref _slots[handle.Slot];
        data = s.Length == 0 ? default : new ReadOnlySpan<byte>(_chunks[s.Chunk].Buffer, s.Offset, s.Length);
        return true;
    }

    /// <summary>
    /// Returns a mutable span to the entry's bytes. Caller MUST hold <see cref="EnterWriteLock"/> for the lifetime of
    /// the span.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public Span<byte> GetMutableSpan(ChunkHandle handle)
    {
        if (_lock is not null && (!_lock.IsHeldByCurrentThread || !_writeHeld))
            throw new SynchronizationLockException("GetMutableSpan requires holding EnterWriteLock().");
        ref Slot s = ref GetSlot(handle);
        return s.Length == 0 ? default : new Span<byte>(_chunks[s.Chunk].Buffer, s.Offset, s.Length);
    }

    /// <summary>
    /// Attempts to return a mutable span to the entry's bytes. Returns false if the handle is default or stale.
    /// Caller MUST hold <see cref="EnterWriteLock"/> (or external synchronization) for the lifetime of the span.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool TryGetMutableSpan(ChunkHandle handle, out Span<byte> data)
    {
        if (_lock is not null && (!_lock.IsHeldByCurrentThread || !_writeHeld))
            throw new SynchronizationLockException("TryGetMutableSpan requires holding EnterWriteLock().");
        if (!IsLive(handle))
        {
            data = default;
            return false;
        }
        ref Slot s = ref _slots[handle.Slot];
        data = s.Length == 0 ? default : new Span<byte>(_chunks[s.Chunk].Buffer, s.Offset, s.Length);
        return true;
    }

    /// <summary>
    /// Returns a zero-copy span to the entry at <paramref name="slot"/> without a generation check.
    /// Caller MUST guarantee the slot is live and hold <see cref="EnterReadLock"/> (or external synchronization).
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public ReadOnlySpan<byte> GetSpanBySlot(int slot)
    {
        ref Slot s = ref _slots[slot];
        return s.Length == 0 ? default : new ReadOnlySpan<byte>(_chunks[s.Chunk].Buffer, s.Offset, s.Length);
    }

    /// <summary>
    /// Returns a mutable span to the entry at <paramref name="slot"/> without a generation check.
    /// Caller MUST guarantee the slot is live and hold <see cref="EnterWriteLock"/> (or external synchronization).
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public Span<byte> GetMutableSpanBySlot(int slot)
    {
        if (_lock is not null && (!_lock.IsHeldByCurrentThread || !_writeHeld))
            throw new SynchronizationLockException("GetMutableSpanBySlot requires holding EnterWriteLock().");
        ref Slot s = ref _slots[slot];
        return s.Length == 0 ? default : new Span<byte>(_chunks[s.Chunk].Buffer, s.Offset, s.Length);
    }

    /// <summary>
    /// Returns the live <see cref="ChunkHandle"/> for <paramref name="slot"/>.
    /// Caller MUST guarantee the slot is live and hold synchronization.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public ChunkHandle GetHandleBySlot(int slot)
    {
        ref Slot s = ref _slots[slot];
        return new ChunkHandle(slot, s.Generation);
    }

    /// <summary>
    /// Best-effort lock-free read of the leading <typeparamref name="T"/> header of the entry at <paramref name="slot"/>,
    /// along with its observed <see cref="ChunkHandle"/>, for heuristic pre-scans (e.g. TTL expiry).
    /// Callers must re-verify under lock before mutating.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool TryPeekPrefixUnsynchronized<T>(int slot, out T value, out ChunkHandle handle) where T : unmanaged
    {
        Slot[] slots = Volatile.Read(ref _slots);
        uint slotIdx = (uint)slot;
        if (slotIdx >= (uint)slots.Length)
        {
            value = default;
            handle = default;
            return false;
        }
        Slot s = slots[slotIdx];
        int prefixSize = Unsafe.SizeOf<T>();
        if (s.Generation == 0 || s.Length < prefixSize || s.Chunk == NoChunk)
        {
            value = default;
            handle = default;
            return false;
        }
        Chunk[] chunks = Volatile.Read(ref _chunks);
        uint chunkIdx = (uint)s.Chunk;
        if (chunkIdx >= (uint)chunks.Length)
        {
            value = default;
            handle = default;
            return false;
        }
        byte[]? buf = Volatile.Read(ref chunks[chunkIdx].Buffer);
        int offset = s.Offset;
        if (buf is null || offset < 0 || (ulong)(uint)offset + (ulong)(uint)prefixSize > (ulong)(uint)buf.Length)
        {
            value = default;
            handle = default;
            return false;
        }
        value = Unsafe.ReadUnaligned<T>(ref buf[offset]);
        handle = new ChunkHandle(slot, s.Generation);
        return true;
    }

    /// <summary>
    /// Best-effort lock-free scan of the leading <typeparamref name="T"/> header of all live entries for heuristic
    /// passes (e.g. popularity threshold). Takes no locks; inaccuracies from concurrent mutations are benign.
    /// </summary>
    public void ScanPrefixUnsynchronized<T, TState>(TState state, Action<T, TState> visitor) where T : unmanaged
    {
        Slot[] slots = Volatile.Read(ref _slots);
        int hw = Math.Min(Volatile.Read(ref _slotHighWater), slots.Length);
        Chunk[] chunks = Volatile.Read(ref _chunks);
        int prefixSize = Unsafe.SizeOf<T>();

        for (int i = 0; i < hw; i++)
        {
            Slot s = slots[i];
            if (s.Length < prefixSize || s.Chunk == NoChunk) continue;
            uint chunkIdx = (uint)s.Chunk;
            if (chunkIdx >= (uint)chunks.Length) continue;
            byte[]? buf = Volatile.Read(ref chunks[chunkIdx].Buffer);
            int offset = s.Offset;
            if (buf is null || offset < 0 || (ulong)(uint)offset + (ulong)(uint)prefixSize > (ulong)(uint)buf.Length) continue;
            visitor(Unsafe.ReadUnaligned<T>(ref buf[offset]), state);
        }
    }

    /// <summary>
    /// Returns the underlying chunk array, offset, and length of an entry. Intended for immutable snapshot readers.
    /// </summary>
    public ArraySegment<byte> GetSegment(ChunkHandle handle)
    {
        ref Slot s = ref GetSlot(handle);
        return s.Length == 0 ? ArraySegment<byte>.Empty : new ArraySegment<byte>(_chunks[s.Chunk].Buffer!, s.Offset, s.Length);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private ReadOnlySpan<byte> GetSpanUnlocked(ChunkHandle handle)
    {
        ref Slot s = ref GetSlot(handle);
        return s.Length == 0 ? default : new ReadOnlySpan<byte>(_chunks[s.Chunk].Buffer, s.Offset, s.Length);
    }

    // ---- Compact & Trim ----

    /// <summary>
    /// Acquires the write lock, copies live entries out of every chunk whose dead fraction is at least
    /// <paramref name="minDeadFraction"/> into new (pooled) chunks, and returns the old chunks to <see cref="Pool"/>.
    /// Chunks with no live entries are always released. All live <see cref="ChunkHandle"/> values remain valid.
    /// </summary>
    /// <param name="minDeadFraction">0 compacts every chunk with dead bytes; 1 releases only empty chunks.</param>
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
                int dead = c.Used - c.LiveBytes;
                if (dead == 0) continue;
                bool full = c.Used == c.Buffer.Length;
                double fraction = (double)dead / (full ? c.Buffer.Length : c.Used);
                if (fraction < minDeadFraction) continue;
                source ??= new bool[_chunkHighWater];
                source[i] = true;
                c.Retired = true;
                any = true;
            }

            if (any)
            {
                if (_current != NoChunk && source![_current]) _current = NoChunk;

                for (int i = 0; i < _slotHighWater; i++)
                {
                    ref Slot s = ref _slots[i];
                    if (s.Length <= 0 || s.Chunk >= source!.Length || !source[s.Chunk]) continue;
                    int from = s.Chunk;
                    ReadOnlySpan<byte> bytes = new(_chunks[from].Buffer, s.Offset, s.Length);
                    Span<byte> target = Reserve(s.Length, out int chunk, out int offset);
                    bytes.CopyTo(target);
                    ref Chunk fc = ref _chunks[from];
                    fc.LiveBytes -= s.Length;
                    fc.LiveCount--;
                    ref Chunk tc = ref _chunks[chunk];
                    tc.LiveBytes += s.Length;
                    tc.LiveCount++;
                    s.Chunk = chunk;
                    s.Offset = offset;
                }

                for (int i = 0; i < source!.Length; i++)
                {
                    if (!source[i]) continue;
                    Debug.Assert(_chunks[i].LiveCount == 0 && _chunks[i].LiveBytes == 0);
                    ReleaseChunk(i);
                }
            }

            TrimChunkTable();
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
            while (high > 0 && _slots[high - 1].Length == FreeMarker) high--;
            if (high == _slotHighWater && _slots.Length == high) return;

            int maxTrimmedGeneration = _trimmedGenerationFloor;
            for (int i = high; i < _slotHighWater; i++) maxTrimmedGeneration = Math.Max(maxTrimmedGeneration, _slots[i].Generation);
            _trimmedGenerationFloor = maxTrimmedGeneration;

            Array.Resize(ref _slots, high);
            _slotHighWater = high;
            _freeSlot = -1;
            for (int i = high - 1; i >= 0; i--)
            {
                if (_slots[i].Length != FreeMarker) continue;
                _slots[i].Offset = _freeSlot;
                _freeSlot = i;
            }
            _version++;
        }
        finally
        {
            _lock?.Exit();
        }
    }

    // ---- Enumerate ----

    /// <summary>
    /// Enumerates all live handles in slot order. Hold <see cref="EnterReadLock"/> (or ensure no concurrent mutations)
    /// while enumerating.
    /// </summary>
    public Enumerator GetEnumerator() => new(this);
    IEnumerator<ChunkHandle> IEnumerable<ChunkHandle>.GetEnumerator() => GetEnumerator();
    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    /// <summary>A struct enumerator over live handles.</summary>
    public struct Enumerator : IEnumerator<ChunkHandle>
    {
        private readonly ChunkedByteStore _store;
        private readonly int _version;
        private int _index;

        internal Enumerator(ChunkedByteStore store)
        {
            _store = store;
            _version = store._version;
            _index = -1;
        }

        public ChunkHandle Current { get; private set; }
        readonly object IEnumerator.Current => Current;

        public bool MoveNext()
        {
            if (_version != _store._version) throw new InvalidOperationException("The store changed during enumeration.");
            Slot[] slots = _store._slots;
            while (++_index < _store._slotHighWater)
            {
                if (slots[_index].Length == FreeMarker) continue;
                Current = new ChunkHandle(_index, slots[_index].Generation);
                return true;
            }
            Current = default;
            return false;
        }

        public void Reset()
        {
            _index = -1;
            Current = default;
        }

        public readonly void Dispose() { }
    }

    // ---- Diagnostics ----

    /// <summary>
    /// Checks every internal invariant under the read lock and throws <see cref="InvalidOperationException"/> on the
    /// first violation. For tests and diagnostics.
    /// </summary>
    public void Validate()
    {
        _lock?.Enter();
        try
        {
            int count = 0;
            long live = 0;
            var chunkLive = new long[_chunkHighWater];
            var chunkCount = new int[_chunkHighWater];
            for (int i = 0; i < _slotHighWater; i++)
            {
                ref Slot s = ref _slots[i];
                if (s.Length == FreeMarker) continue;
                if (s.Generation == 0) Fail($"Slot {i} is live with generation 0.");
                if (s.Length < 0) Fail($"Slot {i} has length {s.Length}.");
                count++;
                live += s.Length;
                if (s.Length == 0)
                {
                    if (s.Chunk != NoChunk) Fail($"Empty slot {i} refers to chunk {s.Chunk}.");
                    continue;
                }
                if ((s.Offset & _alignmentMask) != 0) Fail($"Slot {i} offset {s.Offset} is not aligned to {_alignment}.");
                if ((uint)s.Chunk >= (uint)_chunkHighWater) Fail($"Slot {i} refers to chunk {s.Chunk} out of range.");
                ref Chunk c = ref _chunks[s.Chunk];
                if (c.Buffer is null) Fail($"Slot {i} refers to released chunk {s.Chunk}.");
                if (s.Offset < 0 || s.Offset + (long)s.Length > c.Used) Fail($"Slot {i} range {s.Offset}+{s.Length} is outside the used part {c.Used} of chunk {s.Chunk}.");
                chunkLive[s.Chunk] += s.Length;
                chunkCount[s.Chunk]++;
            }
            if (count != _count) Fail($"Count {_count} differs from {count} live slots.");
            if (live != _liveBytes) Fail($"LiveBytes {_liveBytes} differs from {live}.");

            var ranges = new List<(int Chunk, int Offset, int Length)>(count);
            for (int i = 0; i < _slotHighWater; i++)
            {
                ref Slot s = ref _slots[i];
                if (s.Length > 0) ranges.Add((s.Chunk, s.Offset, s.Length));
            }
            ranges.Sort();
            for (int i = 1; i < ranges.Count; i++)
            {
                if (ranges[i].Chunk == ranges[i - 1].Chunk && ranges[i - 1].Offset + ranges[i - 1].Length > ranges[i].Offset)
                    Fail($"Values overlap in chunk {ranges[i].Chunk} at offset {ranges[i].Offset}.");
            }

            long allocated = 0;
            int buffers = 0, released = 0;
            for (int i = 0; i < _chunkHighWater; i++)
            {
                ref Chunk c = ref _chunks[i];
                if (c.Buffer is null)
                {
                    released++;
                    if (chunkCount[i] != 0) Fail($"Released chunk {i} has live values.");
                    if (i == _current) Fail("The current chunk is released.");
                    continue;
                }
                buffers++;
                allocated += c.Buffer.Length;
                if (c.LiveBytes != chunkLive[i]) Fail($"Chunk {i} LiveBytes {c.LiveBytes} differs from {chunkLive[i]}.");
                if (c.LiveCount != chunkCount[i]) Fail($"Chunk {i} LiveCount {c.LiveCount} differs from {chunkCount[i]}.");
                if (c.Used < 0 || c.Used > c.Buffer.Length) Fail($"Chunk {i} Used {c.Used} is out of range.");
                if (c.Buffer.Length > _chunkSize && !c.Retired) Fail($"Dedicated chunk {i} takes appends.");
            }
            for (int i = _chunkHighWater; i < _chunks.Length; i++)
            {
                if (_chunks[i].Buffer is not null) Fail($"Chunk {i} above the high-water mark has a buffer.");
            }
            if (_current != NoChunk && ((uint)_current >= (uint)_chunkHighWater || _chunks[_current].Retired))
                Fail($"The current chunk {_current} is not usable.");
            if (allocated != _allocatedBytes) Fail($"AllocatedBytes {_allocatedBytes} differs from {allocated}.");
            if (buffers != _bufferCount) Fail($"ChunkCount {_bufferCount} differs from {buffers}.");
            if (released != _freeChunkCount) Fail($"Released chunk count {_freeChunkCount} differs from {released}.");

            int free = 0;
            var seen = new bool[_slotHighWater];
            for (int i = _freeSlot; i != -1; i = _slots[i].Offset)
            {
                if ((uint)i >= (uint)_slotHighWater) Fail($"Free list entry {i} is out of range.");
                if (seen[i]) Fail($"Free list has a cycle at {i}.");
                seen[i] = true;
                if (_slots[i].Length != FreeMarker) Fail($"Free list entry {i} is live.");
                free++;
            }
            if (free + count != _slotHighWater) Fail($"Free list has {free} slots; expected {_slotHighWater - count}.");

            static void Fail(string message) => throw new InvalidOperationException(message);
        }
        finally
        {
            _lock?.Exit();
        }
    }

    public void Dispose() { }

    // ---- Internals ----

    private long DeadBytesCore()
    {
        long dead = 0;
        for (int i = 0; i < _chunkHighWater; i++)
        {
            ref Chunk c = ref _chunks[i];
            if (c.Buffer is not null) dead += c.Used - c.LiveBytes;
        }
        return dead;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private bool IsLive(ChunkHandle handle)
    {
        uint slot = (uint)handle.Slot;
        if (handle.Generation == 0 || slot >= (uint)_slotHighWater) return false;
        ref Slot s = ref _slots[slot];
        return s.Generation == handle.Generation && s.Length != FreeMarker;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private ref Slot GetSlot(ChunkHandle handle)
    {
        if (!IsLive(handle)) ThrowStale(handle);
        return ref _slots[handle.Slot];
    }

    [DoesNotReturn]
    private static void ThrowStale(ChunkHandle handle) =>
        throw new ArgumentException(handle.IsDefault ? "The handle is default." : "The handle was removed.", nameof(handle));

    private int AllocateSlot()
    {
        int slot;
        if (_freeSlot != -1)
        {
            slot = _freeSlot;
            _freeSlot = _slots[slot].Offset;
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
        s.Offset = 0;
        s.Length = 0;
        return slot;
    }

    private void Commit(ref Slot s, int chunk, int offset, int length)
    {
        s.Chunk = chunk;
        s.Offset = offset;
        s.Length = length;
        if (chunk != NoChunk)
        {
            ref Chunk c = ref _chunks[chunk];
            c.LiveBytes += length;
            c.LiveCount++;
        }
        _liveBytes += length;
        _count++;
        _version++;
    }

    private void ReleaseSlot(int slot)
    {
        ReleaseSlotNoChain(ref _slots[slot]);
        _slots[slot].Offset = _freeSlot;
        _freeSlot = slot;
    }

    private static void ReleaseSlotNoChain(ref Slot s)
    {
        s.Length = FreeMarker;
        s.Chunk = NoChunk;
        s.Offset = -1;
    }

    private void ReleaseBytes(ref Slot s)
    {
        if (s.Length <= 0) return;
        int chunk = s.Chunk;
        ref Chunk c = ref _chunks[chunk];
        c.LiveBytes -= s.Length;
        c.LiveCount--;
        _liveBytes -= s.Length;
        s.Length = 0;
        s.Chunk = NoChunk;
        if (c.LiveCount == 0 && chunk != _current) ReleaseChunk(chunk);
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
        if (chunk == _current) _current = NoChunk;
        if (buf.Length == _chunkSize) _pool.Return(buf);
    }

    private void TrimChunkTable()
    {
        while (_chunkHighWater > 0 && _chunks[_chunkHighWater - 1].Buffer is null)
        {
            _chunkHighWater--;
            _freeChunkCount--;
        }
    }

    private Span<byte> Reserve(int length, out int chunk, out int offset)
    {
        Debug.Assert(length > 0);
        if (length > _chunkSize)
        {
            chunk = NewChunk(length, retired: true);
            ref Chunk d = ref _chunks[chunk];
            d.Used = length;
            offset = 0;
            return d.Buffer.AsSpan(0, length);
        }

        if (_current != NoChunk)
        {
            ref Chunk c = ref _chunks[_current];
            int aligned = (c.Used + _alignmentMask) & ~_alignmentMask;
            if (aligned >= 0 && c.Buffer!.Length - aligned >= length)
            {
                chunk = _current;
                offset = aligned;
                c.Used = aligned + length;
                return c.Buffer.AsSpan(offset, length);
            }
            int old = _current;
            _current = NoChunk;
            if (c.LiveCount == 0) ReleaseChunk(old);
        }

        _current = NewChunk(_chunkSize, retired: false);
        ref Chunk n = ref _chunks[_current];
        chunk = _current;
        offset = 0;
        n.Used = length;
        return n.Buffer.AsSpan(0, length);
    }

    private int NewChunk(int size, bool retired)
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
        byte[] buffer = size == _chunkSize ? _pool.Rent() : GC.AllocateUninitializedArray<byte>(size);
        _chunks[index] = new Chunk { Buffer = buffer, Retired = retired };
        _allocatedBytes += size;
        _bufferCount++;
        return index;
    }
}
