using System.Collections;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Tedd.DNS;

/// <summary>
/// A type-safe, stable reference to one <typeparamref name="T"/> struct in a <see cref="ChunkedStructStore{T}"/>.
/// The handle stays valid across <see cref="ChunkedStructStore{T}.Compact(double)"/> and becomes stale after removal.
/// </summary>
[StructLayout(LayoutKind.Auto)]
public readonly struct ChunkHandle<T> : IEquatable<ChunkHandle<T>> where T : unmanaged
{
    internal readonly ChunkHandle Inner;

    internal ChunkHandle(ChunkHandle inner) => Inner = inner;

    /// <summary>True for the default value, which never refers to an entry.</summary>
    public bool IsDefault => Inner.IsDefault;

    public bool Equals(ChunkHandle<T> other) => Inner.Equals(other.Inner);
    public override bool Equals(object? obj) => obj is ChunkHandle<T> other && Equals(other);
    public override int GetHashCode() => Inner.GetHashCode();
    public override string ToString() => IsDefault ? $"ChunkHandle<{typeof(T).Name}>(default)" : $"ChunkHandle<{typeof(T).Name}>({Inner.Slot}:{Inner.Generation})";
    public static bool operator ==(ChunkHandle<T> left, ChunkHandle<T> right) => left.Equals(right);
    public static bool operator !=(ChunkHandle<T> left, ChunkHandle<T> right) => !left.Equals(right);
}

/// <summary>A delegate that mutates a stored <typeparamref name="T"/> struct in place under the write lock.</summary>
public delegate void StructUpdateAction<T>(ref T value) where T : unmanaged;

/// <summary>A delegate that mutates a stored <typeparamref name="T"/> struct in place with state under the write lock.</summary>
public delegate void StructUpdateAction<T, in TState>(ref T value, TState state) where T : unmanaged;

/// <summary>
/// Keeps many fixed-size unmanaged <typeparamref name="T"/> structs in large pooled <see cref="byte"/> arrays ("chunks")
/// by piggybacking on <see cref="ChunkedByteStore"/>. Provides aligned storage, stable handles across compaction,
/// shared chunk pooling, and reader-writer locking during compaction.
/// </summary>
public sealed class ChunkedStructStore<T> : IEnumerable<ChunkHandle<T>>, IDisposable where T : unmanaged
{
    private static readonly int s_itemSize = Unsafe.SizeOf<T>();
    private static readonly int s_alignment = ComputeAlignment(s_itemSize);

    private readonly ChunkedByteStore _store;

    /// <summary>Creates a struct store with its own chunk pool.</summary>
    /// <param name="chunkSize">The size of a normal chunk in bytes. Must be at least <c>sizeof(T)</c>.</param>
    /// <param name="initialCapacity">The number of slots to preallocate.</param>
    /// <param name="maxPooledChunks">Maximum released chunks retained for reuse (0 disables pooling).</param>
    public ChunkedStructStore(
        int chunkSize = ByteChunkPool.DefaultChunkSize,
        int initialCapacity = 0,
        int maxPooledChunks = ByteChunkPool.DefaultMaxPooled)
        : this(new ByteChunkPool(chunkSize, maxPooledChunks), initialCapacity)
    {
    }

    /// <summary>Creates a struct store backed by a shared <see cref="ByteChunkPool"/>.</summary>
    /// <param name="pool">The shared chunk pool. Its <see cref="ByteChunkPool.ChunkSize"/> must be at least the alignment of <typeparamref name="T"/>.</param>
    /// <param name="initialCapacity">The number of slots to preallocate.</param>
    public ChunkedStructStore(ByteChunkPool pool, int initialCapacity = 0)
    {
        ArgumentNullException.ThrowIfNull(pool);
        int alignment = Math.Min(s_alignment, (int)BitOperations.RoundUpToPowerOf2((uint)Math.Max(1, Math.Min(pool.ChunkSize, s_alignment))));
        if (alignment > pool.ChunkSize) alignment = 1;
        _store = new ChunkedByteStore(pool, initialCapacity, alignment);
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

    /// <summary>The byte alignment used for stored structs.</summary>
    public int Alignment => _store.Alignment;

    /// <summary>The chunk pool shared by this store.</summary>
    public ByteChunkPool Pool => _store.Pool;

    /// <summary>The size of a normal chunk in bytes.</summary>
    public int ChunkSize => _store.ChunkSize;

    /// <summary>The number of live structs in the store.</summary>
    public int Count => _store.Count;

    /// <summary>The number of active chunk arrays currently held by the store.</summary>
    public int ChunkCount => _store.ChunkCount;

    /// <summary>Total bytes of active chunk arrays held by the store.</summary>
    public long AllocatedBytes => _store.AllocatedBytes;

    /// <summary>Total bytes of live structs in the store.</summary>
    public long LiveBytes => _store.LiveBytes;

    /// <summary>Dead bytes in active chunks that compaction can reclaim.</summary>
    public long DeadBytes => _store.DeadBytes;

    /// <summary>The size of the slot table.</summary>
    public int SlotCapacity => _store.SlotCapacity;

    // ---- Lock Scopes ----

    /// <summary>Enters the read lock, blocking <see cref="Compact(double)"/> and mutations until disposed.</summary>
    public ChunkedByteStore.ReadLockScope EnterReadLock() => _store.EnterReadLock();

    /// <summary>Enters the exclusive write lock, blocking readers and other writers until disposed.</summary>
    public ChunkedByteStore.WriteLockScope EnterWriteLock() => _store.EnterWriteLock();

    // ---- Add / Set / Update / Remove ----

    /// <summary>Adds a struct to the store and returns its stable handle. Thread-safe.</summary>
    public ChunkHandle<T> Add(in T value)
    {
        ReadOnlySpan<byte> bytes = MemoryMarshal.AsBytes(MemoryMarshal.CreateReadOnlySpan(in value, 1));
        return new ChunkHandle<T>(_store.Add(bytes));
    }

    /// <summary>Replaces the struct at <paramref name="handle"/> in place. Thread-safe.</summary>
    public void Set(ChunkHandle<T> handle, in T value)
    {
        ReadOnlySpan<byte> bytes = MemoryMarshal.AsBytes(MemoryMarshal.CreateReadOnlySpan(in value, 1));
        _store.Set(handle.Inner, bytes);
    }

    /// <summary>Mutates the struct at <paramref name="handle"/> in place under the write lock. Returns false if the handle is stale. Thread-safe.</summary>
    public bool TryUpdate(ChunkHandle<T> handle, StructUpdateAction<T> updater)
    {
        ArgumentNullException.ThrowIfNull(updater);
        using (_store.EnterWriteLock())
        {
            if (!_store.TryGetSpan(handle.Inner, out _)) return false;
            Span<byte> bytes = _store.GetMutableSpan(handle.Inner);
            updater(ref MemoryMarshal.AsRef<T>(bytes));
            return true;
        }
    }

    /// <summary>Mutates the struct at <paramref name="handle"/> in place with state under the write lock. Returns false if the handle is stale. Thread-safe.</summary>
    public bool TryUpdate<TState>(ChunkHandle<T> handle, TState state, StructUpdateAction<T, TState> updater)
    {
        ArgumentNullException.ThrowIfNull(updater);
        using (_store.EnterWriteLock())
        {
            if (!_store.TryGetSpan(handle.Inner, out _)) return false;
            Span<byte> bytes = _store.GetMutableSpan(handle.Inner);
            updater(ref MemoryMarshal.AsRef<T>(bytes), state);
            return true;
        }
    }

    /// <summary>Removes the struct at <paramref name="handle"/>. Returns false if default or stale. Thread-safe.</summary>
    public bool Remove(ChunkHandle<T> handle) => _store.Remove(handle.Inner);

    /// <summary>Removes all structs and returns all standard chunks to <see cref="Pool"/>. Thread-safe.</summary>
    public void Clear() => _store.Clear();

    // ---- Read ----

    /// <summary>True if <paramref name="handle"/> refers to a live struct. Thread-safe.</summary>
    public bool Contains(ChunkHandle<T> handle) => _store.Contains(handle.Inner);

    /// <summary>Returns a copy of the struct at <paramref name="handle"/> under the read lock. Thread-safe.</summary>
    public T Get(ChunkHandle<T> handle)
    {
        using (_store.EnterReadLock())
            return MemoryMarshal.AsRef<T>(_store.GetSpan(handle.Inner));
    }

    /// <summary>Copies the struct at <paramref name="handle"/> into <paramref name="value"/> under the read lock. Returns false if stale. Thread-safe.</summary>
    public bool TryGet(ChunkHandle<T> handle, out T value)
    {
        using (_store.EnterReadLock())
        {
            if (!_store.TryGetSpan(handle.Inner, out ReadOnlySpan<byte> span))
            {
                value = default;
                return false;
            }
            value = MemoryMarshal.AsRef<T>(span);
            return true;
        }
    }

    /// <summary>
    /// Returns a zero-copy read-only reference to the stored struct. Caller MUST hold <see cref="EnterReadLock"/> (or
    /// guarantee no concurrent mutations/compaction) for the lifetime of the reference.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public ref readonly T GetRef(ChunkHandle<T> handle) => ref MemoryMarshal.AsRef<T>(_store.GetSpan(handle.Inner));

    /// <summary>
    /// Attempts to return a zero-copy read-only reference to the stored struct. Caller MUST hold
    /// <see cref="EnterReadLock"/> (or guarantee no concurrent mutations/compaction) for the lifetime of the reference.
    /// When <paramref name="found"/> is false, the returned reference is a null reference and must not be dereferenced.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public ref readonly T TryGetRef(ChunkHandle<T> handle, out bool found)
    {
        if (_store.TryGetSpan(handle.Inner, out ReadOnlySpan<byte> span))
        {
            found = true;
            return ref MemoryMarshal.AsRef<T>(span);
        }
        found = false;
        return ref Unsafe.NullRef<T>();
    }

    /// <summary>
    /// Returns a zero-copy mutable reference to the stored struct. Caller MUST hold <see cref="EnterWriteLock"/> for
    /// the lifetime of the reference.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public ref T GetMutableRef(ChunkHandle<T> handle) => ref MemoryMarshal.AsRef<T>(_store.GetMutableSpan(handle.Inner));

    // ---- Compact & Maintenance ----

    /// <summary>
    /// Locks exclusively, compacts chunks whose dead fraction is at least <paramref name="minDeadFraction"/> into
    /// pooled chunks, and returns freed chunks to <see cref="Pool"/>. All live handles remain valid.
    /// </summary>
    public long Compact(double minDeadFraction = 0.0) => _store.Compact(minDeadFraction);

    /// <summary>Shrinks the slot table to the highest slot in use. Thread-safe.</summary>
    public void TrimExcess() => _store.TrimExcess();

    /// <summary>Validates all internal invariants under the read lock.</summary>
    public void Validate() => _store.Validate();

    public void Dispose() => _store.Dispose();

    // ---- Enumerate ----

    /// <summary>Enumerates all live handles in slot order. Hold <see cref="EnterReadLock"/> during concurrent use.</summary>
    public Enumerator GetEnumerator() => new(_store.GetEnumerator());
    IEnumerator<ChunkHandle<T>> IEnumerable<ChunkHandle<T>>.GetEnumerator() => GetEnumerator();
    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    /// <summary>A struct enumerator over live handles.</summary>
    public struct Enumerator : IEnumerator<ChunkHandle<T>>
    {
        private ChunkedByteStore.Enumerator _inner;

        internal Enumerator(ChunkedByteStore.Enumerator inner) => _inner = inner;

        public readonly ChunkHandle<T> Current => new(_inner.Current);
        readonly object IEnumerator.Current => Current;
        public bool MoveNext() => _inner.MoveNext();
        public void Reset() => _inner.Reset();
        public readonly void Dispose() => _inner.Dispose();
    }
}
