using System.Buffers;
using System.Collections;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Unicode;

namespace Tedd.DNS;

/// <summary>
/// A stable reference to one string in a <see cref="Utf8StringStore"/>. The handle stays valid when the store
/// compacts. After <see cref="Utf8StringStore.Remove"/> the handle is stale, and the store rejects it, also when the
/// slot holds a new string. The default value is never valid. A handle is only meaningful for the store that
/// created it; the store does not detect a handle of another store.
/// </summary>
[StructLayout(LayoutKind.Auto)]
public readonly struct Utf8StringHandle : IEquatable<Utf8StringHandle>
{
    internal readonly ChunkHandle Inner;

    internal Utf8StringHandle(ChunkHandle inner) => Inner = inner;

    internal int Slot => Inner.Slot;
    internal int Generation => Inner.Generation;

    /// <summary>True for the default value, which never refers to a string. False does not mean that the string is still in the store.</summary>
    public bool IsDefault => Inner.IsDefault;

    public bool Equals(Utf8StringHandle other) => Inner.Equals(other.Inner);
    public override bool Equals(object? obj) => obj is Utf8StringHandle other && Equals(other);
    public override int GetHashCode() => Inner.GetHashCode();
    public override string ToString() => IsDefault ? "Utf8StringHandle(default)" : $"Utf8StringHandle({Slot}:{Generation})";
    public static bool operator ==(Utf8StringHandle left, Utf8StringHandle right) => left.Equals(right);
    public static bool operator !=(Utf8StringHandle left, Utf8StringHandle right) => !left.Equals(right);
}

/// <summary>
/// Keeps many strings as UTF-8 bytes in large shared byte arrays ("chunks") instead of one <see cref="string"/>
/// object per value. Each value is addressed by a <see cref="Utf8StringHandle"/>. Backed by <see cref="ChunkedByteStore"/>
/// and <see cref="ByteChunkPool"/>, so it shares the same chunk pooling, compaction, and read/write locking machinery.
/// </summary>
/// <remarks>
/// <para>
/// All stored values are valid UTF-8. Add and Set reject invalid UTF-8 and lone UTF-16 surrogates.
/// </para>
/// <para>
/// Thread safety: mutating operations (<see cref="Add(ReadOnlySpan{char})"/>, <see cref="Set(Utf8StringHandle, ReadOnlySpan{char})"/>,
/// <see cref="Remove"/>, <see cref="Compact(double)"/>, <see cref="Clear"/>, <see cref="TrimExcess"/>) acquire the
/// underlying store's write lock. For concurrent reads while mutations or compaction may run, wrap zero-copy span reads
/// in <c>using (store.EnterReadLock())</c>. On an immutable snapshot store, concurrent reads need no lock.
/// </para>
/// </remarks>
public sealed class Utf8StringStore : IEnumerable<Utf8StringHandle>, IDisposable
{
    /// <summary>The default chunk size: 8 MiB.</summary>
    public const int DefaultChunkSize = ChunkedByteStore.DefaultChunkSize;

    private const int StackLimit = 512;

    private static readonly UTF8Encoding s_strictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly ChunkedByteStore _store;

    /// <summary>Creates a store.</summary>
    /// <param name="chunkSize">The size of a normal chunk in bytes. Small values are for tests.</param>
    /// <param name="initialCapacity">The number of slots to allocate before the first Add.</param>
    public Utf8StringStore(int chunkSize = DefaultChunkSize, int initialCapacity = 0)
        : this(new ByteChunkPool(chunkSize, ByteChunkPool.DefaultMaxPooled), initialCapacity)
    {
    }

    /// <summary>Creates a store backed by a shared <see cref="ByteChunkPool"/>.</summary>
    /// <param name="pool">The shared chunk pool.</param>
    /// <param name="initialCapacity">The number of slots to allocate before the first Add.</param>
    public Utf8StringStore(ByteChunkPool pool, int initialCapacity = 0)
    {
        ArgumentNullException.ThrowIfNull(pool);
        _store = new ChunkedByteStore(pool, initialCapacity, alignment: 1);
    }

    /// <summary>The chunk pool used by this store.</summary>
    public ByteChunkPool Pool => _store.Pool;

    /// <summary>The size of a normal chunk in bytes.</summary>
    public int ChunkSize => _store.ChunkSize;

    /// <summary>The number of strings in the store.</summary>
    public int Count => _store.Count;

    /// <summary>The number of byte arrays that the store holds now.</summary>
    public int ChunkCount => _store.ChunkCount;

    /// <summary>The total size of all byte arrays that the store holds now.</summary>
    public long AllocatedBytes => _store.AllocatedBytes;

    /// <summary>The UTF-8 bytes of all strings in the store.</summary>
    public long LiveBytes => _store.LiveBytes;

    /// <summary>Bytes of removed or replaced strings that compaction can reclaim.</summary>
    public long DeadBytes => _store.DeadBytes;

    /// <summary>The size of the slot table, which grows with the largest number of strings held at one time.</summary>
    public int SlotCapacity => _store.SlotCapacity;

    /// <summary>Enters the read lock, blocking <see cref="Compact(double)"/> and mutations until disposed.</summary>
    public ChunkedByteStore.ReadLockScope EnterReadLock() => _store.EnterReadLock();

    /// <summary>Enters the exclusive write lock.</summary>
    public ChunkedByteStore.WriteLockScope EnterWriteLock() => _store.EnterWriteLock();

    // ---- Add ----

    /// <summary>Adds a string. Encodes it as UTF-8 directly into a chunk; allocates no string.</summary>
    /// <exception cref="ArgumentException">The text contains a lone surrogate.</exception>
    public Utf8StringHandle Add(ReadOnlySpan<char> value)
    {
        int byteCount = GetUtf8ByteCount(value);
        ChunkHandle handle = byteCount == 0
            ? _store.Add(ReadOnlySpan<byte>.Empty)
            : _store.Add(byteCount, value, static (dst, src) =>
            {
                int written = s_strictUtf8.GetBytes(src, dst);
                Debug.Assert(written == dst.Length);
            });
        return new Utf8StringHandle(handle);
    }

    /// <summary>Adds a string.</summary>
    public Utf8StringHandle Add(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return Add(value.AsSpan());
    }

    /// <summary>Adds a string given as UTF-8 bytes. The bytes are copied.</summary>
    /// <exception cref="ArgumentException">The bytes are not valid UTF-8.</exception>
    public Utf8StringHandle Add(ReadOnlySpan<byte> utf8)
    {
        if (!Utf8.IsValid(utf8)) throw new ArgumentException("The bytes are not valid UTF-8.", nameof(utf8));
        return new Utf8StringHandle(_store.Add(utf8));
    }

    // ---- Set ----

    /// <summary>
    /// Replaces the value of a handle. The handle stays the same. A value that is not longer than the old value is
    /// written in place; a longer value moves to new space.
    /// </summary>
    public void Set(Utf8StringHandle handle, ReadOnlySpan<char> value)
    {
        if (!_store.Contains(handle.Inner))
            throw new ArgumentException(handle.IsDefault ? "The handle is default." : "The handle was removed.", nameof(handle));
        int byteCount = GetUtf8ByteCount(value);
        if (byteCount == 0)
        {
            _store.Set(handle.Inner, ReadOnlySpan<byte>.Empty);
            return;
        }
        _store.Set(handle.Inner, byteCount, value, static (dst, src) =>
        {
            int written = s_strictUtf8.GetBytes(src, dst);
            Debug.Assert(written == dst.Length);
        });
    }

    /// <summary>Replaces the value of a handle with UTF-8 bytes.</summary>
    public void Set(Utf8StringHandle handle, ReadOnlySpan<byte> utf8)
    {
        if (!_store.Contains(handle.Inner))
            throw new ArgumentException(handle.IsDefault ? "The handle is default." : "The handle was removed.", nameof(handle));
        if (!Utf8.IsValid(utf8)) throw new ArgumentException("The bytes are not valid UTF-8.", nameof(utf8));
        _store.Set(handle.Inner, utf8);
    }

    // ---- Remove ----

    /// <summary>Removes a string. Returns false when the handle is default or stale.</summary>
    public bool Remove(Utf8StringHandle handle) => _store.Remove(handle.Inner);

    /// <summary>Removes all strings and releases all chunks. All handles become stale.</summary>
    public void Clear() => _store.Clear();

    // ---- Read ----

    /// <summary>True when the handle refers to a string in the store.</summary>
    public bool Contains(Utf8StringHandle handle) => _store.Contains(handle.Inner);

    /// <summary>The UTF-8 bytes of a string. See the class remarks for the lifetime of the span.</summary>
    /// <exception cref="ArgumentException">The handle is default or stale.</exception>
    public ReadOnlySpan<byte> GetUtf8(Utf8StringHandle handle) => _store.GetSpan(handle.Inner);

    /// <summary>
    /// The location of the UTF-8 bytes of a string: the chunk array, offset and length. For a store that does not change
    /// any more (a snapshot), a caller can keep the segment and skip the handle lookup on each read.
    /// The caller must not write to the array.
    /// </summary>
    public ArraySegment<byte> GetUtf8Segment(Utf8StringHandle handle) => _store.GetSegment(handle.Inner);

    /// <summary>The UTF-8 bytes of a string, or false when the handle is default or stale.</summary>
    public bool TryGetUtf8(Utf8StringHandle handle, out ReadOnlySpan<byte> utf8) => _store.TryGetSpan(handle.Inner, out utf8);

    /// <summary>The length in UTF-8 bytes.</summary>
    public int GetByteLength(Utf8StringHandle handle) => _store.GetLength(handle.Inner);

    /// <summary>The length in UTF-16 chars, which is the length of the string from <see cref="GetString"/>.</summary>
    public int GetCharCount(Utf8StringHandle handle) => Encoding.UTF8.GetCharCount(GetUtf8(handle));

    /// <summary>Decodes the string into a char buffer. Returns false when the buffer is too small; the buffer content is then undefined.</summary>
    public bool TryCopyTo(Utf8StringHandle handle, Span<char> destination, out int charsWritten)
    {
        ReadOnlySpan<byte> utf8 = GetUtf8(handle);
        OperationStatus status = Utf8.ToUtf16(utf8, destination, out _, out charsWritten, replaceInvalidSequences: false);
        if (status == OperationStatus.Done) return true;
        charsWritten = 0;
        return false;
    }

    /// <summary>Allocates a <see cref="string"/>. Use it only at the edge: display, logs, and APIs that need a string.</summary>
    public string GetString(Utf8StringHandle handle) => Encoding.UTF8.GetString(GetUtf8(handle));

    // ---- Compare and hash ----

    /// <summary>Ordinal equality with UTF-8 bytes.</summary>
    public bool Equals(Utf8StringHandle handle, ReadOnlySpan<byte> utf8) => GetUtf8(handle).SequenceEqual(utf8);

    /// <summary>Ordinal equality with text. Allocates nothing.</summary>
    public bool Equals(Utf8StringHandle handle, ReadOnlySpan<char> value)
    {
        ReadOnlySpan<byte> stored = GetUtf8(handle);
        if (stored.Length < value.Length || stored.Length > value.Length * 3L) return false;
        return Utf8EqualsUtf16(stored, value);
    }

    /// <summary>Equality of two stored strings.</summary>
    public bool Equals(Utf8StringHandle a, Utf8StringHandle b) => GetUtf8(a).SequenceEqual(GetUtf8(b));

    /// <summary>ASCII case-insensitive equality with UTF-8 bytes (RFC 4343 rules for domain names). Non-ASCII bytes compare exactly.</summary>
    public bool EqualsIgnoreAsciiCase(Utf8StringHandle handle, ReadOnlySpan<byte> utf8)
    {
        ReadOnlySpan<byte> stored = GetUtf8(handle);
        if (stored.Length != utf8.Length) return false;
        for (int i = 0; i < stored.Length; i++)
        {
            if (!AsciiFoldEquals(stored[i], utf8[i])) return false;
        }
        return true;
    }

    /// <summary>ASCII case-insensitive equality with text. Non-ASCII chars compare exactly. Allocates nothing.</summary>
    public bool EqualsIgnoreAsciiCase(Utf8StringHandle handle, ReadOnlySpan<char> value)
    {
        ReadOnlySpan<byte> stored = GetUtf8(handle);
        if (stored.Length < value.Length || stored.Length > value.Length * 3L) return false;
        if (Ascii.IsValid(stored)) return stored.Length == value.Length && Ascii.EqualsIgnoreCase(stored, value);
        return Utf8EqualsUtf16(stored, value, ignoreAsciiCase: true);
    }

    /// <summary>A hash of the UTF-8 bytes, stable for the life of the process. Allocates nothing.</summary>
    public int GetHashCode(Utf8StringHandle handle)
    {
        var hash = new HashCode();
        hash.AddBytes(GetUtf8(handle));
        return hash.ToHashCode();
    }

    /// <summary>A hash that ignores ASCII case, consistent with <see cref="EqualsIgnoreAsciiCase(Utf8StringHandle, ReadOnlySpan{byte})"/>.</summary>
    public int GetHashCodeIgnoreAsciiCase(Utf8StringHandle handle) => HashIgnoreAsciiCase(GetUtf8(handle));

    /// <summary>The hash that <see cref="GetHashCodeIgnoreAsciiCase"/> gives for UTF-8 bytes that are not in a store.</summary>
    public static int HashIgnoreAsciiCase(ReadOnlySpan<byte> utf8)
    {
        var hash = new HashCode();
        Span<byte> lower = stackalloc byte[64];
        while (!utf8.IsEmpty)
        {
            int n = Math.Min(utf8.Length, lower.Length);
            for (int i = 0; i < n; i++)
            {
                byte b = utf8[i];
                lower[i] = (uint)(b - 'A') <= 'Z' - 'A' ? (byte)(b | 0x20) : b;
            }
            hash.AddBytes(lower[..n]);
            utf8 = utf8[n..];
        }
        return hash.ToHashCode();
    }

    // ---- Compact & Trim ----

    /// <summary>
    /// Copies the live strings out of every chunk whose dead fraction is at least <paramref name="minDeadFraction"/>
    /// into new (pooled) chunks, and releases the old chunks. Chunks without live strings are always released. Handles
    /// stay valid. Acquires the write lock for the duration of compaction.
    /// </summary>
    public long Compact(double minDeadFraction = 0.0) => _store.Compact(minDeadFraction);

    /// <summary>Shrinks the slot table to the highest slot in use.</summary>
    public void TrimExcess() => _store.TrimExcess();

    /// <summary>Checks every internal invariant and throws <see cref="InvalidOperationException"/> on the first violation.</summary>
    public void Validate() => _store.Validate();

    public void Dispose() => _store.Dispose();

    // ---- Enumerate ----

    /// <summary>Enumerates the handles of all strings, in slot order. The store must not change during enumeration.</summary>
    public Enumerator GetEnumerator() => new(_store.GetEnumerator());
    IEnumerator<Utf8StringHandle> IEnumerable<Utf8StringHandle>.GetEnumerator() => GetEnumerator();
    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    /// <summary>A struct enumerator over the live handles.</summary>
    public struct Enumerator : IEnumerator<Utf8StringHandle>
    {
        private ChunkedByteStore.Enumerator _inner;

        internal Enumerator(ChunkedByteStore.Enumerator inner) => _inner = inner;

        public readonly Utf8StringHandle Current => new(_inner.Current);
        readonly object IEnumerator.Current => Current;
        public bool MoveNext() => _inner.MoveNext();
        public void Reset() => _inner.Reset();
        public readonly void Dispose() => _inner.Dispose();
    }

    // ---- UTF-8 Helpers ----

    private static int GetUtf8ByteCount(ReadOnlySpan<char> value) => value.IsEmpty ? 0 : s_strictUtf8.GetByteCount(value);

    private static bool Utf8EqualsUtf16(ReadOnlySpan<byte> utf8, ReadOnlySpan<char> utf16, bool ignoreAsciiCase = false)
    {
        Span<char> buffer = stackalloc char[StackLimit];
        while (!utf8.IsEmpty)
        {
            OperationStatus status = Utf8.ToUtf16(utf8, buffer, out int read, out int written, replaceInvalidSequences: false, isFinalBlock: true);
            if (status is not (OperationStatus.Done or OperationStatus.DestinationTooSmall)) return false;
            if (written > utf16.Length) return false;
            ReadOnlySpan<char> decoded = buffer[..written];
            ReadOnlySpan<char> expected = utf16[..written];
            if (ignoreAsciiCase ? !EqualsFoldAscii(decoded, expected) : !decoded.SequenceEqual(expected)) return false;
            utf8 = utf8[read..];
            utf16 = utf16[written..];
        }
        return utf16.IsEmpty;
    }

    private static bool EqualsFoldAscii(ReadOnlySpan<char> a, ReadOnlySpan<char> b)
    {
        for (int i = 0; i < a.Length; i++)
        {
            if (!AsciiFoldEquals(a[i], b[i])) return false;
        }
        return true;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool AsciiFoldEquals(uint x, uint y)
    {
        if (x == y) return true;
        uint lx = x | 0x20;
        return lx == (y | 0x20) && lx - 'a' <= 'z' - 'a';
    }
}
