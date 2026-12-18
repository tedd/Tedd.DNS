using System.Buffers;
using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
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
    internal readonly int Slot;
    internal readonly int Generation;

    internal Utf8StringHandle(int slot, int generation)
    {
        Slot = slot;
        Generation = generation;
    }

    /// <summary>True for the default value, which never refers to a string. False does not mean that the string is still in the store.</summary>
    public bool IsDefault => Generation == 0;

    public bool Equals(Utf8StringHandle other) => Slot == other.Slot && Generation == other.Generation;
    public override bool Equals(object? obj) => obj is Utf8StringHandle other && Equals(other);
    public override int GetHashCode() => HashCode.Combine(Slot, Generation);
    public override string ToString() => IsDefault ? "Utf8StringHandle(default)" : $"Utf8StringHandle({Slot}:{Generation})";
    public static bool operator ==(Utf8StringHandle left, Utf8StringHandle right) => left.Equals(right);
    public static bool operator !=(Utf8StringHandle left, Utf8StringHandle right) => !left.Equals(right);
}

/// <summary>
/// Keeps many strings as UTF-8 bytes in large shared byte arrays ("chunks") instead of one <see cref="string"/>
/// object per value. Each value is addressed by a <see cref="Utf8StringHandle"/>. The store holds a constant
/// number of objects (the chunks and one slot table), independent of the number of strings.
/// </summary>
/// <remarks>
/// <para>
/// Add appends the bytes to the current chunk. When the chunk is full, the store allocates a new chunk. A value that
/// is longer than the chunk size gets a dedicated chunk of its exact length. Remove marks the bytes as dead, but does
/// not move other values. <see cref="Compact(double)"/> copies the live values out of chunks with dead bytes into
/// new chunks and releases the old chunks. Handles stay valid through compaction.
/// </para>
/// <para>
/// Span lifetime: a span from <see cref="GetUtf8"/> stays valid and unchanged until <see cref="Compact(double)"/>,
/// <see cref="Clear"/>, <see cref="Set(Utf8StringHandle, ReadOnlySpan{byte})"/> or
/// <see cref="Remove"/> of the same handle. Chunk bytes are never reused for a different value, so an old span
/// does not show torn data; it shows the old value.
/// </para>
/// <para>
/// Thread safety: concurrent reads are safe when no thread writes. Add, Set, Remove, Compact and Clear need
/// exclusive access. Use a lock or a <see cref="ReaderWriterLockSlim"/> when several threads use one store.
/// </para>
/// <para>All stored values are valid UTF-8. Add and Set reject invalid UTF-8 and lone UTF-16 surrogates.</para>
/// </remarks>
public sealed class Utf8StringStore : IEnumerable<Utf8StringHandle>
{
    /// <summary>The default chunk size: 8 MiB.</summary>
    public const int DefaultChunkSize = 8 * 1024 * 1024;

    private const int NoChunk = -1;
    private const int FreeMarker = -1;
    private const int StackLimit = 512;

    private static readonly UTF8Encoding s_strictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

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

    private readonly int _chunkSize;
    private Slot[] _slots;
    private int _slotHighWater;
    private int _freeSlot = -1;
    private Chunk[] _chunks = new Chunk[4];
    private int _chunkHighWater;
    private int _freeChunkCount; // released chunk entries below _chunkHighWater
    private int _current = NoChunk;
    private int _count;
    private long _liveBytes;
    private long _allocatedBytes;
    private int _bufferCount;
    private int _version;
    private int _trimmedGenerationFloor; // generations of slots that TrimExcess dropped stay below this value

    /// <summary>Creates a store.</summary>
    /// <param name="chunkSize">The size of a normal chunk in bytes. Small values are for tests.</param>
    /// <param name="initialCapacity">The number of slots to allocate before the first Add.</param>
    public Utf8StringStore(int chunkSize = DefaultChunkSize, int initialCapacity = 0)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(chunkSize, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(chunkSize, Array.MaxLength);
        ArgumentOutOfRangeException.ThrowIfNegative(initialCapacity);
        _chunkSize = chunkSize;
        _slots = initialCapacity == 0 ? [] : new Slot[initialCapacity];
    }

    /// <summary>The size of a normal chunk in bytes.</summary>
    public int ChunkSize => _chunkSize;

    /// <summary>The number of strings in the store.</summary>
    public int Count => _count;

    /// <summary>The number of byte arrays that the store holds now.</summary>
    public int ChunkCount => _bufferCount;

    /// <summary>The total size of all byte arrays that the store holds now.</summary>
    public long AllocatedBytes => _allocatedBytes;

    /// <summary>The UTF-8 bytes of all strings in the store.</summary>
    public long LiveBytes => _liveBytes;

    /// <summary>Bytes of removed or replaced strings that compaction can reclaim.</summary>
    public long DeadBytes
    {
        get
        {
            long dead = 0;
            for (int i = 0; i < _chunkHighWater; i++)
            {
                ref Chunk c = ref _chunks[i];
                if (c.Buffer is not null) dead += c.Used - c.LiveBytes;
            }
            return dead;
        }
    }

    /// <summary>The size of the slot table, which grows with the largest number of strings held at one time.</summary>
    public int SlotCapacity => _slots.Length;

    // ---- Add ----

    /// <summary>Adds a string. Encodes it as UTF-8 directly into a chunk; allocates no string.</summary>
    /// <exception cref="ArgumentException">The text contains a lone surrogate.</exception>
    public Utf8StringHandle Add(ReadOnlySpan<char> value)
    {
        int byteCount = GetUtf8ByteCount(value);
        int slot = AllocateSlot();
        try
        {
            if (byteCount > 0)
            {
                Span<byte> target = Reserve(byteCount, out int chunk, out int offset);
                int written = s_strictUtf8.GetBytes(value, target);
                Debug.Assert(written == byteCount);
                Commit(ref _slots[slot], chunk, offset, byteCount);
            }
            else
            {
                Commit(ref _slots[slot], NoChunk, 0, 0);
            }
        }
        catch
        {
            ReleaseSlot(slot);
            throw;
        }
        return new Utf8StringHandle(slot, _slots[slot].Generation);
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
        int slot = AllocateSlot();
        if (utf8.Length > 0)
        {
            Span<byte> target = Reserve(utf8.Length, out int chunk, out int offset);
            utf8.CopyTo(target);
            Commit(ref _slots[slot], chunk, offset, utf8.Length);
        }
        else
        {
            Commit(ref _slots[slot], NoChunk, 0, 0);
        }
        return new Utf8StringHandle(slot, _slots[slot].Generation);
    }

    // ---- Set ----

    /// <summary>
    /// Replaces the value of a handle. The handle stays the same. A value that is not longer than the old value is
    /// written in place; a longer value moves to new space.
    /// </summary>
    public void Set(Utf8StringHandle handle, ReadOnlySpan<char> value)
    {
        ref Slot s = ref GetSlot(handle);
        int byteCount = GetUtf8ByteCount(value);
        Span<byte> target = PrepareSet(ref s, byteCount);
        if (byteCount > 0)
        {
            int written = s_strictUtf8.GetBytes(value, target);
            Debug.Assert(written == byteCount);
        }
    }

    /// <summary>Replaces the value of a handle with UTF-8 bytes.</summary>
    public void Set(Utf8StringHandle handle, ReadOnlySpan<byte> utf8)
    {
        ref Slot s = ref GetSlot(handle);
        if (!Utf8.IsValid(utf8)) throw new ArgumentException("The bytes are not valid UTF-8.", nameof(utf8));
        Span<byte> target = PrepareSet(ref s, utf8.Length);
        // The source can be a span of this same value: CopyTo handles the overlap.
        utf8.CopyTo(target);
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
            // In place. The tail of the old value becomes dead bytes.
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

    // ---- Remove ----

    /// <summary>Removes a string. Returns false when the handle is default or stale.</summary>
    public bool Remove(Utf8StringHandle handle)
    {
        if (!IsLive(handle)) return false;
        ref Slot s = ref _slots[handle.Slot];
        ReleaseBytes(ref s);
        ReleaseSlot(handle.Slot);
        _count--;
        _version++;
        return true;
    }

    /// <summary>Removes all strings and releases all chunks. All handles become stale.</summary>
    public void Clear()
    {
        for (int i = 0; i < _slotHighWater; i++)
        {
            ref Slot s = ref _slots[i];
            if (s.Length != FreeMarker) ReleaseSlotNoChain(ref s);
        }
        // Rebuild the free list in slot order.
        _freeSlot = -1;
        for (int i = _slotHighWater - 1; i >= 0; i--)
        {
            _slots[i].Offset = _freeSlot;
            _freeSlot = i;
        }
        Array.Clear(_chunks);
        _chunkHighWater = 0;
        _freeChunkCount = 0;
        _current = NoChunk;
        _count = 0;
        _liveBytes = 0;
        _allocatedBytes = 0;
        _bufferCount = 0;
        _version++;
    }

    // ---- Read ----

    /// <summary>True when the handle refers to a string in the store.</summary>
    public bool Contains(Utf8StringHandle handle) => IsLive(handle);

    /// <summary>The UTF-8 bytes of a string. See the class remarks for the lifetime of the span.</summary>
    /// <exception cref="ArgumentException">The handle is default or stale.</exception>
    public ReadOnlySpan<byte> GetUtf8(Utf8StringHandle handle)
    {
        ref Slot s = ref GetSlot(handle);
        return s.Length == 0 ? default : new ReadOnlySpan<byte>(_chunks[s.Chunk].Buffer, s.Offset, s.Length);
    }

    /// <summary>
    /// The location of the UTF-8 bytes of a string: the chunk array, offset and length. For a store that does not change
    /// any more (a snapshot), a caller can keep the segment and skip the handle lookup on each read. The segment stays
    /// valid until <see cref="Compact(double)"/>, <see cref="Clear"/>, <see cref="Set(Utf8StringHandle, ReadOnlySpan{byte})"/>
    /// or <see cref="Remove"/> of the same handle; after that it shows the old bytes and keeps the old chunk alive.
    /// The caller must not write to the array.
    /// </summary>
    public ArraySegment<byte> GetUtf8Segment(Utf8StringHandle handle)
    {
        ref Slot s = ref GetSlot(handle);
        return s.Length == 0 ? ArraySegment<byte>.Empty : new ArraySegment<byte>(_chunks[s.Chunk].Buffer!, s.Offset, s.Length);
    }

    /// <summary>The UTF-8 bytes of a string, or false when the handle is default or stale.</summary>
    public bool TryGetUtf8(Utf8StringHandle handle, out ReadOnlySpan<byte> utf8)
    {
        if (!IsLive(handle))
        {
            utf8 = default;
            return false;
        }
        ref Slot s = ref _slots[handle.Slot];
        utf8 = s.Length == 0 ? default : new ReadOnlySpan<byte>(_chunks[s.Chunk].Buffer, s.Offset, s.Length);
        return true;
    }

    /// <summary>The length in UTF-8 bytes.</summary>
    public int GetByteLength(Utf8StringHandle handle) => GetSlot(handle).Length;

    /// <summary>The length in UTF-16 chars, which is the length of the string from <see cref="GetString"/>.</summary>
    public int GetCharCount(Utf8StringHandle handle)
    {
        ReadOnlySpan<byte> utf8 = GetUtf8(handle);
        return Encoding.UTF8.GetCharCount(utf8);
    }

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
        // A UTF-8 value has at least as many bytes as UTF-16 chars and at most three bytes per char.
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
        // Non-ASCII: fold ASCII letters of both sides char by char.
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

    // ---- Compact ----

    /// <summary>
    /// Copies the live strings out of every chunk whose dead fraction is at least <paramref name="minDeadFraction"/>
    /// into new chunks, and releases the old chunks. Chunks without live strings are always released. Handles stay
    /// valid. Spans from earlier reads keep the old bytes.
    /// </summary>
    /// <param name="minDeadFraction">0 compacts every chunk with dead bytes; 1 releases only empty chunks.</param>
    /// <returns>
    /// The number of dead bytes reclaimed. <see cref="AllocatedBytes"/> can change by a different amount, because the
    /// live values of a source move into a new chunk of <see cref="ChunkSize"/> bytes.
    /// </returns>
    public long Compact(double minDeadFraction = 0.0)
    {
        if (double.IsNaN(minDeadFraction) || minDeadFraction < 0 || minDeadFraction > 1)
            throw new ArgumentOutOfRangeException(nameof(minDeadFraction));
        _version++;
        long deadBefore = DeadBytes;

        // Select the sources. A source takes no more appends.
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
            // The tail of a chunk that is not full is free space, not dead space.
            double fraction = (double)dead / (full ? c.Buffer.Length : c.Used);
            if (fraction < minDeadFraction || dead == 0) continue;
            source ??= new bool[_chunkHighWater];
            source[i] = true;
            c.Retired = true;
            any = true;
        }

        if (any)
        {
            if (_current != NoChunk && source![_current]) _current = NoChunk;

            // Move each live value of a source into new space, in slot order.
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
        return deadBefore - DeadBytes;
    }

    /// <summary>Shrinks the slot table to the highest slot in use.</summary>
    public void TrimExcess()
    {
        int high = _slotHighWater;
        while (high > 0 && _slots[high - 1].Length == FreeMarker) high--;
        if (high == _slotHighWater && _slots.Length == high) return;

        // Rebuild the free list below the new high-water mark. Generations of trimmed slots are lost, so a slot
        // index above the mark could later repeat an old generation; keep generations monotonic by carrying the
        // largest trimmed generation into every slot that gets reused above the mark.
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

    // ---- Enumerate ----

    /// <summary>Enumerates the handles of all strings, in slot order. The store must not change during enumeration.</summary>
    public Enumerator GetEnumerator() => new(this);
    IEnumerator<Utf8StringHandle> IEnumerable<Utf8StringHandle>.GetEnumerator() => GetEnumerator();
    System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();

    /// <summary>A struct enumerator over the live handles.</summary>
    public struct Enumerator : IEnumerator<Utf8StringHandle>
    {
        private readonly Utf8StringStore _store;
        private readonly int _version;
        private int _index;

        internal Enumerator(Utf8StringStore store)
        {
            _store = store;
            _version = store._version;
            _index = -1;
        }

        public Utf8StringHandle Current { get; private set; }
        readonly object System.Collections.IEnumerator.Current => Current;

        public bool MoveNext()
        {
            if (_version != _store._version) throw new InvalidOperationException("The store changed during enumeration.");
            Slot[] slots = _store._slots;
            while (++_index < _store._slotHighWater)
            {
                if (slots[_index].Length == FreeMarker) continue;
                Current = new Utf8StringHandle(_index, slots[_index].Generation);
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
    /// Checks every internal invariant and throws <see cref="InvalidOperationException"/> on the first violation.
    /// For tests and diagnostics; its cost is linear in the number of slots and chunks.
    /// </summary>
    public void Validate()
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
            if ((uint)s.Chunk >= (uint)_chunkHighWater) Fail($"Slot {i} refers to chunk {s.Chunk} out of range.");
            ref Chunk c = ref _chunks[s.Chunk];
            if (c.Buffer is null) Fail($"Slot {i} refers to released chunk {s.Chunk}.");
            if (s.Offset < 0 || s.Offset + (long)s.Length > c.Used) Fail($"Slot {i} range {s.Offset}+{s.Length} is outside the used part {c.Used} of chunk {s.Chunk}.");
            chunkLive[s.Chunk] += s.Length;
            chunkCount[s.Chunk]++;
        }
        if (count != _count) Fail($"Count {_count} differs from {count} live slots.");
        if (live != _liveBytes) Fail($"LiveBytes {_liveBytes} differs from {live}.");

        // No two live values overlap.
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

        // The free list holds every free slot once and nothing else.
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

    // ---- Internals ----

    private bool IsLive(Utf8StringHandle handle)
    {
        uint slot = (uint)handle.Slot;
        if (handle.Generation == 0 || slot >= (uint)_slotHighWater) return false;
        ref Slot s = ref _slots[slot];
        return s.Generation == handle.Generation && s.Length != FreeMarker;
    }

    private ref Slot GetSlot(Utf8StringHandle handle)
    {
        if (!IsLive(handle)) ThrowStale(handle);
        return ref _slots[handle.Slot];
    }

    [DoesNotReturn]
    private static void ThrowStale(Utf8StringHandle handle) =>
        throw new ArgumentException(handle.IsDefault ? "The handle is default." : "The handle was removed.", nameof(handle));

    private static int GetUtf8ByteCount(ReadOnlySpan<char> value)
    {
        if (value.IsEmpty) return 0;
        // The strict encoder throws ArgumentException (EncoderFallbackException) on a lone surrogate.
        return s_strictUtf8.GetByteCount(value);
    }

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
        if (generation <= 0) generation = 1; // wrap after 2^31 reuses of one slot
        s.Generation = generation;
        s.Chunk = NoChunk;
        s.Offset = 0;
        s.Length = 0; // live, reserved; Commit fills it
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

    /// <summary>Marks the bytes of a value as dead. Releases a chunk that becomes empty, unless it is the current chunk.</summary>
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
        if (c.Buffer is null) return;
        _allocatedBytes -= c.Buffer.Length;
        _bufferCount--;
        c = default;
        _freeChunkCount++;
        if (chunk == _current) _current = NoChunk;
    }

    private void TrimChunkTable()
    {
        while (_chunkHighWater > 0 && _chunks[_chunkHighWater - 1].Buffer is null)
        {
            _chunkHighWater--;
            _freeChunkCount--;
        }
    }

    /// <summary>Finds space for <paramref name="length"/> bytes. Does not update live counters.</summary>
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
            if (c.Buffer!.Length - c.Used >= length)
            {
                chunk = _current;
                offset = c.Used;
                c.Used += length;
                return c.Buffer.AsSpan(offset, length);
            }
            // The current chunk is full. Release it if all its values are gone.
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
        // GC.AllocateUninitializedArray: the store never reads bytes it has not written.
        _chunks[index] = new Chunk { Buffer = GC.AllocateUninitializedArray<byte>(size), Retired = retired };
        _allocatedBytes += size;
        _bufferCount++;
        return index;
    }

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

    /// <summary>Equal, or the same ASCII letter in another case.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool AsciiFoldEquals(uint x, uint y)
    {
        if (x == y) return true;
        uint lx = x | 0x20;
        return lx == (y | 0x20) && lx - 'a' <= 'z' - 'a';
    }
}
