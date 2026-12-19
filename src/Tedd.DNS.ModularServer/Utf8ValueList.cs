using System.Buffers;
using System.Collections;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Unicode;

namespace Tedd.DNS.Modular;

/// <summary>
/// An immutable list of strings, kept as UTF-8 bytes in one <see cref="Utf8StringStore"/> instead of one string object
/// per value. An index read decodes a new string; the hot paths (<see cref="Utf8SliceSet"/>, <see cref="DnsWildcardSet"/>)
/// read the bytes and allocate nothing.
/// </summary>
/// <remarks>
/// The store does not change after construction, so concurrent reads are safe. A value that is not valid UTF-16 (a lone
/// surrogate) cannot be stored as UTF-8: the list keeps it as a string, returns it unchanged, and the set and wildcard
/// views ignore it.
/// </remarks>
internal sealed class Utf8ValueList : IReadOnlyList<string>
{
    /// <summary>The largest chunk of a list store. A smaller list gets one chunk of its exact size.</summary>
    internal const int MaxChunkSize = Utf8StringStore.DefaultChunkSize;

    public static readonly Utf8ValueList Empty = new(new Utf8StringStore(1), [], null);

    private readonly Utf8StringStore _store;
    private readonly Utf8StringHandle[] _handles;
    private readonly Dictionary<int, string>? _unencodable; // index -> value with a lone surrogate

    private Utf8ValueList(Utf8StringStore store, Utf8StringHandle[] handles, Dictionary<int, string>? unencodable)
    {
        _store = store;
        _handles = handles;
        _unencodable = unencodable;
    }

    public int Count => _handles.Length;

    /// <summary>The store that holds the bytes. Read only; never change it.</summary>
    internal Utf8StringStore Store => _store;

    /// <summary>Allocates a string. Use <see cref="GetUtf8"/> on a hot path.</summary>
    public string this[int index]
    {
        get
        {
            Utf8StringHandle handle = _handles[index];
            return handle.IsDefault ? _unencodable![index] : _store.GetString(handle);
        }
    }

    /// <summary>True, with the UTF-8 bytes, when the value is stored as UTF-8 (all values but those with a lone surrogate).</summary>
    public bool TryGetUtf8(int index, out Utf8StringHandle handle, out ReadOnlySpan<byte> utf8)
    {
        handle = _handles[index];
        if (handle.IsDefault)
        {
            utf8 = default;
            return false;
        }
        utf8 = _store.GetUtf8(handle);
        return true;
    }

    /// <summary>The UTF-8 bytes of a value that <see cref="TryGetUtf8"/> found.</summary>
    public ReadOnlySpan<byte> GetUtf8(Utf8StringHandle handle) => _store.GetUtf8(handle);

    /// <summary>Ordinal equality of the value at <paramref name="index"/> and <paramref name="value"/>. Allocates nothing.</summary>
    public bool ValueEquals(int index, string value)
    {
        Utf8StringHandle handle = _handles[index];
        return handle.IsDefault ? string.Equals(_unencodable![index], value, StringComparison.Ordinal) : _store.Equals(handle, value.AsSpan());
    }

    public static Utf8ValueList Create(IReadOnlyList<string> values) => Build(values.Count, values.Count, i => values[i], null);

    public static Utf8ValueList Create(IReadOnlyList<ListEntry> entries) => Build(entries.Count, entries.Count, i => entries[i].Value, null);

    /// <summary>A new list with the values of <paramref name="first"/> followed by <paramref name="added"/>. Copies bytes, not strings.</summary>
    public static Utf8ValueList Concat(Utf8ValueList first, IReadOnlyList<string> added)
    {
        int count = first.Count + added.Count;
        return Build(count, added.Count, i => added[i], first);
    }

    /// <summary>
    /// Incrementally builds a <see cref="Utf8ValueList"/> from streamed UTF-8 spans or strings without materializing
    /// an intermediate <see cref="ListEntry"/> array or per-entry <see cref="string"/> objects.
    /// </summary>
    internal sealed class Builder
    {
        private readonly Utf8StringStore _store = new(MaxChunkSize);
        private readonly List<Utf8StringHandle> _handles = [];
        private Dictionary<int, string>? _unencodable;

        public void AddUtf8(ReadOnlySpan<byte> utf8)
        {
            if (Utf8.IsValid(utf8))
            {
                _handles.Add(_store.Add(utf8));
                return;
            }
            AddString(Encoding.UTF8.GetString(utf8));
        }

        public void AddString(string value)
        {
            ArgumentNullException.ThrowIfNull(value);
            int index = _handles.Count;
            try
            {
                _handles.Add(_store.Add(value.AsSpan()));
            }
            catch (ArgumentException)
            {
                _handles.Add(default);
                (_unencodable ??= [])[index] = value;
            }
        }

        public Utf8ValueList Build() =>
            _handles.Count == 0 ? Empty : new Utf8ValueList(_store, [.. _handles], _unencodable);
    }

    /// <summary>A new list without the values that are equal (ordinal) to <paramref name="value"/>.</summary>
    public Utf8ValueList Without(string value)
    {
        if (_handles.Length == 0) return this;
        bool[] removed = ArrayPool<bool>.Shared.Rent(_handles.Length);
        try
        {
            int kept = 0;
            long bytes = 0;
            for (int i = 0; i < _handles.Length; i++)
            {
                bool match = ValueEquals(i, value);
                removed[i] = match;
                if (!match)
                {
                    kept++;
                    if (!_handles[i].IsDefault) bytes += _store.GetByteLength(_handles[i]);
                }
            }
            if (kept == _handles.Length) return this;
            if (kept == 0) return Empty;

            var store = new Utf8StringStore(ChunkSizeFor(bytes), kept);
            var handles = new Utf8StringHandle[kept];
            Dictionary<int, string>? unencodable = null;
            int n = 0;
            for (int i = 0; i < _handles.Length; i++)
            {
                if (removed[i]) continue;
                Utf8StringHandle handle = _handles[i];
                if (handle.IsDefault) (unencodable ??= [])[n] = _unencodable![i];
                else handles[n] = store.Add(_store.GetUtf8(handle));
                n++;
            }
            return new Utf8ValueList(store, handles, unencodable);
        }
        finally
        {
            ArrayPool<bool>.Shared.Return(removed);
        }
    }

    private static Utf8ValueList Build(int count, int newCount, Func<int, string> newValue, Utf8ValueList? first)
    {
        if (count == 0) return Empty;
        long bytes = first?._store.LiveBytes ?? 0;
        for (int i = 0; i < newCount; i++) bytes += Encoding.UTF8.GetByteCount(newValue(i));
        var store = new Utf8StringStore(ChunkSizeFor(bytes), count);
        var handles = new Utf8StringHandle[count];
        Dictionary<int, string>? unencodable = null;
        int n = 0;
        if (first is not null)
        {
            for (int i = 0; i < first._handles.Length; i++, n++)
            {
                Utf8StringHandle handle = first._handles[i];
                if (handle.IsDefault) (unencodable ??= [])[n] = first._unencodable![i];
                else handles[n] = store.Add(first._store.GetUtf8(handle));
            }
        }
        for (int i = 0; i < newCount; i++, n++)
        {
            string value = newValue(i) ?? throw new ArgumentException("A list value is null.");
            try
            {
                handles[n] = store.Add(value.AsSpan());
            }
            catch (ArgumentException)
            {
                // A lone surrogate has no UTF-8 form. The store throws before it changes, and the value stays a string.
                (unencodable ??= [])[n] = value;
            }
        }
        return new Utf8ValueList(store, handles, unencodable);
    }

    private static int ChunkSizeFor(long bytes) => (int)Math.Clamp(bytes, 1, MaxChunkSize);

    public IEnumerator<string> GetEnumerator()
    {
        for (int i = 0; i < _handles.Length; i++) yield return this[i];
    }

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
}

/// <summary>
/// A hash set of byte ranges of the values of a <see cref="Utf8ValueList"/> (each entry is a value or a part of one, such
/// as the value without white space or a "*." prefix). ASCII case is ignored. The set copies no bytes and allocates
/// nothing on a lookup. Build it on one thread; after that, concurrent lookups are safe.
/// </summary>
internal sealed class Utf8SliceSet
{
    // Open addressing with the whole entry in the bucket: a miss reads only the bucket array, and a hit reads the bucket
    // and the bytes. The store of a list snapshot does not change, so a bucket keeps the chunk index and the offset of its
    // bytes and a lookup reads them directly, without the handle lookup of the store.
    [StructLayout(LayoutKind.Sequential)]
    private struct Bucket
    {
        public int Hash;
        public int ChunkPlusOne; // 0: the bucket is empty
        public int Offset;
        public int Length;
    }

    private readonly Utf8ValueList _values;
    private List<byte[]>? _chunks = [];
    private Dictionary<byte[], int>? _chunkIndex = new(ReferenceEqualityComparer.Instance); // only while entries are added
    private byte[][] _chunkArray = [];
    private Bucket[] _buckets;
    private int _count;

    public Utf8SliceSet(Utf8ValueList values, int capacity = 0)
    {
        _values = values;
        _buckets = new Bucket[BucketCountFor(Math.Max(capacity, 4))];
    }

    public int Count => _count;

    /// <summary>The length in bytes of the shortest entry; <see cref="int.MaxValue"/> when the set is empty.</summary>
    public int MinByteLength { get; private set; } = int.MaxValue;

    /// <summary>The length in bytes of the longest entry; -1 when the set is empty.</summary>
    public int MaxByteLength { get; private set; } = -1;

    /// <summary>Adds bytes <paramref name="offset"/> to <paramref name="offset"/> + <paramref name="length"/> of a value. False for a duplicate; the first one stays.</summary>
    public bool Add(Utf8StringHandle handle, int offset, int length)
    {
        ArraySegment<byte> value = _values.Store.GetUtf8Segment(handle);
        ArgumentOutOfRangeException.ThrowIfGreaterThan((uint)offset + (uint)length, (uint)value.Count, nameof(length));
        byte[] chunk = value.Array ?? [];
        ReadOnlySpan<byte> key = new(chunk, value.Offset + offset, length);
        int hash = Utf8Text.HashIgnoreAsciiCase(key);
        if (Find(key, hash) >= 0) return false;

        _chunks ??= [.. _chunkArray];
        _chunkIndex ??= BuildChunkIndex();
        if (!_chunkIndex.TryGetValue(chunk, out int chunkIndex))
        {
            chunkIndex = _chunks.Count;
            _chunks.Add(chunk);
            _chunkIndex.Add(chunk, chunkIndex);
            _chunkArray = [.. _chunks];
        }
        if ((_count + 1) * 2 > _buckets.Length) Grow();
        Insert(_buckets, new Bucket { Hash = hash, ChunkPlusOne = chunkIndex + 1, Offset = value.Offset + offset, Length = length });
        _count++;
        if (length < MinByteLength) MinByteLength = length;
        if (length > MaxByteLength) MaxByteLength = length;
        return true;
    }

    /// <summary>Releases the data that only Add needs. Lookups keep working; a later Add rebuilds it.</summary>
    public void TrimBuildData()
    {
        _chunkIndex = null;
        _chunks = null;
    }

    private Dictionary<byte[], int> BuildChunkIndex()
    {
        var index = new Dictionary<byte[], int>(ReferenceEqualityComparer.Instance);
        for (int i = 0; i < _chunkArray.Length; i++) index.Add(_chunkArray[i], i);
        return index;
    }

    public bool Contains(ReadOnlySpan<byte> utf8) =>
        utf8.Length >= MinByteLength && utf8.Length <= MaxByteLength && Find(utf8, Utf8Text.HashIgnoreAsciiCase(utf8)) >= 0;

    /// <summary>Finds the entry; <paramref name="stored"/> is the stored text, with its original case.</summary>
    public bool TryGetValue(ReadOnlySpan<byte> utf8, out ReadOnlySpan<byte> stored)
    {
        stored = default;
        if (utf8.Length < MinByteLength || utf8.Length > MaxByteLength) return false;
        int index = Find(utf8, Utf8Text.HashIgnoreAsciiCase(utf8));
        if (index < 0) return false;
        stored = Slice(in _buckets[index]);
        return true;
    }

    /// <summary>The entries, in no particular order.</summary>
    public IEnumerable<string> GetStrings()
    {
        for (int i = 0; i < _buckets.Length; i++)
            if (_buckets[i].ChunkPlusOne != 0) yield return Encoding.UTF8.GetString(Slice(in _buckets[i]));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private ReadOnlySpan<byte> Slice(in Bucket b) => new(_chunkArray[b.ChunkPlusOne - 1], b.Offset, b.Length);

    /// <summary>The bucket index of the entry, or -1.</summary>
    private int Find(ReadOnlySpan<byte> key, int hash)
    {
        Bucket[] buckets = _buckets;
        int mask = buckets.Length - 1;
        for (int i = hash & mask; ; i = (i + 1) & mask)
        {
            ref Bucket b = ref buckets[i];
            if (b.ChunkPlusOne == 0) return -1;
            if (b.Hash == hash && b.Length == key.Length && Utf8Text.EqualsIgnoreAsciiCase(Slice(in b), key)) return i;
        }
    }

    private static void Insert(Bucket[] buckets, in Bucket entry)
    {
        int mask = buckets.Length - 1;
        int i = entry.Hash & mask;
        while (buckets[i].ChunkPlusOne != 0) i = (i + 1) & mask;
        buckets[i] = entry;
    }

    private void Grow()
    {
        var buckets = new Bucket[_buckets.Length * 2];
        foreach (ref readonly Bucket b in _buckets.AsSpan())
            if (b.ChunkPlusOne != 0) Insert(buckets, in b);
        _buckets = buckets;
    }

    // At most half of the buckets are used: short probe sequences on a miss.
    private static int BucketCountFor(int entries) => (int)BitOperations.RoundUpToPowerOf2((uint)entries * 2);
}

/// <summary>Helpers for UTF-8 text on hot paths.</summary>
internal static class Utf8Text
{
    // A random seed per process: list content from the internet cannot be made to collide in the hash table.
    private static readonly ulong s_seed = (ulong)Random.Shared.NextInt64();

    /// <summary>
    /// A hash of the bytes with ASCII letters folded to lower case, 8 bytes per step. Text that
    /// <see cref="EqualsIgnoreAsciiCase"/> finds equal has the same hash.
    /// </summary>
    public static int HashIgnoreAsciiCase(ReadOnlySpan<byte> utf8)
    {
        const ulong K1 = 0x9E3779B97F4A7C15, K2 = 0xC2B2AE3D27D4EB4F;
        ulong h = s_seed ^ ((ulong)utf8.Length * K2);
        ref byte p = ref MemoryMarshal.GetReference(utf8);
        int i = 0;
        for (; i <= utf8.Length - 8; i += 8)
        {
            ulong v = FoldAsciiUpper(Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref p, i)));
            h = BitOperations.RotateLeft((h ^ v) * K1, 29);
        }
        if (i < utf8.Length)
        {
            // The last 1 to 7 bytes: an unaligned read that overlaps the bytes before them, or two 4-byte reads, or bytes.
            ulong v;
            int length = utf8.Length;
            if (length >= 8) v = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref p, length - 8));
            else if (length >= 4) v = Unsafe.ReadUnaligned<uint>(ref p) | ((ulong)Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref p, length - 4)) << 32);
            else
            {
                v = p;
                if (length > 1) v |= (ulong)Unsafe.Add(ref p, 1) << 8;
                if (length > 2) v |= (ulong)Unsafe.Add(ref p, 2) << 16;
            }
            h = BitOperations.RotateLeft((h ^ FoldAsciiUpper(v)) * K1, 29);
        }
        h ^= h >> 32;
        h *= K2;
        h ^= h >> 29;
        return (int)h;
    }

    /// <summary>Sets bit 0x20 of each byte that is an ASCII upper-case letter ('A' to 'Z'); other bytes do not change.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ulong FoldAsciiUpper(ulong v)
    {
        const ulong Ones = 0x0101010101010101, High = 0x8080808080808080;
        ulong low7 = v & ~High;
        ulong atLeastA = low7 + Ones * (0x80 - 'A');      // high bit set when the byte is 'A' or more
        ulong aboveZ = low7 + Ones * (0x80 - 'Z' - 1);    // high bit set when the byte is above 'Z'
        ulong upper = (atLeastA & ~aboveZ) & ~v & High;   // ASCII bytes from 'A' to 'Z'
        return v | (upper >> 2);
    }

    /// <summary>The largest text that a caller converts on the stack; longer text uses a pooled array.</summary>
    public const int StackBytes = 1024;

    /// <summary>Equal, or equal when ASCII letters are folded. Non-ASCII bytes compare exactly.</summary>
    public static bool EqualsIgnoreAsciiCase(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b)
    {
        if (a.Length != b.Length) return false;
        if (a.SequenceEqual(b)) return true;
        // Vectorized for ASCII text. It is false for text with non-ASCII bytes; only such text needs the loop below.
        if (System.Text.Ascii.EqualsIgnoreCase(a, b)) return true;
        if (System.Text.Ascii.IsValid(a)) return false;
        for (int i = 0; i < a.Length; i++)
        {
            uint x = a[i], y = b[i];
            if (x == y) continue;
            uint lx = x | 0x20;
            if (lx != (y | 0x20) || lx - 'a' > 'z' - 'a') return false;
        }
        return true;
    }

    /// <summary>The largest number of UTF-8 bytes that <paramref name="chars"/> chars can need.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int MaxBytes(int chars) => chars * 3;

    /// <summary>Converts text to UTF-8. False for text with a lone surrogate, which no stored value can equal.</summary>
    public static bool TryEncode(ReadOnlySpan<char> text, Span<byte> destination, out int written)
    {
        // Query names are ASCII: the narrowing copy is faster than the general UTF-8 encoder for short text.
        if (System.Text.Ascii.FromUtf16(text, destination, out written) == OperationStatus.Done) return true;
        return Utf8.FromUtf16(text, destination, out _, out written, replaceInvalidSequences: false) == OperationStatus.Done;
    }

    /// <summary>
    /// The byte range of <paramref name="value"/> that has the chars <paramref name="charStart"/> to
    /// <paramref name="charStart"/> + <paramref name="charLength"/> of its UTF-16 form.
    /// </summary>
    public static (int Offset, int Length) ByteRange(ReadOnlySpan<char> value, int charStart, int charLength) =>
        (Encoding.UTF8.GetByteCount(value[..charStart]), Encoding.UTF8.GetByteCount(value.Slice(charStart, charLength)));

    /// <summary>The char index of <paramref name="part"/> in <paramref name="whole"/>; <paramref name="part"/> must be a slice of <paramref name="whole"/>.</summary>
    public static int CharOffset(ReadOnlySpan<char> whole, ReadOnlySpan<char> part) =>
        (int)(Unsafe.ByteOffset(ref MemoryMarshal.GetReference(whole), ref MemoryMarshal.GetReference(part)) / sizeof(char));

    /// <summary>
    /// Calls <paramref name="action"/> with the UTF-16 form of each UTF-8 value of the list. Uses one pooled buffer, so it
    /// allocates no string per value.
    /// </summary>
    public static void ForEachDecoded(Utf8ValueList values, DecodedAction action)
    {
        char[] buffer = ArrayPool<char>.Shared.Rent(256);
        try
        {
            for (int i = 0; i < values.Count; i++)
            {
                if (!values.TryGetUtf8(i, out Utf8StringHandle handle, out ReadOnlySpan<byte> utf8)) continue;
                if (utf8.Length > buffer.Length)
                {
                    ArrayPool<char>.Shared.Return(buffer);
                    buffer = ArrayPool<char>.Shared.Rent(utf8.Length);
                }
                int chars = Encoding.UTF8.GetChars(utf8, buffer);
                action(handle, buffer.AsSpan(0, chars));
            }
        }
        finally
        {
            ArrayPool<char>.Shared.Return(buffer);
        }
    }

    public delegate void DecodedAction(Utf8StringHandle handle, ReadOnlySpan<char> value);
}
