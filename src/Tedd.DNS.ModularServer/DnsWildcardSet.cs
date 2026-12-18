using System.Buffers;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace Tedd.DNS.Modular;

/// <summary>
/// A set of wildcard patterns for domain names. In a pattern <c>*</c> is zero or more characters (periods included) and
/// <c>?</c> is one character; all other characters are literal. A pattern must match the full name. ASCII case is ignored.
/// </summary>
/// <remarks>
/// <para>The two most common forms need no scan of the patterns: a pattern without a wildcard is a lookup in a set, and a
/// pattern of the form <c>*.example.com</c> is a lookup of each parent domain of the name in a set. Only the other
/// patterns (<c>ads*.example.com</c>, <c>*-tracker.*</c>) are tried one by one.</para>
/// <para>A match does not allocate. The object does not change after its construction, so it is safe for concurrent use.</para>
/// <para>All patterns (exact, suffix, and scanned) are kept as UTF-8 bytes in one <see cref="Utf8StringStore"/>; the
/// tables refer to byte ranges of it, so a large list costs a few arrays, not one string per pattern. A name is
/// converted to UTF-8 one time per match.</para>
/// </remarks>
public sealed class DnsWildcardSet
{
    [StructLayout(LayoutKind.Sequential)]
    private readonly struct ScannedPattern
    {
        public readonly int ChunkIndex;
        public readonly int Offset;
        public readonly int Length;
        public readonly int PrefixLength;
        public readonly int SuffixLength;
        public readonly int MinByteLength;
        public readonly bool IsSingleStar;

        public ScannedPattern(int chunkIndex, int offset, ReadOnlySpan<byte> pattern)
        {
            ChunkIndex = chunkIndex;
            Offset = offset;
            Length = pattern.Length;
            int firstWild = pattern.IndexOfAny((byte)'*', (byte)'?');
            PrefixLength = firstWild > 0 ? firstWild : 0;
            int lastWild = pattern.LastIndexOfAny((byte)'*', (byte)'?');
            SuffixLength = lastWild >= 0 && lastWild < pattern.Length - 1 ? pattern.Length - lastWild - 1 : 0;
            IsSingleStar = firstWild >= 0 && firstWild == lastWild && pattern[firstWild] == (byte)'*';
            int minLen = 0;
            foreach (byte b in pattern)
                if (b != (byte)'*') minLen++;
            MinByteLength = minLen;
        }
    }

    private const WildcardOptions MatchOptions = WildcardOptions.IgnoreCase | WildcardOptions.CultureInvariant;

    private readonly Utf8SliceSet _exact;
    private readonly Utf8SliceSet _suffix; // "*.example.com" is stored as "example.com"
    private readonly byte[][] _scannedChunks;
    private readonly ScannedPattern[] _scanned;

    /// <summary>The number of patterns, without duplicates.</summary>
    public int Count { get; }

    /// <summary>The number of patterns that are tried one by one for each name. The time of a match increases with this number.</summary>
    public int ScannedCount => _scanned.Length;

    /// <param name="patterns">The patterns. Blank values and values that start with <c>#</c> are ignored.</param>
    public DnsWildcardSet(IEnumerable<string> patterns)
        : this(Utf8ValueList.Create(WithoutNulls(patterns ?? throw new ArgumentNullException(nameof(patterns)))))
    {
    }

    // A null pattern is ignored, as a blank one is.
    private static IReadOnlyList<string> WithoutNulls(IEnumerable<string> patterns) =>
        patterns is IReadOnlyList<string> list && !list.Contains(null!) ? list : [.. patterns.Where(p => p is not null)];

    /// <summary>Builds the set on the bytes of a list snapshot; it copies no pattern bytes.</summary>
    /// <remarks>A value with a lone surrogate has no UTF-8 form and is ignored.</remarks>
    internal DnsWildcardSet(Utf8ValueList values)
    {
        ArgumentNullException.ThrowIfNull(values);
        var exact = new Utf8SliceSet(values);
        var suffix = new Utf8SliceSet(values);
        Utf8SliceSet? scannedSeen = null;
        List<byte[]>? scannedChunks = null;
        Dictionary<byte[], int>? scannedChunkIndex = null;
        var scanned = new List<ScannedPattern>();
        Utf8StringStore store = values.Store;
        int valueCount = values.Count;
        char[]? decodeBuf = null;
        try
        {
            for (int i = 0; i < valueCount; i++)
            {
                if (!values.TryGetUtf8(i, out Utf8StringHandle handle, out ReadOnlySpan<byte> raw)) continue;
                if (!TryNormalizeUtf8(raw, out int offset, out int length, ref decodeBuf)) continue;
                ReadOnlySpan<byte> normalized = raw.Slice(offset, length);

                if (normalized.IndexOfAny((byte)'*', (byte)'?') < 0)
                {
                    exact.Add(handle, offset, length);
                }
                else if (IsSuffixPatternUtf8(normalized))
                {
                    suffix.Add(handle, offset + 2, length - 2);
                }
                else
                {
                    scannedSeen ??= new Utf8SliceSet(values);
                    if (!scannedSeen.Add(handle, offset, length)) continue;
                    ArraySegment<byte> segment = store.GetUtf8Segment(handle);
                    byte[] chunk = segment.Array ?? [];
                    scannedChunkIndex ??= new Dictionary<byte[], int>(ReferenceEqualityComparer.Instance);
                    if (!scannedChunkIndex.TryGetValue(chunk, out int chunkIdx))
                    {
                        scannedChunks ??= [];
                        chunkIdx = scannedChunks.Count;
                        scannedChunks.Add(chunk);
                        scannedChunkIndex.Add(chunk, chunkIdx);
                    }
                    int absOffset = segment.Offset + offset;
                    scanned.Add(new ScannedPattern(chunkIdx, absOffset, new ReadOnlySpan<byte>(chunk, absOffset, length)));
                }
            }
        }
        finally
        {
            if (decodeBuf is not null) ArrayPool<char>.Shared.Return(decodeBuf);
        }
        exact.TrimBuildData();
        suffix.TrimBuildData();
        _exact = exact;
        _suffix = suffix;
        _scannedChunks = scannedChunks is not null ? [.. scannedChunks] : [];
        _scanned = [.. scanned];
        Count = _exact.Count + _suffix.Count + _scanned.Length;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsAsciiWhiteSpace(byte b) => b == (byte)' ' || (uint)(b - 0x09) <= (0x0D - 0x09);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool TryNormalizeUtf8(ReadOnlySpan<byte> raw, out int offset, out int length, ref char[]? decodeBuf)
    {
        int start = 0;
        int end = raw.Length;
        while (start < end && IsAsciiWhiteSpace(raw[start])) start++;
        while (end > start && IsAsciiWhiteSpace(raw[end - 1])) end--;
        if (start == end) { offset = 0; length = 0; return false; }

        // Only decode to UTF-16 if a boundary byte is non-ASCII (e.g. Unicode whitespace like U+00A0).
        if (raw[start] >= 0x80 || raw[end - 1] >= 0x80)
        {
            int maxChars = Encoding.UTF8.GetMaxCharCount(raw.Length);
            if (decodeBuf is null || decodeBuf.Length < maxChars)
            {
                if (decodeBuf is not null) ArrayPool<char>.Shared.Return(decodeBuf);
                decodeBuf = ArrayPool<char>.Shared.Rent(maxChars);
            }
            int charLen = Encoding.UTF8.GetChars(raw, decodeBuf);
            ReadOnlySpan<char> decoded = decodeBuf.AsSpan(0, charLen);
            ReadOnlySpan<char> norm = Normalize(decoded);
            if (norm.IsEmpty) { offset = 0; length = 0; return false; }
            int charStart = Utf8Text.CharOffset(decoded, norm);
            (offset, length) = Utf8Text.ByteRange(decoded, charStart, norm.Length);
            return length > 0;
        }

        if (raw[start] == (byte)'#') { offset = 0; length = 0; return false; }
        if (end - start > 1 && raw[end - 1] == (byte)'.') end--;
        offset = start;
        length = end - start;
        return length > 0;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool IsSuffixPatternUtf8(ReadOnlySpan<byte> pattern) =>
        pattern.Length > 2 && pattern[0] == (byte)'*' && pattern[1] == (byte)'.' && pattern[2..].IndexOfAny((byte)'*', (byte)'?') < 0;

    /// <summary>The form of a pattern or a name in the set: no surrounding white space and no last period. Empty for a blank value or a comment.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static ReadOnlySpan<char> Normalize(ReadOnlySpan<char> value)
    {
        value = value.Trim();
        if (value.IsEmpty || value[0] == '#') return default;
        if (value.Length > 1 && value[^1] == '.') value = value[..^1];
        return value;
    }

    /// <summary>True for "*.&lt;literal&gt;": the star is the only wildcard and a period follows it.</summary>
    private static bool IsSuffixPattern(ReadOnlySpan<char> pattern) =>
        pattern.Length > 2 && pattern[0] == '*' && pattern[1] == '.' && pattern[2..].IndexOfAny('*', '?') < 0;

    /// <summary>True if one of the patterns matches the full name.</summary>
    public bool IsMatch(ReadOnlySpan<char> name) => Find(name, out _, wantPattern: false);

    /// <summary>The first pattern that matches the full name, or null. This call allocates the text of the pattern it returns.</summary>
    public string? FindMatch(ReadOnlySpan<char> name) => Find(name, out string? pattern, wantPattern: true) ? pattern : null;

    [SkipLocalsInit]
    private bool Find(ReadOnlySpan<char> name, out string? pattern, bool wantPattern)
    {
        pattern = null;
        if (Count == 0) return false;
        name = Normalize(name);
        if (name.IsEmpty) return false;

        byte[]? rented = null;
        int max = Utf8Text.MaxBytes(name.Length);
        Span<byte> buffer = max <= Utf8Text.StackBytes ? stackalloc byte[max] : (rented = ArrayPool<byte>.Shared.Rent(max));
        try
        {
            // A name with a lone surrogate has no UTF-8 form and equals no stored pattern.
            if (!Utf8Text.TryEncode(name, buffer, out int written)) return false;
            return FindUtf8(buffer[..written], ref pattern, wantPattern);
        }
        finally
        {
            if (rented is not null) ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private bool FindUtf8(ReadOnlySpan<byte> name, ref string? pattern, bool wantPattern)
    {
        if (_exact.TryGetValue(name, out ReadOnlySpan<byte> exact))
        {
            if (wantPattern) pattern = Encoding.UTF8.GetString(exact);
            return true;
        }
        if (_suffix.Count > 0 && name.Length > _suffix.MinByteLength + 1)
        {
            // "*.example.com" matches each name that ends with ".example.com": look for each parent domain of the name.
            // '.' is one byte in UTF-8, so each parent domain is a byte range of the name.
            ReadOnlySpan<byte> rest = name;
            int minSuffix = _suffix.MinByteLength;
            int maxSuffix = _suffix.MaxByteLength;
            while (true)
            {
                int dot = rest.IndexOf((byte)'.');
                if (dot < 0 || dot == rest.Length - 1) break;
                rest = rest[(dot + 1)..];
                if (rest.Length < minSuffix) break;
                if (rest.Length > maxSuffix) continue;
                if (!_suffix.TryGetValue(rest, out ReadOnlySpan<byte> parent)) continue;
                if (wantPattern) pattern = "*." + Encoding.UTF8.GetString(parent);
                return true;
            }
        }
        ScannedPattern[] scanned = _scanned;
        byte[][] chunks = _scannedChunks;
        for (int i = 0; i < scanned.Length; i++)
        {
            ref readonly ScannedPattern sp = ref scanned[i];
            if (name.Length < sp.MinByteLength) continue;
            ReadOnlySpan<byte> pat = new(chunks[sp.ChunkIndex], sp.Offset, sp.Length);
            if (sp.PrefixLength > 0 && !Utf8Text.EqualsIgnoreAsciiCase(name[..sp.PrefixLength], pat[..sp.PrefixLength])) continue;
            if (sp.SuffixLength > 0 && !Utf8Text.EqualsIgnoreAsciiCase(name[^sp.SuffixLength..], pat[^sp.SuffixLength..])) continue;
            if (sp.IsSingleStar || WildcardMatch.IsMatch(name, pat, MatchOptions, WildcardEncoding.Utf8))
            {
                if (wantPattern) pattern = Encoding.UTF8.GetString(pat);
                return true;
            }
        }
        return false;
    }
}
