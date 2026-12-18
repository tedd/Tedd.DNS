using System.Buffers;
using System.Runtime.CompilerServices;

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
/// <para>The patterns are kept as UTF-8 bytes in one <see cref="Utf8StringStore"/>; the two sets refer to byte ranges of
/// it, so a large list costs a few arrays, not one string per pattern. A name is converted to UTF-8 one time per match.</para>
/// </remarks>
public sealed class DnsWildcardSet
{
    private readonly struct ScannedPattern
    {
        public readonly string Pattern;
        public readonly string Prefix;
        public readonly string Suffix;
        public readonly int MinLength;
        public readonly bool IsSingleStar;

        public ScannedPattern(string pattern)
        {
            Pattern = pattern;
            ReadOnlySpan<char> span = pattern.AsSpan();
            int firstWild = span.IndexOfAny('*', '?');
            Prefix = firstWild > 0 ? pattern[..firstWild] : "";
            int lastWild = span.LastIndexOfAny('*', '?');
            Suffix = lastWild >= 0 && lastWild < span.Length - 1 ? pattern[(lastWild + 1)..] : "";
            IsSingleStar = firstWild >= 0 && firstWild == lastWild && span[firstWild] == '*';
            int minLen = 0;
            foreach (char c in span)
                if (c != '*') minLen++;
            MinLength = minLen;
        }
    }

    private readonly Utf8SliceSet _exact;
    private readonly Utf8SliceSet _suffix; // "*.example.com" is stored as "example.com"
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
        var scannedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var scanned = new List<ScannedPattern>();
        Utf8Text.ForEachDecoded(values, (handle, value) =>
        {
            ReadOnlySpan<char> normalized = Normalize(value);
            if (normalized.IsEmpty) return;
            int start = Utf8Text.CharOffset(value, normalized);
            if (normalized.IndexOfAny('*', '?') < 0)
            {
                (int offset, int length) = Utf8Text.ByteRange(value, start, normalized.Length);
                exact.Add(handle, offset, length);
            }
            else if (IsSuffixPattern(normalized))
            {
                (int offset, int length) = Utf8Text.ByteRange(value, start + 2, normalized.Length - 2);
                suffix.Add(handle, offset, length);
            }
            else
            {
                string pattern = normalized.ToString();
                if (scannedNames.Add(pattern)) scanned.Add(new ScannedPattern(pattern));
            }
        });
        exact.TrimBuildData();
        suffix.TrimBuildData();
        _exact = exact;
        _suffix = suffix;
        _scanned = [.. scanned];
        Count = _exact.Count + _suffix.Count + _scanned.Length;
    }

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

    [System.Runtime.CompilerServices.SkipLocalsInit]
    private bool Find(ReadOnlySpan<char> name, out string? pattern, bool wantPattern)
    {
        pattern = null;
        name = Normalize(name);
        if (name.IsEmpty) return false;
        if (_exact.Count > 0 || _suffix.Count > 0)
        {
            byte[]? rented = null;
            int max = Utf8Text.MaxBytes(name.Length);
            Span<byte> buffer = max <= Utf8Text.StackBytes ? stackalloc byte[max] : (rented = ArrayPool<byte>.Shared.Rent(max));
            try
            {
                // A name with a lone surrogate equals no stored pattern; only the scanned patterns can match it.
                if (Utf8Text.TryEncode(name, buffer, out int written) && FindInSets(buffer[..written], ref pattern, wantPattern)) return true;
            }
            finally
            {
                if (rented is not null) ArrayPool<byte>.Shared.Return(rented);
            }
        }
        ScannedPattern[] scanned = _scanned;
        for (int i = 0; i < scanned.Length; i++)
        {
            ref readonly ScannedPattern sp = ref scanned[i];
            if (name.Length < sp.MinLength) continue;
            if (sp.Prefix.Length > 0 && !name.StartsWith(sp.Prefix, StringComparison.OrdinalIgnoreCase)) continue;
            if (sp.Suffix.Length > 0 && !name.EndsWith(sp.Suffix, StringComparison.OrdinalIgnoreCase)) continue;
            if (sp.IsSingleStar || MatchGlobIgnoreCase(name, sp.Pattern))
            {
                pattern = sp.Pattern;
                return true;
            }
        }
        return false;
    }

    private bool FindInSets(ReadOnlySpan<byte> name, ref string? pattern, bool wantPattern)
    {
        if (_exact.TryGetValue(name, out ReadOnlySpan<byte> exact))
        {
            if (wantPattern) pattern = System.Text.Encoding.UTF8.GetString(exact);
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
                if (wantPattern) pattern = "*." + System.Text.Encoding.UTF8.GetString(parent);
                return true;
            }
        }
        return false;
    }

    /// <summary>
    /// Guaranteed O(text.Length * pattern.Length) iterative glob match for '*' and '?'.
    /// Zero allocations, zero recursion, no exponential backtracking.
    /// </summary>
    private static bool MatchGlobIgnoreCase(ReadOnlySpan<char> text, ReadOnlySpan<char> pattern)
    {
        int ti = 0, pi = 0;
        int starPi = -1, starTi = 0;
        int tLen = text.Length, pLen = pattern.Length;
        while (ti < tLen)
        {
            if (pi < pLen)
            {
                char pc = pattern[pi];
                if (pc == '?' || CharsEqualIgnoreCase(pc, text[ti]))
                {
                    ti++;
                    pi++;
                    continue;
                }
                if (pc == '*')
                {
                    starPi = pi++;
                    starTi = ti;
                    continue;
                }
            }
            if (starPi >= 0)
            {
                pi = starPi + 1;
                ti = ++starTi;
            }
            else
            {
                return false;
            }
        }
        while (pi < pLen && pattern[pi] == '*') pi++;
        return pi == pLen;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool CharsEqualIgnoreCase(char a, char b)
    {
        if (a == b) return true;
        if ((a | b) <= 0x7F)
        {
            uint la = (uint)(a | 0x20);
            return la == (uint)(b | 0x20) && (la - 'a') <= ('z' - 'a');
        }
        return char.ToUpperInvariant(a) == char.ToUpperInvariant(b);
    }
}
