using System.Collections.Frozen;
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

    private readonly FrozenSet<string> _exactSet;
    private readonly FrozenSet<string>.AlternateLookup<ReadOnlySpan<char>> _exact;
    private readonly int _minExactLength;
    private readonly int _maxExactLength;
    private readonly FrozenSet<string> _suffixSet;
    private readonly FrozenSet<string>.AlternateLookup<ReadOnlySpan<char>> _suffix;
    private readonly int _minSuffixLength;
    private readonly int _maxSuffixLength;
    private readonly ScannedPattern[] _scanned;

    /// <summary>The number of patterns, without duplicates.</summary>
    public int Count { get; }

    /// <summary>The number of patterns that are tried one by one for each name. The time of a match increases with this number.</summary>
    public int ScannedCount => _scanned.Length;

    /// <param name="patterns">The patterns. Blank values and values that start with <c>#</c> are ignored.</param>
    public DnsWildcardSet(IEnumerable<string> patterns)
    {
        ArgumentNullException.ThrowIfNull(patterns);
        var exact = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var suffix = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var scannedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var scanned = new List<ScannedPattern>();
        foreach (string value in patterns)
        {
            ReadOnlySpan<char> normalized = Normalize(value);
            if (normalized.IsEmpty) continue;
            string pattern = normalized.Length == value.Length ? value : normalized.ToString();
            if (normalized.IndexOfAny('*', '?') < 0) exact.Add(pattern);
            else if (IsSuffixPattern(normalized)) suffix.Add(pattern[2..]);
            else if (scannedNames.Add(pattern))
                scanned.Add(new ScannedPattern(pattern));
        }
        _exactSet = exact.ToFrozenSet(StringComparer.OrdinalIgnoreCase);
        _exact = _exactSet.GetAlternateLookup<ReadOnlySpan<char>>();
        ComputeLengthBounds(_exactSet, out _minExactLength, out _maxExactLength);
        _suffixSet = suffix.ToFrozenSet(StringComparer.OrdinalIgnoreCase);
        _suffix = _suffixSet.GetAlternateLookup<ReadOnlySpan<char>>();
        ComputeLengthBounds(_suffixSet, out _minSuffixLength, out _maxSuffixLength);
        _scanned = [.. scanned];
        Count = _exactSet.Count + _suffixSet.Count + _scanned.Length;
    }

    private static void ComputeLengthBounds(FrozenSet<string> set, out int minLen, out int maxLen)
    {
        if (set.Count == 0)
        {
            minLen = int.MaxValue;
            maxLen = -1;
            return;
        }
        minLen = int.MaxValue;
        maxLen = 0;
        foreach (string item in set)
        {
            if (item.Length < minLen) minLen = item.Length;
            if (item.Length > maxLen) maxLen = item.Length;
        }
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

    /// <summary>The first pattern that matches the full name, or null. This call allocates the text of a <c>*.</c> pattern.</summary>
    public string? FindMatch(ReadOnlySpan<char> name) => Find(name, out string? pattern, wantPattern: true) ? pattern : null;

    private bool Find(ReadOnlySpan<char> name, out string? pattern, bool wantPattern)
    {
        pattern = null;
        name = Normalize(name);
        if (name.IsEmpty) return false;
        if (_exactSet.Count > 0 && name.Length >= _minExactLength && name.Length <= _maxExactLength && _exact.TryGetValue(name, out string? exact))
        {
            pattern = exact;
            return true;
        }
        if (_suffixSet.Count > 0 && name.Length > _minSuffixLength + 1)
        {
            // "*.example.com" matches each name that ends with ".example.com": look for each parent domain of the name.
            ReadOnlySpan<char> rest = name;
            int minSuffix = _minSuffixLength;
            int maxSuffix = _maxSuffixLength;
            while (true)
            {
                int dot = rest.IndexOf('.');
                if (dot < 0 || dot == rest.Length - 1) break;
                rest = rest[(dot + 1)..];
                if (rest.Length < minSuffix) break;
                if (rest.Length > maxSuffix) continue;
                if (!_suffix.TryGetValue(rest, out string? parent)) continue;
                if (wantPattern) pattern = "*." + parent;
                return true;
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
