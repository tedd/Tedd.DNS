using System.Text.RegularExpressions;
using Tedd;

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
    private static readonly TimeSpan MatchTimeout = TimeSpan.FromMilliseconds(100);

    private readonly HashSet<string>.AlternateLookup<ReadOnlySpan<char>> _exact;
    private readonly HashSet<string>.AlternateLookup<ReadOnlySpan<char>> _suffix;
    private readonly (WildcardMatch Matcher, string Pattern)[] _scanned;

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
        var scanned = new List<(WildcardMatch, string)>();
        foreach (string value in patterns)
        {
            string pattern = Normalize(value).ToString();
            if (pattern.Length == 0) continue;
            if (pattern.AsSpan().IndexOfAny('*', '?') < 0) exact.Add(pattern);
            else if (IsSuffixPattern(pattern)) suffix.Add(pattern[2..]);
            else if (scannedNames.Add(pattern))
                scanned.Add((new WildcardMatch(pattern, WildcardOptions.IgnoreCase | WildcardOptions.CultureInvariant, MatchTimeout), pattern));
        }
        _exact = exact.GetAlternateLookup<ReadOnlySpan<char>>();
        _suffix = suffix.GetAlternateLookup<ReadOnlySpan<char>>();
        _scanned = [.. scanned];
        Count = exact.Count + suffix.Count + scanned.Count;
    }

    /// <summary>The form of a pattern or a name in the set: no surrounding white space and no last period. Empty for a blank value or a comment.</summary>
    private static ReadOnlySpan<char> Normalize(ReadOnlySpan<char> value)
    {
        value = value.Trim();
        if (value.IsEmpty || value[0] == '#') return default;
        if (value.Length > 1 && value[^1] == '.') value = value[..^1];
        return value;
    }

    /// <summary>True for "*.&lt;literal&gt;": the star is the only wildcard and a period follows it.</summary>
    private static bool IsSuffixPattern(string pattern) =>
        pattern.Length > 2 && pattern[0] == '*' && pattern[1] == '.' && pattern.AsSpan(2).IndexOfAny('*', '?') < 0;

    /// <summary>True if one of the patterns matches the full name.</summary>
    public bool IsMatch(ReadOnlySpan<char> name) => Find(name, out _, wantPattern: false);

    /// <summary>The first pattern that matches the full name, or null. This call allocates the text of a <c>*.</c> pattern.</summary>
    public string? FindMatch(ReadOnlySpan<char> name) => Find(name, out string? pattern, wantPattern: true) ? pattern : null;

    private bool Find(ReadOnlySpan<char> name, out string? pattern, bool wantPattern)
    {
        pattern = null;
        name = Normalize(name);
        if (name.IsEmpty) return false;
        if (_exact.TryGetValue(name, out string? exact))
        {
            pattern = exact;
            return true;
        }
        if (_suffix.Set.Count > 0)
        {
            // "*.example.com" matches each name that ends with ".example.com": look for each parent domain of the name.
            ReadOnlySpan<char> rest = name;
            while (true)
            {
                int dot = rest.IndexOf('.');
                if (dot < 0 || dot == rest.Length - 1) break;
                rest = rest[(dot + 1)..];
                if (!_suffix.TryGetValue(rest, out string? parent)) continue;
                if (wantPattern) pattern = "*." + parent;
                return true;
            }
        }
        foreach ((WildcardMatch matcher, string text) in _scanned)
        {
            try
            {
                if (!matcher.IsMatch(name)) continue;
                pattern = text;
                return true;
            }
            catch (RegexMatchTimeoutException)
            {
                // A pattern that exceeds its time limit does not match.
            }
        }
        return false;
    }
}
