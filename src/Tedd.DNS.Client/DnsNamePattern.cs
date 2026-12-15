using System.Runtime.CompilerServices;

namespace Tedd.DNS.Client;

/// <summary>
/// A pattern for domain names, without regard to case. "*" alone matches all names. "*.example.com" matches
/// example.com and all names below it. In other positions "*" matches any sequence of characters, dots included:
/// "ads*.example.com", "*tracker*". A pattern without "*" matches one name.
/// </summary>
public sealed class DnsNamePattern
{
    private enum PatternKind : byte { All, Exact, DotSuffix, Contains, SingleStar, General }

    private readonly string _pattern;
    private readonly PatternKind _kind;
    /// <summary>For DotSuffix: the base suffix; for Contains: the inner literal; for SingleStar: the prefix.</summary>
    private readonly string _part1;
    /// <summary>For SingleStar: the suffix.</summary>
    private readonly string _part2;
    private readonly int _minLength;

    private DnsNamePattern(string pattern)
    {
        _pattern = pattern;
        _part1 = "";
        _part2 = "";
        if (pattern == "*")
        {
            _kind = PatternKind.All;
            return;
        }
        int firstStar = pattern.IndexOf('*');
        if (firstStar < 0)
        {
            _kind = PatternKind.Exact;
            _minLength = pattern.Length;
            return;
        }
        int lastStar = pattern.LastIndexOf('*');
        if (firstStar == lastStar)
        {
            if (firstStar == 0 && pattern.Length > 2 && pattern[1] == '.')
            {
                _kind = PatternKind.DotSuffix;
                _part1 = pattern[2..];
                _minLength = _part1.Length;
                return;
            }
            _kind = PatternKind.SingleStar;
            _part1 = firstStar > 0 ? pattern[..firstStar] : "";
            _part2 = firstStar < pattern.Length - 1 ? pattern[(firstStar + 1)..] : "";
            _minLength = _part1.Length + _part2.Length;
            return;
        }
        if (firstStar == 0 && lastStar == pattern.Length - 1 && pattern.AsSpan(1, pattern.Length - 2).IndexOf('*') < 0)
        {
            _kind = PatternKind.Contains;
            _part1 = pattern[1..^1];
            _minLength = _part1.Length;
            return;
        }
        _kind = PatternKind.General;
        if (pattern.StartsWith("*.", StringComparison.Ordinal)) _part1 = pattern[2..];
    }

    /// <summary>A pattern that matches all names.</summary>
    public static DnsNamePattern All { get; } = new("*");

    /// <summary>The pattern in lower case, without a trailing dot.</summary>
    public string Text => _pattern;

    /// <summary>True if the pattern matches all names.</summary>
    public bool MatchesAll => _kind == PatternKind.All;

    public override string ToString() => _pattern;

    /// <summary>Reads a pattern. Permitted characters: letters, digits, "-", "_", ".", and "*". A trailing dot is ignored.</summary>
    /// <param name="error">Why the text is not a pattern, or null.</param>
    public static bool TryParse(string? text, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out DnsNamePattern? pattern, out string? error)
    {
        pattern = null;
        string value = (text ?? "").Trim().ToLowerInvariant();
        if (value.Length > 1 && value.EndsWith('.')) value = value[..^1];
        if (value.Length == 0)
        {
            error = "Type a name or a pattern.";
            return false;
        }
        if (value.Length > 253)
        {
            error = "The pattern is longer than a domain name can be.";
            return false;
        }
        foreach (char c in value)
        {
            if (c is (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-' or '_' or '.' or '*') continue;
            error = $"The character '{c}' cannot be in a domain name.";
            return false;
        }
        if (value.StartsWith('.') || value.Contains("..", StringComparison.Ordinal))
        {
            error = "A label of the name is empty.";
            return false;
        }
        while (value.Contains("**", StringComparison.Ordinal)) value = value.Replace("**", "*", StringComparison.Ordinal);
        pattern = value == "*" ? All : new DnsNamePattern(value);
        error = null;
        return true;
    }

    /// <summary>Reads a pattern, or throws <see cref="FormatException"/>.</summary>
    public static DnsNamePattern Parse(string text) =>
        TryParse(text, out DnsNamePattern? pattern, out string? error) ? pattern : throw new FormatException(error);

    /// <summary>True if the pattern matches the name.</summary>
    [SkipLocalsInit]
    public bool IsMatch(DnsName name)
    {
        if (MatchesAll) return true;
        Span<char> buffer = stackalloc char[DnsNameWire.MaxPresentationLength];
        return DnsNameWire.TryFormat(name.Wire, buffer, out int written) ? IsMatch(buffer[..written]) : IsMatch(name.ToString());
    }

    /// <summary>True if the pattern matches the name in presentation form (with or without a trailing dot).</summary>
    public bool IsMatch(ReadOnlySpan<char> name)
    {
        if (_kind == PatternKind.All) return true;
        if (name.Length > 1 && name[^1] == '.') name = name[..^1];
        switch (_kind)
        {
            case PatternKind.Exact:
                return name.Length == _minLength && name.Equals(_pattern, StringComparison.OrdinalIgnoreCase);
            case PatternKind.DotSuffix:
                if (name.Length < _minLength) return false;
                if (name.Length == _minLength) return name.Equals(_part1, StringComparison.OrdinalIgnoreCase);
                return name[name.Length - _minLength - 1] == '.' && name.EndsWith(_part1, StringComparison.OrdinalIgnoreCase);
            case PatternKind.SingleStar:
                return name.Length >= _minLength
                    && (_part1.Length == 0 || name.StartsWith(_part1, StringComparison.OrdinalIgnoreCase))
                    && (_part2.Length == 0 || name.EndsWith(_part2, StringComparison.OrdinalIgnoreCase));
            case PatternKind.Contains:
                return name.Length >= _minLength && name.Contains(_part1, StringComparison.OrdinalIgnoreCase);
            default:
                if (_part1.Length > 0 && name.Equals(_part1, StringComparison.OrdinalIgnoreCase)) return true;
                return Glob(_pattern, name);
        }
    }

    /// <summary>A match of "*" wildcards without regard to case, in linear time per backtrack point.</summary>
    private static bool Glob(ReadOnlySpan<char> pattern, ReadOnlySpan<char> text)
    {
        int p = 0, t = 0, star = -1, mark = 0;
        while (t < text.Length)
        {
            if (p < pattern.Length && pattern[p] == '*')
            {
                star = p++;
                mark = t;
            }
            else if (p < pattern.Length && ToLowerAscii(text[t]) == pattern[p])
            {
                p++;
                t++;
            }
            else if (star >= 0)
            {
                p = star + 1;
                t = ++mark;
            }
            else return false;
        }
        while (p < pattern.Length && pattern[p] == '*') p++;
        return p == pattern.Length;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static char ToLowerAscii(char c) => (uint)(c - 'A') <= ('Z' - 'A') ? (char)(c | 0x20) : c;
}
