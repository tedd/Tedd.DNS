using System.Runtime.CompilerServices;

namespace Tedd.DNS.Client;

/// <summary>
/// A pattern for domain names, without regard to case. "*" alone matches all names. "*.example.com" matches
/// example.com and all names below it. In other positions "*" matches any sequence of characters, dots included:
/// "ads*.example.com", "*tracker*". A pattern without "*" matches one name.
/// </summary>
public sealed class DnsNamePattern
{
    private readonly string _pattern;
    /// <summary>For a pattern "*.suffix": the suffix, which the pattern also matches.</summary>
    private readonly string? _base;

    private DnsNamePattern(string pattern)
    {
        _pattern = pattern;
        if (pattern.StartsWith("*.", StringComparison.Ordinal)) _base = pattern[2..];
    }

    /// <summary>A pattern that matches all names.</summary>
    public static DnsNamePattern All { get; } = new("*");

    /// <summary>The pattern in lower case, without a trailing dot.</summary>
    public string Text => _pattern;

    /// <summary>True if the pattern matches all names.</summary>
    public bool MatchesAll => _pattern == "*";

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
        if (MatchesAll) return true;
        if (name.Length > 1 && name[^1] == '.') name = name[..^1];
        if (_base is not null && name.Equals(_base, StringComparison.OrdinalIgnoreCase)) return true;
        return Glob(_pattern, name);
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
            else if (p < pattern.Length && char.ToLowerInvariant(text[t]) == pattern[p])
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
}
