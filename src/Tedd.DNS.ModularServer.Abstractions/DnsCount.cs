using System.Globalization;

namespace Tedd.DNS.Modular;

/// <summary>
/// Counts as text for people: "100000", "100k", "125k", "1.5m", "10m". A plain number is the count itself.
/// </summary>
/// <remarks>
/// Suffixes, without regard to case: k (thousand), m (million), g or b (thousand million). The number can have a
/// fraction ("1.5k") if the count is whole, and spaces or underscores between its digits ("100 000", "100_000"). The
/// configuration store keeps whole numbers; this type converts at the edge (input fields, and the readers of keys whose
/// name ends in "Entries" or "Count"). In a duration "m" is minutes; a key has one of the two forms, never both.
/// </remarks>
public static class DnsCount
{
    /// <summary>The smallest count that <see cref="Format"/> writes with a suffix. A smaller count reads better as digits ("1000", not "1k").</summary>
    private const long ShortFormMinimum = 10_000;

    /// <summary>Reads a count. False for empty text, an unknown suffix, a negative value, a count that is not whole, or an overflow.</summary>
    public static bool TryParse(string? text, out long count)
    {
        count = 0;
        if (string.IsNullOrWhiteSpace(text)) return false;
        ReadOnlySpan<char> s = text.AsSpan().Trim();
        long scale = 1;
        switch (s[^1])
        {
            case 'k' or 'K': scale = 1_000; break;
            case 'm' or 'M': scale = 1_000_000; break;
            case 'g' or 'G' or 'b' or 'B': scale = 1_000_000_000; break;
        }
        if (scale != 1) s = s[..^1].TrimEnd();

        // The digits, without the spaces and underscores that group them. A separator is only between two digits.
        Span<char> digits = stackalloc char[40];
        int length = 0;
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if (c is ' ' or '_')
            {
                if (i == 0 || i == s.Length - 1 || !char.IsAsciiDigit(s[i - 1]) || !char.IsAsciiDigit(s[i + 1])) return false;
                continue;
            }
            if (!char.IsAsciiDigit(c) && c != '.') return false;
            if (length == digits.Length) return false;
            digits[length++] = c;
        }
        if (length == 0 || !decimal.TryParse(digits[..length], NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out decimal number)) return false;
        // A decimal holds 28 digits, so 40 digits can be too many for it; that case ended above. The product fits: at most 1e28 * 1e9.
        decimal total;
        try
        {
            total = checked(number * scale);
        }
        catch (OverflowException)
        {
            return false;
        }
        if (total > long.MaxValue || total != decimal.Truncate(total)) return false;
        count = (long)total;
        return true;
    }

    /// <summary>
    /// The short form of a count: "100k", "125k", "10m", "1500k". The text is exact: it reads back to the same number with
    /// <see cref="TryParse"/>. A count below 10000, a count that is not a whole number of thousands, and a negative number
    /// are written as digits.
    /// </summary>
    public static string Format(long count)
    {
        if (count >= ShortFormMinimum)
        {
            if (count % 1_000_000_000 == 0) return (count / 1_000_000_000).ToString(CultureInfo.InvariantCulture) + "g";
            if (count % 1_000_000 == 0) return (count / 1_000_000).ToString(CultureInfo.InvariantCulture) + "m";
            if (count % 1_000 == 0) return (count / 1_000).ToString(CultureInfo.InvariantCulture) + "k";
        }
        return count.ToString(CultureInfo.InvariantCulture);
    }

    /// <summary>True for a configuration key that holds a count: its name ends in "Entries" or "Count".</summary>
    public static bool IsCountKey(string key) =>
        key.EndsWith("entries", StringComparison.OrdinalIgnoreCase) || key.EndsWith("count", StringComparison.OrdinalIgnoreCase);

    /// <summary>The hint for a field of a count that has a minimum and no maximum.</summary>
    public static string Hint(long minimum) => $"{Format(minimum)} or more; for example 100000, 125k, 10m";
}
