using System.Globalization;

namespace Tedd.DNS.Modular;

/// <summary>
/// Durations as text for people: "90", "90s", "5m", "1h 30m", "2d", "1 week", "1.5h". A plain number is seconds.
/// </summary>
/// <remarks>
/// Units, without regard to case: s, sec, secs, second, seconds; m, min, mins, minute, minutes; h, hr, hrs, hour, hours;
/// d, day, days; w, wk, wks, week, weeks; mo, mon, month, months (30 days); y, yr, yrs, year, years (365 days).
/// Parts can be separated by spaces, commas, or "and", and can have a fraction ("1.5h"). The total is rounded to
/// whole seconds. The configuration store keeps whole numbers; this type converts at the edge (input fields, and the
/// readers of keys whose name ends in "Seconds", "Ttl", or "Days").
/// </remarks>
public static class DnsDuration
{
    public const long Minute = 60, Hour = 3_600, Day = 86_400, Week = 7 * Day, Month = 30 * Day, Year = 365 * Day;

    private static readonly (long Seconds, string Suffix)[] FormatUnits =
        [(Year, "y"), (Day, "d"), (Hour, "h"), (Minute, "m"), (1, "s")];

    /// <summary>Reads a duration in seconds. False for empty text, an unknown unit, a negative value, or an overflow.</summary>
    public static bool TryParse(string? text, out long seconds)
    {
        seconds = 0;
        if (string.IsNullOrWhiteSpace(text)) return false;
        ReadOnlySpan<char> s = text.AsSpan().Trim();
        if (long.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out seconds)) return true;

        decimal total = 0;
        int pos = 0, parts = 0;
        while (true)
        {
            pos = SkipSeparators(s, pos);
            if (pos >= s.Length) break;
            int start = pos;
            while (pos < s.Length && (char.IsAsciiDigit(s[pos]) || s[pos] == '.')) pos++;
            if (pos == start || !decimal.TryParse(s[start..pos], NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture, out decimal number)) return false;
            while (pos < s.Length && s[pos] == ' ') pos++;
            int unitStart = pos;
            while (pos < s.Length && char.IsAsciiLetter(s[pos])) pos++;
            if (pos == unitStart || UnitSeconds(s[unitStart..pos]) is not long unit) return false;
            try
            {
                total = checked(total + number * unit);
            }
            catch (OverflowException)
            {
                return false;
            }
            parts++;
        }
        if (parts == 0 || total > long.MaxValue) return false;
        seconds = (long)decimal.Round(total, MidpointRounding.AwayFromZero);
        return true;
    }

    /// <summary>Skips spaces, commas, and the word "and".</summary>
    private static int SkipSeparators(ReadOnlySpan<char> s, int pos)
    {
        while (pos < s.Length)
        {
            if (s[pos] is ' ' or ',' or '\t') pos++;
            else if (pos + 3 <= s.Length && s.Slice(pos, 3).Equals("and", StringComparison.OrdinalIgnoreCase)
                && (pos + 3 == s.Length || !char.IsAsciiLetter(s[pos + 3]))) pos += 3;
            else break;
        }
        return pos;
    }

    private static long? UnitSeconds(ReadOnlySpan<char> unit)
    {
        Span<char> lower = stackalloc char[Math.Min(unit.Length, 16)];
        if (unit.Length > 16) return null;
        unit.ToLowerInvariant(lower);
        return lower switch
        {
            "s" or "sec" or "secs" or "second" or "seconds" => 1,
            "m" or "min" or "mins" or "minute" or "minutes" => Minute,
            "h" or "hr" or "hrs" or "hour" or "hours" => Hour,
            "d" or "day" or "days" => Day,
            "w" or "wk" or "wks" or "week" or "weeks" => Week,
            "mo" or "mon" or "month" or "months" => Month,
            "y" or "yr" or "yrs" or "year" or "years" => Year,
            _ => null,
        };
    }

    /// <summary>
    /// The short form of a duration: "0s", "45s", "1h 30m", "1d", "30d", "1y 2d". Each part is exact; the text reads back
    /// to the same number with <see cref="TryParse"/>. Weeks and months are not used: "30d" reads better than "4w 2d".
    /// </summary>
    public static string Format(long seconds)
    {
        if (seconds == 0) return "0s";
        bool negative = seconds < 0;
        ulong rest = negative ? (ulong)(-(seconds + 1)) + 1 : (ulong)seconds;
        var parts = new List<string>(6);
        foreach ((long unit, string suffix) in FormatUnits)
        {
            ulong count = rest / (ulong)unit;
            if (count == 0) continue;
            parts.Add(count.ToString(CultureInfo.InvariantCulture) + suffix);
            rest -= count * (ulong)unit;
        }
        string text = string.Join(' ', parts);
        return negative ? "-" + text : text;
    }

    /// <summary>
    /// Reads a configuration value: a whole number, or for a key whose name ends in "Seconds" or "Ttl" (a duration in
    /// seconds) or "Days" (a duration in whole days) a duration as text, or for a key whose name ends in "Entries" or
    /// "Count" a count as text (<see cref="DnsCount"/>: "125k", "10m"). Other keys accept only a whole number.
    /// </summary>
    public static bool TryParseConfigValue(string key, string? text, out long value)
    {
        value = 0;
        if (text is null) return false;
        if (long.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out value)) return true;
        if (key.EndsWith("seconds", StringComparison.OrdinalIgnoreCase) || key.EndsWith("ttl", StringComparison.OrdinalIgnoreCase))
            return TryParse(text, out value);
        if (key.EndsWith("days", StringComparison.OrdinalIgnoreCase) && TryParse(text, out long seconds) && seconds % Day == 0)
        {
            value = seconds / Day;
            return true;
        }
        if (DnsCount.IsCountKey(key)) return DnsCount.TryParse(text, out value);
        return false;
    }

    /// <summary>The help text for an input field of a duration, with its range.</summary>
    /// <summary>The hint for a field of a duration that has a minimum and no maximum.</summary>
    public static string Hint(long minimumSeconds) =>
        $"{Format(minimumSeconds)} or more; for example 90s, 5m, 1h 30m, 2d, 4w";

    public static string Hint(long minimumSeconds, long maximumSeconds) =>
        $"{Format(minimumSeconds)} to {Format(maximumSeconds)}; for example 90s, 5m, 1h 30m, 2d, 1w";
}
