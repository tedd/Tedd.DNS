using System.Globalization;
using System.Text;

namespace Tedd.DNS;

/// <summary>A part of a zone file that the parser did not accept.</summary>
/// <param name="Line">The number of the line where the entry starts. The first line is 1.</param>
public readonly record struct DnsZoneFileError(int Line, string Message)
{
    public override string ToString() => $"Line {Line.ToString(CultureInfo.InvariantCulture)}: {Message}";
}

/// <summary>
/// A zone file in the master file format of RFC 1035 section 5, as BIND reads it. The parser knows:
/// <list type="bullet">
/// <item>the directives <c>$ORIGIN</c>, <c>$TTL</c>, and <c>$GENERATE</c> (<c>$INCLUDE</c> is an error: there is no file system);</item>
/// <item><c>@</c> for the origin, and names without a period at the end, which are relative to the origin, in owner names and in record data;</item>
/// <item>a line that starts with white space: it has the owner name of the record before it;</item>
/// <item>parentheses for an entry that continues on the next lines, comments after <c>;</c>, and text in quotation marks;</item>
/// <item>times with the units of BIND (<c>1h</c>, <c>1d12h</c>, <c>2w</c>) for <c>$TTL</c>, the TTL of a record, and the SOA timers;</item>
/// <item>a record without a TTL: it gets the <c>$TTL</c> value, else the TTL of the record before it, else the minimum field of the SOA record.</item>
/// </list>
/// An entry with an error is skipped and reported in <see cref="Errors"/>; the other entries are parsed.
/// </summary>
public sealed class DnsZoneFile
{
    /// <summary>The largest number of records that one <c>$GENERATE</c> directive can make.</summary>
    public const int MaxGenerate = 65536;

    /// <summary>The parser stops after this number of errors: the text is then not a zone file.</summary>
    public const int MaxErrors = 100;

    private readonly List<DnsRecord> _records = [];
    private readonly List<DnsZoneFileError> _errors = [];
    private DnsName _origin;
    private DnsName? _owner;
    private uint? _ttlDirective, _lastTtl, _soaMinimum;
    private DnsClass _class = DnsClass.IN;
    private readonly uint _defaultTtl;

    private DnsZoneFile(DnsName origin, uint defaultTtl)
    {
        Origin = _origin = origin;
        _defaultTtl = defaultTtl;
    }

    /// <summary>The origin at the start of the file: the name of the zone.</summary>
    public DnsName Origin { get; }

    /// <summary>The records in the order of the file. Names are complete.</summary>
    public IReadOnlyList<DnsRecord> Records => _records;

    /// <summary>The entries that are not valid, in the order of the file.</summary>
    public IReadOnlyList<DnsZoneFileError> Errors => _errors;

    /// <summary>True if the file has no error.</summary>
    public bool Success => _errors.Count == 0;

    /// <summary>The first SOA record, or null.</summary>
    public DnsRecord? Soa => _records.Find(r => r.Type == DnsRecordType.SOA);

    /// <summary>Parses a zone file. Errors in the text do not throw: see <see cref="Errors"/>.</summary>
    /// <param name="origin">The name of the zone, for <c>@</c> and for relative names until the first <c>$ORIGIN</c>. The default is the root.</param>
    /// <param name="defaultTtl">The TTL for a record that gets no TTL from the file.</param>
    public static DnsZoneFile Parse(string text, DnsName origin = default, uint defaultTtl = 3600)
    {
        ArgumentNullException.ThrowIfNull(text);
        var file = new DnsZoneFile(origin, defaultTtl);
        file.Read(text);
        return file;
    }

    /// <summary>
    /// Parses a time in seconds, with the optional units of BIND: w (weeks), d (days), h (hours), m (minutes), s (seconds).
    /// "3600", "1h", "1H30M", and "1w2d" are valid. Case is ignored.
    /// </summary>
    public static bool TryParseTtl(ReadOnlySpan<char> text, out uint seconds)
    {
        seconds = 0;
        if (text.IsEmpty) return false;
        ulong total = 0, number = 0;
        bool hasDigit = false;
        foreach (char c in text)
        {
            if (char.IsAsciiDigit(c))
            {
                number = number * 10 + (uint)(c - '0');
                if (number > uint.MaxValue) return false;
                hasDigit = true;
                continue;
            }
            if (!hasDigit) return false;
            ulong unit = (c | 0x20) switch { 'w' => 604_800, 'd' => 86_400, 'h' => 3600, 'm' => 60, 's' => 1, _ => 0 };
            if (unit == 0) return false;
            total += number * unit;
            if (total > uint.MaxValue) return false;
            number = 0;
            hasDigit = false;
        }
        // A number without a unit at the end is a number of seconds.
        total += number;
        if (total > uint.MaxValue) return false;
        seconds = (uint)total;
        return true;
    }

    // ----- Entries -----

    private bool AddError(int line, string message)
    {
        if (_errors.Count < MaxErrors) _errors.Add(new DnsZoneFileError(line, message));
        else if (_errors.Count == MaxErrors) _errors.Add(new DnsZoneFileError(line, "There are too many errors. The rest of the text was not read."));
        return _errors.Count <= MaxErrors;
    }

    /// <summary>Splits the text into entries (a line, or the lines that parentheses join) and parses each one.</summary>
    private void Read(string text)
    {
        int position = text.StartsWith('﻿') ? 1 : 0, line = 1;
        while (position < text.Length)
        {
            int start = position, startLine = line, depth = 0;
            bool quoted = false, hasContent = false;
            string? error = null;
            for (; position < text.Length; position++)
            {
                char c = text[position];
                if (c == '\n')
                {
                    line++;
                    if (quoted) error ??= "A quotation mark is not closed.";
                    if (depth == 0 || quoted)
                    {
                        position++;
                        break;
                    }
                }
                else if (quoted)
                {
                    if (c == '"') quoted = false;
                    else if (c == '\\' && position + 1 < text.Length && text[position + 1] != '\n') position++;
                }
                else if (c == '"') quoted = hasContent = true;
                else if (c == ';')
                {
                    // A comment: to the end of the line.
                    while (position + 1 < text.Length && text[position + 1] != '\n') position++;
                }
                else if (c == '(') depth++;
                else if (c == ')')
                {
                    if (depth == 0) error ??= "A ')' has no '(' before it.";
                    else depth--;
                }
                else if (c == '\\')
                {
                    hasContent = true;
                    if (position + 1 < text.Length && text[position + 1] != '\n') position++;
                }
                else if (!char.IsWhiteSpace(c)) hasContent = true;
            }
            if (position >= text.Length && error is null)
            {
                if (quoted) error = "A quotation mark is not closed.";
                else if (depth > 0) error = "A '(' is not closed.";
            }
            if (!hasContent && error is null) continue;
            if (error is not null)
            {
                if (!AddError(startLine, error)) return;
                continue;
            }
            try
            {
                ReadEntry(text[start..Math.Min(position, text.Length)]);
            }
            catch (Exception e) when (e is FormatException or ArgumentException or OverflowException)
            {
                // DnsFormatException is a FormatException.
                if (!AddError(startLine, e.Message)) return;
            }
        }
    }

    private void ReadEntry(string entry)
    {
        List<PresentationToken> tokens = PresentationToken.Tokenize(entry);
        if (tokens.Count == 0) return;
        if (!tokens[0].Quoted && tokens[0].Text.StartsWith('$'))
        {
            ReadDirective(tokens);
            return;
        }
        // An entry that starts with white space has the owner name of the record before it.
        bool hasOwner = entry[0] is not (' ' or '\t');
        if (hasOwner) ReadRecord(tokens, 1, DnsName.Parse(tokens[0].Text, _origin));
        else ReadRecord(tokens, 0, null);
    }

    private void ReadDirective(List<PresentationToken> tokens)
    {
        string name = tokens[0].Text.ToUpperInvariant();
        switch (name)
        {
            case "$ORIGIN":
                if (tokens.Count != 2) DnsFormatException.Throw("$ORIGIN needs one domain name.");
                _origin = DnsName.Parse(tokens[1].Text, _origin);
                break;
            case "$TTL":
                if (tokens.Count != 2 || !TryParseTtl(tokens[1].Text, out uint ttl)) DnsFormatException.Throw("$TTL needs one time, for example 3600 or 1h.");
                else _ttlDirective = ttl;
                break;
            case "$GENERATE":
                Generate(tokens);
                break;
            case "$INCLUDE":
                DnsFormatException.Throw("$INCLUDE is not supported: put the records of the other file into this text.");
                break;
            default:
                DnsFormatException.Throw($"'{tokens[0].Text}' is not a known directive.");
                break;
        }
    }

    /// <summary>Parses "[TTL] [class] type data" from <paramref name="index"/> on and adds the record.</summary>
    /// <param name="owner">The owner name, or null: the record has the owner name of the record before it.</param>
    private void ReadRecord(List<PresentationToken> tokens, int index, DnsName? owner)
    {
        if (owner is null && _owner is null) DnsFormatException.Throw("The first record has no owner name: the line starts with white space.");
        DnsName name = owner ?? _owner!.Value;
        _owner = name;

        uint? ttl = null;
        DnsClass? cls = null;
        DnsRecordType type = DnsRecordType.None;
        for (; index < tokens.Count && type == DnsRecordType.None; index++)
        {
            string token = tokens[index].Text;
            if (ttl is null && TryParseTtl(token, out uint parsedTtl)) ttl = parsedTtl;
            else if (DnsMnemonics.TryParseRecordType(token, out DnsRecordType parsedType)) type = parsedType;
            else if (cls is null && DnsMnemonics.TryParseClass(token, out DnsClass parsedClass)) cls = parsedClass;
            else DnsFormatException.Throw($"'{token}' is not a TTL, a class, or a record type.");
        }
        if (type == DnsRecordType.None) DnsFormatException.Throw("The record type is missing.");

        DnsRecordData data = DnsRecordData.Parse(type, tokens, index, _origin);
        if (ttl is { } explicitTtl) _lastTtl = explicitTtl;
        if (cls is { } explicitClass) _class = explicitClass;
        if (data is SoaRecordData soa) _soaMinimum ??= soa.Minimum;
        _records.Add(new DnsRecord(name, ttl ?? _ttlDirective ?? _lastTtl ?? _soaMinimum ?? _defaultTtl, data, _class));
    }

    // ----- $GENERATE -----

    /// <summary>
    /// <c>$GENERATE start-stop[/step] name [TTL] [class] type data</c>: one record for each number of the range. In the name
    /// and in the data, <c>$</c> is the number, <c>${offset,width,base}</c> is the number plus an offset with a minimum
    /// width in the base d, o, x, or X, and <c>\$</c> is the character "$".
    /// </summary>
    private void Generate(List<PresentationToken> tokens)
    {
        if (tokens.Count < 5) DnsFormatException.Throw("$GENERATE needs a range, a name, a record type, and the record data.");
        string range = tokens[1].Text;
        int dash = range.IndexOf('-'), slash = range.IndexOf('/');
        uint step = 1;
        if (dash <= 0 || slash >= 0 && slash < dash
            || !uint.TryParse(range.AsSpan(0, dash), NumberStyles.None, CultureInfo.InvariantCulture, out uint start)
            || !uint.TryParse(slash < 0 ? range.AsSpan(dash + 1) : range.AsSpan(dash + 1, slash - dash - 1), NumberStyles.None, CultureInfo.InvariantCulture, out uint stop)
            || slash >= 0 && (!uint.TryParse(range.AsSpan(slash + 1), NumberStyles.None, CultureInfo.InvariantCulture, out step) || step == 0)
            || stop < start)
        {
            DnsFormatException.Throw($"'{range}' is not a range. Use start-stop or start-stop/step, for example 1-254.");
            return;
        }
        if ((ulong)(stop - start) / step >= MaxGenerate) DnsFormatException.Throw($"The range '{range}' makes more than {MaxGenerate} records.");

        var line = new List<PresentationToken>(tokens.Count - 2);
        var text = new StringBuilder();
        int count = _records.Count;
        try
        {
            for (ulong value = start; value <= stop; value += step)
            {
                line.Clear();
                for (int i = 2; i < tokens.Count; i++) line.Add(new PresentationToken(Expand(tokens[i].Text, (long)value, text), tokens[i].Quoted));
                ReadRecord(line, 1, DnsName.Parse(line[0].Text, _origin));
            }
        }
        catch
        {
            // A directive with an error makes no records.
            _records.RemoveRange(count, _records.Count - count);
            throw;
        }
    }

    private static string Expand(string template, long value, StringBuilder text)
    {
        if (!template.Contains('$')) return template;
        text.Clear();
        for (int i = 0; i < template.Length; i++)
        {
            char c = template[i];
            if (c == '\\' && i + 1 < template.Length)
            {
                // "\$" is the character "$". Each other escape stays as it is for the record parser.
                if (template[i + 1] != '$') text.Append(c);
                text.Append(template[++i]);
            }
            else if (c != '$') text.Append(c);
            else if (i + 1 < template.Length && template[i + 1] == '{')
            {
                int end = template.IndexOf('}', i);
                if (end < 0) DnsFormatException.Throw("A '${' of $GENERATE has no '}'.");
                string[] parts = template[(i + 2)..end].Split(',');
                long offset = 0;
                int width = 0;
                string numberBase = parts.Length > 2 ? parts[2].Trim() : "d";
                if (parts.Length > 3 || !long.TryParse(parts[0], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out offset)
                    || parts.Length > 1 && (!int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out width) || width > 64)
                    || numberBase is not ("d" or "o" or "x" or "X"))
                    DnsFormatException.Throw($"'{template[i..(end + 1)]}' is not valid. Use ${{offset,width,base}} with the base d, o, x, or X.");
                long number = value + offset;
                if (number < 0) DnsFormatException.Throw($"'{template[i..(end + 1)]}' gives a number below 0.");
                string digits = numberBase switch
                {
                    "o" => Convert.ToString(number, 8),
                    "x" => number.ToString("x", CultureInfo.InvariantCulture),
                    "X" => number.ToString("X", CultureInfo.InvariantCulture),
                    _ => number.ToString(CultureInfo.InvariantCulture),
                };
                text.Append('0', Math.Max(0, width - digits.Length)).Append(digits);
                i = end;
            }
            else text.Append(value.ToString(CultureInfo.InvariantCulture));
        }
        return text.ToString();
    }
}
