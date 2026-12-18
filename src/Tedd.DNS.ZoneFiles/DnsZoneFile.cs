using System.Buffers;
using System.Globalization;
using System.Text;

namespace Tedd.DNS.ZoneFiles;

/// <summary>A part of a zone file that the parser did not accept.</summary>
/// <param name="Line">The number of the line where the entry starts. The first line is 1.</param>
public readonly record struct DnsZoneFileError(int Line, string Message)
{
    public override string ToString() => $"Line {Line.ToString(CultureInfo.InvariantCulture)}: {Message}";
}

/// <summary>Where the zone name of a <see cref="DnsZoneFile"/> came from.</summary>
public enum DnsZoneNameSource
{
    /// <summary>The zone name is not known: <see cref="DnsZoneFile.ParseZone"/> or <see cref="DnsZoneFile.Load"/> got no name, and the file does not give one.</summary>
    None,
    /// <summary>The caller gave the name.</summary>
    Caller,
    /// <summary>The file gave the name: an <c>$ORIGIN</c> line before the SOA record, or a complete owner name in the SOA record.</summary>
    File,
    /// <summary>The file name gave the name: <c>example.com.zone</c>.</summary>
    FileName,
}

/// <summary>
/// A zone file in the master file format of RFC 1035 section 5, as BIND reads it. The parser knows:
/// <list type="bullet">
/// <item>the directives <c>$ORIGIN</c>, <c>$TTL</c>, and <c>$GENERATE</c>, and <c>$INCLUDE</c> for a file that <see cref="Load"/> reads from disk (in a text of <see cref="Parse"/> it is an error: a text has no directory);</item>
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

    /// <summary>The largest file in bytes that <see cref="Load"/> and <c>$INCLUDE</c> read.</summary>
    public const long MaxFileBytes = 64 * 1024 * 1024;

    /// <summary>The largest depth of <c>$INCLUDE</c> directives: a file that includes a file that includes a file, and so on.</summary>
    public const int MaxIncludeDepth = 8;

    /// <summary>A file name with this extension gives the zone name: <c>example.com.zone</c> is the zone example.com.</summary>
    public const string FileExtension = ".zone";

    private readonly List<DnsRecord> _records = [];
    private readonly List<DnsZoneFileError> _errors = [];
    private readonly List<FileStamp> _stamps = [];
    private readonly List<PresentationToken> _tokens = new(16);
    private DnsName _origin;
    private DnsName? _owner;
    private uint? _ttlDirective, _lastTtl, _soaMinimum;
    private DnsClass _class = DnsClass.IN;
    private readonly uint _defaultTtl;
    // The file that is read at this moment (the file of Load, or a file of $INCLUDE), the line of the entry in it,
    // and for a file of $INCLUDE the line of the directive in the file of Load.
    private string? _currentFile;
    private int _entryLine, _includeLine, _includeDepth;

    private DnsZoneFile(DnsName origin, uint defaultTtl, string? path = null, DnsZoneNameSource nameSource = DnsZoneNameSource.Caller)
    {
        Origin = _origin = origin;
        _defaultTtl = defaultTtl;
        Path = _currentFile = path;
        NameSource = nameSource;
    }

    /// <summary>The size and the time of a file at the moment before it was read. Length -1: the file did not exist. -2: the file system gave an error.</summary>
    internal readonly record struct FileStamp(string Path, long Length, long Ticks)
    {
        public static FileStamp Read(string path)
        {
            try
            {
                var info = new FileInfo(path);
                return info.Exists ? new FileStamp(path, info.Length, info.LastWriteTimeUtc.Ticks) : new FileStamp(path, -1, 0);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException or System.Security.SecurityException)
            {
                return new FileStamp(path, -2, 0);
            }
        }
    }

    /// <summary>The origin at the start of the file: the name of the zone.</summary>
    public DnsName Origin { get; }

    /// <summary>Where the zone name (<see cref="Origin"/>) came from.</summary>
    public DnsZoneNameSource NameSource { get; }

    /// <summary>The full path of the file that <see cref="Load"/> read. Null for a text.</summary>
    public string? Path { get; }

    /// <summary>The files that <see cref="Load"/> read: the file itself, then the files of its <c>$INCLUDE</c> directives. Empty for a text.</summary>
    public IReadOnlyList<string> Files => [.. _stamps.Select(s => s.Path)];

    internal IReadOnlyList<FileStamp> Stamps => _stamps;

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
    /// Parses a zone file as a complete zone. In addition to <see cref="Parse"/>, these are errors: a zone name that is
    /// the root, a wildcard, or not a host name; no SOA record for the zone name; more than one SOA record for it.
    /// A file with <see cref="Success"/> is a zone that a server can answer.
    /// </summary>
    /// <param name="origin">
    /// The name of the zone. Null: the file gives the name, with an <c>$ORIGIN</c> line before the SOA record or with a
    /// complete owner name in the SOA record. If it does not, the result has an error and the <see cref="NameSource"/> None.
    /// </param>
    /// <param name="defaultTtl">The TTL for a record that gets no TTL from the file.</param>
    public static DnsZoneFile ParseZone(string text, DnsName? origin = null, uint defaultTtl = 3600)
    {
        ArgumentNullException.ThrowIfNull(text);
        return ReadZone(text, null, default, origin, defaultTtl);
    }

    /// <summary>
    /// Reads a zone file from disk as a complete zone, with the rules of <see cref="ParseZone"/>. A file that is absent,
    /// too large, or not readable gives an error in <see cref="Errors"/>, not an exception. <c>$INCLUDE</c> reads another
    /// file; a relative file name is relative to the directory of the file that has the directive.
    /// </summary>
    /// <param name="path">The file. <see cref="Path"/> has its full path.</param>
    /// <param name="origin">
    /// The name of the zone. Null: the file gives the name (see <see cref="ParseZone"/>); if it does not, a file name
    /// with the extension <see cref="FileExtension"/> gives it (<c>example.com.zone</c>). Other file names give no name:
    /// the stock files of BIND such as <c>db.local</c> are not the zone "local".
    /// </param>
    /// <param name="defaultTtl">The TTL for a record that gets no TTL from the file.</param>
    public static DnsZoneFile Load(string path, DnsName? origin = null, uint defaultTtl = 3600)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        string? text = null, error;
        FileStamp stamp = new(path, -2, 0);
        try
        {
            path = System.IO.Path.GetFullPath(path);
            text = ReadFile(path, out stamp, out error);
        }
        catch (Exception e) when (e is ArgumentException or IOException or NotSupportedException)
        {
            error = $"'{path}' is not a file name: {e.Message}";
        }
        if (text is null)
        {
            var failed = new DnsZoneFile(origin ?? default, defaultTtl, path, origin is null ? DnsZoneNameSource.None : DnsZoneNameSource.Caller);
            failed._stamps.Add(stamp);
            failed.AddError(0, error!);
            return failed;
        }
        return ReadZone(text, path, stamp, origin, defaultTtl);
    }

    /// <summary>
    /// True for a name that can be a zone of <see cref="ParseZone"/>: not the root, not a wildcard, and each label has
    /// only ASCII letters, digits, "-" and "_".
    /// </summary>
    public static bool IsZoneName(DnsName name)
    {
        if (name.IsRoot) return false;
        string text = name.ToString(false);
        foreach (char c in text)
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_' or '.')) return false;
        return true;
    }

    /// <summary>The zone name that a file name gives: "example.com" for <c>example.com.zone</c>. Null for other file names.</summary>
    public static DnsName? GetZoneNameOfFile(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        string file = System.IO.Path.GetFileName(path);
        if (file.Length <= FileExtension.Length || !file.EndsWith(FileExtension, StringComparison.OrdinalIgnoreCase)) return null;
        if (DnsName.TryParse(file.AsSpan(0, file.Length - FileExtension.Length), out DnsName name) && IsZoneName(name)) return name.ToLowerInvariant();
        return null;
    }

    private static DnsZoneFile ReadZone(string text, string? path, FileStamp stamp, DnsName? origin, uint defaultTtl)
    {
        DnsZoneNameSource source = DnsZoneNameSource.Caller;
        if (origin is null)
        {
            // The file names the zone if it has an $ORIGIN line before the SOA record, or a complete name in the SOA record.
            var probe = new DnsZoneFile(default, defaultTtl, path, DnsZoneNameSource.None) { _stopAtSoa = true };
            if (path is not null) probe._stamps.Add(stamp);
            probe.Read(text);
            if (probe.Soa is { Name.IsRoot: false } soa) (origin, source) = (soa.Name.ToLowerInvariant(), DnsZoneNameSource.File);
            else if (path is not null && GetZoneNameOfFile(path) is { } named) (origin, source) = (named, DnsZoneNameSource.FileName);
            else
            {
                probe.AddError(0, "The file does not give the zone name: it has no $ORIGIN line before the SOA record, and the SOA record has no complete name.");
                return probe;
            }
        }
        var file = new DnsZoneFile(origin.Value, defaultTtl, path, source);
        if (path is not null) file._stamps.Add(stamp);
        file.Read(text);
        file.CheckZone();
        return file;
    }

    /// <summary>Adds the errors of a file that is not a complete zone.</summary>
    private void CheckZone()
    {
        string zone = Origin.ToLowerInvariant().ToString(false);
        if (!IsZoneName(Origin))
        {
            AddError(0, Origin.IsRoot ? "The root can not be a zone of this server." : $"'{zone}' can not be a zone name: a label has a character that is not a letter, a digit, '-' or '_'.");
            return;
        }
        int count = _records.Count(r => r.Type == DnsRecordType.SOA && r.Class == DnsClass.IN && r.Name == Origin);
        // With another error in the file, the SOA record can be the entry that was skipped.
        if (count == 0 && _errors.Count == 0) AddError(0, $"The zone has no SOA record for {zone}. A zone file starts with this record.");
        if (count > 1) AddError(0, $"The zone has {count} SOA records for {zone}. It must have one.");
    }

    /// <summary>Marks a file that parsed as not used, for example because another source has the same zone.</summary>
    internal void Reject(string message) => _errors.Add(new DnsZoneFileError(0, message));

    private static string? ReadFile(string path, out FileStamp stamp, out string? error)
    {
        stamp = FileStamp.Read(path);
        error = null;
        if (stamp.Length == -1) error = $"The file {path} does not exist.";
        else if (stamp.Length == -2) error = $"The file {path} can not be read.";
        else if (stamp.Length > MaxFileBytes) error = $"The file {path} has {stamp.Length:N0} bytes. The limit is {MaxFileBytes:N0}.";
        if (error is not null) return null;
        try
        {
            string text = File.ReadAllText(path);
            if (!text.Contains('\0')) return text;
            error = $"The file {path} is not a text file.";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException or System.Security.SecurityException)
        {
            error = $"The file {path} can not be read: {e.Message}";
        }
        return null;
    }

    // ----- Entries -----

    /// <summary>Stops the entry: <see cref="Read"/> catches the exception and reports the message with the line.</summary>
    [System.Diagnostics.CodeAnalysis.DoesNotReturn]
    private static void Fail(string message) => throw new DnsFormatException(message);

    private bool AddError(int line, string message)
    {
        // An error in a file of $INCLUDE has the line of the directive, and the file and its line in the text.
        if (_includeDepth > 0) (line, message) = (_includeLine, $"{System.IO.Path.GetFileName(_currentFile)}, line {line.ToString(CultureInfo.InvariantCulture)}: {message}");
        if (_errors.Count < MaxErrors) _errors.Add(new DnsZoneFileError(line, message));
        else if (_errors.Count == MaxErrors) _errors.Add(new DnsZoneFileError(line, "There are too many errors. The rest of the text was not read."));
        return _errors.Count <= MaxErrors;
    }

    private static readonly SearchValues<char> EntrySpecialChars = SearchValues.Create("\n\";()\\");

    private static bool HasNonSpace(ReadOnlySpan<char> span)
    {
        for (int i = 0; i < span.Length; i++)
        {
            char c = span[i];
            if (c is not (' ' or '\t' or '\r') && (c <= '\x7F' || !char.IsWhiteSpace(c))) return true;
        }
        return false;
    }

    private bool _stopAtSoa;

    /// <summary>Splits the text into entries (a line, or the lines that parentheses join) and parses each one.</summary>
    private void Read(string text)
    {
        if (!_stopAtSoa && text.Length > 256) _records.EnsureCapacity(_records.Count + Math.Min(text.Length / 40, 65536));
        ReadOnlySpan<char> span = text.AsSpan();
        int len = span.Length;
        int position = text.StartsWith('﻿') ? 1 : 0, line = 1;
        while (position < len)
        {
            int start = position, startLine = line, depth = 0;
            bool quoted = false, hasContent = false;
            string? error = null;
            while (position < len)
            {
                if (quoted)
                {
                    int next = span.Slice(position).IndexOfAny('\n', '"', '\\');
                    if (next < 0) { position = len; break; }
                    position += next;
                    char q = span[position];
                    if (q == '"') { quoted = false; position++; }
                    else if (q == '\\') { position += (position + 1 < len && span[position + 1] != '\n') ? 2 : 1; }
                    else
                    {
                        line++;
                        error ??= "A quotation mark is not closed.";
                        position++;
                        break;
                    }
                    continue;
                }

                int idx = span.Slice(position).IndexOfAny(EntrySpecialChars);
                if (idx < 0)
                {
                    if (!hasContent && HasNonSpace(span.Slice(position))) hasContent = true;
                    position = len;
                    break;
                }
                if (idx > 0)
                {
                    if (!hasContent && HasNonSpace(span.Slice(position, idx))) hasContent = true;
                    position += idx;
                }
                char c = span[position];
                if (c == '\n')
                {
                    line++;
                    position++;
                    if (depth == 0) break;
                }
                else if (c == '"') { quoted = hasContent = true; position++; }
                else if (c == ';')
                {
                    // A comment: to the end of the line.
                    int nl = span.Slice(position + 1).IndexOf('\n');
                    if (nl < 0) { position = len; break; }
                    position += 1 + nl;
                }
                else if (c == '(') { depth++; position++; }
                else if (c == ')')
                {
                    if (depth == 0) error ??= "A ')' has no '(' before it.";
                    else depth--;
                    position++;
                }
                else // '\\'
                {
                    hasContent = true;
                    position += (position + 1 < len && span[position + 1] != '\n') ? 2 : 1;
                }
            }
            if (position >= len && error is null)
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
                _entryLine = startLine;
                ReadEntry(span.Slice(start, Math.Min(position, len) - start));
                if (_stopAtSoa && Soa is not null) return;
            }
            catch (Exception e) when (e is FormatException or ArgumentException or OverflowException)
            {
                // DnsFormatException is a FormatException.
                if (!AddError(startLine, e.Message)) return;
            }
        }
    }

    private void ReadEntry(ReadOnlySpan<char> entry)
    {
        _tokens.Clear();
        PresentationToken.Tokenize(entry, _tokens);
        if (_tokens.Count == 0) return;
        if (!_tokens[0].Quoted && _tokens[0].Text.StartsWith('$'))
        {
            ReadDirective(_tokens);
            return;
        }
        // An entry that starts with white space has the owner name of the record before it.
        bool hasOwner = entry[0] is not (' ' or '\t');
        if (hasOwner) ReadRecord(_tokens, 1, DnsName.Parse(_tokens[0].Text, _origin));
        else ReadRecord(_tokens, 0, null);
    }

    private void ReadDirective(List<PresentationToken> tokens)
    {
        string name = tokens[0].Text.ToUpperInvariant();
        switch (name)
        {
            case "$ORIGIN":
                if (tokens.Count != 2) Fail("$ORIGIN needs one domain name.");
                _origin = DnsName.Parse(tokens[1].Text, _origin);
                break;
            case "$TTL":
                if (tokens.Count != 2 || !DnsMnemonics.TryParseTtl(tokens[1].Text, out uint ttl)) Fail("$TTL needs one time, for example 3600 or 1h.");
                else _ttlDirective = ttl;
                break;
            case "$GENERATE":
                Generate(tokens);
                break;
            case "$INCLUDE":
                if (_currentFile is null) Fail("$INCLUDE is not supported in a text: put the records of the other file into this text.");
                else Include(tokens);
                break;
            default:
                Fail($"'{tokens[0].Text}' is not a known directive.");
                break;
        }
    }

    /// <summary>
    /// <c>$INCLUDE file [origin]</c>: reads the entries of another file at this point. As in BIND 9, the origin and the
    /// owner name of the last record are those of before the directive again when the file ends; a <c>$TTL</c> of the
    /// file stays in effect.
    /// </summary>
    private void Include(List<PresentationToken> tokens)
    {
        if (tokens.Count is not (2 or 3)) Fail("$INCLUDE needs a file name, and optionally the origin for the file.");
        if (_includeDepth >= MaxIncludeDepth) Fail($"$INCLUDE is nested more than {MaxIncludeDepth} levels. A file can include itself.");
        DnsName origin = tokens.Count == 3 ? DnsName.Parse(tokens[2].Text, _origin) : _origin;
        string path;
        try
        {
            path = System.IO.Path.GetFullPath(tokens[1].Text, System.IO.Path.GetDirectoryName(_currentFile!)!);
        }
        catch (Exception e) when (e is ArgumentException or IOException or NotSupportedException)
        {
            throw new DnsFormatException($"$INCLUDE: '{tokens[1].Text}' is not a file name.", e);
        }
        string? text = ReadFile(path, out FileStamp stamp, out string? error);
        _stamps.Add(stamp);
        if (text is null) Fail("$INCLUDE: " + error);

        (DnsName savedOrigin, DnsName? savedOwner, string savedFile, int savedLine) = (_origin, _owner, _currentFile!, _includeLine);
        if (_includeDepth == 0) _includeLine = _entryLine;
        (_origin, _currentFile) = (origin, path);
        _includeDepth++;
        try
        {
            Read(text!);
        }
        finally
        {
            _includeDepth--;
            (_origin, _owner, _currentFile, _includeLine) = (savedOrigin, savedOwner, savedFile, savedLine);
        }
    }

    /// <summary>Parses "[TTL] [class] type data" from <paramref name="index"/> on and adds the record.</summary>
    /// <param name="owner">The owner name, or null: the record has the owner name of the record before it.</param>
    private void ReadRecord(List<PresentationToken> tokens, int index, DnsName? owner)
    {
        if (owner is null && _owner is null) Fail("The first record has no owner name: the line starts with white space.");
        DnsName name = owner ?? _owner!.Value;
        _owner = name;

        uint? ttl = null;
        DnsClass? cls = null;
        DnsRecordType type = DnsRecordType.None;
        for (; index < tokens.Count && type == DnsRecordType.None; index++)
        {
            string token = tokens[index].Text;
            if (ttl is null && DnsMnemonics.TryParseTtl(token, out uint parsedTtl)) ttl = parsedTtl;
            else if (DnsMnemonics.TryParseRecordType(token, out DnsRecordType parsedType)) type = parsedType;
            else if (cls is null && DnsMnemonics.TryParseClass(token, out DnsClass parsedClass)) cls = parsedClass;
            else Fail($"'{token}' is not a TTL, a class, or a record type.");
        }
        if (type == DnsRecordType.None) Fail("The record type is missing.");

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
        if (tokens.Count < 5) Fail("$GENERATE needs a range, a name, a record type, and the record data.");
        string range = tokens[1].Text;
        int dash = range.IndexOf('-'), slash = range.IndexOf('/');
        uint step = 1;
        if (dash <= 0 || slash >= 0 && slash < dash
            || !uint.TryParse(range.AsSpan(0, dash), NumberStyles.None, CultureInfo.InvariantCulture, out uint start)
            || !uint.TryParse(slash < 0 ? range.AsSpan(dash + 1) : range.AsSpan(dash + 1, slash - dash - 1), NumberStyles.None, CultureInfo.InvariantCulture, out uint stop)
            || slash >= 0 && (!uint.TryParse(range.AsSpan(slash + 1), NumberStyles.None, CultureInfo.InvariantCulture, out step) || step == 0)
            || stop < start)
        {
            Fail($"'{range}' is not a range. Use start-stop or start-stop/step, for example 1-254.");
            return;
        }
        if ((ulong)(stop - start) / step >= MaxGenerate) Fail($"The range '{range}' makes more than {MaxGenerate} records.");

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
                if (end < 0) Fail("A '${' of $GENERATE has no '}'.");
                string[] parts = template[(i + 2)..end].Split(',');
                long offset = 0;
                int width = 0;
                string numberBase = parts.Length > 2 ? parts[2].Trim() : "d";
                if (parts.Length > 3 || !long.TryParse(parts[0], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out offset)
                    || parts.Length > 1 && (!int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out width) || width > 64)
                    || numberBase is not ("d" or "o" or "x" or "X"))
                    Fail($"'{template[i..(end + 1)]}' is not valid. Use ${{offset,width,base}} with the base d, o, x, or X.");
                long number = value + offset;
                if (number < 0) Fail($"'{template[i..(end + 1)]}' gives a number below 0.");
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
