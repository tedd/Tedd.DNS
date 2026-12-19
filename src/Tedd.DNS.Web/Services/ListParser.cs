using System.Net;
using System.Text.RegularExpressions;
using Tedd.DNS.Modular;

namespace Tedd.DNS.Web.Services;

/// <summary>How the server finds the entries in the lines of a subscribed list.</summary>
public enum ListSyntax
{
    /// <summary>The server looks at the first lines of each download and selects <see cref="Hosts"/>, <see cref="Adblock"/>, or <see cref="Lines"/>.</summary>
    Auto,
    /// <summary>One entry for each line, for example "ads.example.com".</summary>
    Lines,
    /// <summary>A hosts file: an address and one or more names on each line, "0.0.0.0 ads.example.com". The address is not used.</summary>
    Hosts,
    /// <summary>A filter list in the syntax of Adblock Plus and AdGuard: "||ads.example.com^". Only the rules for full domains are used.</summary>
    Adblock,
    /// <summary>A regular expression of the administrator finds the entries in each line.</summary>
    Custom,
}

/// <summary>The result of the read of a list.</summary>
/// <param name="Entries">The entries without duplicates, in the order of their first appearance.</param>
/// <param name="Ignored">The number of lines with content from which no entry came: rules of another kind, or text that is not valid.</param>
/// <param name="Syntax">The syntax that the server used: never <see cref="ListSyntax.Auto"/>.</param>
/// <param name="Lines">The number of lines that were read.</param>
/// <param name="Complete">False if the read stopped at the line limit.</param>
/// <param name="IgnoredSamples">The first ignored lines, if the caller asked for them.</param>
public sealed record ListParseResult(List<string> Entries, int Ignored, ListSyntax Syntax, int Lines, bool Complete, IReadOnlyList<string> IgnoredSamples);

/// <summary>
/// Reads the lines of a subscribed list. Two steps: the syntax (<see cref="ListSyntax"/>) gives the text of each entry,
/// and the format (<see cref="ListFormat"/>) checks that text: a domain, a wildcard pattern, or a regular expression.
/// </summary>
/// <remarks>
/// The server never uses an address from a list. In a hosts file the address only marks the line as a hosts line; the
/// answer for a blocked name comes from the blocking settings.
/// </remarks>
public sealed class ListParser
{
    /// <summary>The number of lines with content that the detection of the syntax looks at.</summary>
    public const int DetectionLines = 1000;
    /// <summary>The longest custom expression.</summary>
    public const int MaxCustomPatternLength = 1000;
    /// <summary>The time limit of the custom expression for one line, if the expression needs the backtracking engine.</summary>
    public static readonly TimeSpan CustomTimeout = TimeSpan.FromMilliseconds(200);

    // Names that every hosts file has for the machine itself. They are not list content.
    private static readonly HashSet<string> LocalNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "localhost", "localhost.localdomain", "local", "broadcasthost", "ip6-localhost", "ip6-loopback", "ip6-localnet",
        "ip6-mcastprefix", "ip6-allnodes", "ip6-allrouters", "ip6-allhosts", "0.0.0.0",
    };

    private readonly ListFormat _format;
    private readonly ListKind _kind;
    private readonly bool _mixed;
    private readonly Regex? _custom;
    private readonly int _nameGroup;

    private ListParser(ListFormat format, ListKind kind, ListSyntax syntax, Regex? custom, bool mixed)
    {
        _format = format;
        _kind = kind;
        _mixed = mixed && format == ListFormat.Domains && syntax is ListSyntax.Hosts or ListSyntax.Adblock or ListSyntax.Lines;
        Syntax = syntax;
        _custom = custom;
        if (custom is not null)
        {
            // The entry is the group "name", else the first group, else the full match.
            int named = custom.GroupNumberFromName("name");
            _nameGroup = named >= 0 ? named : custom.GetGroupNumbers().Length > 1 ? 1 : 0;
        }
    }

    /// <summary>The syntax of this reader. Never <see cref="ListSyntax.Auto"/>.</summary>
    public ListSyntax Syntax { get; }

    /// <summary>The syntaxes that a list of the format can select. Hosts files and filter lists contain domains only.</summary>
    public static IReadOnlyList<ListSyntax> SyntaxesFor(ListFormat format) => format == ListFormat.Domains
        ? [ListSyntax.Auto, ListSyntax.Hosts, ListSyntax.Adblock, ListSyntax.Lines, ListSyntax.Custom]
        : [ListSyntax.Lines, ListSyntax.Custom];

    /// <summary>The syntax that a list uses when it has the format: a syntax that the format does not offer becomes <see cref="ListSyntax.Lines"/>.</summary>
    public static ListSyntax Effective(ListFormat format, ListSyntax syntax) => SyntaxesFor(format).Contains(syntax) ? syntax : ListSyntax.Lines;

    /// <summary>
    /// Compiles a custom expression. The engine with a linear worst case is used if it can run the expression; an
    /// expression with lookarounds or backreferences gets the backtracking engine with a time limit for each line.
    /// </summary>
    /// <returns>Null with the reason if the expression is not valid.</returns>
    public static Regex? CreateCustom(string pattern, out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(pattern))
        {
            error = "Enter a regular expression.";
            return null;
        }
        if (pattern.Length > MaxCustomPatternLength)
        {
            error = $"The expression is longer than {MaxCustomPatternLength:N0} characters.";
            return null;
        }
        const RegexOptions options = RegexOptions.CultureInvariant | RegexOptions.IgnoreCase;
        try
        {
            return new Regex(pattern, options | RegexOptions.NonBacktracking);
        }
        catch (NotSupportedException)
        {
            // Lookarounds, backreferences, atomic groups: only the backtracking engine has them.
        }
        catch (ArgumentException e)
        {
            error = e.Message;
            return null;
        }
        try
        {
            return new Regex(pattern, options, CustomTimeout);
        }
        catch (ArgumentException e)
        {
            error = e.Message;
            return null;
        }
    }

    /// <summary>Creates a reader for a syntax that is known. For <see cref="ListSyntax.Auto"/>, use <see cref="Detect"/> first.</summary>
    /// <param name="mixed">
    /// True for a syntax that the detection selected: a line in the form of another of the three syntaxes is read in
    /// that syntax, so that a list that mixes them loses no entry. A plain name in a filter list stays ignored, because
    /// it means that name only in that syntax. False: each line must have the form of the syntax.
    /// </param>
    /// <exception cref="ArgumentException">The syntax is <see cref="ListSyntax.Custom"/> and the expression is not valid.</exception>
    public static ListParser Create(ListFormat format, ListKind kind, ListSyntax syntax, string? customPattern = null, bool mixed = false)
    {
        syntax = Effective(format, syntax);
        if (syntax == ListSyntax.Auto) throw new ArgumentException("Detect the syntax before the reader is created.", nameof(syntax));
        Regex? custom = null;
        if (syntax == ListSyntax.Custom)
            custom = CreateCustom(customPattern ?? "", out string? error) ?? throw new ArgumentException("The custom expression of the list is not valid: " + error, nameof(customPattern));
        return new ListParser(format, kind, syntax, custom, mixed);
    }

    // ----- Detection -----

    /// <summary>
    /// Finds the syntax of a list of domains from its first lines: a header "[Adblock…]", or the kind that most lines
    /// with content have. A tie or a list without content gives <see cref="ListSyntax.Lines"/>.
    /// </summary>
    public static ListSyntax Detect(IEnumerable<string> lines)
    {
        int hosts = 0, adblock = 0, plain = 0, seen = 0;
        foreach (string text in lines)
        {
            ReadOnlySpan<char> line = text.AsSpan().Trim();
            if (line.IsEmpty) continue;
            if (line[0] == '[')
            {
                if (line.StartsWith("[Adblock", StringComparison.OrdinalIgnoreCase) || line.StartsWith("[AdGuard", StringComparison.OrdinalIgnoreCase)) return ListSyntax.Adblock;
                continue;
            }
            if (line[0] is '#' or '!') continue;
            if (++seen > DetectionLines) break;

            if (line.StartsWith("||") || line.StartsWith("@@") || line.Contains("##", StringComparison.Ordinal) || line[0] == '/' && line.Length > 1 && line[^1] == '/' || line.EndsWith("^")) adblock++;
            else if (line.IndexOfAny(' ', '\t') is var space and > 0 && NetAddress.TryParse(line[..space], out _)) hosts++;
            else if (line.IndexOfAny(' ', '\t') < 0) plain++;
        }
        if (adblock > hosts && adblock > plain) return ListSyntax.Adblock;
        if (hosts > adblock && hosts > plain) return ListSyntax.Hosts;
        return ListSyntax.Lines;
    }

    // ----- Lines -----

    /// <summary>The result of one line.</summary>
    public enum LineResult
    {
        /// <summary>Empty, a comment, or content that is not an entry by intent (the names of the machine itself in a hosts file).</summary>
        None,
        /// <summary>One or more entries were added.</summary>
        Entries,
        /// <summary>The line has content, but no entry came from it.</summary>
        Ignored,
    }

    /// <summary>Reads one line and adds its entries to <paramref name="entries"/>.</summary>
    /// <exception cref="RegexMatchTimeoutException">The custom expression took longer than <see cref="CustomTimeout"/>.</exception>
    public LineResult ReadLine(ReadOnlySpan<char> line, List<string> entries)
    {
        line = line.Trim();
        if (line.IsEmpty) return LineResult.None;
        ListSyntax syntax = Syntax;
        if (_mixed && line[0] is not ('#' or '!' or '['))
        {
            int space = line.IndexOfAny(' ', '\t');
            if (line.StartsWith("||") || line.StartsWith("@@")) syntax = ListSyntax.Adblock;
            else if (space > 0 && IsHostsAddress(line[..space])) syntax = ListSyntax.Hosts;
            else if (syntax == ListSyntax.Hosts) syntax = ListSyntax.Lines;
        }
        return syntax switch
        {
            ListSyntax.Hosts => ReadHostsLine(line, entries),
            ListSyntax.Adblock => ReadAdblockLine(line, entries),
            ListSyntax.Custom => ReadCustomLine(line, entries),
            _ => ReadPlainLine(line, entries),
        };
    }

    private LineResult ReadPlainLine(ReadOnlySpan<char> line, List<string> entries)
    {
        if (_format == ListFormat.Regex)
        {
            if (line[0] == '#') return LineResult.None;
            return Add(SubscribedListService.ParseRegexLine(line, out _), entries);
        }
        if (line[0] is '#' or '!' or '[') return LineResult.None;
        line = WithoutComment(line, " #");
        line = WithoutComment(line, "\t#");
        // One entry for each line: a line with more than one word is not an entry.
        if (line.IndexOfAny(' ', '\t') >= 0) return LineResult.Ignored;
        return Check(line, hostsFile: false, entries);
    }

    private static bool IsHostsAddress(ReadOnlySpan<char> token) =>
        token is "0.0.0.0" or "127.0.0.1" or "::" or "::1" or "0:0:0:0:0:0:0:0" || NetAddress.TryParse(token, out _);

    private LineResult ReadHostsLine(ReadOnlySpan<char> line, List<string> entries)
    {
        // In a hosts file, a comment starts at "#" and ends at the end of the line.
        int hash = line.IndexOf('#');
        if (hash >= 0) line = line[..hash].TrimEnd();
        if (line.IsEmpty) return LineResult.None;
        int space = line.IndexOfAny(' ', '\t');
        // The address only marks the line. The server never uses it.
        if (space <= 0 || !IsHostsAddress(line[..space])) return LineResult.Ignored;
        line = line[space..].TrimStart();
        LineResult result = LineResult.None;
        while (!line.IsEmpty)
        {
            space = line.IndexOfAny(' ', '\t');
            ReadOnlySpan<char> name = space < 0 ? line : line[..space];
            line = space < 0 ? [] : line[space..].TrimStart();
            LineResult one = Check(name, hostsFile: true, entries);
            if (one == LineResult.Entries || result == LineResult.None) result = one;
        }
        return result;
    }

    /// <summary>
    /// A rule in the syntax of AdGuard DNS filters. Only "||domain^" (the domain and its subdomains) is used, with no
    /// modifier or with "$important". A rule with any other modifier changes the meaning ("$badfilter", "$denyallow",
    /// "$dnstype", "$client") or is for web browsers ("$third-party"), and AdGuard ignores a rule with a modifier that
    /// it does not know; this reader ignores all of them. "@@" rules are exceptions: on an allow list they are entries,
    /// on a block list they are ignored, because they permit names. A plain name without "||" blocks only that name in
    /// this syntax, so it is ignored too: an entry of this server also matches the subdomains.
    /// </summary>
    private LineResult ReadAdblockLine(ReadOnlySpan<char> line, List<string> entries)
    {
        if (line[0] is '!' or '#' or '[') return LineResult.None;
        bool exception = line.StartsWith("@@");
        if (exception)
        {
            if (_kind != ListKind.Allow) return LineResult.Ignored;
            line = line[2..];
        }
        if (!line.StartsWith("||")) return LineResult.Ignored;
        line = line[2..];

        int dollar = line.IndexOf('$');
        if (dollar >= 0)
        {
            foreach (Range part in line[(dollar + 1)..].Split(','))
                if (!line[(dollar + 1)..][part].Trim().Equals("important", StringComparison.OrdinalIgnoreCase)) return LineResult.Ignored;
            line = line[..dollar];
        }
        int caret = line.IndexOf('^');
        if (caret >= 0)
        {
            // "^" is the end of the name; "^|" says the same. Anything else after it is a path.
            ReadOnlySpan<char> rest = line[(caret + 1)..];
            if (!rest.IsEmpty && !rest.SequenceEqual("|")) return LineResult.Ignored;
            line = line[..caret];
        }
        return Check(line, hostsFile: false, entries);
    }

    private LineResult ReadCustomLine(ReadOnlySpan<char> line, List<string> entries)
    {
        if (line[0] is '#' or '!') return LineResult.None;
        LineResult result = LineResult.Ignored;
        // The expression can find more than one entry in a line, for example the names after the address of a hosts line.
        if (_nameGroup == 0)
        {
            foreach (ValueMatch match in _custom!.EnumerateMatches(line))
                if (Check(line.Slice(match.Index, match.Length).Trim(), hostsFile: false, entries) == LineResult.Entries) result = LineResult.Entries;
            return result;
        }
        // The span API gives no groups, so a line with a group in the expression is read as a string.
        for (Match match = _custom!.Match(line.ToString()); match.Success; match = match.NextMatch())
        {
            Group group = match.Groups[_nameGroup];
            if (group.Success && Check(group.ValueSpan.Trim(), hostsFile: false, entries) == LineResult.Entries) result = LineResult.Entries;
        }
        return result;
    }

    private static ReadOnlySpan<char> WithoutComment(ReadOnlySpan<char> line, string marker)
    {
        int index = line.IndexOf(marker, StringComparison.Ordinal);
        return index >= 0 ? line[..index].TrimEnd() : line;
    }

    /// <summary>Checks the text of one entry against the format of the list.</summary>
    private LineResult Check(ReadOnlySpan<char> text, bool hostsFile, List<string> entries) => _format switch
    {
        ListFormat.Wildcard => Add(SubscribedListService.ParseWildcardLine(text, out _), entries),
        ListFormat.Regex => Add(SubscribedListService.ParseRegexLine(text, out _), entries),
        _ => NormalizeDomain(text, hostsFile, out bool invalid) is { } domain ? Add(domain, entries) : invalid ? LineResult.Ignored : LineResult.None,
    };

    private static LineResult Add(string? entry, List<string> entries)
    {
        if (entry is null) return LineResult.Ignored;
        entries.Add(entry);
        return LineResult.Entries;
    }

    /// <summary>
    /// The domain in lower case and in its "xn--" form, or null. The names of the machine itself and IP addresses give
    /// null without <paramref name="invalid"/>. A name with one label is not an entry (it would block a top-level domain);
    /// in a hosts file such names are the local aliases ("ip6-allnodes"), so they are not reported there.
    /// </summary>
    public static string? NormalizeDomain(ReadOnlySpan<char> text, bool hostsFile, out bool invalid)
    {
        invalid = false;
        text = text.TrimEnd('.');
        if (text.IsEmpty || LocalNames.GetAlternateLookup<ReadOnlySpan<char>>().Contains(text)) return null;
        if ((char.IsAsciiDigit(text[0]) || text.Contains(':')) && IPAddress.TryParse(text, out _)) return null;

        // Fast single-pass ASCII path: validates labels (1..63), total length (<= 253), counts labels, and checks case.
        int len = text.Length;
        int label = 0, labels = 1;
        bool hasUpper = false, nonAscii = false;
        if (len <= 253)
        {
            for (int i = 0; i < len; i++)
            {
                char c = text[i];
                if (c == '.')
                {
                    if (label == 0) { invalid = true; return null; }
                    label = 0;
                    labels++;
                }
                else if ((uint)(c - 'a') <= ('z' - 'a') || (uint)(c - '0') <= ('9' - '0') || c is '-' or '_')
                {
                    if (++label > 63) { invalid = true; return null; }
                }
                else if ((uint)(c - 'A') <= ('Z' - 'A'))
                {
                    hasUpper = true;
                    if (++label > 63) { invalid = true; return null; }
                }
                else if (c > '\x7F')
                {
                    nonAscii = true;
                    break;
                }
                else
                {
                    invalid = true;
                    return null;
                }
            }
            if (!nonAscii)
            {
                if (label == 0) { invalid = true; return null; }
                if (labels < 2)
                {
                    invalid = !hostsFile;
                    return null;
                }
                if (!hasUpper) return text.ToString();
                return string.Create(len, text, static (dst, src) =>
                {
                    for (int i = 0; i < src.Length; i++)
                    {
                        char c = src[i];
                        dst[i] = (uint)(c - 'A') <= ('Z' - 'A') ? (char)(c | 0x20) : c;
                    }
                });
            }
        }
        else if (System.Text.Ascii.IsValid(text))
        {
            invalid = true;
            return null;
        }

        // A name with characters outside ASCII is changed to its "xn--" form; that path allocates, but it is rare.
        string? converted = DnsData.ToHostName(text);
        if (converted is null || !DnsData.IsAsciiHostName(converted) || !DnsName.TryParse(converted, out DnsName name))
        {
            invalid = true;
            return null;
        }
        if (name.LabelCount < 2)
        {
            invalid = !hostsFile;
            return null;
        }
        return name.ToLowerInvariant().ToString(trailingDot: false);
    }

    // ----- Full list -----

    /// <summary>
    /// Reads a full list. With <see cref="ListSyntax.Auto"/>, the first lines select the syntax, and a line in the form of
    /// another syntax is read in that one (see <c>mixed</c> of <see cref="Create"/>).
    /// </summary>
    /// <param name="maxLines">The read stops after this number of lines; <see cref="ListParseResult.Complete"/> is then false.</param>
    /// <param name="ignoredSamples">The number of ignored lines to keep in the result.</param>
    /// <exception cref="ArgumentException">The custom expression is not valid.</exception>
    /// <exception cref="InvalidOperationException">The custom expression took too long for a line. The list is not read further.</exception>
    public static async Task<ListParseResult> ParseAsync(TextReader reader, ListFormat format, ListKind kind, ListSyntax syntax, string? customPattern = null,
        int maxLines = int.MaxValue, int ignoredSamples = 0, CancellationToken cancellationToken = default)
    {
        syntax = Effective(format, syntax);
        bool mixed = false;
        // For the detection, the first lines are read before the reader exists. They are read again from this buffer.
        var buffer = new List<string>();
        if (syntax == ListSyntax.Auto)
        {
            int content = 0;
            while (content < DetectionLines && buffer.Count < maxLines && await reader.ReadLineAsync(cancellationToken) is { } first)
            {
                buffer.Add(first);
                if (!first.AsSpan().Trim().IsEmpty) content++;
            }
            syntax = Detect(buffer);
            mixed = true;
        }
        ListParser parser = Create(format, kind, syntax, customPattern, mixed);

        var seen = new HashSet<string>(StringComparer.Ordinal);
        var entries = new List<string>();
        var found = new List<string>(4);
        var samples = new List<string>(ignoredSamples);
        int ignored = 0, lines = 0;
        bool complete = true;

        void Read(string line)
        {
            lines++;
            found.Clear();
            LineResult result;
            try
            {
                result = parser.ReadLine(line, found);
            }
            catch (RegexMatchTimeoutException)
            {
                throw new InvalidOperationException($"The custom expression took longer than {CustomTimeout.TotalMilliseconds:N0} ms for line {lines:N0}. Use an expression without lookarounds and backreferences, which the server runs in linear time.");
            }
            if (result == LineResult.Ignored)
            {
                ignored++;
                if (samples.Count < ignoredSamples) samples.Add(line.Length > 200 ? line[..200] + "…" : line);
            }
            foreach (string entry in found)
                if (seen.Add(entry)) entries.Add(entry);
        }

        foreach (string line in buffer) Read(line);
        buffer.Clear();
        buffer.TrimExcess();
        while (true)
        {
            if (lines >= maxLines)
            {
                complete = await reader.ReadLineAsync(cancellationToken) is null;
                break;
            }
            if (await reader.ReadLineAsync(cancellationToken) is not { } line) break;
            Read(line);
        }
        return new ListParseResult(entries, ignored, parser.Syntax, lines, complete, samples);
    }

    /// <summary>The name of a syntax for the pages.</summary>
    public static string Describe(ListSyntax syntax) => syntax switch
    {
        ListSyntax.Hosts => "hosts file",
        ListSyntax.Adblock => "filter list (Adblock Plus, AdGuard)",
        ListSyntax.Custom => "custom expression",
        ListSyntax.Lines => "one entry for each line",
        _ => "detect",
    };
}
