using System.Collections.Concurrent;
using System.Text.RegularExpressions;

namespace Tedd.DNS.Web.Services;

/// <summary>How a domain rule matches, as the pages show it. "Subdomains" is stored as a regular expression of a fixed form.</summary>
public enum DataRuleForm
{
    Exact,
    Subdomains,
    Regex,
}

/// <summary>What the built-in blocking script does with a name for the clients of one group.</summary>
public enum DataVerdictKind
{
    NotBlocked,
    AllowedByRule,
    AllowedByList,
    BlockedExact,
    BlockedRegex,
    BlockedList,
}

/// <summary>The verdict for one group, with the rule or list that decides it.</summary>
public sealed record DataGroupVerdict(DnsGroup Group, DataVerdictKind Kind, string Reason);

/// <summary>Reads domain rules in the way that the built-in script "blocking" uses them.</summary>
public static class DataBlocking
{
    private const string SubdomainPrefix = @"(\.|^)";
    private const int MaxCachedRegexes = 4096;
    private static readonly TimeSpan MatchTimeout = TimeSpan.FromMilliseconds(100);
    private static readonly ConcurrentDictionary<string, CachedRegex> RegexCache = new(StringComparer.Ordinal);
    private static readonly ConcurrentDictionary<string, CachedRegex>.AlternateLookup<ReadOnlySpan<char>> RegexCacheLookup =
        RegexCache.GetAlternateLookup<ReadOnlySpan<char>>();

    private readonly record struct CachedRegex(Regex? Expression, string? Error, bool NonBacktrackingSupported);

    private static CachedRegex CompileRegex(string pattern)
    {
        try
        {
            return new CachedRegex(new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking), null, true);
        }
        catch (NotSupportedException)
        {
            try
            {
                return new CachedRegex(new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, MatchTimeout), null, false);
            }
            catch (ArgumentException e)
            {
                return new CachedRegex(null, "The expression is not valid: " + e.Message, false);
            }
        }
        catch (ArgumentException e)
        {
            return new CachedRegex(null, "The expression is not valid: " + e.Message, false);
        }
    }

    private static CachedRegex GetCachedRegex(ReadOnlySpan<char> pattern)
    {
        if (RegexCacheLookup.TryGetValue(pattern, out CachedRegex cached)) return cached;
        string key = pattern.ToString();
        cached = CompileRegex(key);
        if (RegexCache.Count >= MaxCachedRegexes) RegexCache.Clear();
        RegexCache.TryAdd(key, cached);
        return cached;
    }

    internal static bool IsNonBacktrackingRegexMatch(ReadOnlySpan<char> pattern, ReadOnlySpan<char> name)
    {
        CachedRegex cached = GetCachedRegex(pattern);
        if (!cached.NonBacktrackingSupported || cached.Expression is null) return false;
        return cached.Expression.IsMatch(name);
    }

    /// <summary>The form of a rule. A regular expression that <see cref="DnsData.SubdomainExpression"/> made is "Subdomains".</summary>
    /// <param name="text">The domain of an exact or subdomain rule, or the expression.</param>
    public static DataRuleForm FormOf(DomainRule rule, out string text)
    {
        text = rule.Domain;
        if (rule.Match == DomainMatch.Exact) return DataRuleForm.Exact;
        if (rule.Domain.StartsWith(SubdomainPrefix, StringComparison.Ordinal) && rule.Domain.EndsWith('$'))
        {
            try
            {
                string domain = Regex.Unescape(rule.Domain[SubdomainPrefix.Length..^1]);
                if (DnsData.IsAsciiHostName(domain) && DnsData.SubdomainExpression(domain) == rule.Domain)
                {
                    text = domain;
                    return DataRuleForm.Subdomains;
                }
            }
            catch (ArgumentException)
            {
                // The middle part is not an escaped text, so this is an expression that a person wrote.
            }
        }
        return DataRuleForm.Regex;
    }

    /// <summary>Changes the text of a form into the stored domain and match. Returns null with the reason if the text is not valid.</summary>
    public static (string Domain, DomainMatch Match)? ToStored(string text, DataRuleForm form, out string? error)
    {
        if (form == DataRuleForm.Regex) return DnsData.NormalizeDomainRule(text, DomainMatch.Regex, out error) is { } expression ? (expression, DomainMatch.Regex) : null;
        if (DnsData.NormalizeDomainRule(text, DomainMatch.Exact, out error) is not { } domain) return null;
        return form == DataRuleForm.Subdomains ? (DnsData.SubdomainExpression(domain), DomainMatch.Regex) : (domain, DomainMatch.Exact);
    }

    /// <summary>True if the rule matches the name. The name must be in lower case without a dot at the end, as it is in a request.</summary>
    /// <param name="error">The reason if the expression cannot be evaluated.</param>
    public static bool Matches(DomainRule rule, string name, out string? error)
    {
        error = null;
        if (rule.Match == DomainMatch.Exact) return string.Equals(rule.Domain, name, StringComparison.OrdinalIgnoreCase);
        CachedRegex cached = GetCachedRegex(rule.Domain);
        if (cached.Expression is null)
        {
            error = cached.Error;
            return false;
        }
        try
        {
            return cached.Expression.IsMatch(name);
        }
        catch (RegexMatchTimeoutException)
        {
            error = "The expression needs too much time; the server treats that as no match.";
            return false;
        }
    }

    /// <summary>
    /// The verdict for each enabled group, in the order of the script: an allow rule or allow list permits the name;
    /// else an exact deny rule, a deny expression, or a block list blocks it.
    /// </summary>
    /// <param name="matchingRules">The rules that match the name (see <see cref="Matches"/>).</param>
    /// <param name="listMatches">The subscribed lists that have the name or a parent domain, with the entry that matches.</param>
    public static List<DataGroupVerdict> Evaluate(IEnumerable<DnsGroup> groups, IReadOnlyCollection<DomainRule> matchingRules, IReadOnlyCollection<(SubscribedList List, string Match)> listMatches)
    {
        var result = new List<DataGroupVerdict>();
        foreach (DnsGroup group in groups.Where(g => g.Enabled))
        {
            DomainRule? Rule(DomainKind kind, DomainMatch match) => matchingRules.FirstOrDefault(r => r.Enabled && r.Kind == kind && r.Match == match && r.GroupIds.Contains(group.Id));
            (SubscribedList List, string Match)? InList(ListKind kind)
            {
                foreach ((SubscribedList List, string Match) item in listMatches)
                    if (item.List.Enabled && item.List.Kind == kind && item.List.GroupIds.Contains(group.Id)) return item;
                return null;
            }

            if ((Rule(DomainKind.Allow, DomainMatch.Exact) ?? Rule(DomainKind.Allow, DomainMatch.Regex)) is { } allow)
                result.Add(new DataGroupVerdict(group, DataVerdictKind.AllowedByRule, "Allow rule: " + DescribeRule(allow)));
            else if (InList(ListKind.Allow) is { } allowList)
                result.Add(new DataGroupVerdict(group, DataVerdictKind.AllowedByList, $"Allow list {allowList.List.Address} has {allowList.Match}"));
            else if (Rule(DomainKind.Deny, DomainMatch.Exact) is { } deny)
                result.Add(new DataGroupVerdict(group, DataVerdictKind.BlockedExact, "Deny rule: " + DescribeRule(deny)));
            else if (Rule(DomainKind.Deny, DomainMatch.Regex) is { } denyExpression)
                result.Add(new DataGroupVerdict(group, DataVerdictKind.BlockedRegex, "Deny rule: " + DescribeRule(denyExpression)));
            else if (InList(ListKind.Block) is { } blockList)
                result.Add(new DataGroupVerdict(group, DataVerdictKind.BlockedList, $"Block list {blockList.List.Address} has {blockList.Match}"));
            else
                result.Add(new DataGroupVerdict(group, DataVerdictKind.NotBlocked, "No rule and no list of this group has the name."));
        }
        return result;
    }

    /// <summary>A short text for a rule, for example "example.com and its subdomains".</summary>
    public static string DescribeRule(DomainRule rule) => FormOf(rule, out string text) switch
    {
        DataRuleForm.Exact => text,
        DataRuleForm.Subdomains => text + " and its subdomains",
        _ => "expression " + text,
    };
}
