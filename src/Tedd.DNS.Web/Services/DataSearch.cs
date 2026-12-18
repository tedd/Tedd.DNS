using System.Text.RegularExpressions;
using Tedd;

namespace Tedd.DNS.Web.Services;

/// <summary>How the page "Search lists" reads its input.</summary>
public enum DataSearchMode
{
    /// <summary>One name: the rules and lists that apply to it, and the result for each group.</summary>
    Name,
    /// <summary>The entries that are the domain or one of its subdomains.</summary>
    Subdomains,
    /// <summary>The entries that match a wildcard pattern: <c>*</c> for zero or more characters, <c>?</c> for one.</summary>
    Wildcard,
    /// <summary>The entries that match a regular expression.</summary>
    Regex,
}

/// <summary>The entries of one subscribed list that match a search: the first entries up to the limit, and the full count.</summary>
public sealed record DataListEntries(SubscribedList List, int Count, IReadOnlyList<string> Entries);

/// <summary>The text tests of the entry searches (<see cref="DataSearchMode.Subdomains"/>, <see cref="DataSearchMode.Wildcard"/>, <see cref="DataSearchMode.Regex"/>).</summary>
public static class DataSearch
{
    /// <summary>The most entries that a search shows for each list.</summary>
    public const int DefaultLimit = 200;

    /// <summary>
    /// The test for an entry search. Case is ignored. An entry is compared as text: a wildcard entry of a list is not
    /// expanded, and a regular expression of a list is not run.
    /// </summary>
    /// <param name="mode">An entry mode, not <see cref="DataSearchMode.Name"/>.</param>
    /// <param name="input">The domain, the wildcard pattern, or the regular expression.</param>
    /// <param name="error">Why the input cannot be used, or <see langword="null"/>.</param>
    /// <returns>The test, or <see langword="null"/> when the input cannot be used.</returns>
    public static Func<string, bool>? CreateMatcher(DataSearchMode mode, string input, out string? error)
    {
        error = null;
        input = input.Trim();
        switch (mode)
        {
            case DataSearchMode.Subdomains:
                string domain = input.TrimStart('*').TrimStart('.').TrimEnd('.');
                if (DnsData.ToHostName(domain)?.ToLowerInvariant() is not { } name)
                {
                    error = "Enter a domain name such as example.com.";
                    return null;
                }
                string suffix = "." + name;
                return entry => entry.Equals(name, StringComparison.OrdinalIgnoreCase) || entry.EndsWith(suffix, StringComparison.OrdinalIgnoreCase);

            case DataSearchMode.Wildcard:
                if (input.Length == 0)
                {
                    error = "Enter a pattern such as *.ads.example.com or *track*.";
                    return null;
                }
                // The entries are domain names (at most 253 characters), so the matcher needs no time limit.
                var wildcard = new WildcardMatch(input, WildcardOptions.IgnoreCase | WildcardOptions.CultureInvariant);
                return wildcard.IsMatch;

            case DataSearchMode.Regex:
                if (input.Length == 0)
                {
                    error = "Enter a regular expression such as ^ad[0-9]+\\.";
                    return null;
                }
                try
                {
                    // The linear engine: an expression cannot make the search of a large list take too long.
                    var expression = new Regex(input, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
                    return expression.IsMatch;
                }
                catch (Exception e) when (e is ArgumentException or NotSupportedException)
                {
                    error = "The regular expression is not correct: " + e.Message;
                    return null;
                }

            default:
                throw new ArgumentOutOfRangeException(nameof(mode), mode, "The mode does not search entries.");
        }
    }
}
