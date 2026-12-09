namespace Tedd.DNS.Web.Services;

/// <summary>The addresses of subscribed lists, as the add dialog reads them: one address, or several, one for each line.</summary>
public static class ListAddresses
{
    /// <summary>The most addresses that one add operation accepts.</summary>
    public const int MaxCount = 500;

    /// <summary>Checks an address against the forms that the update service can open. Returns null if it is valid, else the reason.</summary>
    public static string? Validate(string address)
    {
        if (address.Length == 0) return "Enter the address of the list.";
        if (Uri.TryCreate(address, UriKind.Absolute, out Uri? uri))
            return uri.Scheme is "http" or "https" || uri.IsFile ? null : $"The server cannot read \"{uri.Scheme}:\" addresses. Use https, http, or a file on the server.";
        return Path.IsPathFullyQualified(address) ? null : "Enter a web address that starts with https:// or http://, or the full path of a file on the server.";
    }

    /// <summary>
    /// Reads one address for each line. Empty lines and lines that start with <c>#</c> are skipped, and an address that
    /// occurs again counts once (the case of the letters is ignored).
    /// </summary>
    /// <returns>The addresses in the order of the text; empty with <paramref name="error"/> set if a line is not valid.</returns>
    public static List<string> Parse(string text, out string? error)
    {
        error = null;
        var addresses = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string[] lines = text.Split('\n');
        for (int i = 0; i < lines.Length; i++)
        {
            string address = lines[i].Trim();
            if (address.Length == 0 || address[0] == '#') continue;
            if (Validate(address) is { } reason)
            {
                error = lines.Count(l => l.Trim() is { Length: > 0 } t && t[0] != '#') == 1 ? reason : $"Line {i + 1}: {reason}";
                return [];
            }
            if (seen.Add(address)) addresses.Add(address);
        }
        if (addresses.Count == 0) error = Validate("");
        else if (addresses.Count > MaxCount) error = $"Enter at most {MaxCount:N0} addresses at a time.";
        return error is null ? addresses : [];
    }
}
