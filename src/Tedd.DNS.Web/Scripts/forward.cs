// @order 90000
// Built-in: sends each request that no earlier script answered to Host.Client: the upstream servers ("server.upstreams"),
// or with the resolution mode "recursive" ("server.resolution") the resolution from the root servers ("recursion.rootServers").
// Conditional forwarding ("forward.conditional", one rule for each line: domain=server[,server]) sends the
// requests for a domain and its subdomains to other servers, for example a home router for "home.lan". The server "root"
// resolves the domain from the root servers in either mode.
public sealed class Forward : DnsScript
{
    private sealed record Rule(string Domain, IDnsClient Client);

    private volatile Rule[] _rules = [];

    public override ValueTask StartupAsync(CancellationToken cancellationToken)
    {
        ReadRules();
        return default;
    }

    public override ValueTask OnSyncAsync(DnsSyncEvent syncEvent, CancellationToken cancellationToken)
    {
        if (syncEvent.Token == "config") ReadRules();
        return default;
    }

    private void ReadRules()
    {
        var rules = new List<Rule>();
        foreach (string line in Host.Config.Get("forward.conditional", "").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            int equals = line.IndexOf('=');
            if (line.StartsWith('#') || equals <= 0) continue;
            string domain = line[..equals].Trim().TrimEnd('.').ToLowerInvariant();
            try
            {
                rules.Add(new Rule(domain, Host.GetClient(line[(equals + 1)..].Trim())));
            }
            catch (Exception e) when (e is FormatException or ArgumentException)
            {
                Host.Trace($"The conditional forwarding rule '{line}' is not valid: {e.Message}");
            }
        }
        // The longest domain first, so that the most specific rule wins.
        _rules = [.. rules.OrderByDescending(r => r.Domain.Length)];
    }

    private static bool IsInDomain(ReadOnlySpan<char> name, string domain) =>
        name.EndsWith(domain, StringComparison.Ordinal) && (name.Length == domain.Length || name[name.Length - domain.Length - 1] == '.');

    public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
    {
        if (request.Header.OpCode != DnsOpCode.Query)
        {
            response.SetEmpty(DnsResponseCode.NotImplemented, DnsQueryStatus.Refused);
            return default;
        }
        if (!request.HasQuestion)
        {
            response.SetEmpty(DnsResponseCode.FormatError, DnsQueryStatus.Refused);
            return default;
        }
        IDnsClient client = Host.Client;
        ReadOnlySpan<char> name = request.QuestionName;
        foreach (Rule rule in _rules)
        {
            if (!IsInDomain(name, rule.Domain)) continue;
            client = rule.Client;
            break;
        }
        return ForwardAsync(response, client, cancellationToken);
    }

    private static async ValueTask ForwardAsync(DnsScriptResponse response, IDnsClient client, CancellationToken cancellationToken) =>
        await response.ForwardAsync(client, cancellationToken: cancellationToken);
}
