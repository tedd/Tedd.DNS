// @order 90000
// Built-in: sends each request that no earlier script answered to Host.Client: the upstream servers ("server.upstreams"),
// or with the resolution mode "recursive" ("server.resolution") the resolution from the root servers ("recursion.rootServers").
// Conditional forwarding ("forward.conditional", one rule for each line: domain=server[,server]) sends the
// requests for a domain and its subdomains to other servers, for example a home router for "home.lan". The server "root"
// resolves the domain from the root servers in either mode.
//
// Settings (page Settings > DNS of the web interface):
//   server.resolution    "recursive" (default): Host.Client resolves each name itself from the root servers;
//                        "forward": Host.Client sends to the upstream servers.
//   forward.conditional  the rules, for example:
//                          home.lan=192.168.1.1
//                          corp.example=10.0.0.53,10.0.0.54
//                          example.org=root
//                        A line that starts with "#" is a comment. A rule with a server that is not valid is skipped and
//                        written to the trace of the script.
// The most specific rule wins: with the rules "example" and "lab.example", "a.lab.example" goes to the second.
// This script answers every request that reaches it, so it is the last script that can answer. Only the query log
// (order 99000) comes after it.
public sealed class Forward : DnsScript
{
    /// <summary>One conditional forwarding rule: the domain in lower case without the last period, and the client that sends to its servers.</summary>
    private sealed record Rule(string Domain, IDnsClient Client);

    // The rules, longest domain first. ReadRules replaces the whole array, so a request always sees a complete set of rules.
    private volatile Rule[] _rules = [];

    /// <summary>Runs one time when the script is loaded.</summary>
    public override ValueTask StartupAsync(CancellationToken cancellationToken)
    {
        ReadRules();
        return default;
    }

    /// <summary>Runs when data changes. The token "config" means that a setting changed.</summary>
    public override ValueTask OnSyncAsync(DnsSyncEvent syncEvent, CancellationToken cancellationToken)
    {
        if (syncEvent.Token == "config") ReadRules();
        return default;
    }

    /// <summary>Reads the setting "forward.conditional" and gets one client for each valid rule.</summary>
    private void ReadRules()
    {
        var rules = new List<Rule>();
        foreach (string line in Host.Config.Get("forward.conditional", "").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            int equals = line.IndexOf('=');
            // A comment, or a line without "domain=".
            if (line.StartsWith('#') || equals <= 0) continue;
            // The same form as the names of requests: lower case, without the last period.
            string domain = line[..equals].Trim().TrimEnd('.').ToLowerInvariant();
            try
            {
                // Host.GetClient reads the server text ("192.168.1.1", "10.0.0.53,10.0.0.54", or "root") and gives a client for it.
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

    /// <summary>True if the name is the domain or a subdomain of it. "badexample.com" is not in "example.com": a period must come before the domain.</summary>
    private static bool IsInDomain(ReadOnlySpan<char> name, string domain) =>
        name.EndsWith(domain, StringComparison.Ordinal) && (name.Length == domain.Length || name[name.Length - domain.Length - 1] == '.');

    /// <summary>Runs for each request that no earlier script answered.</summary>
    public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
    {
        // Only standard queries are forwarded. Other operations (NOTIFY, UPDATE, ...) get NOTIMP.
        if (request.Header.OpCode != DnsOpCode.Query)
        {
            response.SetEmpty(DnsResponseCode.NotImplemented, DnsQueryStatus.Refused);
            return default;
        }
        // A query without a question is not valid: FORMERR.
        if (!request.HasQuestion)
        {
            response.SetEmpty(DnsResponseCode.FormatError, DnsQueryStatus.Refused);
            return default;
        }
        // The client of the resolution mode, unless a conditional forwarding rule applies to the name.
        IDnsClient client = Host.Client;
        ReadOnlySpan<char> name = request.QuestionName;
        foreach (Rule rule in _rules)
        {
            if (!IsInDomain(name, rule.Domain)) continue;
            client = rule.Client;
            break;
        }
        ValueTask<bool> forward = response.ForwardAsync(client, cancellationToken: cancellationToken);
        if (forward.IsCompletedSuccessfully)
        {
            _ = forward.Result;
            return default;
        }
        return AwaitForwardAsync(forward);
    }

    /// <summary>Awaits an asynchronous upstream forward using a pooled ValueTask state machine.</summary>
    [System.Runtime.CompilerServices.AsyncMethodBuilder(typeof(System.Runtime.CompilerServices.PoolingAsyncValueTaskMethodBuilder))]
    private static async ValueTask AwaitForwardAsync(ValueTask<bool> forward) => await forward.ConfigureAwait(false);
}
