using System.Net;
using ModelContextProtocol;
using Tedd.DNS.Modular;
using Tedd.DNS.Server;
using Tedd.DNS.Web.Services;

namespace Tedd.DNS.Web.Mcp;

/// <summary>One test query: the name, the type, and the client address that sends it.</summary>
public sealed record McpTestQuery(string Name, string Type = "A", string? Client = null);

/// <summary>
/// Runs DNS queries through the script chain: through the live DNS server of this process, or through a sandbox server
/// with a copy of the data and a draft script, which changes nothing.
/// </summary>
public sealed class McpScriptLab(IDnsIoModule io, DnsServerHost host)
{
    public const string DefaultClient = "192.0.2.10";
    private static readonly NetEndPoint LocalEndPoint = new(IPAddress.Loopback, 53);

    private static byte[] BuildQuery(McpTestQuery query)
    {
        string name = query.Name.Trim();
        if (name.Length == 0 || !DnsName.TryParse(name, out DnsName parsed)) throw new McpException($"'{query.Name}' is not a DNS name.");
        if (!DnsMnemonics.TryParseRecordType((query.Type ?? "A").Trim().ToUpperInvariant(), out DnsRecordType type)) throw new McpException($"'{query.Type}' is not a record type.");
        return DnsMessage.CreateQuery(parsed, type).ToArray();
    }

    private static NetEndPoint ClientOf(McpTestQuery query)
    {
        string text = string.IsNullOrWhiteSpace(query.Client) ? DefaultClient : query.Client.Trim();
        return IPAddress.TryParse(text, out IPAddress? address) ? new NetEndPoint(address, 40000) : throw new McpException($"'{query.Client}' is not an IP address.");
    }

    private static async Task<object> RunAsync(ModularDnsServer server, McpTestQuery query, CancellationToken cancellationToken)
    {
        byte[] request = BuildQuery(query);
        byte[] response = new byte[65535];
        var started = System.Diagnostics.Stopwatch.StartNew();
        int length = await server.HandleAsync(DnsRequestContext.Create(ClientOf(query), LocalEndPoint, DnsTransportProtocol.Udp), request, response, cancellationToken);
        double milliseconds = Math.Round(started.Elapsed.TotalMilliseconds, 2);
        if (length == 0) return new { query.Name, query.Type, Client = ClientOf(query).Address.ToString(), Response = "(no response: a script dropped the request)", Milliseconds = milliseconds };
        DnsMessage message = DnsMessage.Parse(response.AsSpan(0, length));
        return new
        {
            query.Name,
            query.Type,
            Client = ClientOf(query).Address.ToString(),
            ResponseCode = message.ResponseCode.ToString(),
            message.IsAuthoritative,
            Answers = message.Answers.Select(r => r.ToString()),
            Authorities = message.Authorities.Select(r => r.ToString()),
            Milliseconds = milliseconds,
        };
    }

    /// <summary>Sends queries through the live DNS server of this process. The queries go into the query log like other queries.</summary>
    public async Task<List<object>> QueryLiveAsync(IReadOnlyList<McpTestQuery> queries, CancellationToken cancellationToken)
    {
        ModularDnsServer server = host.Server ?? throw new McpException("This process runs no DNS server (Dns:Enabled = false). Use test_script, which runs a sandbox server.");
        var results = new List<object>();
        foreach (McpTestQuery query in queries) results.Add(await RunAsync(server, query, cancellationToken));
        return results;
    }

    /// <summary>
    /// Runs queries through a sandbox server: a copy of the settings, of the scripts, and of the runtime stores, with the
    /// draft script added or in place of the script with its name. Nothing of the live server changes. Upstream requests
    /// (of the forward script) go to the real upstream servers.
    /// </summary>
    /// <param name="draftName">The name of the draft. A stored script with this name is replaced; else the draft is added.</param>
    /// <param name="draftCode">The code. Null: no draft, the stored chain runs as it is (with <paramref name="disable"/> applied).</param>
    /// <param name="draftOrder">The order of the draft. Null: the order of the replaced script, or 50000.</param>
    /// <param name="disable">Scripts that are off in the sandbox, for example the built-in script that the draft takes over.</param>
    /// <param name="includeLists">True: the entries of the subscribed lists are copied (can be large).</param>
    public async Task<object> TestAsync(string draftName, string? draftCode, int? draftOrder, IReadOnlyList<string> disable, IReadOnlyList<McpTestQuery> queries,
        bool includeLists, CancellationToken cancellationToken)
    {
        if (queries.Count == 0) throw new McpException("Give one query or more.");
        if (queries.Count > 50) throw new McpException("Give at most 50 queries.");
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(TimeSpan.FromSeconds(60));
        CancellationToken token = limit.Token;

        var sandbox = new MemoryIoModule();
        foreach ((string key, string value) in await io.GetConfigAsync(token)) await sandbox.SetConfigAsync(key, value, token);
        IReadOnlyList<DnsScriptSource> scripts = await io.GetScriptsAsync(token);
        foreach (string name in disable)
            if (scripts.All(s => s.Name != name)) throw new McpException($"The script '{name}' to turn off does not exist.");
        DnsScriptSource? replaced = scripts.FirstOrDefault(s => s.Name == draftName);
        foreach (DnsScriptSource script in scripts)
        {
            if (draftCode is not null && script.Name == draftName) continue;
            await sandbox.SaveScriptAsync(script with { Enabled = script.Enabled && !disable.Contains(script.Name) }, token);
        }
        if (draftCode is not null)
            await sandbox.SaveScriptAsync(new DnsScriptSource(draftName, draftCode, Enabled: true, Order: draftOrder ?? replaced?.Order ?? 50_000), token);
        // The runtime data of the built-in scripts, and the stores of user scripts. Not the stores of the web interface ("ui.*": users, tokens, keys).
        foreach (string store in await io.GetKeyValueStoresAsync(token))
        {
            if (store.StartsWith("ui.", StringComparison.Ordinal)) continue;
            IReadOnlyList<KeyValueEntry> entries = await io.GetKeyValuesAsync(store, token);
            await sandbox.SetValuesAsync(store, entries.Select(e => new KeyValuePair<string, string>(e.Key, e.Value)), replaceStore: true, token);
        }
        foreach (string store in await io.GetListStoresAsync(token))
        {
            if (store.StartsWith("ui.", StringComparison.Ordinal) || (!includeLists && store.StartsWith(SubscribedListService.StorePrefix, StringComparison.Ordinal))) continue;
            await sandbox.ReplaceListAsync(store, (await io.GetListAsync(store, token)).Select(e => e.Value), token);
        }

        await using var server = new ModularDnsServer(sandbox, new ModularDnsServerOptions { NodeName = "mcp-sandbox", StartListeners = false, OwnsIoModule = true });
        await server.StartAsync(token);
        var results = new List<object>();
        foreach (McpTestQuery query in queries) results.Add(await RunAsync(server, query, token));
        ScriptStatus? draftStatus = server.GetScriptStatus().FirstOrDefault(s => s.Name == draftName);
        return new
        {
            Draft = draftCode is null ? null : new
            {
                Name = draftName,
                Order = draftOrder ?? replaced?.Order ?? 50_000,
                Replaces = replaced?.Name,
                Loaded = draftStatus?.Loaded ?? false,
                Classes = draftStatus?.Types,
                Diagnostics = draftStatus?.Diagnostics.Select(d => d.ToString()),
                RunErrors = draftStatus?.Errors,
                draftStatus?.LastError,
            },
            Chain = server.GetScriptStatus().Where(s => s.Enabled).OrderBy(s => s.Order).ThenBy(s => s.Name, StringComparer.Ordinal).Select(s => $"{s.Order} {s.Name}{(s.Loaded ? "" : " (not loaded)")}"),
            Results = results,
            Trace = server.GetTrace().Select(t => $"{t.Time:HH:mm:ss.fff} [{t.Script}]{(t.IsError ? " ERROR" : "")} {t.Message}"),
            Note = includeLists ? null : "The entries of the subscribed lists were not copied: block lists match nothing in this test.",
        };
    }
}
