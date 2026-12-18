using System.ComponentModel;
using System.Globalization;
using Microsoft.AspNetCore.Authorization;
using ModelContextProtocol;
using ModelContextProtocol.Server;
using Tedd.DNS.Modular;
using Tedd.DNS.Web.Components.Pages.SettingsPages;
using Tedd.DNS.Web.Services;

namespace Tedd.DNS.Web.Mcp;

/// <summary>The read tools of an administrator: all data, settings, and scripts, and the tools to check and test without a change.</summary>
[McpServerToolType]
[Authorize(Policy = McpAuth.AdminPolicy)]
public sealed class McpAdminTools(McpData data, ScriptService scripts, McpScriptLab lab, DnsServerHost host, DnsData dnsData, SubscribedListService listService, SettingsService settings, McpCaller caller)
{
    [McpServerTool(Name = "get_guide", ReadOnly = true, Idempotent = true)]
    [Description("The guide of this server. Topics: overview (data model, rights), scripting (the script chain, the current run order, the rules for built-in scripts, the workflow), api (the full C# script API with documentation), stores (runtime stores and how scripts read data), settings (each setting key). Without a topic: the list of topics.")]
    public async Task<string> GetGuide(
        [Description("overview, scripting, api, stores, or settings.")] string? topic = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(topic)) return string.Join("\n", McpReference.Topics.Select(t => $"{t.Key}: {t.Value}"));
        return McpReference.Get(topic.Trim(), await scripts.GetAllAsync(cancellationToken));
    }

    [McpServerTool(Name = "get_server_status", ReadOnly = true, Idempotent = true)]
    [Description("The state of the DNS server of this process: listeners, counters by status, cache, script errors, and the state of each script.")]
    public async Task<string> GetServerStatus(CancellationToken cancellationToken)
    {
        ModularDnsServer? server = host.Server;
        ModularServerStatistics? statistics = server?.GetStatistics();
        return McpData.Serialize(new
        {
            Running = server?.IsRunning ?? false,
            Node = server?.NodeName,
            server?.StartedAt,
            Listening = server?.LocalEndPoints.Select(e => e.ToString()),
            ListenerError = server?.ListenerError,
            DnsOverHttps = server?.DohUrls,
            DnsOverHttpsVersions = server is null ? null : ModularDnsServer.FormatDohProtocols(server.DohProtocols),
            DnsOverHttpsError = server?.DohError,
            Statistics = statistics is null ? null : new
            {
                statistics.Requests,
                ByStatus = Enum.GetValues<DnsQueryStatus>().Where(s => (int)s < statistics.ByStatus.Count && statistics.ByStatus[(int)s] > 0).ToDictionary(s => s.ToString(), s => statistics.ByStatus[(int)s]),
                statistics.ScriptErrors,
                statistics.CacheEntries,
                statistics.CacheHits,
                statistics.CacheMisses,
                statistics.LogRecordsWritten,
                statistics.LogRecordsDropped,
                statistics.OpenTcpConnections,
                statistics.ScriptReloads,
            },
            Scripts = (await scripts.GetAllAsync(cancellationToken)).Select(Summary),
            Note = server is null ? "This process runs no DNS server (Dns:Enabled = false); the DNS servers are other processes." : null,
        });
    }

    private static object Summary(ScriptInfo script) => new
    {
        script.Source.Name,
        script.Source.Order,
        script.Source.Enabled,
        script.IsBuiltIn,
        Loaded = script.Status?.Loaded,
        CompileErrors = script.Status?.Diagnostics.Count(d => d.Severity == ScriptDiagnosticSeverity.Error),
        RunErrors = script.Status?.Errors,
        script.Status?.LastError,
    };

    [McpServerTool(Name = "list_data", ReadOnly = true, Idempotent = true)]
    [Description("All objects of one kind as JSON: groups, clients, domains (allow/deny rules), lists (subscribed lists with their download state), records (local DNS records), zones (zone files; the text is in get_data).")]
    public Task<string> ListData([Description("groups, clients, domains, lists, records, or zones.")] string kind, CancellationToken cancellationToken) =>
        data.ListAsync(kind, cancellationToken);

    [McpServerTool(Name = "get_data", ReadOnly = true, Idempotent = true)]
    [Description("One object as JSON, with all its properties: the form that save_data takes.")]
    public Task<string> GetData(
        [Description("groups, clients, domains, lists, records, or zones.")] string kind,
        [Description("The Id of the object.")] string id,
        CancellationToken cancellationToken) => data.GetAsync(kind, id, cancellationToken);

    [McpServerTool(Name = "check_domain", ReadOnly = true, Idempotent = true)]
    [Description("What the blocking does with a domain name: for each group (or for the groups of one client) whether the name is blocked or allowed, and by which rule or list. Also the rules and list entries that match.")]
    public async Task<string> CheckDomain(
        [Description("The domain name, for example ads.example.com.")] string domain,
        [Description("Optional: a client address. Then only the groups of that client.")] string? client = null,
        CancellationToken cancellationToken = default)
    {
        string name = DnsData.ToHostName(domain)?.ToLowerInvariant() ?? throw new McpException($"'{domain}' is not a host name.");
        List<DnsGroup> groups = await dnsData.GetGroupsAsync(cancellationToken);
        string? groupsOf = null;
        if (!string.IsNullOrWhiteSpace(client))
        {
            if (!System.Net.IPAddress.TryParse(client.Trim(), out System.Net.IPAddress? address)) throw new McpException($"'{client}' is not an IP address.");
            NetAddress clientAddress = new(address);
            // The longest prefix wins, as in the blocking script; a client that no entry has belongs to the default group.
            DnsClientEntry? entry = (await dnsData.Clients.GetAllAsync(cancellationToken))
                .Select(c => (Client: c, Normal: DnsData.NormalizeClientAddress(c.Address, out _)))
                .Where(c => c.Normal is not null && Covers(c.Normal, clientAddress, out _))
                .OrderByDescending(c => { Covers(c.Normal!, clientAddress, out int prefix); return prefix; })
                .Select(c => c.Client).FirstOrDefault();
            List<string> ids = entry?.GroupIds ?? [DnsGroup.DefaultId];
            groups = [.. groups.Where(g => ids.Contains(g.Id))];
            groupsOf = entry is null ? "no client entry: the default group" : $"client entry {entry.Address}";
        }
        List<DomainRule> matching = [];
        foreach (DomainRule rule in await dnsData.Domains.GetAllAsync(cancellationToken))
            if (DataBlocking.Matches(rule, name, out _)) matching.Add(rule);
        List<(SubscribedList List, string Match)> lists = await listService.SearchAsync(name, cancellationToken);
        return McpData.Serialize(new
        {
            Name = name,
            BlockingActive = settings.IsBlockingActive,
            Client = client,
            GroupsOf = groupsOf,
            Verdicts = DataBlocking.Evaluate(groups, matching, lists).Select(v => new { Group = v.Group.Name, GroupId = v.Group.Id, Verdict = v.Kind.ToString(), v.Reason }),
            MatchingRules = matching.Select(r => new { r.Id, r.Domain, Kind = r.Kind.ToString(), Match = r.Match.ToString(), r.Enabled, r.GroupIds }),
            MatchingLists = lists.Select(l => new { l.List.Id, l.List.Address, Kind = l.List.Kind.ToString(), l.List.Enabled, l.List.GroupIds, Entry = l.Match }),
        });
    }

    private static bool Covers(string network, NetAddress address, out int prefix)
    {
        int slash = network.IndexOf('/');
        prefix = 0;
        if (!NetAddress.TryParse(slash < 0 ? network : network.AsSpan(0, slash), out NetAddress start) || start.Length != address.Length) return false;
        prefix = slash < 0 ? start.Length * 8 : int.Parse(network.AsSpan(slash + 1), CultureInfo.InvariantCulture);
        return address.IsInSubnet(start, prefix);
    }

    [McpServerTool(Name = "get_settings", ReadOnly = true, Idempotent = true)]
    [Description("The settings: each stored key and each known key with its value, default, and meaning. Secret values are not shown.")]
    public async Task<string> GetSettings(
        [Description("Optional: only keys that start with this text, for example \"blocking.\".")] string? prefix = null,
        CancellationToken cancellationToken = default)
    {
        var values = await settings.GetAllAsync(cancellationToken);
        IEnumerable<string> keys = values.Keys.Concat(SettingsCatalog.All.Select(k => k.Key)).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal);
        if (!string.IsNullOrWhiteSpace(prefix)) keys = keys.Where(k => k.StartsWith(prefix.Trim(), StringComparison.OrdinalIgnoreCase));
        return McpData.Serialize(keys.Select(key =>
        {
            values.TryGetValue(key, out string? value);
            SettingsKeyInfo? info = SettingsCatalog.Find(key);
            bool secret = SettingsCatalog.IsSecret(key, value) || key == DnsConfigKeys.Certificate;
            return new
            {
                Key = key,
                Value = value is null ? null : secret ? "(secret, set)" : value,
                IsSet = value is not null,
                Default = info?.Default,
                info?.Description,
                ChangeableThroughMcp = McpAdminWriteTools.WhyNotSettable(key) is null,
            };
        }));
    }

    [McpServerTool(Name = "list_scripts", ReadOnly = true, Idempotent = true)]
    [Description("The scripts in run order (lowest order first): name, order, on/off, built-in or user, and the state in the DNS server of this process.")]
    public async Task<string> ListScripts(CancellationToken cancellationToken) =>
        McpData.Serialize((await scripts.GetAllAsync(cancellationToken)).Select(Summary));

    [McpServerTool(Name = "get_script", ReadOnly = true, Idempotent = true)]
    [Description("One script: its code, order, on/off, and its state in the DNS server of this process (classes, compile messages, run errors). The built-in scripts are good examples of the API.")]
    public async Task<string> GetScript([Description("The script name, for example builtin.blocking.")] string name, CancellationToken cancellationToken)
    {
        ScriptInfo script = await scripts.GetAsync(name, cancellationToken) ?? throw new McpException($"The script '{name}' does not exist. list_scripts gives the names.");
        return McpData.Serialize(new
        {
            script.Source.Name,
            script.Source.Order,
            script.Source.Enabled,
            script.IsBuiltIn,
            Note = script.IsBuiltIn ? "Read-only. To change it, call take_over_builtin; to add behavior, save a new script at another order." : null,
            Loaded = script.Status?.Loaded,
            Classes = script.Status?.Types,
            Diagnostics = script.Status?.Diagnostics.Select(d => d.ToString()),
            RunErrors = script.Status?.Errors,
            script.Status?.LastError,
            script.Source.Code,
        });
    }

    [McpServerTool(Name = "check_script", ReadOnly = true, Idempotent = true)]
    [Description("Compiles C# script code as the server does, without a change, and returns the errors and warnings with line and column. Success means that the code compiles and has a class that implements IDnsScript.")]
    public string CheckScript(
        [Description("The complete C# code of the script.")] string code,
        [Description("The script name, for the messages. Default \"draft\".")] string name = "draft")
    {
        IReadOnlyList<ScriptDiagnostic> diagnostics = ScriptService.Check(string.IsNullOrWhiteSpace(name) ? "draft" : name.Trim(), code);
        bool success = diagnostics.All(d => d.Severity != ScriptDiagnosticSeverity.Error);
        return McpData.Serialize(new
        {
            Success = success,
            Errors = diagnostics.Count(d => d.Severity == ScriptDiagnosticSeverity.Error),
            Warnings = diagnostics.Count(d => d.Severity == ScriptDiagnosticSeverity.Warning),
            Diagnostics = diagnostics.Select(d => d.ToString()),
            Next = success ? "test_script runs test queries with this code." : "Fix the errors; get_guide topic \"api\" has the API.",
        });
    }

    [McpServerTool(Name = "test_script", ReadOnly = true)]
    [Description("Runs test DNS queries in a sandbox: a copy of the settings, scripts and runtime data of this server, with the draft script added (or in place of the stored script with the same name). Nothing of the live server changes; upstream queries go to the real upstream servers. Returns each answer, the script chain, the state of the draft, and the trace lines (Host.Trace) of all scripts. Without code: the stored chain as it is, for example with disable to see the chain without a script. A draft (code) needs a read-write token: the draft runs in the server process with all of its rights.")]
    public async Task<string> TestScript(
        [Description("The test queries, for example [{\"Name\":\"ads.example.com\",\"Type\":\"A\",\"Client\":\"192.168.1.20\"}]. Type default A, Client default 192.0.2.10.")] McpTestQuery[] queries,
        [Description("The complete C# code of the draft. Omit to test the stored chain.")] string? code = null,
        [Description("The name of the draft. A stored user script with this name is replaced in the sandbox. Default \"draft\".")] string name = "draft",
        [Description("The run order of the draft. Default: the order of the replaced script, or 50000.")] int? order = null,
        [Description("Script names to turn off in the sandbox, for example [\"builtin.blocking\"] to test a takeover copy.")] string[]? disable = null,
        [Description("False: do not copy the entries of the subscribed lists (faster; block lists then match nothing). Default true.")] bool includeLists = true,
        CancellationToken cancellationToken = default)
    {
        // The sandbox isolates the data, not the code: a draft runs in this process. Only a token that may install scripts may run one.
        if (code is not null && !caller.CanWrite)
            throw new McpException("A draft script runs in the server process with all of its rights, so it needs a read-write token of an administrator. With this token: check_script compiles a draft, and test_script without code tests the stored chain.");
        name = string.IsNullOrWhiteSpace(name) ? "draft" : name.Trim();
        if (code is not null && ScriptService.ValidateName(name) is { } error && !BuiltInScripts.IsBuiltIn(name)) throw new McpException(error);
        if (code is not null && BuiltInScripts.IsBuiltIn(name)) throw new McpException("A draft cannot have the name of a built-in script. Give it another name and put the built-in script in disable.");
        return McpData.Serialize(await lab.TestAsync(name, code, order, disable ?? [], queries ?? [], includeLists, cancellationToken));
    }

    [McpServerTool(Name = "dns_query", ReadOnly = false, OpenWorld = true)]
    [Description("Sends DNS queries through the live DNS server of this process, as if a client sent them, and returns the answers. The queries go into the query log, and may go to the upstream servers. Use it to verify a change.")]
    public async Task<string> DnsQuery(
        [Description("The queries, for example [{\"Name\":\"example.com\",\"Type\":\"AAAA\",\"Client\":\"192.168.1.20\"}]. Type default A, Client default 192.0.2.10 (a client in the default group).")] McpTestQuery[] queries,
        CancellationToken cancellationToken)
    {
        if (queries is not { Length: > 0 and <= 50 }) throw new McpException("Give 1 to 50 queries.");
        return McpData.Serialize(await lab.QueryLiveAsync(queries, cancellationToken));
    }

    [McpServerTool(Name = "get_script_trace", ReadOnly = true, Idempotent = true)]
    [Description("The newest trace lines of the scripts in the DNS server of this process: messages of Host.Trace, errors of scripts, and load messages. Newest first.")]
    public string GetScriptTrace(
        [Description("Optional: only the lines of this script.")] string? script = null,
        [Description("True: only errors.")] bool errorsOnly = false,
        [Description("The number of lines (1 to 1000). Default 100.")] int take = 100)
    {
        ModularDnsServer server = host.Server ?? throw new McpException("This process runs no DNS server (Dns:Enabled = false), so it has no trace.");
        return McpData.Serialize(server.GetTrace().Reverse()
            .Where(t => (script is null || t.Script == script) && (!errorsOnly || t.IsError))
            .Take(Math.Clamp(take, 1, 1000))
            .Select(t => new { t.Time, t.Script, t.IsError, t.Message }));
    }

    [McpServerTool(Name = "check_zone", ReadOnly = true, Idempotent = true)]
    [Description("Checks a zone file in the format of BIND as the server loads it: errors with line numbers, warnings, the records that the server answers, and the SOA serial.")]
    public string CheckZone(
        [Description("The zone file text.")] string text,
        [Description("The zone name, for example home.lan. Optional if the file has $ORIGIN or a full SOA owner name.")] string? name = null)
    {
        ZoneCheck check = DnsData.CheckZone(name, text);
        return McpData.Serialize(new
        {
            check.IsValid,
            Zone = check.Name,
            check.Serial,
            Errors = check.Errors.Select(e => e.Line > 0 ? $"line {e.Line}: {e.Message}" : e.Message),
            check.Warnings,
            RecordCount = check.Records.Count,
            Records = check.Records.Take(200).Select(r => r.ToString()),
        });
    }
}
