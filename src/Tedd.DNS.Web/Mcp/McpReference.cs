using System.Reflection;
using System.Text;
using Tedd.DNS.Modular;
using Tedd.DNS.Web.Components.Pages.SettingsPages;
using Tedd.DNS.Web.Services;

namespace Tedd.DNS.Web.Mcp;

/// <summary>
/// The text that the MCP server gives to AI clients: the instructions at the start of a session, and the guide topics.
/// The API reference is the source of the script contract, embedded at build time, so it is never older than the program.
/// </summary>
public static class McpReference
{
    /// <summary>The instructions that each client gets at the start of a session.</summary>
    public const string Instructions = """
        Tedd.DNS is a DNS server with a web interface. This MCP server gives access to its data with the rights of the token.

        Rights: a token of a user reads the dashboard and the query log (possibly only the queries of the user's own client
        addresses). A read-only token of an administrator also reads all data, settings and scripts, compiles scripts, and
        tests the stored script chain. A read-write token of an administrator can change all of it, and can test a draft
        script (a draft runs in the server process). Call get_server_info first: it
        says which rights this token has and which tools apply.

        Data model (tools list_data, get_data, save_data, delete_data; kind = groups, clients, domains, lists, records, zones):
        clients belong to groups; domain rules (allow/deny, exact or regex) and subscribed block/allow lists apply to groups;
        records are local DNS records; zones are BIND zone files. Each change is compiled into the runtime stores at once.

        Scripts: each DNS request runs through C# scripts in ascending "order" until one script answers. The built-in scripts
        ("builtin.*") use the orders 5000 to 99000 in steps of 1000, so a new script can go between them
        (for example 15000: after local records and zones, before blocking). Built-in scripts are read-only.
        To change the behavior of a built-in script, do NOT try to save it: call take_over_builtin, which copies it to a user
        script at the same order, turns that copy on, and turns the built-in script off; then edit the copy with save_script.
        release_builtin goes back. To add behavior, save a new script with an order in front of (lower than) or between the
        built-in scripts. Before you save: get_guide topic "api" (the full script API), check_script (compile), test_script
        (run a test query through the chain with your draft, no change to the server). After a save: dns_query and
        get_script_trace show the effect on the live server.
        """;

    /// <summary>The guide topics and a short description of each.</summary>
    public static IReadOnlyDictionary<string, string> Topics { get; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["overview"] = "What the server is, the data model, how changes apply, and the rights of the token.",
        ["scripting"] = "How the script chain works, the current run order, the rules for built-in scripts, and the workflow to write and test a script.",
        ["api"] = "The full C# API that a script can use (the source of the contract with its documentation), and the namespaces that each script has.",
        ["stores"] = "The runtime stores that the web interface writes for the built-in scripts, and how a script reads stores, lists and settings.",
        ["settings"] = "Each known setting key with its default and its meaning.",
    };

    private static string ReadResource(string name)
    {
        using Stream? stream = typeof(McpReference).Assembly.GetManifestResourceStream(name);
        if (stream is null) return $"(The resource {name} is not in this build.)";
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd().ReplaceLineEndings("\n");
    }

    /// <summary>The text of a guide topic.</summary>
    /// <param name="scripts">The stored scripts in run order, for the order table.</param>
    public static string Get(string topic, IReadOnlyList<ScriptInfo> scripts) => topic.ToLowerInvariant() switch
    {
        "overview" => Overview,
        "scripting" => Scripting(scripts),
        "api" => Api(),
        "stores" => Stores,
        "settings" => Settings(),
        _ => $"Unknown topic '{topic}'. Topics: " + string.Join(", ", Topics.Keys),
    };

    private const string Overview = """
        # Tedd.DNS

        A DNS server for a home or a company network: it answers DNS requests of the clients, blocks advertisements and
        trackers with domain rules and subscribed lists, answers local names (records and zone files), and forwards the
        other requests to upstream servers (plain DNS, DNS over TLS, DNS over HTTPS). A storage module (SQLite, SQL Server,
        MySQL, PostgreSQL, files) holds all data; several servers can share one store as a cluster.

        ## Data (kind for list_data / get_data / save_data / delete_data)
        - groups: sets of rules. The group "default" applies to each client that is not assigned to other groups. It cannot be deleted.
        - clients: an IP address or a network (CIDR) and its GroupIds. A client without a group gets no rule.
        - domains: rules. Kind Deny or Allow, Match Exact (one name, not its subdomains) or Regex (case is ignored).
          Allow wins over Deny and over block lists. To match a domain and its subdomains, use Regex "(\.|^)example\.com$".
        - lists: subscribed lists, downloaded from Address (http, https, file) every UpdateEvery UpdateUnit. Kind Block or
          Allow. Format Domains, Wildcard ("*.ads.example.com") or Regex. Syntax (only for Domains; other formats use
          Lines): Auto (detect at each download), Hosts, Adblock (filter rules "||name^"), Lines, or Custom with a regular
          expression in Pattern (the group "name", else the first group, else the match, is the entry). A change of
          Address, Kind, Format, Syntax or Pattern downloads the list again. The entries are not in this object;
          list_data shows the counters, DetectedSyntax and the status of the last download.
          update_lists downloads them now.
        - records: local DNS records (Name, Type, Value in zone file format, Ttl).
        - zones: zone files in the format of BIND (Name, Text, Enabled). The server is the authority for the names of a zone.

        save_data takes a JSON object. Without "Id" it makes a new object; with the Id of a stored object it changes only the
        properties in the JSON (the others keep their values). Properties that the server writes (counters, status) are ignored.
        Each change is compiled at once into the runtime stores that the built-in scripts read.

        ## Blocking
        set_blocking turns blocking off for all clients (with an optional time) and on again. check_domain says what the
        blocking script does with a name for each group, and why.

        ## Tools to look at the traffic
        get_dashboard, search_query_log, get_client_activity. dns_query sends one query through the live server.

        ## Security
        A script runs with all rights of the server process. A read-write token can store C# code that the server runs.
        No tool reads or changes user accounts, access tokens, secrets, or the TLS certificate.
        """;

    private const string Stores = """
        # Stores

        A script gets stores through its host (Host = IDnsScriptHost, from StartupAsync on):
        - await Host.GetStoreAsync("name"): a key-value store with a local copy (IKeyValueStore). Reads do not touch the storage.
        - await Host.GetListAsync("name"): a value list with a local copy (IValueList): Contains, ContainsDomain (the name and
          its parent domains), IsRegexMatch, IsWildcardMatch.
        - Host.Config: the settings (IDnsScriptConfig), for example Host.Config.GetInt32("my.key", 5). A script can use its own keys;
          set them with set_setting.
        The server loads a store again when another writer changes it; keep the object in a field.

        The web interface compiles its data into these stores for the built-in scripts (a script of your own can read them too):
        - key-value "rt.clients": client address or network → group identifiers, separated by commas.
        - key-value "rt.groups": group identifier → "block=<list ids>;allow=<list ids>", with "blockwc", "allowwc" (wildcard
          lists) and "blockrx", "allowrx" (regular expression lists) if the group has such lists. Only groups that are on.
        - lists "rt.g.<group>.deny", "rt.g.<group>.allow" (exact names), "rt.g.<group>.denyrx", "rt.g.<group>.allowrx" (regular expressions).
        - list "rt.records": the local records as zone file lines.
        - key-value "rt.zones": zone name → zone file, for each zone that is on.
        - lists "gravity.<list id>": the entries of each subscribed list.
        Do not write to the "rt.*" and "gravity.*" stores from a script: the web interface writes them again at each change.
        Use your own store names, for example "my.<script>.<name>".

        Settings that the built-in scripts read: see the topic "settings".
        """;

    private static string Scripting(IReadOnlyList<ScriptInfo> scripts)
    {
        var text = new StringBuilder("""
            # Scripts

            Each script is one C# file with one or more public classes that derive from DnsScript (or implement IDnsScript).
            The server compiles each script that is on and makes one instance of each class. For each DNS request, the server
            calls OnRequestAsync of each class in the order of the scripts (ascending "order", then the name) until one script
            sets response.Handled (the helpers SetAddress, SetNxDomain, SetEmpty, SetMessage, ForwardAsync, Drop do that).
            Then OnResponseAsync of each class runs, for example to log or change the response.
            A request that no script handles gets the answer of the setting "server.unhandled" (default: REFUSED).

            ## Resolution
            - Host.Client: the client of the resolution mode ("server.resolution": "forward" or "recursive"), with the cache.
            - Host.ForwardClient: the upstream servers ("server.upstreams") in both modes.
            - Host.GetRootClient(dnssec: null|true|false): the resolution from the root servers ("recursion.rootServers") in
              both modes; null takes "recursion.dnssec". Host.GetClient("root") is the same with the setting.
              Example: await response.ForwardAsync(Host.GetRootClient(), cancellationToken: cancellationToken);
            - await Host.ResolveValidatedAsync(name, type): resolves from the root servers, always validates DNSSEC, and returns
              a DnssecResult (Response, Status: Secure/Insecure/Bogus/Indeterminate, Reason). The script decides: for example
              response.SetMessage(result.Response) or response.SetServerFailure().

            ## Rules
            - The built-in scripts ("builtin.*") are read-only. save_script refuses a name that starts with "builtin.".
            - To change what a built-in script does: take_over_builtin. It copies the code to a user script (default name
              "custom.<name>"), at the same order, turns the copy on and the built-in script off, in one step. Edit the copy
              with save_script. Two copies that are both on run both: each logs, each runs its timers.
              release_builtin turns the built-in script on again and the copy off (or deletes it).
            - To add behavior: a new script at an order in front of or between the built-in scripts. Example: order 15000
              runs after local records (10000) and zones (12000) and before blocking (20000). An order below 5000 runs before
              the rate limit. An order above 99000 runs after the log script: its OnRequestAsync sees only requests that no
              built-in script answered, which is none while "builtin.forward" is on.
            - A built-in script that is off stays off after an update of the program; its code is updated.
            - Each class instance lives until the scripts are loaded again (each change of a script). Fields are shared by all
              requests and all threads: use thread-safe types.
            - The request and response objects are reused: do not keep them, or their spans, after the method returned.
            - A script runs with all rights of the server process.

            ## Workflow
            1. get_guide "api": the types and methods. get_script "builtin.<name>": the built-in scripts are good examples.
            2. check_script: compile the draft. Fix each error; warnings are allowed.
            3. test_script: run test queries through the current chain with the draft added (or in place of a script),
               in a sandbox that does not change the server. The result has the answer and the trace lines of the scripts
               (Host.Trace("...") writes a trace line).
               A draft needs a read-write token, because it runs in the server process.
            4. save_script (read-write token): store it. A script with compile errors is refused. The DNS server of this
               process loads it at once; other servers of a cluster at their next poll.
            5. dns_query and get_script_trace: verify on the live server. get_script shows load errors and run errors.

            ## Namespaces that each script has without a using directive

            """);
        text.Append(string.Join(", ", ScriptCompiler.ImplicitUsings)).Append("\n\n## Current run order\n\n| order | name | on | kind | state |\n|---|---|---|---|---|\n");
        foreach (ScriptInfo script in scripts)
        {
            string state = script.Status is null ? "not loaded in this process"
                : script.Status.Diagnostics.Any(d => d.Severity == ScriptDiagnosticSeverity.Error) ? "compile errors"
                : script.Status.Loaded ? (script.Status.Errors > 0 ? $"loaded, {script.Status.Errors} run errors" : "loaded") : "not loaded";
            text.Append($"| {script.Source.Order} | {script.Source.Name} | {(script.Source.Enabled ? "yes" : "no")} | {(script.IsBuiltIn ? "built-in" : "user")} | {state} |\n");
        }
        text.Append("\n## A new script\n\n```csharp\n").Append(ScriptService.Template).Append("```\n");
        return text.ToString();
    }

    private static string Api() => new StringBuilder("# Script API\n\nThe namespaces that each script has: ")
        .Append(string.Join(", ", ScriptCompiler.ImplicitUsings))
        .Append(".\nThe DNS types (DnsMessage, DnsRecord, DnsName, DnsRecordType, DnsResponseCode, NetAddress, IDnsClient, ...) are in the")
        .Append(" namespaces Tedd.DNS and Tedd.DNS.Client; check_script tells if a member does not exist.\n")
        .Append("\n## The script contract (Tedd.DNS.Modular, source with documentation)\n\n```csharp\n").Append(ReadResource("Tedd.DNS.Web.Mcp.Api.Scripting.cs"))
        .Append("```\n\n## Query status and the query log format\n\n```csharp\n").Append(ReadResource("Tedd.DNS.Web.Mcp.Api.QueryLogFormat.cs")).Append("```\n")
        .ToString();

    private static string Settings()
    {
        var text = new StringBuilder("# Settings\n\nset_setting changes a key; an empty value removes it, so that the default applies. Keys that are secret, the certificate, the sign-in keys (\"sso.*\", \"ui.*\") and \"mcp.*\" cannot be changed through MCP. A script can use keys of its own.\n\n| key | default | meaning |\n|---|---|---|\n");
        foreach (SettingsKeyInfo info in SettingsCatalog.All)
            text.Append($"| {info.Key} | {info.Default} | {info.Description.Replace("|", "\\|")}{(info.Secret ? " (secret)" : "")} |\n");
        return text.ToString();
    }
}
