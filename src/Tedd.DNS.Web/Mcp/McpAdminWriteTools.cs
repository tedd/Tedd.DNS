using System.ComponentModel;
using System.Globalization;
using System.Net;
using Microsoft.AspNetCore.Authorization;
using ModelContextProtocol;
using ModelContextProtocol.Server;
using Tedd.DNS.Modular;
using Tedd.DNS.Web.Components.Pages.SettingsPages;
using Tedd.DNS.Web.Services;

namespace Tedd.DNS.Web.Mcp;

/// <summary>The tools of a read-write token of an administrator: changes of data, settings, blocking, lists, and scripts.</summary>
[McpServerToolType]
[Authorize(Policy = McpAuth.WritePolicy)]
public sealed class McpAdminWriteTools(McpData data, ScriptService scripts, IDnsIoModule io, SettingsService settings, DnsServerHost host, McpCaller caller, ILogger<McpAdminWriteTools> logger)
{
    [McpServerTool(Name = "save_data", Destructive = false)]
    [Description("Makes or changes one object. kind: groups, clients, domains, lists, records, zones. json: one object. Without \"Id\" (or with a new Id) a new object is made; with the Id of a stored object only the given properties change. The validation is that of the web pages (addresses, domain names, regular expressions, record values, zone files). The change applies to the DNS server at once. A new or changed list is downloaded in the background. Examples: clients {\"Address\":\"192.168.1.0/24\",\"Comment\":\"LAN\",\"GroupIds\":[\"default\"]}; domains {\"Domain\":\"ads.example.com\",\"Kind\":\"Deny\",\"Match\":\"Exact\"}; records {\"Name\":\"nas.home.lan\",\"Type\":\"A\",\"Value\":\"192.168.1.10\",\"Ttl\":300}.")]
    public async Task<string> SaveData(
        [Description("groups, clients, domains, lists, records, or zones.")] string kind,
        [Description("One JSON object with the properties of the object (get_data shows them).")] string json,
        CancellationToken cancellationToken)
    {
        string result = await data.SaveAsync(kind, json, cancellationToken);
        logger.LogInformation("MCP: {User} saved an object of the kind {Kind}.", caller.UserName, kind);
        return result;
    }

    [McpServerTool(Name = "delete_data", Destructive = true)]
    [Description("Deletes one object. A deleted group is removed from its clients, rules and lists. The default group cannot be deleted.")]
    public async Task<string> DeleteData(
        [Description("groups, clients, domains, lists, records, or zones.")] string kind,
        [Description("The Id of the object.")] string id,
        CancellationToken cancellationToken)
    {
        string result = await data.DeleteAsync(kind, id, cancellationToken);
        logger.LogInformation("MCP: {User} deleted {Kind} {Id}.", caller.UserName, kind, id);
        return result;
    }

    [McpServerTool(Name = "update_lists", Destructive = false, OpenWorld = true)]
    [Description("Starts the download of one subscribed list, or of all lists that are on, in the background. list_data kind \"lists\" shows the result after some time (LastUpdated, EntryCount, Status).")]
    public string UpdateLists([Description("The Id of one list. Omit for all lists.")] string? listId = null)
    {
        data.StartDownload(string.IsNullOrWhiteSpace(listId) ? null : listId.Trim());
        return listId is null ? "The update of all lists started." : $"The update of the list '{listId}' started.";
    }

    /// <summary>The reason why MCP cannot change the key, or null.</summary>
    public static string? WhyNotSettable(string key)
    {
        if (key == DnsConfigKeys.Certificate) return "The certificate changes only on the page Settings > Certificate.";
        if (SettingsCatalog.IsSecret(key)) return "Secret values change only on their settings page.";
        if (key.StartsWith("sso.", StringComparison.Ordinal) || key.StartsWith("ui.", StringComparison.Ordinal)) return "The sign-in settings change only on the page Settings > Sign-in.";
        if (key.StartsWith("mcp.", StringComparison.Ordinal)) return "The MCP access settings change only in the web interface.";
        return null;
    }

    private static string? Validate(string key, string value)
    {
        static bool IsBool(string v) => v.Trim().ToLowerInvariant() is "true" or "false" or "1" or "0" or "on" or "off" or "yes" or "no";
        // A key of a count also takes the short form ("125k", "10m"); SetSetting stores the number.
        string? Range(long min, long max) =>
            (long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long n) || (DnsCount.IsCountKey(key) && DnsCount.TryParse(value, out n))) && n >= min && n <= max
                ? null : $"{key} must be a whole number from {min} to {max}.";
        switch (key)
        {
            case DnsConfigKeys.Upstreams:
                string[] servers = SettingsDnsRules.SplitServers(value);
                if (servers.Length == 0) return "Give one upstream server or more.";
                foreach (string server in servers)
                    if (SettingsDnsRules.ValidateServer(server) is { } error) return $"{server}: {error}";
                return null;
            case DnsConfigKeys.UpstreamMode:
                return value.Trim().ToLowerInvariant() is DnsConfigKeys.UpstreamModeFailover or DnsConfigKeys.UpstreamModeRoundRobin or DnsConfigKeys.UpstreamModeParallel
                    ? null
                    : "server.upstreamMode must be failover, round-robin, or parallel.";
            case DnsConfigKeys.Resolution:
                return value.Trim().ToLowerInvariant() is DnsConfigKeys.ResolutionForward or DnsConfigKeys.ResolutionRecursive ? null : "server.resolution must be forward or recursive.";
            case DnsConfigKeys.RootServers:
                string[] roots = SettingsDnsRules.SplitRoots(value);
                foreach (string root in roots)
                    if (SettingsDnsRules.ValidateRoot(root) is { } rootError) return rootError;
                // Empty is valid: it means the root servers of IANA.
                return null;
            case DnsConfigKeys.RecursionDnssec or DnsConfigKeys.RecursionIPv6:
                return IsBool(value) ? null : $"{key} must be true or false.";
            case DnsConfigKeys.RecursionMinimiseLabels: return Range(0, 127);
            case UiConfigKeys.ConditionalForwarding:
                List<SettingsForwardLine> lines = SettingsDnsRules.ParseForwarding(value);
                return SettingsDnsRules.ValidateForwarding(lines) ? null : string.Join("; ", lines.Where(l => l.Error is not null).Select(l => $"{l.Raw}: {l.Error}"));
            case DnsConfigKeys.Unhandled:
                return value is "refused" or "servfail" or "drop" ? null : "server.unhandled must be refused, servfail, or drop.";
            case UiConfigKeys.BlockingMode:
                return value is "null" or "nxdomain" or "nodata" or "ip" ? null : "blocking.mode must be null, nxdomain, nodata, or ip.";
            case UiConfigKeys.BlockingIPv4:
                return IPAddress.TryParse(value, out IPAddress? v4) && v4.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? null : "Give an IPv4 address.";
            case UiConfigKeys.BlockingIPv6:
                return IPAddress.TryParse(value, out IPAddress? v6) && v6.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? null : "Give an IPv6 address.";
            case DnsConfigKeys.CacheEnabled or DnsConfigKeys.LogEnabled or UiConfigKeys.BlockingEnabled or UiConfigKeys.LocalAutoReverse
                or DnsConfigKeys.MdnsEnabled or DnsConfigKeys.LlmnrEnabled or DnsConfigKeys.NetBiosEnabled
                or DnsConfigKeys.DiscoveryAutoForward or DnsConfigKeys.DiscoveryAutoReverse:
                return IsBool(value) ? null : $"{key} must be true or false.";
            case DnsConfigKeys.DiscoveryDomain:
                return DnsData.NormalizeZoneName(value) is not null ? null : "Give a domain name such as home.lan.";
            case DnsConfigKeys.DiscoveryTtl: return Range(0, DnsConfigKeys.MaxTtl);
            case DnsConfigKeys.DiscoveryBrowseSeconds: return Range(0, int.MaxValue);
            case DnsConfigKeys.SyncSeconds: return Range(1, int.MaxValue);
            case DnsConfigKeys.CacheMaxEntries: return Range(16, int.MaxValue);
            case DnsConfigKeys.CacheKeepFreshCount: return Range(0, int.MaxValue);
            case DnsConfigKeys.LogFlushSeconds: return Range(1, int.MaxValue);
            case DnsConfigKeys.LogBufferBytes: return Range(65823, 67108864);
            case DnsConfigKeys.LogResponseBytes: return Range(0, 65535);
            case DnsConfigKeys.LogRetentionDays: return Range(0, 36500);
            case DnsConfigKeys.StorageMaintenanceInterval:
                return StorageMaintenanceSchedule.TryParse(value, out _) ? null : "storage.maintenanceInterval must be never, daily, weekly, monthly, or yearly.";
            case UiConfigKeys.BlockingTtl: return Range(0, DnsConfigKeys.MaxTtl);
            case UiConfigKeys.BlockingDisabledUntil: return Range(0, long.MaxValue);
            case UiConfigKeys.RateLimitCount: return Range(0, int.MaxValue);
            case UiConfigKeys.RateLimitSeconds: return Range(1, int.MaxValue);
            case UiConfigKeys.ZonePollSeconds: return Range(1, int.MaxValue);
            default: return null;
        }
    }

    [McpServerTool(Name = "set_setting", Destructive = false, Idempotent = true)]
    [Description("Changes one setting. An empty value removes the key, so that the default applies. get_settings and get_guide topic \"settings\" list the keys. A key of your own (for a script) is permitted. The DNS server of this process applies the change at once. Careful with server.listen and server.doh: a wrong value stops the DNS answers.")]
    public async Task<string> SetSetting(
        [Description("The key, for example blocking.mode.")] string key,
        [Description("The new value. Empty: remove the key.")] string? value,
        CancellationToken cancellationToken)
    {
        key = key.Trim();
        if (key.Length == 0 || key.Length > 200 || key.Any(char.IsWhiteSpace)) throw new McpException("Give a key without spaces.");
        if (WhyNotSettable(key) is { } reason) throw new McpException(reason);
        value = value?.Trim();
        if (!string.IsNullOrEmpty(value) && Validate(key, value) is { } error) throw new McpException(error);
        // The store keeps a count as a whole number: all readers, and the scripts, then get the same value.
        if (DnsCount.IsCountKey(key) && DnsCount.TryParse(value, out long count)) value = count.ToString(CultureInfo.InvariantCulture);
        string? old = settings.Current.GetValueOrDefault(key);
        await settings.SetAsync(key, value, cancellationToken);
        await host.NotifyChangedAsync(cancellationToken);
        logger.LogInformation("MCP: {User} changed the setting {Key}.", caller.UserName, key);
        return McpData.Serialize(new { Key = key, Old = old, New = string.IsNullOrEmpty(value) ? null : value, Default = SettingsCatalog.Find(key)?.Default });
    }

    [McpServerTool(Name = "set_blocking", Destructive = false, Idempotent = true)]
    [Description("Turns the blocking on, or off for all clients. Off with minutes: on again after that time.")]
    public async Task<string> SetBlocking(
        [Description("True: blocking on. False: off.")] bool enabled,
        [Description("With enabled false: the minutes after which blocking is on again. Omit: off until it is turned on.")] int? minutes = null,
        CancellationToken cancellationToken = default)
    {
        if (minutes is <= 0 or > 525_600) throw new McpException("minutes must be from 1 to 525600.");
        await settings.SetBlockingAsync(enabled, enabled || minutes is null ? null : TimeSpan.FromMinutes(minutes.Value), cancellationToken);
        await host.NotifyChangedAsync(cancellationToken);
        logger.LogInformation("MCP: {User} turned blocking {State}.", caller.UserName, enabled ? "on" : "off");
        return McpData.Serialize(new { BlockingActive = settings.IsBlockingActive, ResumesAt = settings.BlockingResumesAt });
    }

    // ----- Scripts -----

    private async Task<DnsScriptSource?> FindAsync(string name, CancellationToken cancellationToken) =>
        (await io.GetScriptsAsync(cancellationToken)).FirstOrDefault(s => s.Name == name);

    private static void RequireCompiles(string name, string code)
    {
        IReadOnlyList<ScriptDiagnostic> diagnostics = ScriptService.Check(name, code);
        if (diagnostics.Any(d => d.Severity == ScriptDiagnosticSeverity.Error))
            throw new McpException("The script was not saved: it has compile errors.\n" + string.Join("\n", diagnostics.Where(d => d.Severity == ScriptDiagnosticSeverity.Error).Select(d => d.ToString())));
    }

    [McpServerTool(Name = "save_script", Destructive = false)]
    [Description("Stores a user script (new or changed) and loads it in the DNS server. The code must compile (check_script); a script with errors is refused. Built-in scripts (\"builtin.*\") cannot be saved: call take_over_builtin to get an editable copy, or save a new script at another order. Orders: built-in scripts use 5000 (ratelimit), 10000 (local), 12000 (zones), 20000 (blocking), 90000 (forward), 99000 (log); lower runs first.")]
    public async Task<string> SaveScript(
        [Description("The script name: 1 to 128 characters from A-Z, a-z, 0-9, '.', '_', '-'. Not \"builtin.*\".")] string name,
        [Description("The complete C# code.")] string code,
        [Description("The run order. Default: the stored order of the script, or 50000 for a new one.")] int? order = null,
        [Description("True (default): the script runs. False: stored, but off.")] bool enabled = true,
        CancellationToken cancellationToken = default)
    {
        name = name.Trim();
        if (BuiltInScripts.IsBuiltIn(name))
            throw new McpException($"'{name}' is a built-in script: it is read-only and the program writes it again at each start. To change its behavior, call take_over_builtin with builtinName \"{name}\", then save the copy. To add behavior, save a script with another name at an order in front of or after it.");
        if (ScriptService.ValidateName(name) is { } error) throw new McpException(error);
        if (order is < 0 or > ScriptService.MaxOrder) throw new McpException($"The order must be from 0 to {ScriptService.MaxOrder}.");
        RequireCompiles(name, code);
        DnsScriptSource? existing = await FindAsync(name, cancellationToken);
        int finalOrder = order ?? existing?.Order ?? 50_000;
        await scripts.SaveAsync(name, code, enabled, finalOrder, cancellationToken);
        logger.LogInformation("MCP: {User} saved the script {Name}.", caller.UserName, name);
        return McpData.Serialize(new
        {
            Name = name,
            Order = finalOrder,
            Enabled = enabled,
            Created = existing is null,
            State = await StateAsync(name, cancellationToken),
            Next = "Verify with dns_query and get_script_trace.",
        });
    }

    private async Task<object?> StateAsync(string name, CancellationToken cancellationToken)
    {
        ScriptInfo? info = await scripts.GetAsync(name, cancellationToken);
        return info?.Status is not { } status ? null : new { status.Loaded, Classes = status.Types, Diagnostics = status.Diagnostics.Select(d => d.ToString()), RunErrors = status.Errors, status.LastError };
    }

    [McpServerTool(Name = "set_script_enabled", Destructive = false, Idempotent = true)]
    [Description("Turns a script on or off. This is permitted for built-in scripts too. Note: a built-in script that is off does nothing, so its function (for example blocking or forwarding) stops unless another script does it.")]
    public async Task<string> SetScriptEnabled(
        [Description("The script name.")] string name,
        [Description("True: on. False: off.")] bool enabled,
        CancellationToken cancellationToken)
    {
        if (await FindAsync(name, cancellationToken) is null) throw new McpException($"The script '{name}' does not exist.");
        await scripts.SetEnabledAsync(name, enabled, cancellationToken);
        logger.LogInformation("MCP: {User} turned the script {Name} {State}.", caller.UserName, name, enabled ? "on" : "off");
        return $"The script '{name}' is {(enabled ? "on" : "off")}.";
    }

    [McpServerTool(Name = "delete_script", Destructive = true)]
    [Description("Deletes a user script. Built-in scripts cannot be deleted; turn them off with set_script_enabled.")]
    public async Task<string> DeleteScript([Description("The script name.")] string name, CancellationToken cancellationToken)
    {
        if (await FindAsync(name, cancellationToken) is null) throw new McpException($"The script '{name}' does not exist.");
        try
        {
            await scripts.DeleteAsync(name, cancellationToken);
        }
        catch (InvalidOperationException e)
        {
            throw new McpException(e.Message);
        }
        logger.LogInformation("MCP: {User} deleted the script {Name}.", caller.UserName, name);
        return $"The script '{name}' is deleted.";
    }

    [McpServerTool(Name = "take_over_builtin", Destructive = false)]
    [Description("Replaces a built-in script with an editable user copy in one step: copies the code to a user script at the same order (default name \"custom.<name>\"), turns the copy on, and turns the built-in script off. Then change the copy with save_script. The built-in script stays stored (off) and gets program updates; release_builtin goes back. With code, the copy gets that code in place of the built-in code (it must compile).")]
    public async Task<string> TakeOverBuiltin(
        [Description("The built-in script, for example builtin.blocking.")] string builtinName,
        [Description("The name of the copy. Default \"custom.<name>\", for example custom.blocking.")] string? newName = null,
        [Description("Optional: the code of the copy. Default: the code of the built-in script.")] string? code = null,
        CancellationToken cancellationToken = default)
    {
        builtinName = builtinName.Trim();
        if (!BuiltInScripts.IsBuiltIn(builtinName)) throw new McpException($"'{builtinName}' is not a built-in script. Built-in scripts: {string.Join(", ", BuiltInScripts.All.Select(s => s.Name))}.");
        DnsScriptSource builtIn = await FindAsync(builtinName, cancellationToken) ?? throw new McpException($"The built-in script '{builtinName}' is not stored.");
        string name = string.IsNullOrWhiteSpace(newName) ? "custom." + builtinName[BuiltInScripts.Prefix.Length..] : newName.Trim();
        if (ScriptService.ValidateName(name) is { } error) throw new McpException(error);
        DnsScriptSource? existing = await FindAsync(name, cancellationToken);
        if (existing is not null && code is null)
            throw new McpException($"A script with the name '{name}' exists. Give another newName, or change '{name}' with save_script and turn '{builtinName}' off with set_script_enabled.");
        string body = code ?? builtIn.Code;
        RequireCompiles(name, body);
        // The copy first, then the built-in script off: between the two steps both run, which is safer than neither.
        await scripts.SaveAsync(name, body, enabled: true, builtIn.Order, cancellationToken);
        await scripts.SetEnabledAsync(builtinName, false, cancellationToken);
        logger.LogInformation("MCP: {User} took over {BuiltIn} as {Name}.", caller.UserName, builtinName, name);
        return McpData.Serialize(new
        {
            Copy = name,
            Order = builtIn.Order,
            BuiltIn = builtinName,
            BuiltInEnabled = false,
            State = await StateAsync(name, cancellationToken),
            Next = $"Change '{name}' with save_script. release_builtin with builtinName \"{builtinName}\" and copyName \"{name}\" goes back.",
        });
    }

    [McpServerTool(Name = "release_builtin", Destructive = true)]
    [Description("Goes back to a built-in script after take_over_builtin: turns the built-in script on and the copy off, or deletes the copy.")]
    public async Task<string> ReleaseBuiltin(
        [Description("The built-in script, for example builtin.blocking.")] string builtinName,
        [Description("The user copy, for example custom.blocking.")] string copyName,
        [Description("True: delete the copy. False (default): keep it, off.")] bool deleteCopy = false,
        CancellationToken cancellationToken = default)
    {
        if (!BuiltInScripts.IsBuiltIn(builtinName) || await FindAsync(builtinName, cancellationToken) is null) throw new McpException($"'{builtinName}' is not a stored built-in script.");
        if (BuiltInScripts.IsBuiltIn(copyName) || await FindAsync(copyName, cancellationToken) is null) throw new McpException($"'{copyName}' is not a stored user script.");
        // The built-in script on first, then the copy off: never a moment without the function.
        await scripts.SetEnabledAsync(builtinName, true, cancellationToken);
        if (deleteCopy) await scripts.DeleteAsync(copyName, cancellationToken);
        else await scripts.SetEnabledAsync(copyName, false, cancellationToken);
        logger.LogInformation("MCP: {User} released {BuiltIn}; copy {Name} {Action}.", caller.UserName, builtinName, copyName, deleteCopy ? "deleted" : "off");
        return $"'{builtinName}' is on. '{copyName}' is {(deleteCopy ? "deleted" : "off")}.";
    }
}
