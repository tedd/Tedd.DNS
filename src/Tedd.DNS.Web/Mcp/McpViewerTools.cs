using System.ComponentModel;
using System.Reflection;
using Microsoft.AspNetCore.Authorization;
using ModelContextProtocol;
using ModelContextProtocol.Server;
using Tedd.DNS.Modular;
using Tedd.DNS.Web.Services;

namespace Tedd.DNS.Web.Mcp;

/// <summary>The tools of each token: the dashboard and the query log, limited to the data that the user can see.</summary>
[McpServerToolType]
[Authorize(Policy = McpAuth.ViewerPolicy)]
public sealed class McpViewerTools(McpCaller caller, QueryLogIndex log, DnsServerHost host, SettingsService settings)
{
    private static readonly string Version = typeof(McpViewerTools).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0] ?? "";

    [McpServerTool(Name = "get_server_info", ReadOnly = true, Idempotent = true)]
    [Description("Who this token belongs to, its rights, the version and state of the server, and which tools apply. Call this first.")]
    public async Task<string> GetServerInfo(CancellationToken cancellationToken)
    {
        UserScope scope = await caller.GetScopeAsync(cancellationToken);
        ModularDnsServer? server = host.Server;
        return McpData.Serialize(new
        {
            Product = "Tedd.DNS",
            Version,
            User = caller.UserName,
            Rights = caller.Describe(),
            SeesOnlyOwnClients = scope.IsRestricted,
            OwnClientAddresses = scope.IsRestricted ? scope.Describe().ToList() : null,
            DnsServerInThisProcess = server is not null,
            Node = server?.NodeName,
            Listening = caller.IsAdmin ? server?.LocalEndPoints.Select(e => e.ToString()).ToList() : null,
            DnsOverHttps = caller.IsAdmin ? server?.DohUrls.ToList() : null,
            BlockingActive = settings.IsBlockingActive,
            BlockingResumesAt = settings.BlockingResumesAt,
            QueryLogRecordsInMemory = log.Count,
            ToolGroups = new[]
            {
                "every token: get_server_info, get_dashboard, search_query_log, get_client_activity",
                caller.IsAdmin ? "administrator: get_guide, get_server_status, list_data, get_data, check_domain, get_settings, list_scripts, get_script, check_script, test_script, dns_query, get_script_trace, check_zone" : null,
                caller.CanWrite ? "read-write: save_data, delete_data, set_setting, set_blocking, update_lists, save_script, set_script_enabled, delete_script, take_over_builtin, release_builtin" : null,
            }.Where(t => t is not null),
            Next = caller.IsAdmin ? "Read get_guide topic \"overview\", and topic \"scripting\" before a change of scripts." : "Use get_dashboard and search_query_log.",
        });
    }

    [McpServerTool(Name = "get_dashboard", ReadOnly = true, Idempotent = true)]
    [Description("The numbers of the dashboard: queries, blocked, cached, forwarded, top domains, top blocked domains, top clients, query types, and a timeline. Only the queries that the token may see.")]
    public async Task<string> GetDashboard(
        [Description("The time range in hours back from now (1 to 720). Default 24.")] int hours = 24,
        [Description("The number of entries in each top list (1 to 100). Default 10.")] int top = 10,
        CancellationToken cancellationToken = default)
    {
        hours = Math.Clamp(hours, 1, 720);
        await log.RefreshAsync(flush: true, cancellationToken);
        DashboardData dashboard = log.GetDashboard(await caller.GetScopeAsync(cancellationToken), hours, Math.Max(1, hours * 60 / 48), Math.Clamp(top, 1, 100));
        return McpData.Serialize(new
        {
            Hours = hours,
            dashboard.Total,
            dashboard.Blocked,
            BlockedPercent = Math.Round(dashboard.BlockedPercent, 2),
            dashboard.Cached,
            dashboard.Forwarded,
            dashboard.Local,
            dashboard.UniqueDomains,
            dashboard.UniqueClients,
            AverageMilliseconds = Math.Round(dashboard.AverageMilliseconds, 2),
            dashboard.TopPermitted,
            dashboard.TopBlocked,
            dashboard.TopClients,
            dashboard.QueryTypes,
            dashboard.StatusCounts,
            Timeline = dashboard.Timeline.Where(b => b.Permitted + b.Blocked + b.Cached > 0),
            Note = $"The memory index holds the newest {log.Capacity:N0} queries; older queries are not counted.",
        });
    }

    [McpServerTool(Name = "search_query_log", ReadOnly = true, Idempotent = true)]
    [Description("Searches the query log, newest first. Each entry: time, client, name, type, status (Forwarded, Cached, Local, BlockedList, BlockedExact, BlockedRegex, Refused, Error, Dropped, RateLimited, Allowed), response code, and time to answer.")]
    public async Task<string> SearchQueryLog(
        [Description("A part of the domain name, for example \"doubleclick\". Case is ignored.")] string? domain = null,
        [Description("A client address, or the start of one (\"192.168.1.\").")] string? client = null,
        [Description("A record type, for example A, AAAA, HTTPS.")] string? type = null,
        [Description("Status names, separated by commas, for example \"BlockedList,BlockedExact,BlockedRegex\".")] string? status = null,
        [Description("Only queries from this many minutes back.")] int? lastMinutes = null,
        [Description("The number of entries to skip, for paging.")] int skip = 0,
        [Description("The number of entries to return (1 to 500). Default 50.")] int take = 50,
        CancellationToken cancellationToken = default)
    {
        DnsRecordType? recordType = null;
        if (!string.IsNullOrWhiteSpace(type))
            recordType = DnsMnemonics.TryParseRecordType(type.Trim(), out DnsRecordType parsed) ? parsed : throw new McpException($"'{type}' is not a record type.");
        List<DnsQueryStatus>? statuses = null;
        if (!string.IsNullOrWhiteSpace(status))
        {
            statuses = [];
            foreach (string part in status.Split([',', ' ', ';'], StringSplitOptions.RemoveEmptyEntries))
                statuses.Add(Enum.TryParse(part, ignoreCase: true, out DnsQueryStatus value) ? value : throw new McpException($"'{part}' is not a status. Statuses: {string.Join(", ", Enum.GetNames<DnsQueryStatus>())}."));
        }
        await log.RefreshAsync(flush: true, cancellationToken);
        var filter = new QueryFilter(domain, client, recordType, statuses, lastMinutes is { } minutes ? DateTimeOffset.UtcNow.AddMinutes(-Math.Max(1, minutes)) : null);
        List<QueryEntry> entries = log.Query(await caller.GetScopeAsync(cancellationToken), filter, Math.Max(0, skip), Math.Clamp(take, 1, 500), out int total);
        return McpData.Serialize(new
        {
            Total = total,
            Skipped = Math.Max(0, skip),
            Entries = entries.Select(e => new
            {
                e.Time,
                Client = e.Client.ToString(),
                Name = e.Domain,
                Type = e.Type.ToMnemonic(),
                Status = e.Status.ToString(),
                ResponseCode = e.ResponseCode?.ToString(),
                Protocol = e.Protocol.ToString(),
                e.ElapsedMilliseconds,
            }),
        });
    }

    [McpServerTool(Name = "get_client_activity", ReadOnly = true, Idempotent = true)]
    [Description("The clients in the query log, the one with the most queries first: queries, blocked queries, and the time of the last query.")]
    public async Task<string> GetClientActivity(
        [Description("The number of clients to return (1 to 1000). Default 100.")] int take = 100,
        CancellationToken cancellationToken = default)
    {
        await log.RefreshAsync(flush: true, cancellationToken);
        List<ClientActivity> clients = log.GetClients(await caller.GetScopeAsync(cancellationToken));
        return McpData.Serialize(new
        {
            Total = clients.Count,
            Clients = clients.Take(Math.Clamp(take, 1, 1000)).Select(c => new { Client = c.Client.ToString(), c.Queries, c.Blocked, c.LastSeen }),
        });
    }
}
