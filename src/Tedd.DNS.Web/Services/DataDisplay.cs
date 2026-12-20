using System.Net;
using System.Net.Sockets;
using Tedd.DNS.Modular;

namespace Tedd.DNS.Web.Services;

/// <summary>The texts and badge classes that the data pages share.</summary>
public static class DataDisplay
{
    /// <summary>The record types that the filter of the query log and the lookup tool offer.</summary>
    public static IReadOnlyList<DnsRecordType> CommonTypes { get; } =
    [
        DnsRecordType.A, DnsRecordType.AAAA, DnsRecordType.CNAME, DnsRecordType.HTTPS, DnsRecordType.SVCB, DnsRecordType.MX, DnsRecordType.NS, DnsRecordType.PTR,
        DnsRecordType.SOA, DnsRecordType.SRV, DnsRecordType.TXT, DnsRecordType.CAA, DnsRecordType.DS, DnsRecordType.DNSKEY, DnsRecordType.ANY,
    ];

    /// <summary>The statuses that a filter offers: all but the values that only a custom script gives.</summary>
    public static IReadOnlyList<DnsQueryStatus> Statuses { get; } = [.. Enum.GetValues<DnsQueryStatus>().Where(s => s is not DnsQueryStatus.Unknown and < DnsQueryStatus.Custom1)];

    public static IReadOnlyList<DnsQueryStatus> BlockedStatuses { get; } = [DnsQueryStatus.BlockedList, DnsQueryStatus.BlockedExact, DnsQueryStatus.BlockedRegex];

    /// <summary>The statuses of a query that got its normal answer.</summary>
    public static IReadOnlyList<DnsQueryStatus> PermittedStatuses { get; } = [DnsQueryStatus.Forwarded, DnsQueryStatus.Cached, DnsQueryStatus.Local, DnsQueryStatus.Allowed];

    public static string StatusLabel(DnsQueryStatus status) => status switch
    {
        DnsQueryStatus.Forwarded => "Forwarded",
        DnsQueryStatus.Cached => "Cache",
        DnsQueryStatus.Local => "Local",
        DnsQueryStatus.BlockedList => "Blocked (list)",
        DnsQueryStatus.BlockedExact => "Blocked (rule)",
        DnsQueryStatus.BlockedRegex => "Blocked (expression)",
        DnsQueryStatus.Refused => "Refused",
        DnsQueryStatus.Error => "Error",
        DnsQueryStatus.Dropped => "Dropped",
        DnsQueryStatus.RateLimited => "Rate limit",
        DnsQueryStatus.Allowed => "Allowed (rule)",
        DnsQueryStatus.Unknown => "Unknown",
        _ => "Custom " + (status - DnsQueryStatus.Custom1 + 1),
    };

    /// <summary>What a status means, for a tooltip.</summary>
    public static string StatusHelp(DnsQueryStatus status) => status switch
    {
        DnsQueryStatus.Forwarded => "An upstream server gave the answer.",
        DnsQueryStatus.Cached => "The answer came from the cache of this server.",
        DnsQueryStatus.Local => "A local DNS record gave the answer.",
        DnsQueryStatus.BlockedList => "A subscribed block list has this domain.",
        DnsQueryStatus.BlockedExact => "A deny rule has exactly this domain.",
        DnsQueryStatus.BlockedRegex => "A deny rule with an expression (or with subdomains) matches this domain.",
        DnsQueryStatus.Refused => "The server refused the request.",
        DnsQueryStatus.Error => "The server could not answer, for example because no upstream server replied.",
        DnsQueryStatus.Dropped => "The server sent no response.",
        DnsQueryStatus.RateLimited => "The client sent more requests than the rate limit permits.",
        DnsQueryStatus.Allowed => "An allow rule permitted a domain that a block rule has.",
        DnsQueryStatus.Unknown => "No script set a status.",
        _ => "A status that a custom script set.",
    };

    public static string StatusBadge(DnsQueryStatus status) => status switch
    {
        DnsQueryStatus.Forwarded => "badge-ok",
        DnsQueryStatus.Cached => "badge-cached",
        DnsQueryStatus.Local => "badge-local",
        DnsQueryStatus.BlockedList or DnsQueryStatus.BlockedExact or DnsQueryStatus.BlockedRegex => "badge-blocked",
        DnsQueryStatus.Allowed => "badge-accent",
        DnsQueryStatus.Refused or DnsQueryStatus.Error or DnsQueryStatus.Dropped or DnsQueryStatus.RateLimited => "badge-violet",
        _ => "badge-muted",
    };

    public static string ProtocolLabel(DnsTransportProtocol protocol) => protocol switch
    {
        DnsTransportProtocol.Udp => "UDP",
        DnsTransportProtocol.Tcp => "TCP",
        DnsTransportProtocol.Tls => "TLS",
        DnsTransportProtocol.Https => "HTTPS",
        _ => protocol.ToString(),
    };

    public static string VerdictLabel(DataVerdictKind kind) => kind switch
    {
        DataVerdictKind.AllowedByRule or DataVerdictKind.AllowedByList => "Allowed",
        DataVerdictKind.BlockedExact or DataVerdictKind.BlockedRegex or DataVerdictKind.BlockedList => "Blocked",
        _ => "Not blocked",
    };

    public static string VerdictBadge(DataVerdictKind kind) => kind switch
    {
        DataVerdictKind.AllowedByRule or DataVerdictKind.AllowedByList => "badge-accent",
        DataVerdictKind.BlockedExact or DataVerdictKind.BlockedRegex or DataVerdictKind.BlockedList => "badge-blocked",
        _ => "badge-ok",
    };

    /// <summary>The bound DNS endpoints without repetition (the server has one entry for each socket), IPv4 first.</summary>
    public static IReadOnlyList<IPEndPoint> Listeners(ModularDnsServer server) =>
        [.. server.LocalEndPoints.Distinct().OrderBy(e => e.AddressFamily != AddressFamily.InterNetwork).ThenBy(e => e.Port).ThenBy(e => e.Address.ToString(), StringComparer.Ordinal)];

    /// <summary>
    /// The endpoint at which a program on this machine reaches the DNS server: a loopback listener if there is one,
    /// else the first listener. A listener on all addresses (0.0.0.0 or ::) is reached through the loopback address.
    /// </summary>
    public static IPEndPoint? LocalQueryEndPoint(ModularDnsServer server)
    {
        IReadOnlyList<IPEndPoint> listeners = Listeners(server);
        IPEndPoint? chosen = listeners.FirstOrDefault(e => IPAddress.IsLoopback(e.Address)) ?? listeners.FirstOrDefault(e => IsAny(e.Address)) ?? listeners.FirstOrDefault();
        if (chosen is null || !IsAny(chosen.Address)) return chosen;
        return new IPEndPoint(chosen.AddressFamily == AddressFamily.InterNetwork ? IPAddress.Loopback : IPAddress.IPv6Loopback, chosen.Port);
    }

    /// <summary>
    /// The DNS-over-HTTPS address at which a program on this machine reaches the DNS server, or null if the server has no
    /// such listener. The server gives its bound addresses without the path.
    /// </summary>
    public static Uri? LocalDohUrl(ModularDnsServer server)
    {
        foreach (string url in server.DohUrls)
        {
            if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri)) continue;
            var builder = new UriBuilder(uri) { Path = DohPath };
            if (IPAddress.TryParse(uri.Host.Trim('[', ']'), out IPAddress? address) && IsAny(address))
                builder.Host = address.AddressFamily == AddressFamily.InterNetwork ? IPAddress.Loopback.ToString() : $"[{IPAddress.IPv6Loopback}]";
            return builder.Uri;
        }
        return null;
    }

    /// <summary>The path of the DNS-over-HTTPS listener of the modular server.</summary>
    public const string DohPath = "/dns-query";

    private static bool IsAny(IPAddress address) => address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any);

    /// <summary>A share as a percentage with one decimal, "0%" for an empty total.</summary>
    public static string Percent(long part, long total) => total <= 0 ? "0%" : PercentText(part, total) + "%";

    /// <summary>
    /// The number of a share as a percentage with one decimal. The rounding does not hide a remainder: a share that is
    /// not the full total shows at most "99.9", and a share that is not zero shows at least "0.1".
    /// </summary>
    public static string PercentText(long part, long total)
    {
        double percent = Math.Round(part * 100.0 / total, 1, MidpointRounding.AwayFromZero);
        if (part < total && percent >= 100) percent = 99.9;
        else if (part > 0 && percent <= 0) percent = 0.1;
        return percent.ToString("0.#", System.Globalization.CultureInfo.InvariantCulture);
    }
}
