using Tedd.DNS.Client;
using Tedd.DNS.Web.Services;

namespace Tedd.DNS.Web.Components.Pages.SettingsPages;

/// <summary>A public DNS resolver that the DNS settings page offers.</summary>
/// <param name="TlsName">The name in the certificate of the DNS over TLS service, or null if the page does not offer it.</param>
/// <param name="Https">The address of the DNS over HTTPS service, or null if the page does not offer it.</param>
public sealed record SettingsResolver(string Name, string Text, string[] IPv4, string[] IPv6, string? TlsName, string? Https)
{
    /// <summary>The DNS over TLS forms of the IPv4 addresses.</summary>
    public string[] Tls { get; } = TlsName is null ? [] : [.. IPv4.Select(address => $"tls://{address}#{TlsName}")];

    public IEnumerable<string> All => IPv4.Concat(IPv6).Concat(Tls).Concat(Https is null ? [] : [Https]);
}

/// <summary>One line of the conditional forwarding value: a rule, or a line that is kept as it is (a comment).</summary>
public sealed class SettingsForwardLine
{
    public bool IsRule { get; init; }
    public string Raw { get; init; } = "";
    public string Domain { get; set; } = "";
    public string Servers { get; set; } = "";
    public string? Error { get; set; }

    public bool IsEmpty => IsRule && string.IsNullOrWhiteSpace(Domain) && string.IsNullOrWhiteSpace(Servers);
}

/// <summary>
/// The text formats of the DNS settings, as the DNS server and the built-in script "forward" read them: the list of
/// upstream servers ("server.upstreams") and the rules of the conditional forwarding ("forward.conditional").
/// </summary>
public static class SettingsDnsRules
{
    // The server reads a list of servers with these separators (ModularDnsServer.ListSeparators).
    private static readonly char[] Separators = [',', ';', ' ', '\t', '\r', '\n'];

    public static IReadOnlyList<SettingsResolver> Resolvers { get; } =
    [
        new("Cloudflare", "Fast. No filter.", ["1.1.1.1", "1.0.0.1"], ["2606:4700:4700::1111", "2606:4700:4700::1001"], "cloudflare-dns.com", "https://cloudflare-dns.com/dns-query"),
        new("Cloudflare, malware filter", "Does not answer for known malware names.", ["1.1.1.2", "1.0.0.2"], ["2606:4700:4700::1112", "2606:4700:4700::1002"], "security.cloudflare-dns.com", "https://security.cloudflare-dns.com/dns-query"),
        new("Cloudflare, family filter", "Malware filter and adult content filter.", ["1.1.1.3", "1.0.0.3"], ["2606:4700:4700::1113", "2606:4700:4700::1003"], "family.cloudflare-dns.com", "https://family.cloudflare-dns.com/dns-query"),
        new("Google", "No filter.", ["8.8.8.8", "8.8.4.4"], ["2001:4860:4860::8888", "2001:4860:4860::8844"], "dns.google", "https://dns.google/dns-query"),
        new("Quad9", "Malware filter. The resolver validates DNSSEC.", ["9.9.9.9", "149.112.112.112"], ["2620:fe::fe", "2620:fe::9"], "dns.quad9.net", "https://dns.quad9.net/dns-query"),
        new("Quad9, no filter", "No filter and no DNSSEC validation.", ["9.9.9.10", "149.112.112.10"], ["2620:fe::10", "2620:fe::fe:10"], "dns10.quad9.net", "https://dns10.quad9.net/dns-query"),
        new("OpenDNS", "Filter by the settings of an OpenDNS account.", ["208.67.222.222", "208.67.220.220"], ["2620:119:35::35", "2620:119:53::53"], null, null),
        new("AdGuard DNS", "Does not answer for advertising and tracking names.", ["94.140.14.14", "94.140.15.15"], ["2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"], "dns.adguard-dns.com", "https://dns.adguard-dns.com/dns-query"),
    ];

    public static string[] SplitServers(string? text) => (text ?? "").Split(Separators, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private static bool IsHttps(string server) => server.StartsWith("https://", StringComparison.OrdinalIgnoreCase);

    /// <summary>The server entry of a conditional forwarding rule that sends the questions to the root servers (recursive resolution).</summary>
    public const string RootEntry = "root";

    public static bool IsRoot(string server) => server.Trim().Equals(RootEntry, StringComparison.OrdinalIgnoreCase);

    /// <summary>Checks one server as the DNS server reads it. Returns null if it is valid, else the reason.</summary>
    /// <param name="allowRoot">Accept "root", which a conditional forwarding rule can use for the recursive resolution.</param>
    public static string? ValidateServer(string server, bool allowRoot = false)
    {
        if (IsRoot(server)) return allowRoot ? null : "'root' is a server only in a conditional forwarding rule. To resolve all names from the root servers, select the resolution mode 'From the root servers'.";
        if (IsHttps(server))
            return Uri.TryCreate(server, UriKind.Absolute, out Uri? uri) && uri.Host.Length > 0 ? null : $"'{server}' is not an https address such as https://dns.example/dns-query.";
        try
        {
            DnsServerAddress address = DnsServerAddress.Parse(server);
            return address.EndPoint.Port is > 0 and <= 65535 ? null : $"'{server}' has no valid port.";
        }
        catch (Exception e) when (e is FormatException or ArgumentException)
        {
            return e.Message;
        }
    }

    /// <summary>A text that is equal for two spellings of the same server, for example "1.1.1.1" and "udp://1.1.1.1:53".</summary>
    public static string ServerKey(string server)
    {
        if (IsHttps(server)) return Uri.TryCreate(server, UriKind.Absolute, out Uri? uri) ? uri.AbsoluteUri : server;
        try
        {
            return DnsServerAddress.Parse(server).ToString();
        }
        catch (Exception e) when (e is FormatException or ArgumentException)
        {
            return server;
        }
    }

    /// <summary>The transport of a server for display: "UDP", "TCP", "TLS", or "HTTPS". Empty for a server that is not valid.</summary>
    public static string ServerTransport(string server)
    {
        if (IsHttps(server)) return "HTTPS";
        try
        {
            return DnsServerAddress.Parse(server).Protocol.ToString().ToUpperInvariant();
        }
        catch (Exception e) when (e is FormatException or ArgumentException)
        {
            return "";
        }
    }

    /// <summary>The name of the resolver that offers this server, or null for a server that the user typed.</summary>
    public static string? ResolverOf(string server)
    {
        string key = ServerKey(server);
        return Resolvers.FirstOrDefault(resolver => resolver.All.Any(entry => ServerKey(entry) == key))?.Name;
    }

    // ----- Root servers -----

    /// <summary>The entries of a stored list of root servers. Comments ("#" to the end of a line) are left out.</summary>
    public static string[] SplitRoots(string? text) =>
        [.. (text ?? "").Split('\n').Select(line => line.IndexOf('#') is int hash and >= 0 ? line[..hash] : line).SelectMany(SplitServers)];

    /// <summary>Checks one root server entry. Returns null if it is valid, else the reason.</summary>
    public static string? ValidateRoot(string entry)
    {
        try
        {
            RootServerHints.ParseEntry(entry);
            return null;
        }
        catch (FormatException e)
        {
            return e.Message;
        }
    }

    /// <summary>A text that is equal for two spellings of the same root server, for example "198.41.0.4" and "198.41.0.4:53".</summary>
    public static string RootKey(string entry)
    {
        try
        {
            return RootServerHints.ParseEntry(entry).ToString();
        }
        catch (FormatException)
        {
            return entry.Trim();
        }
    }

    /// <summary>The name of the root server of IANA with this address, for example "a.root-servers.net", or null.</summary>
    public static string? RootName(string entry)
    {
        try
        {
            System.Net.IPEndPoint endPoint = RootServerHints.ParseEntry(entry);
            return endPoint.Port == 53 ? RootServerHints.NameOf(endPoint.Address) : null;
        }
        catch (FormatException)
        {
            return null;
        }
    }

    public static bool IsIPv6Root(string entry)
    {
        try
        {
            return RootServerHints.ParseEntry(entry).AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    /// <summary>The root servers of IANA, one entry for each address: the IPv4 addresses first.</summary>
    public static string[] DefaultRoots { get; } = SplitServers(RootServerHints.DefaultText);

    // ----- Conditional forwarding -----

    /// <summary>Reads the stored value: one rule for each line, "domain=server[,server]". A line that starts with "#" or has no "=" is not a rule.</summary>
    public static List<SettingsForwardLine> ParseForwarding(string? text)
    {
        var lines = new List<SettingsForwardLine>();
        foreach (string line in (text ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            int equals = line.IndexOf('=');
            if (line.StartsWith('#') || equals <= 0) lines.Add(new SettingsForwardLine { Raw = line });
            else lines.Add(new SettingsForwardLine { IsRule = true, Domain = line[..equals].Trim(), Servers = string.Join(", ", SplitServers(line[(equals + 1)..])) });
        }
        return lines;
    }

    /// <summary>Writes the lines in the stored form. Rules without any text are left out.</summary>
    public static string FormatForwarding(IEnumerable<SettingsForwardLine> lines) =>
        string.Join('\n', lines.Where(line => !line.IsEmpty).Select(line => line.IsRule ? $"{line.Domain.Trim()}={string.Join(',', SplitServers(line.Servers))}" : line.Raw));

    /// <summary>Checks the rules and writes each domain in its normal form. Returns false if a rule has an error; the error is in the rule.</summary>
    public static bool ValidateForwarding(IEnumerable<SettingsForwardLine> lines)
    {
        bool valid = true;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (SettingsForwardLine line in lines.Where(line => line.IsRule && !line.IsEmpty))
        {
            line.Error = null;
            string[] servers = SplitServers(line.Servers);
            if (DnsData.ToHostName(line.Domain) is not { } domain) line.Error = "Enter a domain name such as home.lan or 168.192.in-addr.arpa.";
            else if (!seen.Add(domain = domain.ToLowerInvariant())) line.Error = $"There are two rules for {domain}. Put all servers in one rule.";
            else if (servers.Length == 0) line.Error = "Enter the address of at least one DNS server.";
            else if (servers.Select(server => ValidateServer(server, allowRoot: true)).FirstOrDefault(message => message is not null) is { } error) line.Error = error;
            else if (servers.Length > 1 && servers.Any(IsRoot)) line.Error = "'root' resolves from the root servers; it cannot be combined with other servers in one rule.";
            else line.Domain = domain;
            valid &= line.Error is null;
        }
        return valid;
    }

    /// <summary>The reverse lookup zone of an IPv4 network with a prefix of 8, 16, or 24 bits, for example "1.168.192.in-addr.arpa". Null for another text.</summary>
    public static string? ReverseZone(string network)
    {
        string[] parts = network.Trim().Split('/');
        if (parts.Length != 2 || !System.Net.IPAddress.TryParse(parts[0], out System.Net.IPAddress? address) || address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return null;
        if (!int.TryParse(parts[1], out int prefix) || prefix is not (8 or 16 or 24)) return null;
        byte[] octets = address.GetAddressBytes();
        return string.Join('.', octets.Take(prefix / 8).Reverse()) + ".in-addr.arpa";
    }
}
