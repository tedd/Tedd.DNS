using Tedd.DNS.Modular;
using Tedd.DNS.Web.Services;

namespace Tedd.DNS.Web.Components.Pages.SettingsPages;

/// <summary>The description of a configuration key that the DNS server, a built-in script, or the web interface reads.</summary>
/// <param name="Default">The value that applies when the key is absent, as text for display.</param>
/// <param name="Page">The address of the settings page that edits the key.</param>
/// <param name="Secret">True: the value is never shown, and only its own page changes it.</param>
public sealed record SettingsKeyInfo(string Key, string Description, string Default, string Page, string PageName, bool Secret = false);

/// <summary>The known configuration keys, for the page that shows all settings.</summary>
public static class SettingsCatalog
{
    private const string SystemPage = "settings", DnsPage = "settings/dns", DnsUpstreamPage = "settings/dns/upstream", DnsCachePage = "settings/dns/cache", DnsEmergencyPage = "settings/dns/emergency", DnsLimitPage = "settings/dns/rate-limit", DnsDohPage = "settings/dns/doh", BlockingPage = "settings/blocking", PrivacyPage = "settings/privacy", SignInPage = "settings/signin", CertificatePage = "settings/certificate", RecordsPage = "records", ZonesPage = "zones", McpPage = "Account/Manage/Mcp";

    public static IReadOnlyList<SettingsKeyInfo> All { get; } = WithDurations(
    [
        new(DnsConfigKeys.Listen, "The addresses that the DNS servers listen on, separated by commas, spaces, or line breaks: \"*\", an address, \"address:port\", \"[IPv6 address]:port\", or \"if:name\" for a network interface, with \"udp://\", \"tcp://\" or \"tls://\" in front for one transport. A change starts the listeners again. A wrong value stops all DNS answers. The page System shows the open listeners; only this page changes the key.", DnsConfigKeys.DefaultListen, SystemPage, "System"),
        new(DnsConfigKeys.DohListen, "The addresses of DNS over HTTPS: \"*:port\", \"address\" or \"address:port\" (port 443 without one), separated by commas or spaces. Empty: no DNS over HTTPS. A change starts DNS over HTTPS again; the other listeners stay open.", "(none)", DnsDohPage, "DNS · DNS over HTTPS"),
        new(DnsConfigKeys.DohEnabled, "\"true\" or \"false\": DNS over HTTPS on the addresses of server.doh. \"false\" closes them and keeps the addresses.", "true", DnsDohPage, "DNS · DNS over HTTPS"),
        new(DnsConfigKeys.DohProtocols, "The HTTP versions of DNS over HTTPS: \"http1\", \"http2\", \"http3\", separated by commas or spaces. HTTP/3 uses UDP on the same port and needs QUIC support of the system (Windows 11 or Windows Server 2022 and later, or libmsquic).", DnsConfigKeys.DefaultDohProtocols, DnsDohPage, "DNS · DNS over HTTPS"),
        new(DnsConfigKeys.Upstreams, "The upstream DNS servers in order of use, separated by commas or spaces: an address with an optional port, \"tcp://address\", \"tls://address#name\", or an https address for DNS over HTTPS.", DnsConfigKeys.DefaultUpstreams, DnsUpstreamPage, "DNS · Upstream servers"),
        new(DnsConfigKeys.UpstreamMode, "How queries are sent when multiple upstream servers are configured: \"failover\" (primary with failover), \"round-robin\" (rotate across servers), or \"parallel\" (send to all and accept the first valid answer).", DnsConfigKeys.DefaultUpstreamMode, DnsUpstreamPage, "DNS · Upstream servers"),
        new(DnsConfigKeys.Resolution, "The resolution mode: \"forward\" sends the questions to the upstream servers; \"recursive\" resolves them from the root servers, without an upstream resolver. Scripts can use both in either mode.", DnsConfigKeys.DefaultResolution, DnsPage, "DNS · Resolution"),
        new(DnsConfigKeys.RootServers, "The root servers for the recursive resolution: IP addresses with an optional port, separated by commas, spaces, or line breaks. Absent or empty: the 13 root servers of IANA (a.root-servers.net to m.root-servers.net), also after a later update of that list.", "(the root servers of IANA)", DnsPage, "DNS · Resolution"),
        new(DnsConfigKeys.RecursionDnssec, "\"true\" or \"false\": validate DNSSEC in the recursive resolution, from the root trust anchors of IANA. A bogus answer becomes SERVFAIL; a secure answer gets the AD bit.", "false", DnsPage, "DNS · Resolution"),
        new(DnsConfigKeys.RecursionIPv6, "\"true\" or \"false\": use the IPv6 addresses of the root servers and of the name servers. Only with an IPv6 connection to the internet.", "false", DnsPage, "DNS · Resolution"),
        new(DnsConfigKeys.RecursionMinimiseLabels, "QNAME minimisation: a name server gets only the labels that it needs, for names of up to this number of labels (0 to 127; 0 is off). Longer names go to the servers in full.", "3", DnsPage, "DNS · Resolution"),
        new(DnsConfigKeys.SyncSeconds, "The time in seconds between two looks of a DNS server at the store for changes (1 or more).", "60", DnsCachePage, "DNS · Cache and server"),
        new(DnsConfigKeys.Unhandled, "The answer for a request that no script handled: \"refused\", \"servfail\", or \"drop\".", "refused", DnsCachePage, "DNS · Cache and server"),
        new(DnsConfigKeys.Certificate, "The TLS certificate with its private key (PKCS #12, base64).", "(created at the first start)", CertificatePage, "Certificate", Secret: true),
        new(DnsConfigKeys.CacheEnabled, "\"true\" or \"false\": the cache for the answers of the upstream servers.", "true", DnsCachePage, "DNS · Cache and server"),
        new(DnsConfigKeys.CacheMaxEntries, "The largest number of answers in the cache (16 or more). The DNS server also reads a short form such as 125k or 10m (k is thousand, m is million).", DnsConfigKeys.DefaultCacheMaxEntries.ToString(), DnsCachePage, "DNS · Cache and server"),
        new(DnsConfigKeys.CacheStaleSeconds, "The grace period in seconds after an answer expires: the answer stays in the cache for this time. With cache.quickReply the DNS server sends it at once and fetches a new answer in the background; without it, the DNS server asks the upstream servers first, and sends the expired answer only if they fail. 0 removes answers at expiry.", DnsConfigKeys.DefaultCacheStaleSeconds.ToString(), DnsCachePage, "DNS · Cache and server"),
        new(DnsConfigKeys.CacheQuickReply, "\"true\" or \"false\": serve from grace cache. Send an expired answer from the cache at once and fetch a new answer in the background at the same time.", DnsConfigKeys.DefaultCacheQuickReply ? "true" : "false", DnsCachePage, "DNS · Cache and server"),
        new(DnsConfigKeys.CacheQuickReplySeconds, "With serve from grace cache: the longest time in seconds since expiry for an answer from the cache. Absent: the grace period (cache.staleSeconds).", "(the grace period)", DnsCachePage, "DNS · Cache and server"),
        new(DnsConfigKeys.CacheRefreshAgeSeconds, "Refresh ahead of time: the age in seconds at which an answer that is not expired is sent from the cache and fetched again in the background, whatever its time to live. 0 is off.", DnsConfigKeys.DefaultCacheRefreshAgeSeconds.ToString(), DnsCachePage, "DNS · Cache and server"),
        new(DnsConfigKeys.CacheKeepFreshCount, "Keep often used domains fresh: the number of most used answers that are refreshed in the background in the last minute before they expire (checked every 30 seconds), without a request. 0 is off.", DnsConfigKeys.DefaultCacheKeepFreshCount.ToString(), DnsCachePage, "DNS · Cache and server"),
        new(DnsConfigKeys.CacheFlush, "The last request to flush the answer caches: the number and the time of the request, a space, and a name pattern. Each DNS server flushes when the value changes. The page Tools > Cache writes it.", "(none)", "tools/cache", "Cache"),
        new(DnsConfigKeys.CacheShare, "\"true\" or \"false\": also write the cached answers to the database, so that the cache stays after a restart and the DNS servers on the same database share it. Only the database modules have a shared cache store.", "true", DnsCachePage, "DNS · Cache and server"),
        new(DnsConfigKeys.CacheShareWriteSeconds, "The time in seconds between two writes of the changed cached answers to the database. A cache flush and a stop of the server write at once.", DnsConfigKeys.DefaultCacheShareWriteSeconds.ToString(), DnsCachePage, "DNS · Cache and server"),
        new(DnsConfigKeys.CacheCleanupSeconds, "The time in seconds between two removals of the answers past their grace period.", "60", DnsCachePage, "DNS · Cache and server"),
        new(DnsConfigKeys.EmergencyEnabled, "\"true\" or \"false\": emergency mode. The DNS server keeps the name servers of the zones up to the level (and with \"all\" every answer) in an emergency cache in memory, in which nothing expires, and uses it when the name servers do not answer in time or answer with a server failure. \"false\" empties the emergency cache.", DnsConfigKeys.DefaultEmergencyEnabled ? "true" : "false", DnsEmergencyPage, "DNS · Emergency mode"),
        new(DnsConfigKeys.EmergencyLevel, "The depth of the emergency cache: \"1\" the name servers of the top-level domains, \"2\" also those that the servers of a top-level domain give (the domains), \"all\" the name servers of every zone and every answer. Levels above 1 take up a lot of memory; \"all\" keeps every domain ever resolved for ever. In the forward mode only \"all\" has an effect.", DnsConfigKeys.DefaultEmergencyLevel, DnsEmergencyPage, "DNS · Emergency mode"),
        new(DnsConfigKeys.EmergencyForce, "\"true\" or \"false\": forced emergency mode. The emergency cache answers at once, without a question to the servers that it replaces and without the wait for their timeout.", "false", DnsEmergencyPage, "DNS · Emergency mode"),
        new(DnsConfigKeys.LogEnabled, "\"true\" or \"false\": the query log.", "true", PrivacyPage, "Privacy and log"),
        new(DnsConfigKeys.LogFlushSeconds, "The time in seconds after which a DNS server stores the log records that it holds in memory (1 or more).", "5", PrivacyPage, "Privacy and log"),
        new(DnsConfigKeys.LogBufferBytes, "The size of one log buffer in bytes (65823 to 67108864).", "262144", PrivacyPage, "Privacy and log"),
        new(DnsConfigKeys.LogResponseBytes, "The largest response in bytes that the log stores in full (0 to 65535). Of a longer response, only the header is stored.", "512", PrivacyPage, "Privacy and log"),
        new(DnsConfigKeys.LogRetentionDays, "The age in days at which a DNS server deletes log data. 0 keeps the data.", "30", PrivacyPage, "Privacy and log"),
        new(DnsConfigKeys.StorageMaintenanceInterval, "How often a DNS server runs storage maintenance (vacuum, index rebuild, statistics update, or journal compaction): \"never\", \"daily\", \"weekly\", \"monthly\", or \"yearly\".", DnsConfigKeys.DefaultStorageMaintenanceInterval, SystemPage, "System"),
        new(UiConfigKeys.BlockingEnabled, "\"true\" or \"false\": the built-in blocking script blocks.", "true", BlockingPage, "Blocking"),
        new(UiConfigKeys.BlockingDisabledUntil, "With blocking off: the time (Unix seconds) at which blocking is on again. 0 or absent: off until it is turned on.", "0", BlockingPage, "Blocking"),
        new(UiConfigKeys.BlockingMode, "The answer for a blocked name: \"null\", \"nxdomain\", \"nodata\", or \"ip\".", "null", BlockingPage, "Blocking"),
        new(UiConfigKeys.BlockingIPv4, "The IPv4 address for the blocking mode \"ip\".", "0.0.0.0", BlockingPage, "Blocking"),
        new(UiConfigKeys.BlockingIPv6, "The IPv6 address for the blocking mode \"ip\".", "::", BlockingPage, "Blocking"),
        new(UiConfigKeys.BlockingTtl, "The time to live of a blocked answer in seconds (0 to 2147483647, the largest TTL of the DNS protocol).", "2", BlockingPage, "Blocking"),
        new(UiConfigKeys.ConditionalForwarding, "Conditional forwarding: one rule for each line, \"domain=server[,server]\". A line that starts with \"#\" is a comment.", "(none)", DnsUpstreamPage, "DNS · Upstream servers"),
        new(UiConfigKeys.RateLimitCount, "The largest number of requests of one client in each time window. 0 turns the limit off.", "0", DnsLimitPage, "DNS · Rate limit"),
        new(UiConfigKeys.RateLimitSeconds, "The length of the rate limit window in seconds (1 or more).", "60", DnsLimitPage, "DNS · Rate limit"),
        new(UiConfigKeys.ZonePaths, "Zone files on the disk of the server, one entry for each line: the full path of a zone file, \"zone=path\" to give the zone name of a file, or the full path of a directory, of which each file \"*.zone\" is read. A line that starts with \"#\" is a comment.", "(none)", ZonesPage, "Zones"),
        new(UiConfigKeys.ZonePollSeconds, "The time in seconds between two looks at the zone files on disk (1 or more). A file that changed is read again after the second look. Only this page changes the key.", "5", ZonesPage, "Zones"),
        new(UiConfigKeys.LocalAutoReverse, "\"true\" or \"false\": answer reverse lookups (PTR) automatically for local A and AAAA records that have no explicit PTR record.", "false", RecordsPage, "Local DNS"),
        new(DnsConfigKeys.MdnsEnabled, "\"true\" or \"false\": listen for mDNS (RFC 6762, UDP 5353) host announcements and queries on the local network.", "false", RecordsPage, "Local DNS"),
        new(DnsConfigKeys.LlmnrEnabled, "\"true\" or \"false\": listen for LLMNR (RFC 4795, UDP 5355) host responses and queries on the local network.", "false", RecordsPage, "Local DNS"),
        new(DnsConfigKeys.NetBiosEnabled, "\"true\" or \"false\": listen for NetBIOS Name Service (RFC 1001/1002, UDP 137) registrations and responses on the local network.", "false", RecordsPage, "Local DNS"),
        new(DnsConfigKeys.DiscoveryAutoForward, "\"true\" or \"false\": automatically answer forward DNS (A and AAAA) for discovered network hosts.", "true", RecordsPage, "Local DNS"),
        new(DnsConfigKeys.DiscoveryAutoReverse, "\"true\" or \"false\": automatically answer reverse DNS (PTR) for discovered network hosts.", "true", RecordsPage, "Local DNS"),
        new(DnsConfigKeys.DiscoveryDomain, "The domain suffix appended to host names discovered on the local network, for example \"home.lan\".", DnsConfigKeys.DefaultDiscoveryDomain, RecordsPage, "Local DNS"),
        new(DnsConfigKeys.DiscoveryTtl, "The time to live in seconds for DNS answers from discovered network hosts (0 to 2147483647, the largest TTL of the DNS protocol).", DnsConfigKeys.DefaultDiscoveryTtl.ToString(), RecordsPage, "Local DNS"),
        new(DnsConfigKeys.DiscoveryBrowseSeconds, "Interval in seconds between active mDNS DNS-SD browse queries (0 is passive only).", DnsConfigKeys.DefaultDiscoveryBrowseSeconds.ToString(), RecordsPage, "Local DNS"),
        new(UiConfigKeys.GoogleEnabled, "\"true\" or \"false\": sign-in through Google.", "false", SignInPage, "Sign-in"),
        new(UiConfigKeys.GoogleClientId, "The client ID of the Google OAuth client.", "(none)", SignInPage, "Sign-in"),
        new(UiConfigKeys.GoogleClientSecret, "The client secret of the Google OAuth client, encrypted.", "(none)", SignInPage, "Sign-in", Secret: true),
        new(UiConfigKeys.EntraEnabled, "\"true\" or \"false\": sign-in through Microsoft Entra ID.", "false", SignInPage, "Sign-in"),
        new(UiConfigKeys.EntraTenantId, "The tenant of Microsoft Entra ID: its GUID or a domain name of it.", "(none)", SignInPage, "Sign-in"),
        new(UiConfigKeys.EntraClientId, "The application (client) ID of the app registration in Microsoft Entra ID.", "(none)", SignInPage, "Sign-in"),
        new(UiConfigKeys.EntraClientSecret, "The client secret of the app registration in Microsoft Entra ID, encrypted.", "(none)", SignInPage, "Sign-in", Secret: true),
        new(UiConfigKeys.SsoAutoCreate, "\"true\" or \"false\": the first sign-in through Google or Entra ID can create a user.", "false", SignInPage, "Sign-in"),
        new(UiConfigKeys.SsoAllowedDomains, "The e-mail domains for which a first sign-in can create a user, separated by commas.", "(none)", SignInPage, "Sign-in"),
        new(UiConfigKeys.PasswordSignIn, "\"true\" or \"false\": the sign-in page shows the password form.", "true", SignInPage, "Sign-in"),
        new(UiConfigKeys.PasskeySignIn, "\"true\" or \"false\": the sign-in page offers passkeys.", "true", SignInPage, "Sign-in"),
        new(UiConfigKeys.McpEnabled, "\"true\" or \"false\": the MCP server at /mcp accepts the access tokens that users make on the page Your account → AI access (MCP).", "true", McpPage, "AI access (MCP)"),
        new(UiConfigKeys.UpdateCheckEnabled, "\"true\" or \"false\": periodically check GitHub for a newer version of Tedd.DNS and notify users in the web interface.", "true", SystemPage, "System"),
    ]);

    /// <summary>
    /// The keys of a duration (name ends in "Seconds", "Ttl", or "Days") accept text such as "1h 30m" (see
    /// <see cref="DnsDuration"/>): their description says so, and their default shows in that form too.
    /// </summary>
    private static SettingsKeyInfo[] WithDurations(SettingsKeyInfo[] all)
    {
        for (int i = 0; i < all.Length; i++)
        {
            SettingsKeyInfo info = all[i];
            bool days = info.Key.EndsWith("days", StringComparison.OrdinalIgnoreCase);
            bool seconds = info.Key.EndsWith("seconds", StringComparison.OrdinalIgnoreCase) || info.Key.EndsWith("ttl", StringComparison.OrdinalIgnoreCase);
            if (!days && !seconds) continue;
            string note = days
                ? " A duration in whole days such as \"2w\" or \"1y\" is also accepted; a plain number is days."
                : " A duration such as \"90s\", \"5m\", \"1h 30m\" or \"2d\" is also accepted; a plain number is seconds.";
            string defaultText = long.TryParse(info.Default, out long number) && number > 0
                ? $"{info.Default} ({DnsDuration.Format(days ? number * DnsDuration.Day : number)})"
                : info.Default;
            all[i] = info with { Description = info.Description + note, Default = defaultText };
        }
        return all;
    }

    private static readonly Dictionary<string, SettingsKeyInfo> ByKey = All.ToDictionary(info => info.Key, StringComparer.Ordinal);

    public static SettingsKeyInfo? Find(string key) => ByKey.GetValueOrDefault(key);

    /// <summary>
    /// True if the value must not show: a known secret, a value that <see cref="SettingsService.SetSecretAsync"/>
    /// encrypted, or a key whose name says that it holds a secret.
    /// </summary>
    public static bool IsSecret(string key, string? value = null) =>
        Find(key) is { Secret: true } || value?.StartsWith("protected:", StringComparison.Ordinal) == true
        || key.Contains("secret", StringComparison.OrdinalIgnoreCase) || key.Contains("password", StringComparison.OrdinalIgnoreCase) || key.Contains("privatekey", StringComparison.OrdinalIgnoreCase);
}
