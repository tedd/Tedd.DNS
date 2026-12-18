// @order 11000
// Built-in: handles host announcements from mDNS, LLMNR, and NetBIOS Name Service (store "rt.discovered").
// Automatically answers forward DNS (A, AAAA) and reverse DNS (PTR) for discovered hosts on the local network.
//
// Settings (page Local DNS of the web interface):
//   discovery.mdns.enabled     "true" or "false" (default): listen on mDNS (UDP 5353).
//   discovery.llmnr.enabled    "true" or "false" (default): listen on LLMNR (UDP 5355).
//   discovery.netbios.enabled  "true" or "false" (default): listen on NetBIOS Name Service (UDP 137).
//   discovery.autoForward      "true" (default) or "false": answer forward A and AAAA queries for discovered hosts.
//   discovery.autoReverse      "true" (default) or "false": answer reverse PTR queries for discovered hosts.
//   discovery.domain           domain suffix appended to discovered host names (default "home.lan").
//   discovery.ttl              TTL in seconds for discovered answers (default 300).
//   discovery.browseSeconds    interval in seconds for active mDNS browsing (default 300; 0 is passive only).
//
// Explicit records on the page Local DNS (order 10000) always win over discovered hosts.
public sealed class NetworkDiscovery : DnsScript
{
    private const string StoreName = "rt.discovered";
    private const long RefreshIntervalSeconds = 600;
    private const int MaxTrackedAnnouncements = 8_192;

    private IKeyValueStore _store = null!;
    private readonly ConcurrentDictionary<string, long> _lastWritten = new(StringComparer.OrdinalIgnoreCase);

    private volatile Dictionary<string, DnsRecord[]> _forward = new(StringComparer.OrdinalIgnoreCase);
    private volatile Dictionary<string, DnsRecord[]> _reverse = new(StringComparer.OrdinalIgnoreCase);
    private volatile bool _autoForward = true;
    private volatile bool _autoReverse = true;

    public override async ValueTask StartupAsync(CancellationToken cancellationToken)
    {
        _store = await Host.GetStoreAsync(StoreName, cancellationToken);
        Rebuild();
    }

    public override ValueTask OnSyncAsync(DnsSyncEvent syncEvent, CancellationToken cancellationToken)
    {
        if (syncEvent.IsKeyValueStore(StoreName) || syncEvent.Token == "config") Rebuild();
        return default;
    }

    public override async ValueTask OnDiscoveryAsync(DnsDiscoveryEvent e, CancellationToken cancellationToken)
    {
        string? label = NormalizeHostLabel(e.HostName);
        if (label is null) return;

        IPAddress address = e.Address.IsIPv4MappedToIPv6 ? e.Address.MapToIPv4() : e.Address;
        string key = $"{label}|{address}";

        if (e.IsRemoval)
        {
            _lastWritten.TryRemove(key, out _);
            if (await _store.RemoveAsync(key, cancellationToken)) Rebuild();
            return;
        }

        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        string protocol = e.Protocol switch
        {
            DnsDiscoveryProtocol.Mdns => "mdns",
            DnsDiscoveryProtocol.Llmnr => "llmnr",
            DnsDiscoveryProtocol.NetBios => "netbios",
            _ => "other",
        };
        // Avoid redundant store writes when a host re-announces the same IP frequently.
        if (_store.TryGetValue(key, out string existing)
            && _lastWritten.TryGetValue(key, out long prev)
            && now - prev < RefreshIntervalSeconds
            && existing.Length > protocol.Length
            && existing[protocol.Length] == '|'
            && existing.StartsWith(protocol, StringComparison.Ordinal))
        {
            return;
        }

        if (_lastWritten.Count >= MaxTrackedAnnouncements)
        {
            foreach (KeyValuePair<string, long> entry in _lastWritten)
                if (now - entry.Value >= RefreshIntervalSeconds) _lastWritten.TryRemove(entry.Key, out _);
            if (_lastWritten.Count >= MaxTrackedAnnouncements) _lastWritten.Clear();
        }

        _lastWritten[key] = now;
        string value = $"{protocol}|{e.HostName.Trim().TrimEnd('.')}|{now}";
        await _store.SetAsync(key, value, cancellationToken);
        Rebuild();
    }

    private void Rebuild()
    {
        bool autoForward = Host.Config.GetBoolean(DnsConfigKeys.DiscoveryAutoForward, true);
        bool autoReverse = Host.Config.GetBoolean(DnsConfigKeys.DiscoveryAutoReverse, true);
        string domain = NormalizeDomain(Host.Config.Get(DnsConfigKeys.DiscoveryDomain, DnsConfigKeys.DefaultDiscoveryDomain));
        uint ttl = (uint)Math.Clamp(Host.Config.GetInt32(DnsConfigKeys.DiscoveryTtl, DnsConfigKeys.DefaultDiscoveryTtl), 0, 86_400);

        var forwardMap = new Dictionary<string, List<DnsRecord>>(StringComparer.OrdinalIgnoreCase);
        var reverseMap = new Dictionary<string, List<DnsRecord>>(StringComparer.OrdinalIgnoreCase);
        var seenReverse = new HashSet<(string Reverse, string Target)>();

        foreach (KeyValuePair<string, string> pair in _store.GetAll())
        {
            int bar = pair.Key.IndexOf('|');
            if (bar <= 0 || bar + 1 >= pair.Key.Length) continue;
            string label = pair.Key[..bar];
            if (!IPAddress.TryParse(pair.Key[(bar + 1)..], out IPAddress? ip)) continue;

            string fqdn = domain.Length > 0 ? $"{label}.{domain}" : label;
            if (!DnsName.TryParse(fqdn, out DnsName ownerName)) continue;

            DnsRecordData data = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork
                ? new ARecordData(ip)
                : new AaaaRecordData(ip);

            if (!forwardMap.TryGetValue(fqdn, out List<DnsRecord>? fwdList))
                forwardMap[fqdn] = fwdList = [];
            fwdList.Add(new DnsRecord(ownerName, ttl, data));

            DnsName reverseName = DnsClientExtensions.GetReverseName(ip);
            string reverseKey = reverseName.ToLowerInvariant().ToString(false);
            if (seenReverse.Add((reverseKey, fqdn.ToLowerInvariant())))
            {
                if (!reverseMap.TryGetValue(reverseKey, out List<DnsRecord>? revList))
                    reverseMap[reverseKey] = revList = [];
                revList.Add(new DnsRecord(reverseName, ttl, new NameRecordData(DnsRecordType.PTR, ownerName)));
            }
        }

        _autoForward = autoForward;
        _autoReverse = autoReverse;
        _forward = forwardMap.ToDictionary(p => p.Key, p => p.Value.ToArray(), StringComparer.OrdinalIgnoreCase);
        _reverse = reverseMap.ToDictionary(p => p.Key, p => p.Value.ToArray(), StringComparer.OrdinalIgnoreCase);
    }

    public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
    {
        if (!request.HasQuestion || request.QuestionClass != DnsClass.IN) return default;
        DnsRecordType type = request.QuestionType;

        if (_autoForward && type is DnsRecordType.A or DnsRecordType.AAAA or DnsRecordType.ANY)
        {
            Dictionary<string, DnsRecord[]> forward = _forward;
            if (forward.Count > 0 && forward.GetAlternateLookup<ReadOnlySpan<char>>().TryGetValue(request.QuestionName, out DnsRecord[]? found))
            {
                Reply(request, response, found, type);
                return default;
            }
        }

        if (_autoReverse && type is DnsRecordType.PTR or DnsRecordType.ANY)
        {
            Dictionary<string, DnsRecord[]> reverse = _reverse;
            if (reverse.Count > 0 && reverse.GetAlternateLookup<ReadOnlySpan<char>>().TryGetValue(request.QuestionName, out DnsRecord[]? found))
            {
                Reply(request, response, found, type);
                return default;
            }
        }

        return default;
    }

    private static void Reply(DnsScriptRequest request, DnsScriptResponse response, DnsRecord[] found, DnsRecordType type)
    {
        DnsMessage reply = DnsMessage.CreateResponse(request.Message);
        reply.IsAuthoritative = true;
        reply.RecursionAvailable = true;
        foreach (DnsRecord record in found)
            if (record.Type == type || type == DnsRecordType.ANY) reply.Answers.Add(record);
        response.SetMessage(reply, DnsQueryStatus.Local);
    }

    private static string? NormalizeHostLabel(string rawName)
    {
        string name = rawName.Trim().TrimEnd('.');
        if (name.EndsWith(".local", StringComparison.OrdinalIgnoreCase)) name = name[..^6];
        int dot = name.IndexOf('.');
        if (dot > 0) name = name[..dot];
        name = name.Trim();
        if (name.Length == 0) return null;

        var sb = new StringBuilder(Math.Min(name.Length, 63));
        bool lastDash = false;
        foreach (char c in name)
        {
            if (sb.Length >= 63) break;
            if (char.IsAsciiLetterOrDigit(c))
            {
                sb.Append(char.ToLowerInvariant(c));
                lastDash = false;
            }
            else if ((c is '-' or '_' or ' ') && sb.Length > 0 && !lastDash)
            {
                sb.Append('-');
                lastDash = true;
            }
        }
        while (sb.Length > 0 && sb[^1] == '-') sb.Length--;
        return sb.Length > 0 ? sb.ToString() : null;
    }

    private static string NormalizeDomain(string raw)
    {
        string d = raw.Trim().Trim('.');
        return d.Length > 0 && DnsName.TryParse(d, out DnsName parsed) ? parsed.ToLowerInvariant().ToString(false) : "";
    }
}
