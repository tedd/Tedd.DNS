// @order 20000
// Built-in: the blocking of the web interface. Each client belongs to groups; each group has allow rules, deny rules,
// and subscribed lists. For a request the script finds the groups of the client, then:
//   1. an allow rule (exact or regular expression) or an allow list permits the name: the next script answers;
//   2. an exact deny rule, a deny regular expression, or a block list blocks the name.
// A subscribed list holds plain domains (an entry matches the domain and its subdomains), wildcard patterns, or
// regular expressions.
// The web interface compiles its data into the stores "rt.clients", "rt.groups", "rt.g.<group>.*", and "gravity.<list>".
public sealed class Blocking : DnsScript
{
    private sealed class Group
    {
        public IValueList Deny = null!, Allow = null!, DenyRegex = null!, AllowRegex = null!;
        public IValueList[] BlockLists = [], AllowLists = [];
        public IValueList[] BlockWildcardLists = [], AllowWildcardLists = [], BlockRegexLists = [], AllowRegexLists = [];
    }

    private sealed class State
    {
        public readonly Dictionary<NetAddress, Group[]> Hosts = new();
        public (NetAddress Network, int Prefix, Group[] Groups)[] Networks = [];
        public Group[] Default = [];
        // The groups of each client address that sent a request, so that the network scan runs one time for each client.
        public readonly ConcurrentDictionary<NetAddress, Group[]> Resolved = new();
    }

    private const int MaxResolvedClients = 50_000;
    private static readonly NetAddress NullIPv4 = NetAddress.Parse("0.0.0.0");
    private static readonly NetAddress NullIPv6 = NetAddress.Parse("::");

    private readonly SemaphoreSlim _buildLock = new(1, 1);
    private volatile State _state = new();
    private volatile bool _active = true;
    private bool _enabled = true;
    private long _disabledUntil;
    private string _mode = "null";
    private NetAddress _ipv4 = NullIPv4, _ipv6 = NullIPv6;
    private uint _ttl = 2;

    public override async ValueTask StartupAsync(CancellationToken cancellationToken)
    {
        ReadConfig();
        await BuildAsync(cancellationToken);
        // A timed pause of blocking ends without a configuration change, so the clock must be read at intervals.
        Host.Timers.Add("clock", TimeSpan.FromSeconds(1));
    }

    public override async ValueTask OnSyncAsync(DnsSyncEvent syncEvent, CancellationToken cancellationToken)
    {
        if (syncEvent.Token == "config") ReadConfig();
        else if (!syncEvent.IsStartup && (syncEvent.IsKeyValueStore("rt.clients") || syncEvent.IsKeyValueStore("rt.groups"))) await BuildAsync(cancellationToken);
    }

    public override ValueTask OnTimerAsync(IDnsScriptTimer timer, CancellationToken cancellationToken)
    {
        UpdateActive();
        return default;
    }

    private void ReadConfig()
    {
        IDnsScriptConfig config = Host.Config;
        _enabled = config.GetBoolean("blocking.enabled", true);
        _disabledUntil = config.GetInt64("blocking.disabledUntil", 0);
        _mode = config.Get("blocking.mode", "null").Trim().ToLowerInvariant();
        _ipv4 = NetAddress.TryParse(config.Get("blocking.ipv4", ""), out NetAddress v4) && v4.IsIPv4 ? v4 : NullIPv4;
        _ipv6 = NetAddress.TryParse(config.Get("blocking.ipv6", ""), out NetAddress v6) && v6.IsIPv6 ? v6 : NullIPv6;
        _ttl = (uint)Math.Clamp(config.GetInt32("blocking.ttl", 2), 0, 86_400);
        UpdateActive();
    }

    private void UpdateActive() => _active = _enabled || (_disabledUntil > 0 && DateTimeOffset.UtcNow.ToUnixTimeSeconds() >= _disabledUntil);

    /// <summary>Reads the client and group stores and builds a new lookup state. Requests use the old state until the new one is complete.</summary>
    private async ValueTask BuildAsync(CancellationToken cancellationToken)
    {
        await _buildLock.WaitAsync(cancellationToken);
        try
        {
            IKeyValueStore clientStore = await Host.GetStoreAsync("rt.clients", cancellationToken);
            IKeyValueStore groupStore = await Host.GetStoreAsync("rt.groups", cancellationToken);

            var groups = new Dictionary<string, Group>(StringComparer.Ordinal);
            foreach (KeyValuePair<string, string> pair in groupStore.GetAll())
            {
                string id = pair.Key;
                var group = new Group
                {
                    Deny = await Host.GetListAsync($"rt.g.{id}.deny", cancellationToken),
                    Allow = await Host.GetListAsync($"rt.g.{id}.allow", cancellationToken),
                    DenyRegex = await Host.GetListAsync($"rt.g.{id}.denyrx", cancellationToken),
                    AllowRegex = await Host.GetListAsync($"rt.g.{id}.allowrx", cancellationToken),
                };
                // The value has the form "block=<list ids>;allow=<list ids>", with the optional parts "blockwc", "allowwc"
                // (lists of wildcard patterns) and "blockrx", "allowrx" (lists of regular expressions).
                foreach (string part in pair.Value.Split(';', StringSplitOptions.RemoveEmptyEntries))
                {
                    int equals = part.IndexOf('=');
                    if (equals <= 0) continue;
                    var lists = new List<IValueList>();
                    foreach (string listId in part[(equals + 1)..].Split(',', StringSplitOptions.RemoveEmptyEntries))
                        lists.Add(await Host.GetListAsync("gravity." + listId, cancellationToken));
                    switch (part[..equals])
                    {
                        case "block": group.BlockLists = [.. lists]; break;
                        case "allow": group.AllowLists = [.. lists]; break;
                        case "blockwc": group.BlockWildcardLists = [.. lists]; break;
                        case "allowwc": group.AllowWildcardLists = [.. lists]; break;
                        case "blockrx": group.BlockRegexLists = [.. lists]; break;
                        case "allowrx": group.AllowRegexLists = [.. lists]; break;
                    }
                }
                groups[id] = group;
            }

            var state = new State { Default = groups.TryGetValue("default", out Group? defaultGroup) ? [defaultGroup] : [] };
            var networks = new List<(NetAddress, int, Group[])>();
            foreach (KeyValuePair<string, string> pair in clientStore.GetAll())
            {
                // A client in no enabled group has no rules; it must not fall back to the default group.
                Group[] clientGroups = [.. pair.Value.Split(',', StringSplitOptions.RemoveEmptyEntries).Where(groups.ContainsKey).Select(id => groups[id])];
                int slash = pair.Key.IndexOf('/');
                if (!NetAddress.TryParse(slash < 0 ? pair.Key : pair.Key.AsSpan(0, slash), out NetAddress address)) continue;
                if (slash < 0) state.Hosts[address] = clientGroups;
                else if (int.TryParse(pair.Key.AsSpan(slash + 1), out int prefix)) networks.Add((address, prefix, clientGroups));
            }
            // The longest prefix first, so that the most specific network wins.
            state.Networks = [.. networks.OrderByDescending(n => n.Item2)];
            _state = state;
        }
        finally
        {
            _buildLock.Release();
        }
    }

    private static Group[] Resolve(State state, NetAddress client)
    {
        if (state.Hosts.TryGetValue(client, out Group[]? groups) || state.Resolved.TryGetValue(client, out groups)) return groups;
        groups = state.Default;
        foreach ((NetAddress network, int prefix, Group[] networkGroups) in state.Networks)
        {
            if (network.Length != client.Length || !client.IsInSubnet(network, prefix)) continue;
            groups = networkGroups;
            break;
        }
        if (state.Resolved.Count >= MaxResolvedClients) state.Resolved.Clear();
        state.Resolved[client] = groups;
        return groups;
    }

    public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
    {
        if (!_active || !request.HasQuestion) return default;
        ReadOnlySpan<char> name = request.QuestionName;
        if (name.IsEmpty) return default;
        Group[] groups = Resolve(_state, request.RemoteAddress);
        if (groups.Length == 0) return default;

        foreach (Group group in groups)
        {
            if (group.Allow.Contains(name) || group.AllowRegex.IsRegexMatch(name)) return default;
            foreach (IValueList list in group.AllowLists)
                if (list.ContainsDomain(name)) return default;
            foreach (IValueList list in group.AllowWildcardLists)
                if (list.IsWildcardMatch(name)) return default;
            foreach (IValueList list in group.AllowRegexLists)
                if (list.IsRegexMatch(name)) return default;
        }
        foreach (Group group in groups)
            if (group.Deny.Contains(name)) return Block(request, response, DnsQueryStatus.BlockedExact);
        foreach (Group group in groups)
            if (group.DenyRegex.IsRegexMatch(name)) return Block(request, response, DnsQueryStatus.BlockedRegex);
        foreach (Group group in groups)
        {
            foreach (IValueList list in group.BlockLists)
                if (list.ContainsDomain(name)) return Block(request, response, DnsQueryStatus.BlockedList);
            foreach (IValueList list in group.BlockWildcardLists)
                if (list.IsWildcardMatch(name)) return Block(request, response, DnsQueryStatus.BlockedList);
            foreach (IValueList list in group.BlockRegexLists)
                if (list.IsRegexMatch(name)) return Block(request, response, DnsQueryStatus.BlockedList);
        }
        return default;
    }

    private ValueTask Block(DnsScriptRequest request, DnsScriptResponse response, DnsQueryStatus status)
    {
        switch (_mode)
        {
            case "nxdomain":
                response.SetNxDomain(status);
                break;
            case "nodata":
                response.SetEmpty(DnsResponseCode.NoError, status);
                break;
            case "ip":
                response.SetAddress(request.QuestionType == DnsRecordType.AAAA ? _ipv6 : _ipv4, _ttl, status);
                break;
            default:
                // SetAddress gives a response without records for every question type other than A and AAAA.
                response.SetAddress(request.QuestionType == DnsRecordType.AAAA ? NullIPv6 : NullIPv4, _ttl, status);
                break;
        }
        return default;
    }
}
