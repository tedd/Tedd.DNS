// @order 20000
// Built-in: the blocking of the web interface. Each client belongs to groups; each group has allow rules, deny rules,
// and subscribed lists. For a request the script finds the groups of the client, then:
//   1. an allow rule (exact or regular expression) or an allow list permits the name: the next script answers;
//   2. an exact deny rule, a deny regular expression, or a block list blocks the name.
// A subscribed list holds plain domains (an entry matches the domain and its subdomains), wildcard patterns, or
// regular expressions.
// The web interface compiles its data into the stores "rt.clients", "rt.groups", "rt.g.<group>.*", and "gravity.<list>".
//
// The groups of a client: the groups of its exact address; else the groups of the most specific network (for example
// 192.168.1.0/24) that holds the address; else the group "default". The pages Clients, Groups, Domains, and Lists of
// the web interface edit this data.
//
// The stores (the web interface writes them; this script only reads them):
//   rt.clients          client address or network → group ids, separated by commas.
//   rt.groups           group id → "block=<list ids>;allow=<list ids>", and optional "blockwc", "allowwc", "blockrx", "allowrx".
//   rt.g.<group>.deny   exact names to block.        rt.g.<group>.allow    exact names to permit.
//   rt.g.<group>.denyrx regular expressions to block. rt.g.<group>.allowrx  regular expressions to permit.
//   gravity.<list>      the entries of one subscribed list.
//
// Settings (page Settings > Blocking of the web interface):
//   blocking.enabled        "true" (default) or "false". Off: all names pass.
//   blocking.disabledUntil  Unix seconds. With blocking off, blocking is on again from this time. 0: off until turned on.
//   blocking.mode           the answer for a blocked name:
//                             "null" (default): the address 0.0.0.0 (A) or :: (AAAA), an empty answer for other types;
//                             "nxdomain": the name does not exist;
//                             "nodata": the name exists, but has no records;
//                             "ip": the addresses of blocking.ipv4 and blocking.ipv6, for example a page that says "blocked".
//   blocking.ttl            the TTL of a blocked answer in seconds, 0 to 86400 (default 2). A short TTL makes an unblock
//                           take effect quickly in the cache of the client.
// The status in the query log tells why a name was blocked: BlockedExact, BlockedRegex, or BlockedList.
public sealed class Blocking : DnsScript
{
    /// <summary>The rules and lists of one group, ready for lookups.</summary>
    private sealed class Group
    {
        // The rules that are typed on the page Domains: exact names and regular expressions.
        public IValueList Deny = null!, Allow = null!, DenyRegex = null!, AllowRegex = null!;
        // The subscribed lists of the group, one array for each kind of list: domains, wildcard patterns, regular expressions.
        public IValueList[] BlockLists = [], AllowLists = [];
        public IValueList[] BlockWildcardLists = [], AllowWildcardLists = [], BlockRegexLists = [], AllowRegexLists = [];
    }

    /// <summary>
    /// The client table: which groups apply to which client. BuildAsync makes a new State and then replaces the old
    /// one as a whole, so a request always sees a complete table.
    /// </summary>
    private sealed class State
    {
        // Exact client addresses → groups.
        public readonly Dictionary<NetAddress, Group[]> Hosts = new();
        // Client networks → groups, longest prefix first.
        public (NetAddress Network, int Prefix, Group[] Groups)[] Networks = [];
        // The groups of a client that is in no host or network entry: the group "default", if it exists.
        public Group[] Default = [];
        // The groups of each client address that sent a request, so that the network scan runs one time for each client.
        public readonly ConcurrentDictionary<NetAddress, Group[]> Resolved = new();
    }

    // The largest number of entries in State.Resolved. A full table is cleared, so the memory has a limit.
    private const int MaxResolvedClients = 50_000;
    private static readonly NetAddress NullIPv4 = NetAddress.Parse("0.0.0.0");
    private static readonly NetAddress NullIPv6 = NetAddress.Parse("::");

    // Only one BuildAsync at a time.
    private readonly SemaphoreSlim _buildLock = new(1, 1);
    private volatile State _state = new();
    // True: the script blocks. It follows blocking.enabled and blocking.disabledUntil.
    private volatile bool _active = true;
    // The values of the settings, as ReadConfig read them last.
    private bool _enabled = true;
    private long _disabledUntil;
    private string _mode = "null";
    private NetAddress _ipv4 = NullIPv4, _ipv6 = NullIPv6;
    private uint _ttl = 2;

    /// <summary>Runs one time when the script is loaded: reads the settings and builds the client table.</summary>
    public override async ValueTask StartupAsync(CancellationToken cancellationToken)
    {
        ReadConfig();
        await BuildAsync(cancellationToken);
        // A timed pause of blocking ends without a configuration change, so the clock must be read at intervals.
        Host.Timers.Add("clock", TimeSpan.FromSeconds(1));
    }

    /// <summary>
    /// Runs when data changes. "config": a setting changed. A change of "rt.clients" or "rt.groups": the client table is
    /// built again. A change of a rule list or a subscribed list needs no build: the server loads a changed list again into the list object that the Group keeps.
    /// </summary>
    public override async ValueTask OnSyncAsync(DnsSyncEvent syncEvent, CancellationToken cancellationToken)
    {
        if (syncEvent.Token == "config") ReadConfig();
        // At startup StartupAsync has built the table already.
        else if (!syncEvent.IsStartup && (syncEvent.IsKeyValueStore("rt.clients") || syncEvent.IsKeyValueStore("rt.groups"))) await BuildAsync(cancellationToken);
    }

    /// <summary>Runs each second (the timer "clock"): ends a timed pause of blocking when its time has come.</summary>
    public override ValueTask OnTimerAsync(IDnsScriptTimer timer, CancellationToken cancellationToken)
    {
        UpdateActive();
        return default;
    }

    /// <summary>Reads the settings. A value that is not valid gives the default.</summary>
    private void ReadConfig()
    {
        IDnsScriptConfig config = Host.Config;
        _enabled = config.GetBoolean("blocking.enabled", true);
        _disabledUntil = config.GetInt64("blocking.disabledUntil", 0);
        _mode = config.Get("blocking.mode", "null").Trim().ToLowerInvariant();
        // The mode "ip" needs an IPv4 address for A and an IPv6 address for AAAA; else 0.0.0.0 and :: are used.
        _ipv4 = NetAddress.TryParse(config.Get("blocking.ipv4", ""), out NetAddress v4) && v4.IsIPv4 ? v4 : NullIPv4;
        _ipv6 = NetAddress.TryParse(config.Get("blocking.ipv6", ""), out NetAddress v6) && v6.IsIPv6 ? v6 : NullIPv6;
        _ttl = (uint)Math.Clamp(config.GetInt32("blocking.ttl", 2), 0, 86_400);
        UpdateActive();
    }

    // On, or off with a pause whose end time has come.
    private void UpdateActive() => _active = _enabled || (_disabledUntil > 0 && DateTimeOffset.UtcNow.ToUnixTimeSeconds() >= _disabledUntil);

    /// <summary>Reads the client and group stores and builds a new lookup state. Requests use the old state until the new one is complete.</summary>
    private async ValueTask BuildAsync(CancellationToken cancellationToken)
    {
        await _buildLock.WaitAsync(cancellationToken);
        try
        {
            IKeyValueStore clientStore = await Host.GetStoreAsync("rt.clients", cancellationToken);
            IKeyValueStore groupStore = await Host.GetStoreAsync("rt.groups", cancellationToken);

            // Step 1: one Group object for each group id, with its rule lists and subscribed lists.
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

            // Step 2: the client table. A key is an address ("192.168.1.10") or a network ("192.168.1.0/24").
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
            // Step 3: replace the old table in one step.
            _state = state;
        }
        finally
        {
            _buildLock.Release();
        }
    }

    /// <summary>The groups of a client: its exact address, else the most specific network that holds it, else "default".</summary>
    private static Group[] Resolve(State state, NetAddress client)
    {
        if (state.Hosts.TryGetValue(client, out Group[]? groups) || state.Resolved.TryGetValue(client, out groups)) return groups;
        groups = state.Default;
        foreach ((NetAddress network, int prefix, Group[] networkGroups) in state.Networks)
        {
            // An IPv4 network never holds an IPv6 address, and the reverse.
            if (network.Length != client.Length || !client.IsInSubnet(network, prefix)) continue;
            groups = networkGroups;
            break;
        }
        // Keep the result, so that the next request of this client needs no scan of the networks.
        if (state.Resolved.Count >= MaxResolvedClients) state.Resolved.Clear();
        state.Resolved[client] = groups;
        return groups;
    }

    /// <summary>
    /// Runs for each request. A name that is not blocked goes on to the next script (return without an answer). A blocked
    /// name gets the answer of blocking.mode, and no later script sees the request.
    /// </summary>
    public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
    {
        if (!_active || !request.HasQuestion) return default;
        ReadOnlySpan<char> name = request.QuestionName;
        if (name.IsEmpty) return default;
        Group[] groups = Resolve(_state, request.RemoteAddress);
        // A client without groups has no rules.
        if (groups.Length == 0) return default;

        // Step 1: allow rules. They are checked first, in all groups of the client, so that an allow rule always wins
        // over a deny rule or a block list. This is how a name that a list blocks by mistake is permitted again.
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
        // Step 2: exact deny rules, a fast lookup.
        foreach (Group group in groups)
            if (group.Deny.Contains(name)) return Block(request, response, DnsQueryStatus.BlockedExact);
        // Step 3: deny regular expressions.
        foreach (Group group in groups)
            if (group.DenyRegex.IsRegexMatch(name)) return Block(request, response, DnsQueryStatus.BlockedRegex);
        // Step 4: the subscribed block lists. ContainsDomain also matches each subdomain of an entry.
        foreach (Group group in groups)
        {
            foreach (IValueList list in group.BlockLists)
                if (list.ContainsDomain(name)) return Block(request, response, DnsQueryStatus.BlockedList);
            foreach (IValueList list in group.BlockWildcardLists)
                if (list.IsWildcardMatch(name)) return Block(request, response, DnsQueryStatus.BlockedList);
            foreach (IValueList list in group.BlockRegexLists)
                if (list.IsRegexMatch(name)) return Block(request, response, DnsQueryStatus.BlockedList);
        }
        // No rule applies: the next script answers.
        return default;
    }

    /// <summary>Gives the answer of blocking.mode for a blocked name. The status goes to the query log.</summary>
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
