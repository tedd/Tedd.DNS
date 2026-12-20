// @order 20000
// Built-in: the blocking of the web interface. Each client belongs to groups; each group has allow rules, deny rules,
// and subscribed lists. For a request the script finds the groups of the client, then:
//   1. an allow rule (exact or regular expression) or an allow list permits the name: the next script answers;
//   2. an exact deny rule, a deny regular expression, or a block list blocks the name.
// A subscribed list holds plain domains (an entry matches the domain and its subdomains), wildcard patterns, or
// regular expressions.
// The web interface compiles its data into the stores "rt.clients", "rt.groups", "rt.g.<group>.*", and "list.<list>".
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
//   list.<list>         the entries of one subscribed list.
//
// Settings (page Settings > Blocking of the web interface):
//   blocking.enabled        "true" (default) or "false". Off: all names pass.
//   blocking.disabledUntil  Unix seconds. With blocking off, blocking is on again from this time. 0: off until turned on.
//   blocking.mode           the answer for a blocked name:
//                             "null" (default): the address 0.0.0.0 (A) or :: (AAAA), an empty answer for other types;
//                             "nxdomain": the name does not exist;
//                             "nodata": the name exists, but has no records;
//                             "ip": the addresses of blocking.ipv4 and blocking.ipv6, for example a page that says "blocked".
//   blocking.ttl            the TTL of a blocked answer in seconds, 0 to 2147483647 (default 2). A short TTL makes an unblock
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
    /// The compiled client/group state. BuildAsync makes a new State and replaces the old one as a whole, so a request
    /// always sees a complete table. Cached domain verdicts live in Cache and are cleared atomically on any list change.
    /// </summary>
    private sealed class State
    {
        public Group[][] GroupSets = [[]];
        public DnsBlockingCache Cache = new(null, [], 0);
        // Names of all rule lists and subscribed lists referenced by this state; a sync of any of them clears cached verdicts.
        public readonly HashSet<string> WatchedLists = new(StringComparer.Ordinal);
    }

    private const byte ModeNull = 0, ModeIp = 1, ModeNxDomain = 2, ModeNoData = 3;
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
    private byte _mode = ModeNull;
    private NetAddress _replyV4 = NullIPv4, _replyV6 = NullIPv6;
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
    /// built again. A change of a rule list or a subscribed list needs no rebuild of the client table, but clears the cached verdicts.
    /// </summary>
    public override async ValueTask OnSyncAsync(DnsSyncEvent syncEvent, CancellationToken cancellationToken)
    {
        if (syncEvent.Token == "config") ReadConfig();
        // At startup StartupAsync has built the table already.
        else if (!syncEvent.IsStartup)
        {
            if (syncEvent.IsKeyValueStore("rt.clients") || syncEvent.IsKeyValueStore("rt.groups")) await BuildAsync(cancellationToken);
            else if (syncEvent.List is { } listName && _state.WatchedLists.Contains(listName)) _state.Cache.ClearVerdicts();
        }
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
        byte mode = config.Get("blocking.mode", "null").Trim().ToLowerInvariant() switch
        {
            "nxdomain" => ModeNxDomain,
            "nodata" => ModeNoData,
            "ip" => ModeIp,
            _ => ModeNull,
        };
        // The mode "ip" needs an IPv4 address for A and an IPv6 address for AAAA; else 0.0.0.0 and :: are used.
        NetAddress ipv4 = NetAddress.TryParse(config.Get("blocking.ipv4", ""), out NetAddress v4) && v4.IsIPv4 ? v4 : NullIPv4;
        NetAddress ipv6 = NetAddress.TryParse(config.Get("blocking.ipv6", ""), out NetAddress v6) && v6.IsIPv6 ? v6 : NullIPv6;
        _replyV4 = mode == ModeIp ? ipv4 : NullIPv4;
        _replyV6 = mode == ModeIp ? ipv6 : NullIPv6;
        _mode = mode;
        // GetInt32 gives at most 2147483647, which is also the largest TTL of the protocol. No smaller limit applies.
        _ttl = (uint)Math.Max(0, config.GetInt32("blocking.ttl", 2));
        _state.Cache.ConfigureReply(_mode, _replyV4, _replyV6, _ttl);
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
            var state = new State();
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
                state.WatchedLists.Add(group.Deny.Name);
                state.WatchedLists.Add(group.Allow.Name);
                state.WatchedLists.Add(group.DenyRegex.Name);
                state.WatchedLists.Add(group.AllowRegex.Name);
                // The value has the form "block=<list ids>;allow=<list ids>", with the optional parts "blockwc", "allowwc"
                // (lists of wildcard patterns) and "blockrx", "allowrx" (lists of regular expressions).
                foreach (string part in pair.Value.Split(';', StringSplitOptions.RemoveEmptyEntries))
                {
                    int equals = part.IndexOf('=');
                    if (equals <= 0) continue;
                    var lists = new List<IValueList>();
                    foreach (string listId in part[(equals + 1)..].Split(',', StringSplitOptions.RemoveEmptyEntries))
                    {
                        IValueList list = await Host.GetListAsync("list." + listId, cancellationToken);
                        lists.Add(list);
                        state.WatchedLists.Add(list.Name);
                    }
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

            // Intern distinct group combinations so clients sharing the same groups share cached verdicts.
            var groupSets = new Dictionary<string, int>(StringComparer.Ordinal);
            var groupSetList = new List<Group[]> { Array.Empty<Group>() }; // index 0 = empty (no groups)
            int InternGroupSet(IEnumerable<string> ids)
            {
                string[] valid = [.. ids.Where(groups.ContainsKey).Distinct(StringComparer.Ordinal).OrderBy(static id => id, StringComparer.Ordinal)];
                if (valid.Length == 0) return 0;
                string key = valid.Length == 1 ? valid[0] : string.Join(',', valid);
                if (!groupSets.TryGetValue(key, out int setId))
                {
                    setId = groupSetList.Count;
                    groupSetList.Add([.. valid.Select(id => groups[id])]);
                    groupSets[key] = setId;
                }
                return setId;
            }

            // Step 2: the client table. A key is an address ("192.168.1.10") or a network ("192.168.1.0/24").
            int defaultGroupSetId = groups.ContainsKey("default") ? InternGroupSet(["default"]) : 0;
            var hosts = new Dictionary<NetAddress, int>();
            var networks = new List<(NetAddress, int, int)>();
            foreach (KeyValuePair<string, string> pair in clientStore.GetAll())
            {
                // A client in no enabled group has no rules; it must not fall back to the default group.
                int clientGroupSetId = InternGroupSet(pair.Value.Split(',', StringSplitOptions.RemoveEmptyEntries));
                int slash = pair.Key.IndexOf('/');
                if (!NetAddress.TryParse(slash < 0 ? pair.Key : pair.Key.AsSpan(0, slash), out NetAddress address)) continue;
                if (slash < 0) hosts[address] = clientGroupSetId;
                else if (int.TryParse(pair.Key.AsSpan(slash + 1), out int prefix)) networks.Add((address, prefix, clientGroupSetId));
            }
            state.GroupSets = [.. groupSetList];
            // If every configured host and network maps to the default group set, skip per-client IP resolution on every query.
            bool uniformGroups = true;
            foreach (int id in hosts.Values) if (id != defaultGroupSetId) { uniformGroups = false; break; }
            if (uniformGroups)
                foreach ((NetAddress, int, int) n in networks) if (n.Item3 != defaultGroupSetId) { uniformGroups = false; break; }
            // The longest prefix first, so that the most specific network wins.
            state.Cache = uniformGroups
                ? new DnsBlockingCache(null, [], defaultGroupSetId, _mode, _replyV4, _replyV6, _ttl)
                : new DnsBlockingCache(hosts.Count > 0 ? hosts : null, [.. networks.OrderByDescending(n => n.Item2)], defaultGroupSetId, _mode, _replyV4, _replyV6, _ttl);
            // Step 3: replace the old table in one step.
            _state = state;
        }
        finally
        {
            _buildLock.Release();
        }
    }

    /// <summary>
    /// Runs for each request. A name that is not blocked goes on to the next script (return without an answer). A blocked
    /// name gets the answer of blocking.mode, and no later script sees the request.
    /// </summary>
    public override bool TryOnRequest(DnsScriptRequest request, DnsScriptResponse response)
    {
        if (_active)
        {
            State state = _state;
            if (!state.Cache.TryHandle(request, response))
                EvaluateAndCache(request, response, state);
        }
        return true;
    }

    /// <inheritdoc/>
    public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
    {
        TryOnRequest(request, response);
        return default;
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    private void EvaluateAndCache(DnsScriptRequest request, DnsScriptResponse response, State state)
    {
        if (!state.Cache.BeginMiss(request, out int groupSetId, out uint hash, out int groupAndLen, out int verdictEpoch)) return;
        ReadOnlySpan<char> name = request.QuestionName;
        if (name.IsEmpty) return;
        DnsQueryStatus verdict = Evaluate(state.GroupSets[groupSetId], name);
        state.Cache.CompleteMiss(verdictEpoch, hash, groupAndLen, request, response, verdict);
    }

    /// <summary>Evaluates all allow rules, deny rules, and subscribed lists for a name and returns Unknown (allowed) or the block status.</summary>
    private static DnsQueryStatus Evaluate(Group[] groups, ReadOnlySpan<char> name)
    {
        // Step 1: allow rules. They are checked first, in all groups of the client, so that an allow rule always wins
        // over a deny rule or a block list. This is how a name that a list blocks by mistake is permitted again.
        foreach (Group group in groups)
        {
            if (group.Allow.Contains(name) || group.AllowRegex.IsRegexMatch(name)) return DnsQueryStatus.Unknown;
            foreach (IValueList list in group.AllowLists)
                if (list.ContainsDomain(name)) return DnsQueryStatus.Unknown;
            foreach (IValueList list in group.AllowWildcardLists)
                if (list.IsWildcardMatch(name)) return DnsQueryStatus.Unknown;
            foreach (IValueList list in group.AllowRegexLists)
                if (list.IsRegexMatch(name)) return DnsQueryStatus.Unknown;
        }
        // Step 2: exact deny rules, a fast lookup.
        foreach (Group group in groups)
            if (group.Deny.Contains(name)) return DnsQueryStatus.BlockedExact;
        // Step 3: deny regular expressions.
        foreach (Group group in groups)
            if (group.DenyRegex.IsRegexMatch(name)) return DnsQueryStatus.BlockedRegex;
        // Step 4: the subscribed block lists. ContainsDomain also matches each subdomain of an entry.
        foreach (Group group in groups)
        {
            foreach (IValueList list in group.BlockLists)
                if (list.ContainsDomain(name)) return DnsQueryStatus.BlockedList;
            foreach (IValueList list in group.BlockWildcardLists)
                if (list.IsWildcardMatch(name)) return DnsQueryStatus.BlockedList;
            foreach (IValueList list in group.BlockRegexLists)
                if (list.IsRegexMatch(name)) return DnsQueryStatus.BlockedList;
        }
        // No rule applies: the next script answers.
        return DnsQueryStatus.Unknown;
    }
}
