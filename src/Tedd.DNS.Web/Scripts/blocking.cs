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

    /// <summary>Unmanaged slot mapping a client address to a network/default group index (zero GC references).</summary>
    private struct ResolvedSlot
    {
        public uint Hash; // 0 means empty.
        public NetAddress Address;
        public int GroupIndex; // 0 = State.Default, >0 = State.Networks[GroupIndex - 1].Groups
    }

    /// <summary>One lock-striped open-addressed partition of cached client-to-network resolutions.</summary>
    private sealed class ResolvedShard(int maxEntries)
    {
        private readonly Lock _lock = new();
        private readonly int _maxEntries = maxEntries;
        private ResolvedSlot[] _slots = [];
        private int _count;
        private int _evictCursor;

        public bool TryGet(uint hash, NetAddress address, out int groupIndex)
        {
            lock (_lock)
            {
                int len = _slots.Length;
                if (len > 0)
                {
                    int mask = len - 1;
                    int idx = (int)hash & mask;
                    while (true)
                    {
                        ref ResolvedSlot s = ref _slots[idx];
                        if (s.Hash == 0) break;
                        if (s.Hash == hash && s.Address == address)
                        {
                            groupIndex = s.GroupIndex;
                            return true;
                        }
                        idx = (idx + 1) & mask;
                    }
                }
            }
            groupIndex = 0;
            return false;
        }

        public void Set(uint hash, NetAddress address, int groupIndex)
        {
            lock (_lock)
            {
                int len = _slots.Length;
                if (len > 0)
                {
                    int mask = len - 1;
                    int idx = (int)hash & mask;
                    while (true)
                    {
                        ref ResolvedSlot s = ref _slots[idx];
                        if (s.Hash == 0) break;
                        if (s.Hash == hash && s.Address == address)
                        {
                            s.GroupIndex = groupIndex;
                            return;
                        }
                        idx = (idx + 1) & mask;
                    }
                }

                if (_count >= _maxEntries) EvictBatchLocked();
                if (_slots.Length == 0 || (_count + 1) * 10 >= _slots.Length * 7) GrowLocked();

                int insertMask = _slots.Length - 1;
                int insertIdx = (int)hash & insertMask;
                while (_slots[insertIdx].Hash != 0) insertIdx = (insertIdx + 1) & insertMask;
                _slots[insertIdx] = new ResolvedSlot { Hash = hash, Address = address, GroupIndex = groupIndex };
                _count++;
            }
        }

        private void EvictBatchLocked()
        {
            int target = _maxEntries - Math.Max(1, _maxEntries / 10);
            int len = _slots.Length;
            if (len == 0) return;
            int mask = len - 1;
            int idx = _evictCursor & mask;
            int scanned = 0;
            while (_count > target && scanned < len)
            {
                if (_slots[idx].Hash != 0) RemoveAtLocked(idx);
                else { idx = (idx + 1) & mask; scanned++; }
            }
            _evictCursor = idx;
        }

        private void RemoveAtLocked(int index)
        {
            int mask = _slots.Length - 1;
            int hole = index;
            int scan = (hole + 1) & mask;
            while (_slots[scan].Hash != 0)
            {
                int home = (int)_slots[scan].Hash & mask;
                if (((hole - home) & mask) < ((scan - home) & mask))
                {
                    _slots[hole] = _slots[scan];
                    hole = scan;
                }
                scan = (scan + 1) & mask;
            }
            _slots[hole] = default;
            _count--;
        }

        private void GrowLocked()
        {
            int newCap = _slots.Length == 0 ? 16 : _slots.Length * 2;
            var next = new ResolvedSlot[newCap];
            int mask = newCap - 1;
            for (int i = 0; i < _slots.Length; i++)
            {
                uint h = _slots[i].Hash;
                if (h == 0) continue;
                int idx = (int)h & mask;
                while (next[idx].Hash != 0) idx = (idx + 1) & mask;
                next[idx] = _slots[i];
            }
            _slots = next;
        }
    }

    /// <summary>One canonical set of groups with a compact id for the verdict cache.</summary>
    private readonly record struct GroupSet(int Id, Group[] Groups);

    /// <summary>Unmanaged slot mapping (GroupSetId, QuestionNameWire) to a cached verdict (zero GC references).</summary>
    private struct VerdictSlot
    {
        public uint Hash; // 0 means empty.
        public int GroupSetId;
        public int NameSlot;
        public DnsQueryStatus Verdict; // Unknown (0) = allowed; otherwise blocked status.
    }

    /// <summary>One lock-striped open-addressed partition of cached domain blocking verdicts.</summary>
    private sealed class VerdictShard(ByteChunkPool pool, int maxEntries)
    {
        private readonly Lock _lock = new();
        private readonly int _maxEntries = maxEntries;
        private readonly ChunkedByteStore _names = new(pool, synchronized: false);
        private VerdictSlot[] _slots = [];
        private int _count;
        private int _evictCursor;

        public bool TryGet(uint hash, int groupSetId, ReadOnlySpan<byte> wire, out DnsQueryStatus verdict)
        {
            lock (_lock)
            {
                VerdictSlot[] slots = _slots;
                int len = slots.Length;
                if (len > 0)
                {
                    int mask = len - 1;
                    int idx = (int)hash & mask;
                    while (true)
                    {
                        ref VerdictSlot s = ref slots[idx];
                        if (s.Hash == 0) break;
                        if (s.Hash == hash && s.GroupSetId == groupSetId && _names.GetSpanBySlot(s.NameSlot).SequenceEqual(wire))
                        {
                            verdict = s.Verdict;
                            return true;
                        }
                        idx = (idx + 1) & mask;
                    }
                }
            }
            verdict = DnsQueryStatus.Unknown;
            return false;
        }

        public void Set(uint hash, int groupSetId, ReadOnlySpan<byte> wire, DnsQueryStatus verdict)
        {
            lock (_lock)
            {
                VerdictSlot[] slots = _slots;
                int len = slots.Length;
                if (len > 0)
                {
                    int mask = len - 1;
                    int idx = (int)hash & mask;
                    while (true)
                    {
                        ref VerdictSlot s = ref slots[idx];
                        if (s.Hash == 0) break;
                        if (s.Hash == hash && s.GroupSetId == groupSetId && _names.GetSpanBySlot(s.NameSlot).SequenceEqual(wire))
                        {
                            s.Verdict = verdict;
                            return;
                        }
                        idx = (idx + 1) & mask;
                    }
                }

                if (_count >= _maxEntries) EvictBatchLocked();
                if (_slots.Length == 0 || (_count + 1) * 10 >= _slots.Length * 7) GrowLocked();

                ChunkHandle handle = _names.Add(wire);
                int insertMask = _slots.Length - 1;
                int insertIdx = (int)hash & insertMask;
                while (_slots[insertIdx].Hash != 0) insertIdx = (insertIdx + 1) & insertMask;
                _slots[insertIdx] = new VerdictSlot { Hash = hash, GroupSetId = groupSetId, NameSlot = handle.SlotIndex, Verdict = verdict };
                _count++;
            }
        }

        private void EvictBatchLocked()
        {
            int target = _maxEntries - Math.Max(1, _maxEntries / 10);
            int len = _slots.Length;
            if (len == 0) return;
            int mask = len - 1;
            int idx = _evictCursor & mask;
            int scanned = 0;
            while (_count > target && scanned < len)
            {
                if (_slots[idx].Hash != 0) RemoveAtLocked(idx);
                else { idx = (idx + 1) & mask; scanned++; }
            }
            _evictCursor = idx;
            long allocated = _names.AllocatedBytes;
            if (allocated > 0 && _names.DeadBytes * 4 >= allocated) _names.Compact(0.25);
        }

        private void RemoveAtLocked(int index)
        {
            int nameSlot = _slots[index].NameSlot;
            int mask = _slots.Length - 1;
            int hole = index;
            int scan = (hole + 1) & mask;
            while (_slots[scan].Hash != 0)
            {
                int home = (int)_slots[scan].Hash & mask;
                if (((hole - home) & mask) < ((scan - home) & mask))
                {
                    _slots[hole] = _slots[scan];
                    hole = scan;
                }
                scan = (scan + 1) & mask;
            }
            _slots[hole] = default;
            _count--;
            _names.RemoveBySlot(nameSlot);
        }

        private void GrowLocked()
        {
            int newCap = _slots.Length == 0 ? 16 : _slots.Length * 2;
            var next = new VerdictSlot[newCap];
            int mask = newCap - 1;
            for (int i = 0; i < _slots.Length; i++)
            {
                uint h = _slots[i].Hash;
                if (h == 0) continue;
                int idx = (int)h & mask;
                while (next[idx].Hash != 0) idx = (idx + 1) & mask;
                next[idx] = _slots[i];
            }
            _slots = next;
        }
    }

    /// <summary>
    /// Bounded sharded cache of (GroupSetId, QuestionNameWire) -> blocking verdict. Replaced as a whole whenever any
    /// watched block list, allow list, rule, client, or group changes so concurrent evaluations never poison a fresh cache.
    /// </summary>
    private sealed class VerdictCache
    {
        private readonly VerdictShard[] _shards;

        public VerdictCache()
        {
            var pool = new ByteChunkPool(chunkSize: 16 * 1024, maxPooled: 4);
            int perShard = Math.Max(64, MaxCachedVerdicts / VerdictShardCount);
            _shards = new VerdictShard[VerdictShardCount];
            for (int i = 0; i < VerdictShardCount; i++) _shards[i] = new VerdictShard(pool, perShard);
        }

        public bool TryGet(uint hash, int groupSetId, ReadOnlySpan<byte> wire, out DnsQueryStatus verdict) =>
            _shards[(int)(hash >> 24) & (VerdictShardCount - 1)].TryGet(hash, groupSetId, wire, out verdict);

        public void Set(uint hash, int groupSetId, ReadOnlySpan<byte> wire, DnsQueryStatus verdict) =>
            _shards[(int)(hash >> 24) & (VerdictShardCount - 1)].Set(hash, groupSetId, wire, verdict);
    }

    /// <summary>
    /// The client table: which groups apply to which client. BuildAsync makes a new State and then replaces the old
    /// one as a whole, so a request always sees a complete table.
    /// </summary>
    private sealed class State
    {
        // Exact client addresses → groups.
        public readonly Dictionary<NetAddress, GroupSet> Hosts = new();
        // Client networks → groups, longest prefix first.
        public (NetAddress Network, int Prefix, GroupSet Groups)[] Networks = [];
        // The groups of a client that is in no host or network entry: the group "default", if it exists.
        public GroupSet Default = new(0, []);
        // Bounded sharded cache of client address → group index, only created when Networks is non-empty.
        public ResolvedShard[]? Resolved;
        // Names of all rule lists and subscribed lists referenced by this state; a sync of any of them clears Verdicts.
        public readonly HashSet<string> WatchedLists = new(StringComparer.Ordinal);
        // Cached domain verdicts for this state; swapped atomically when any watched list changes.
        private volatile VerdictCache _verdicts = new();
        public VerdictCache Verdicts => _verdicts;
        public void ClearVerdicts() => _verdicts = new VerdictCache();
    }

    // The largest number of entries in State.Resolved across all shards.
    private const int MaxResolvedClients = 65_536;
    private const int ResolvedShardCount = 16;
    // The largest number of cached (group-set, domain) verdicts across all shards.
    private const int MaxCachedVerdicts = 65_536;
    private const int VerdictShardCount = 16;
    private static readonly uint HashSeed = (uint)Random.Shared.Next();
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
    /// built again. A change of a rule list or a subscribed list needs no rebuild of the client table, but clears the cached verdicts.
    /// </summary>
    public override async ValueTask OnSyncAsync(DnsSyncEvent syncEvent, CancellationToken cancellationToken)
    {
        if (syncEvent.Token == "config") ReadConfig();
        // At startup StartupAsync has built the table already.
        else if (!syncEvent.IsStartup)
        {
            if (syncEvent.IsKeyValueStore("rt.clients") || syncEvent.IsKeyValueStore("rt.groups")) await BuildAsync(cancellationToken);
            else if (syncEvent.List is { } listName && _state.WatchedLists.Contains(listName)) _state.ClearVerdicts();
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
            var groupSets = new Dictionary<string, GroupSet>(StringComparer.Ordinal);
            int nextGroupSetId = 1;
            GroupSet InternGroupSet(IEnumerable<string> ids)
            {
                string[] valid = [.. ids.Where(groups.ContainsKey).Distinct(StringComparer.Ordinal).OrderBy(static id => id, StringComparer.Ordinal)];
                if (valid.Length == 0) return new GroupSet(0, []);
                string key = valid.Length == 1 ? valid[0] : string.Join(',', valid);
                if (!groupSets.TryGetValue(key, out GroupSet set))
                {
                    set = new GroupSet(nextGroupSetId++, [.. valid.Select(id => groups[id])]);
                    groupSets[key] = set;
                }
                return set;
            }

            // Step 2: the client table. A key is an address ("192.168.1.10") or a network ("192.168.1.0/24").
            state.Default = groups.ContainsKey("default") ? InternGroupSet(["default"]) : new GroupSet(0, []);
            var networks = new List<(NetAddress, int, GroupSet)>();
            foreach (KeyValuePair<string, string> pair in clientStore.GetAll())
            {
                // A client in no enabled group has no rules; it must not fall back to the default group.
                GroupSet clientGroups = InternGroupSet(pair.Value.Split(',', StringSplitOptions.RemoveEmptyEntries));
                int slash = pair.Key.IndexOf('/');
                if (!NetAddress.TryParse(slash < 0 ? pair.Key : pair.Key.AsSpan(0, slash), out NetAddress address)) continue;
                if (slash < 0) state.Hosts[address] = clientGroups;
                else if (int.TryParse(pair.Key.AsSpan(slash + 1), out int prefix)) networks.Add((address, prefix, clientGroups));
            }
            // The longest prefix first, so that the most specific network wins.
            state.Networks = [.. networks.OrderByDescending(n => n.Item2)];
            if (state.Networks.Length > 0)
            {
                int perShard = Math.Max(64, MaxResolvedClients / ResolvedShardCount);
                state.Resolved = new ResolvedShard[ResolvedShardCount];
                for (int i = 0; i < ResolvedShardCount; i++) state.Resolved[i] = new ResolvedShard(perShard);
            }
            // Step 3: replace the old table in one step.
            _state = state;
        }
        finally
        {
            _buildLock.Release();
        }
    }

    private static uint HashAddress(NetAddress address)
    {
        uint h = (uint)address.GetHashCode();
        h ^= h >> 16;
        h *= 0x7FEB352Du;
        h ^= h >> 15;
        return h == 0 ? 1u : h;
    }

    private static uint HashVerdictKey(int groupSetId, ReadOnlySpan<byte> wire)
    {
        uint h = HashSeed ^ (uint)groupSetId ^ ((uint)wire.Length * 0x9E3779B1u);
        int i = 0;
        while (i <= wire.Length - 4)
        {
            h ^= System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(wire.Slice(i, 4));
            h *= 0x85EBCA6Bu;
            h = System.Numerics.BitOperations.RotateLeft(h, 13);
            i += 4;
        }
        while (i < wire.Length)
        {
            h ^= wire[i++];
            h *= 0x85EBCA6Bu;
        }
        h ^= h >> 16;
        h *= 0x7FEB352Du;
        h ^= h >> 15;
        return h == 0 ? 1u : h;
    }

    /// <summary>The groups of a client: its exact address, else the most specific network that holds it, else "default".</summary>
    private static GroupSet Resolve(State state, NetAddress client)
    {
        if (state.Hosts.TryGetValue(client, out GroupSet groups)) return groups;
        ResolvedShard[]? shards = state.Resolved;
        if (shards is null) return state.Default;

        uint hash = HashAddress(client);
        ResolvedShard shard = shards[(int)(hash >> 24) & (ResolvedShardCount - 1)];
        if (shard.TryGet(hash, client, out int cachedIdx))
            return cachedIdx == 0 ? state.Default : state.Networks[cachedIdx - 1].Groups;

        int groupIndex = 0;
        groups = state.Default;
        for (int i = 0; i < state.Networks.Length; i++)
        {
            (NetAddress network, int prefix, GroupSet networkGroups) = state.Networks[i];
            // An IPv4 network never holds an IPv6 address, and the reverse.
            if (network.Length != client.Length || !client.IsInSubnet(network, prefix)) continue;
            groupIndex = i + 1;
            groups = networkGroups;
            break;
        }
        // Keep the result, so that the next request of this client needs no scan of the networks.
        shard.Set(hash, client, groupIndex);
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
        State state = _state;
        GroupSet groupSet = Resolve(state, request.RemoteAddress);
        // A client without groups has no rules.
        if (groupSet.Groups.Length == 0) return default;

        ReadOnlySpan<byte> wire = request.QuestionNameWire;
        VerdictCache verdicts = state.Verdicts;
        uint hash = HashVerdictKey(groupSet.Id, wire);
        if (verdicts.TryGet(hash, groupSet.Id, wire, out DnsQueryStatus cached))
            return cached == DnsQueryStatus.Unknown ? default : Block(request, response, cached);

        DnsQueryStatus verdict = Evaluate(groupSet.Groups, name);
        verdicts.Set(hash, groupSet.Id, wire, verdict);
        return verdict == DnsQueryStatus.Unknown ? default : Block(request, response, verdict);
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
