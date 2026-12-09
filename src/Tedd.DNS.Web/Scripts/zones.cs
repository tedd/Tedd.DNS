// @order 12000
// Built-in: answers from zone files in the format of BIND. The zones come from two places:
//   - the page Zones of the web interface (key-value store "rt.zones": zone name -> zone file);
//   - files on the disk of this server (setting "zones.paths": one full path of a file or of a directory for each line,
//     or "zone=path" to give the zone name of a file; a directory gives its files "*.zone").
// At startup, and when the store, the setting, or a file changes, DnsZoneFile parses each zone file, and the records go
// into a lookup table in memory. The script looks at the files each "zones.pollSeconds" seconds (default 5) and reads
// them again when two looks in sequence show the same change. A zone of the page wins over a file with the same name.
// The server is the authority for each name in a zone:
//   - a name that the zone does not have gets NXDOMAIN with the SOA record, and the request does not go upstream;
//   - a wildcard record ("*.example.com") answers the names below it that the zone does not have;
//   - a delegation (NS records below the zone name) gives a referral to the name servers of the delegation;
//   - a CNAME record is followed in all zones, and upstream if its target is in no zone.
// A zone file with an error is not loaded: a zone with missing records would give wrong NXDOMAIN answers.
//
// Settings (zones.paths is on the page Zones of the web interface; each setting is on the page Settings > All):
//   zones.paths        the files and directories, for example:
//                        C:\dns\zones
//                        example.com=/etc/bind/db.example.com
//   zones.pollSeconds  the time between two looks at the files, 1 to 3600 seconds (default 5).
// The trace of the script tells which zones were loaded, and why a zone or a file was not.
// The script runs after the local records (order 10000) and before the blocking (order 20000), so a name of a zone
// is never blocked. Answers have the status "Local" in the query log.
public sealed class Zones : DnsScript
{
    private const string Store = "rt.zones", PathsKey = "zones.paths", PollKey = "zones.pollSeconds", Timer = "files";

    /// <summary>One zone in memory. Each key is a name in lower case without the last period, as DnsScriptRequest.QuestionName gives it.</summary>
    private sealed class Zone(string key, DnsRecord negativeSoa)
    {
        /// <summary>The SOA record with the TTL for answers without data (RFC 2308).</summary>
        public readonly DnsRecord NegativeSoa = negativeSoa;
        /// <summary>Owner name → the records of the name.</summary>
        public readonly Dictionary<string, DnsRecord[]> Records = new(StringComparer.Ordinal);
        /// <summary>The name above a "*" label → the wildcard records.</summary>
        public readonly Dictionary<string, DnsRecord[]> Wildcards = new(StringComparer.Ordinal);
        /// <summary>Each owner name and each name between it and the zone name. A name in this set exists, also if it has no records.</summary>
        public readonly HashSet<string> Names = new(StringComparer.Ordinal);
        /// <summary>The names below the zone name that have NS records.</summary>
        public readonly HashSet<string> Cuts = new(StringComparer.Ordinal);

        /// <summary>The delegation that the name is at or below, or null. The delegation nearest to the zone name wins.</summary>
        public string? FindCut(string name)
        {
            if (Cuts.Count == 0) return null;
            HashSet<string>.AlternateLookup<ReadOnlySpan<char>> cuts = Cuts.GetAlternateLookup<ReadOnlySpan<char>>();
            int found = -1;
            for (int start = 0; name.Length - start > key.Length; start = name.IndexOf('.', start) + 1)
            {
                if (cuts.Contains(name.AsSpan(start))) found = start;
                if (name.IndexOf('.', start) < 0) break;
            }
            return found < 0 ? null : name[found..];
        }

        /// <summary>The records of the name, or the wildcard records that apply to it with the name as owner. Null: the name has no records.</summary>
        public DnsRecord[]? Find(string name, DnsName owner)
        {
            if (Records.TryGetValue(name, out DnsRecord[]? records)) return records;
            if (Wildcards.Count == 0 || Names.Contains(name)) return null;
            // Only the wildcard directly below the nearest name that exists applies (RFC 4592).
            HashSet<string>.AlternateLookup<ReadOnlySpan<char>> names = Names.GetAlternateLookup<ReadOnlySpan<char>>();
            ReadOnlySpan<char> encloser = name;
            do
            {
                int period = encloser.IndexOf('.');
                if (period < 0) return null;
                encloser = encloser[(period + 1)..];
            }
            while (encloser.Length > key.Length && !names.Contains(encloser));
            return Wildcards.GetAlternateLookup<ReadOnlySpan<char>>().TryGetValue(encloser, out DnsRecord[]? wildcard)
                ? Array.ConvertAll(wildcard, r => new DnsRecord(owner, r.Ttl, r.Data, r.Class)) : null;
        }
    }

    private IKeyValueStore _store = null!;
    // Zone name → zone. Build replaces the whole table, so a request always sees a complete set of zones.
    private volatile Dictionary<string, Zone> _zones = new(StringComparer.Ordinal);
    // Only one Build at a time: the store, the settings, and the timer can each start one.
    private readonly Lock _gate = new();
    // The files of the last read, and the state of the disk that the last look showed if it was not that of the last read.
    private DnsZoneFileSet? _files;
    private string _paths = "";
    private string? _changed;
    private int _pollSeconds;

    /// <summary>Runs one time when the script is loaded: opens the store of the page Zones, reads the settings, and loads all zones.</summary>
    public override async ValueTask StartupAsync(CancellationToken cancellationToken)
    {
        _store = await Host.GetStoreAsync(Store, cancellationToken);
        ReadConfig();
        Build();
    }

    /// <summary>Reads the settings. True: the list of paths changed.</summary>
    private bool ReadConfig()
    {
        string paths = Host.Config.Get(PathsKey, "").Trim();
        int pollSeconds = Math.Clamp(Host.Config.GetInt32(PollKey, 5), 1, 3600);
        bool changed = paths != _paths;
        if (changed || pollSeconds != _pollSeconds)
        {
            // Without paths there is nothing to look at.
            if (paths.Length == 0) Host.Timers.Remove(Timer);
            else Host.Timers.Add(Timer, TimeSpan.FromSeconds(pollSeconds));
        }
        (_paths, _pollSeconds) = (paths, pollSeconds);
        return changed;
    }

    /// <summary>
    /// Runs when data changes. A change of the store "rt.zones", or of the setting "zones.paths", loads all zones again.
    /// A change of "zones.pollSeconds" only changes the timer.
    /// </summary>
    public override ValueTask OnSyncAsync(DnsSyncEvent syncEvent, CancellationToken cancellationToken)
    {
        // StartupAsync has read the store and the settings already when the server reports the tokens at startup.
        if (syncEvent.IsStartup) return default;
        if (syncEvent.IsKeyValueStore(Store) || (syncEvent.Token == "config" && ReadConfig())) Build();
        return default;
    }

    /// <summary>Runs each "zones.pollSeconds" seconds (the timer "files"): looks at the zone files on disk for a change.</summary>
    public override ValueTask OnTimerAsync(IDnsScriptTimer timer, CancellationToken cancellationToken)
    {
        // The signature is made from the sizes and times of the files and the file sets of the directories. No file content is read.
        if (_files is not { } files) return default;
        string now = files.ReadSignature();
        if (now == files.Signature) _changed = null;
        // A program can be in the middle of writing a file. The files are read when the next look shows the same state.
        else if (now != _changed) _changed = now;
        else Build();
        return default;
    }

    /// <summary>The key of a name in the tables: lower case, without the last period. DnsScriptRequest.QuestionName has the same form.</summary>
    private static string Key(DnsName name) => name.ToLowerInvariant().ToString(false);

    /// <summary>
    /// Loads all zones of the store and of the files into a new table, then replaces the old table. Requests use the old
    /// table until the new one is complete.
    /// </summary>
    private void Build()
    {
        lock (_gate)
        {
            var zones = new Dictionary<string, Zone>(StringComparer.Ordinal);
            // The names of the zones of the store, so that a file with the same zone name is refused.
            var names = new List<DnsName>();
            int count = 0;
            // The zones of the page Zones: key = zone name, value = the text of the zone file.
            foreach (KeyValuePair<string, string> pair in _store.GetAll())
            {
                if (!DnsName.TryParse(pair.Key, out DnsName origin))
                {
                    Host.Trace($"The zone '{pair.Key}' is not loaded: the key is not a zone name.");
                    continue;
                }
                DnsZoneFile file = DnsZoneFile.ParseZone(pair.Value, origin);
                if (!file.Success)
                {
                    Host.Trace($"The zone '{pair.Key}' is not loaded: {file.Errors.Count} error(s). {file.Errors[0]}");
                    continue;
                }
                count += Add(zones, file);
                names.Add(file.Origin);
            }

            // The files on disk. A zone of the store wins: the file of the same zone gets an error.
            DnsZoneFileSet? files = _paths.Length == 0 ? null : DnsZoneFileSet.Load(_paths, names);
            if (files is not null)
            {
                foreach (DnsZoneFileError error in files.Errors) Host.Trace($"The setting {PathsKey}, line {error.Line}: {error.Message}");
                foreach (DnsZoneFile file in files.Files)
                {
                    if (file.Success) count += Add(zones, file);
                    else Host.Trace($"The zone file '{file.Path}' is not loaded: {file.Errors.Count} error(s). {file.Errors[0]}");
                }
            }
            (_files, _changed) = (files, null);
            _zones = zones;
            if (zones.Count > 0) Host.Trace($"Loaded {zones.Count} zone(s) with {count} records.");
        }
    }

    /// <summary>Adds a zone file without errors to the table. Returns the number of its records.</summary>
    private static int Add(Dictionary<string, Zone> zones, DnsZoneFile file)
    {
        DnsName origin = file.Origin;
        // DnsZoneFile.ParseZone and DnsZoneFile.Load make sure that the zone has this record.
        DnsRecord soa = file.Records.First(r => r.Type == DnsRecordType.SOA && r.Class == DnsClass.IN && r.Name == origin);
        string key = Key(origin);
        var zone = new Zone(key, new DnsRecord(soa.Name, Math.Min(soa.Ttl, ((SoaRecordData)soa.Data).Minimum), soa.Data));
        int count = 0;
        // Records of another class or with an owner name outside the zone are not part of the zone.
        foreach (IGrouping<string, DnsRecord> group in file.Records.Where(r => r.Class == DnsClass.IN && r.Name.IsSubdomainOf(origin)).GroupBy(r => Key(r.Name), StringComparer.Ordinal))
        {
            DnsRecord[] records = [.. group];
            DnsName name = records[0].Name;
            zone.Records[group.Key] = records;
            count += records.Length;
            if (name.IsWildcard) zone.Wildcards[Key(name.GetParent())] = records;
            if (group.Key != key && Array.Exists(records, r => r.Type == DnsRecordType.NS)) zone.Cuts.Add(group.Key);
            for (; zone.Names.Add(Key(name)) && name != origin; name = name.GetParent()) { }
        }
        zones[key] = zone;
        return count;
    }

    /// <summary>The zone of the name: the zone with the longest name that the name is equal to or below.</summary>
    private static Zone? FindZone(Dictionary<string, Zone> zones, ReadOnlySpan<char> name)
    {
        Dictionary<string, Zone>.AlternateLookup<ReadOnlySpan<char>> lookup = zones.GetAlternateLookup<ReadOnlySpan<char>>();
        while (true)
        {
            if (lookup.TryGetValue(name, out Zone? zone)) return zone;
            int period = name.IndexOf('.');
            if (period < 0) return null;
            name = name[(period + 1)..];
        }
    }

    /// <summary>Runs for each request. A name in no zone goes on to the next script; this script answers each name in a zone.</summary>
    public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
    {
        // One read of the field: a Build at the same time does not change the table that this request uses.
        Dictionary<string, Zone> zones = _zones;
        if (zones.Count == 0 || !request.HasQuestion || request.QuestionClass != DnsClass.IN) return default;
        // A name in no zone costs one table lookup for each label, and no memory.
        Zone? zone = FindZone(zones, request.QuestionName);
        return zone is null ? default : AnswerAsync(request, response, zones, zone, cancellationToken);
    }

    /// <summary>
    /// Makes the answer for a name in the zone: a referral, NXDOMAIN, no data, or the records. A CNAME record is followed
    /// to its target, in this zone, in another zone, or upstream.
    /// </summary>
    private async ValueTask AnswerAsync(DnsScriptRequest request, DnsScriptResponse response, Dictionary<string, Zone> zones, Zone zone, CancellationToken cancellationToken)
    {
        DnsRecordType type = request.QuestionType;
        DnsMessage reply = DnsMessage.CreateResponse(request.Message);
        reply.IsAuthoritative = true;
        reply.RecursionAvailable = true;
        // The name of the current step: the asked name, then the target of each CNAME record.
        DnsName owner = reply.Questions[0].Name;
        string name = request.QuestionNameString;

        // At most 8 CNAME records in a chain, so that a loop (a CNAME to a CNAME to the first name) ends.
        for (int hop = 0; hop < 8; hop++)
        {
            // Other servers have the data at and below a delegation. Only the DS record of the delegation itself is data of this zone.
            if (zone.FindCut(name) is { } cut && !(type == DnsRecordType.DS && cut.Length == name.Length))
            {
                reply.IsAuthoritative = false;
                foreach (DnsRecord server in zone.Records[cut])
                {
                    if (server.Type != DnsRecordType.NS) continue;
                    reply.Authorities.Add(server);
                    // The addresses of the name servers, if the zone file has them (glue records).
                    if (zone.Records.TryGetValue(Key(((NameRecordData)server.Data).Target), out DnsRecord[]? glue))
                        reply.Additionals.AddRange(glue.Where(r => r.Type is DnsRecordType.A or DnsRecordType.AAAA));
                }
                break;
            }

            DnsRecord[]? records = zone.Find(name, owner);
            if (records is null)
            {
                // A name between two names of the zone exists without records: no data. Each other name does not exist.
                if (!zone.Names.Contains(name)) reply.ResponseCode = DnsResponseCode.NameError;
                reply.Authorities.Add(zone.NegativeSoa);
                break;
            }

            // A question for the CNAME record itself, or for all types (ANY), gets the records as they are: no follow.
            DnsRecord? alias = type is DnsRecordType.CNAME or DnsRecordType.ANY ? null : Array.Find(records, r => r.Type == DnsRecordType.CNAME);
            if (alias is null)
            {
                // The records of the asked type. None: no data, with the SOA record so that resolvers can cache the empty answer.
                int before = reply.Answers.Count;
                foreach (DnsRecord record in records)
                    if (record.Type == type || type == DnsRecordType.ANY) reply.Answers.Add(record);
                if (reply.Answers.Count == before) reply.Authorities.Add(zone.NegativeSoa);
                break;
            }

            // Put the CNAME record in the answer, then continue with its target.
            reply.Answers.Add(alias);
            owner = ((NameRecordData)alias.Data).Target;
            name = Key(owner);
            // The target is in a zone of this server (this zone or another one): the next step answers from that zone.
            if (FindZone(zones, name) is { } next)
            {
                zone = next;
                continue;
            }
            // The target is in no zone: the upstream servers give the rest of the chain.
            try
            {
                DnsMessage upstream = await Host.Client.QueryAsync(owner, type, cancellationToken: cancellationToken);
                reply.Answers.AddRange(upstream.Answers);
                reply.IsAuthoritative = false;
            }
            catch (DnsClientException)
            {
                reply.ResponseCode = DnsResponseCode.ServerFailure;
            }
            break;
        }
        response.SetMessage(reply, DnsQueryStatus.Local);
    }
}
