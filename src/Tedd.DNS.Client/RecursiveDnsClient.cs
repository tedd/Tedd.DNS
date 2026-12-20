using System.Buffers;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

namespace Tedd.DNS.Client;

/// <summary>Options for <see cref="RecursiveDnsClient"/>.</summary>
public sealed class RecursiveDnsClientOptions
{
    /// <summary>The root servers. Empty uses <see cref="RootServerHints.Default"/>.</summary>
    public List<IPEndPoint> RootServers { get; } = [];

    /// <summary>Use IPv6 addresses of the root servers and of the name servers. The default is false.</summary>
    public bool UseIPv6 { get; set; }

    /// <summary>
    /// The options of the step caches: each zone (the root, each top-level domain, each other zone) has a response
    /// cache with these options. Null turns the step caches off. The client reads the values at each lookup.
    /// <see cref="DnsCacheOptions.MaxEntries"/> limits the entries of all step caches together.
    /// </summary>
    public DnsCacheOptions? StepCache { get; set; } = new();

    /// <summary>
    /// QNAME minimisation (RFC 9156) for the names of up to this number of labels. A server gets only the labels that
    /// it needs: a root server gets "com" for "www.example.com", a server of "com" gets "example.com". Longer names go
    /// to the servers in full, which saves a query for each further label. The default is 3; 0 turns minimisation off.
    /// </summary>
    public int MinimiseLabels { get; set; } = 3;

    /// <summary>The time to wait for one server. The default is 1.5 seconds.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromMilliseconds(1500);

    /// <summary>The number of servers of one zone that one step tries. The default is 3.</summary>
    public int MaxServersPerStep { get; set; } = 3;

    /// <summary>The largest number of step queries for one request, the lookups of name server addresses included. The default is 100.</summary>
    public int MaxQueriesPerRequest { get; set; } = 100;

    /// <summary>The largest number of CNAME records in one answer chain. The default is 12.</summary>
    public int MaxCnameChain { get; set; } = 12;

    /// <summary>The largest depth of lookups of name server addresses that the referral did not give (glueless delegations). The default is 4.</summary>
    public int MaxGluelessDepth { get; set; } = 4;

    /// <summary>The largest number of known zones. The least recently used zones are removed first. The default is 20000.</summary>
    public int MaxZones { get; set; } = 20_000;

    /// <summary>Creates the client for one server address. Null uses a <see cref="DnsClient"/> over UDP with TCP fallback. For tests.</summary>
    public Func<IPEndPoint, IDnsClient>? TransportFactory { get; set; }

    /// <summary>The clock, or null for the system clock. For tests.</summary>
    public TimeProvider? TimeProvider { get; set; }

    /// <summary>
    /// The emergency cache, or null (default). With emergency mode on, the resolver keeps the name servers of the zones
    /// within the level of the cache, and uses them when the servers of a zone above do not answer (or at once when
    /// emergency mode is forced). The cache can outlive the resolver.
    /// </summary>
    public DnsEmergencyCache? Emergency { get; set; }
}

/// <summary>
/// A recursive resolver: it resolves each question from the root servers down through the delegations, as a resolver
/// of an internet provider does, without an upstream resolver.
/// </summary>
/// <remarks>
/// <para>Each zone that the resolver visits keeps its servers (from the referral of its parent) for the TTL of the NS
/// records, and a step cache (a <see cref="CachingDnsClient"/>) of the answers of these servers. A later question below
/// the same zone starts at the closest known zone and reuses the cached steps.</para>
/// <para>The client answers with the DO bit of the request: with DO, the response has the DNSSEC records. It does not
/// validate; <see cref="ValidatingDnsClient"/> on top of it does.</para>
/// <para>The response has RA set and AA clear. The answer section has the complete CNAME chain; a negative answer has
/// the SOA record (and with DO the NSEC or NSEC3 records) of the zone that gave it.</para>
/// </remarks>
public sealed class RecursiveDnsClient : IDnsClient
{
    private sealed class Zone
    {
        public required uint Id;
        public required DnsName Name;
        public volatile IPEndPoint[] Addresses = [];
        public volatile DnsName[] NameServers = [];
        public long ExpiresAt;
        public long LastUsed;
    }

    private sealed class Transport(IDnsClient client)
    {
        public readonly IDnsClient Client = client;
        public long LastUsed;
    }

    /// <summary>The state of one request: the query budget, and the names whose addresses are being looked up.</summary>
    private sealed class Context(bool dnssecOk)
    {
        public readonly bool DnssecOk = dnssecOk;
        public int Queries;
        public int GluelessDepth;
        public readonly HashSet<DnsName> Resolving = [];
    }

    /// <summary>The result of one resolution: the response code, the answer chain, and the authority records of a negative answer.</summary>
    private readonly record struct Resolution(DnsResponseCode Code, List<DnsRecord> Answers, List<DnsRecord> Authority);

    private const int MaxTransports = 4096;
    private const int MaxSteps = 64;

    private readonly RecursiveDnsClientOptions _options;
    private readonly TimeProvider _time;
    private readonly CachingDnsClient? _stepCache;
    private readonly Zone _root;
    private readonly ConcurrentDictionary<DnsName, Zone> _zones = new();
    private readonly ConcurrentDictionary<IPEndPoint, Transport> _transports = new();
    private readonly ConcurrentDictionary<IPEndPoint, double> _serverTimes = new();
    private uint _nextZoneId;
    private long _requests, _stepQueries, _serverQueries, _failures;
    private int _trimming;
    private volatile bool _disposed;

    public RecursiveDnsClient(RecursiveDnsClientOptions? options = null)
    {
        _options = options ?? new RecursiveDnsClientOptions();
        _time = _options.TimeProvider ?? TimeProvider.System;
        if (_options.StepCache is { } stepCacheOptions)
            _stepCache = CachingDnsClient.CreatePartitioned(stepCacheOptions, _time);
        IPEndPoint[] roots = _options.RootServers.Count != 0
            ? [.. _options.RootServers]
            : [.. RootServerHints.Default.Select(h => new IPEndPoint(h.IPv4, 53)).Concat(RootServerHints.Default.Select(h => new IPEndPoint(h.IPv6, 53)))];
        roots = [.. roots.Where(UsesFamily)];
        if (roots.Length == 0)
            throw new ArgumentException(_options.UseIPv6 ? "The list of root servers is empty." : "The list of root servers has no IPv4 address, and IPv6 is off.", nameof(options));
        _root = new Zone { Id = 0, Name = DnsName.Root, Addresses = roots, ExpiresAt = long.MaxValue };
    }

    /// <summary>The options. A change of the step cache options applies to the next lookup.</summary>
    public RecursiveDnsClientOptions Options => _options;

    /// <summary>The root servers in use.</summary>
    public IReadOnlyList<IPEndPoint> RootServers => _root.Addresses;

    /// <summary>The requests that this client resolved.</summary>
    public long Requests => Interlocked.Read(ref _requests);
    /// <summary>The steps of all requests: one for each question to the servers of a zone, from the step cache or not.</summary>
    public long StepQueries => Interlocked.Read(ref _stepQueries);
    /// <summary>The steps that went to the name servers: the step cache did not have the answer.</summary>
    public long ServerQueries => Interlocked.Read(ref _serverQueries);
    /// <summary>The requests that failed: no answer, a loop, or a limit.</summary>
    public long Failures => Interlocked.Read(ref _failures);
    /// <summary>The known zones, the root included.</summary>
    public int ZoneCount => _zones.Count + 1;
    /// <summary>The entries of the shared step cache.</summary>
    public int StepCacheCount => _stepCache?.Count ?? 0;

    /// <summary>
    /// Applies decreased limits of <see cref="RecursiveDnsClientOptions.StepCache"/> to the step cache now
    /// (<see cref="CachingDnsClient.Trim"/>).
    /// </summary>
    /// <returns>False if another removal was in progress and nothing was done.</returns>
    public bool TrimStepCache() => _stepCache?.Trim() ?? true;

    private long Now
    {
        get
        {
            long timestamp = _time.GetTimestamp(), frequency = _time.TimestampFrequency;
            return timestamp / frequency * 1000 + timestamp % frequency * 1000 / frequency;
        }
    }

    private bool UsesFamily(IPEndPoint endPoint) => _options.UseIPv6 || endPoint.AddressFamily == AddressFamily.InterNetwork;

    private static string Display(DnsName name) => name.IsRoot ? "the root zone" : name.ToString();

    private Zone CreateZone(DnsName name) => new() { Id = Interlocked.Increment(ref _nextZoneId), Name = name };

    // ----- Request -----

    private static readonly DnsRecordType[] AddressTypesV4 = [DnsRecordType.A];
    private static readonly DnsRecordType[] AddressTypesV4V6 = [DnsRecordType.A, DnsRecordType.AAAA];

    [System.Runtime.CompilerServices.AsyncMethodBuilder(typeof(System.Runtime.CompilerServices.PoolingAsyncValueTaskMethodBuilder<>))]
    public async ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!DnsMessage.TryParse(query.Span, out DnsMessage? request)) throw new DnsClientException("The query is not a valid DNS message.");
        Interlocked.Increment(ref _requests);
        var response = new DnsMessage
        {
            Id = request.Id,
            IsResponse = true,
            OpCode = request.OpCode,
            RecursionDesired = request.RecursionDesired,
            RecursionAvailable = true,
            CheckingDisabled = request.CheckingDisabled,
        };
        response.Questions.AddRange(request.Questions);
        bool dnssecOk = request.Edns?.DnssecOk == true;
        if (request.Edns is not null) response.Edns = new DnsEdns { DnssecOk = dnssecOk };

        if (request.OpCode != DnsOpCode.Query) response.ResponseCode = DnsResponseCode.NotImplemented;
        else if (request.Questions.Count != 1) response.ResponseCode = DnsResponseCode.FormatError;
        else if (request.Questions[0].Class != DnsClass.IN || request.Questions[0].Type is DnsRecordType.AXFR or DnsRecordType.IXFR)
            response.ResponseCode = DnsResponseCode.Refused;
        else
        {
            DnsQuestion question = request.Questions[0];
            Resolution result;
            try
            {
                result = await ResolveAsync(question.Name, question.Type, new Context(dnssecOk), cancellationToken).ConfigureAwait(false);
            }
            catch (DnsClientException)
            {
                Interlocked.Increment(ref _failures);
                throw;
            }
            response.ResponseCode = result.Code;
            response.Answers.AddRange(result.Answers);
            response.Authorities.AddRange(result.Authority);
            if (!dnssecOk)
            {
                for (int i = response.Answers.Count - 1; i >= 0; i--)
                {
                    DnsRecordType t = response.Answers[i].Type;
                    if (IsDnssecType(t) && t != question.Type) response.Answers.RemoveAt(i);
                }
                for (int i = response.Authorities.Count - 1; i >= 0; i--)
                {
                    if (IsDnssecType(response.Authorities[i].Type)) response.Authorities.RemoveAt(i);
                }
            }
        }
        return response.Write(responseBuffer.Span);
    }

    private static bool IsDnssecType(DnsRecordType type) => type is DnsRecordType.RRSIG or DnsRecordType.NSEC or DnsRecordType.NSEC3;

    /// <summary>Resolves a name and follows the CNAME records to other zones.</summary>
    [System.Runtime.CompilerServices.AsyncMethodBuilder(typeof(System.Runtime.CompilerServices.PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<Resolution> ResolveAsync(DnsName name, DnsRecordType type, Context context, CancellationToken cancellationToken)
    {
        var answers = new List<DnsRecord>();
        var seen = new HashSet<DnsName> { name };
        DnsName current = name;
        for (int hop = 0; ; hop++)
        {
            DnsMessage step = await ResolveAtAuthorityAsync(current, type, context, cancellationToken).ConfigureAwait(false);
            if (step.ResponseCode is not (DnsResponseCode.NoError or DnsResponseCode.NameError)) return new Resolution(step.ResponseCode, answers, []);

            // DNAME records above the name come first; then the chain from the name in this answer.
            for (int i = 0; i < step.Answers.Count; i++)
            {
                DnsRecord record = step.Answers[i];
                if (record.Type == DnsRecordType.DNAME && current.IsSubdomainOf(record.Name) && current != record.Name) AddWithSignatures(answers, step, record.Name, DnsRecordType.DNAME);
            }
            DnsName target = current;
            bool final = false;
            for (int i = 0; i <= _options.MaxCnameChain; i++)
            {
                bool hasMatch = false;
                DnsRecord? cname = null;
                for (int j = 0; j < step.Answers.Count; j++)
                {
                    DnsRecord r = step.Answers[j];
                    if (r.Name != target) continue;
                    if (r.Type == type || type == DnsRecordType.ANY) { hasMatch = true; break; }
                    if (cname is null && r.Type == DnsRecordType.CNAME) cname = r;
                }
                if (hasMatch)
                {
                    if (type == DnsRecordType.ANY)
                    {
                        for (int j = 0; j < step.Answers.Count; j++)
                        {
                            DnsRecord r = step.Answers[j];
                            if (r.Name == target) AddOnce(answers, r);
                        }
                    }
                    else AddWithSignatures(answers, step, target, type);
                    final = true;
                    break;
                }
                if (cname?.Data is not NameRecordData data) break;
                AddWithSignatures(answers, step, target, DnsRecordType.CNAME);
                target = data.Target;
                if (!seen.Add(target)) throw new DnsClientException($"The CNAME records of {name} form a loop.");
            }
            if (final) return new Resolution(DnsResponseCode.NoError, answers, []);
            if (target == current || step.ResponseCode == DnsResponseCode.NameError)
            {
                // A negative answer for the end of the chain: the SOA record and the denial records of its zone.
                var authority = new List<DnsRecord>();
                for (int i = 0; i < step.Authorities.Count; i++)
                {
                    DnsRecord r = step.Authorities[i];
                    if (r.Type is DnsRecordType.SOA or DnsRecordType.NSEC or DnsRecordType.NSEC3
                        || r.Data is RrsigRecordData { TypeCovered: DnsRecordType.SOA or DnsRecordType.NSEC or DnsRecordType.NSEC3 })
                        authority.Add(r);
                }
                return new Resolution(step.ResponseCode, answers, authority);
            }
            if (hop >= _options.MaxCnameChain) throw new DnsClientException($"The CNAME chain of {name} is longer than {_options.MaxCnameChain}.");
            current = target;
        }
    }

    private static void AddOnce(List<DnsRecord> list, DnsRecord record)
    {
        for (int i = 0; i < list.Count; i++)
        {
            DnsRecord r = list[i];
            if (r.Name == record.Name && r.Type == record.Type && r.Data.Equals(record.Data)) return;
        }
        list.Add(record);
    }

    private static void AddWithSignatures(List<DnsRecord> list, DnsMessage step, DnsName owner, DnsRecordType type)
    {
        for (int i = 0; i < step.Answers.Count; i++)
        {
            DnsRecord record = step.Answers[i];
            if (record.Name != owner) continue;
            if (record.Type == type || record.Data is RrsigRecordData rrsig && rrsig.TypeCovered == type) AddOnce(list, record);
        }
    }

    /// <summary>
    /// Asks the servers that are authoritative for the name, from the closest known zone down through the referrals.
    /// Type DS goes to the servers of the parent zone. Returns the answer of the authoritative servers.
    /// </summary>
    [System.Runtime.CompilerServices.AsyncMethodBuilder(typeof(System.Runtime.CompilerServices.PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<DnsMessage> ResolveAtAuthorityAsync(DnsName name, DnsRecordType type, Context context, CancellationToken cancellationToken)
    {
        bool parentSide = type == DnsRecordType.DS && !name.IsRoot;
        DnsName anchor = parentSide ? name.GetParent() : name;
        Zone zone = FindZone(anchor);
        int labels = name.LabelCount;
        int revealed = zone.Name.LabelCount;
        bool full = false, nxdomainRetry = false;
        for (int step = 0; step < MaxSteps; step++)
        {
            int next = Math.Max(revealed, zone.Name.LabelCount) + 1;
            bool minimise = !full && next <= _options.MinimiseLabels && next < labels;
            DnsName stepName = minimise ? name.GetSuffix(next) : name;
            DnsRecordType stepType = minimise ? DnsRecordType.NS : type;
            DnsMessage response;
            try
            {
                response = await QueryZoneAsync(zone, stepName, stepType, context, cancellationToken).ConfigureAwait(false);
            }
            catch (DnsClientException) when (!cancellationToken.IsCancellationRequested && TryEnterEmergencyZone(anchor, zone, out Zone? kept))
            {
                // The servers of this zone failed: continue at the kept name servers of a zone below it.
                zone = kept;
                revealed = zone.Name.LabelCount;
                full = false;
                continue;
            }

            if (response.ResponseCode is not (DnsResponseCode.NoError or DnsResponseCode.NameError))
            {
                if (!minimise) return response;
                full = true;
                continue;
            }
            if (TryGetReferral(response, zone.Name, anchor, out DnsName child, out List<DnsRecord>? nameServers))
            {
                zone = await EnterZoneAsync(child, nameServers, response, zone, context, cancellationToken).ConfigureAwait(false);
                revealed = zone.Name.LabelCount;
                full = false;
                continue;
            }
            if (minimise)
            {
                if (response.ResponseCode == DnsResponseCode.NameError)
                {
                    // Some servers answer NXDOMAIN for a name without records that has names below it: ask for the full name once.
                    if (nxdomainRetry) return response;
                    nxdomainRetry = full = true;
                    continue;
                }
                List<DnsRecord>? cut = null;
                if (response.IsAuthoritative && (!parentSide || stepName != name))
                {
                    for (int i = 0; i < response.Answers.Count; i++)
                    {
                        DnsRecord r = response.Answers[i];
                        if (r.Type == DnsRecordType.NS && r.Name == stepName) (cut ??= []).Add(r);
                    }
                }
                if (cut is not null)
                {
                    // The same servers serve the parent and the child zone.
                    zone = await EnterZoneAsync(stepName, cut, response, zone, context, cancellationToken).ConfigureAwait(false);
                    revealed = zone.Name.LabelCount;
                    continue;
                }
                // No zone cut at this name: show one more label to the same servers.
                revealed = next;
                continue;
            }
            if (response.IsAuthoritative || response.Answers.Count != 0 || response.ResponseCode == DnsResponseCode.NameError || HasRecordType(response.Authorities, DnsRecordType.SOA))
                return response;
            throw new DnsClientException($"The servers of {Display(zone.Name)} gave no answer and no referral for {name}.");
        }
        throw new DnsClientException($"The resolution of {name} took more than {MaxSteps} steps.");
    }

    private static bool HasRecordType(List<DnsRecord> records, DnsRecordType type)
    {
        for (int i = 0; i < records.Count; i++)
            if (records[i].Type == type) return true;
        return false;
    }

    /// <summary>
    /// Finds a referral: NS records in the authority section for a zone strictly below the zone that answered and at or
    /// above the name. Records of another zone are not accepted (bailiwick).
    /// </summary>
    private static bool TryGetReferral(DnsMessage response, DnsName zone, DnsName anchor, out DnsName child, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out List<DnsRecord>? nameServers)
    {
        child = default;
        nameServers = null;
        if (response.ResponseCode != DnsResponseCode.NoError) return false;
        for (int i = 0; i < response.Answers.Count; i++)
            if (response.Answers[i].Type != DnsRecordType.RRSIG) return false;
        for (int i = 0; i < response.Authorities.Count; i++)
        {
            DnsRecord record = response.Authorities[i];
            if (record.Type != DnsRecordType.NS || record.Name == zone || !record.Name.IsSubdomainOf(zone) || !anchor.IsSubdomainOf(record.Name)) continue;
            child = record.Name;
            nameServers = [record];
            for (int j = i + 1; j < response.Authorities.Count; j++)
            {
                DnsRecord other = response.Authorities[j];
                if (other.Type == DnsRecordType.NS && other.Name == child) nameServers.Add(other);
            }
            return true;
        }
        return false;
    }

    // ----- Zones -----

    /// <summary>The closest zone at or above the name with known servers, or the root.</summary>
    private Zone FindZone(DnsName name)
    {
        long now = Now;
        DnsEmergencyCache? emergency = _options.Emergency is { IsForced: true } forced ? forced : null;
        for (DnsName candidate = name; !candidate.IsRoot; candidate = candidate.GetParent())
        {
            if (_zones.TryGetValue(candidate, out Zone? zone) && now < Volatile.Read(ref zone.ExpiresAt) && zone.Addresses.Length != 0)
            {
                Volatile.Write(ref zone.LastUsed, now);
                return zone;
            }
            // Forced emergency mode: the kept name servers of the zone, without a question to the servers above it.
            if (emergency is not null && emergency.TryGetDelegation(candidate, out DnsEmergencyDelegation? delegation))
            {
                emergency.CountDelegationUse();
                return UseDelegation(candidate, delegation);
            }
        }
        return _root;
    }

    /// <summary>
    /// After a failure of the servers of <paramref name="failed"/>: the zone with the kept name servers that is closest
    /// to <paramref name="anchor"/> and below the failed zone.
    /// </summary>
    private bool TryEnterEmergencyZone(DnsName anchor, Zone failed, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out Zone? zone)
    {
        zone = null;
        if (_options.Emergency is not { } emergency || !emergency.TryFindDelegation(anchor, failed.Name, out DnsName name, out DnsEmergencyDelegation? delegation)) return false;
        emergency.CountDelegationUse();
        zone = UseDelegation(name, delegation);
        return true;
    }

    /// <summary>
    /// The zone with kept name servers. A zone whose own delegation is still valid keeps its servers. The expiry is not
    /// changed: the next question tries the normal way first, unless emergency mode is forced.
    /// </summary>
    private Zone UseDelegation(DnsName name, DnsEmergencyDelegation delegation)
    {
        long now = Now;
        Zone zone = _zones.GetOrAdd(name.Clone(), CreateZone);
        Volatile.Write(ref zone.LastUsed, now);
        if (now >= Volatile.Read(ref zone.ExpiresAt) || zone.Addresses.Length == 0)
        {
            zone.NameServers = delegation.NameServers;
            zone.Addresses = delegation.Addresses;
        }
        TrimZones();
        return zone;
    }

    /// <summary>Stores a delegation from a referral and returns the zone with the addresses of its servers.</summary>
    [System.Runtime.CompilerServices.AsyncMethodBuilder(typeof(System.Runtime.CompilerServices.PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<Zone> EnterZoneAsync(DnsName child, List<DnsRecord> nameServers, DnsMessage response, Zone parent, Context context, CancellationToken cancellationToken)
    {
        long now = Now;
        uint maxTtl = _options.StepCache?.MaxTtl ?? 86_400;
        uint minTtl = uint.MaxValue;
        var nameList = new List<DnsName>(nameServers.Count);
        for (int i = 0; i < nameServers.Count; i++)
        {
            DnsRecord r = nameServers[i];
            if (r.Ttl < minTtl) minTtl = r.Ttl;
            if (r.Data is NameRecordData n && !nameList.Contains(n.Target)) nameList.Add(n.Target);
        }
        uint ttl = Math.Clamp(minTtl, 5, Math.Max(5u, maxTtl));
        DnsName[] names = [.. nameList];
        if (names.Length == 0) throw new DnsClientException($"The referral for {child} has no name server.");

        // Glue: addresses of the name servers, only for names inside the zone that answered.
        var addresses = new List<IPEndPoint>();
        CollectGlue(response.Additionals, parent.Name, names, addresses);
        CollectGlue(response.Answers, parent.Name, names, addresses);

        Zone zone = _zones.GetOrAdd(child.Clone(), CreateZone);
        Volatile.Write(ref zone.LastUsed, now);
        bool known = now < Volatile.Read(ref zone.ExpiresAt) && zone.Addresses.Length != 0;
        if (known && addresses.Count == 0)
        {
            _options.Emergency?.StoreDelegation(child, parent.Name, zone.NameServers, zone.Addresses);
            return zone;
        }
        if (addresses.Count == 0) addresses = await ResolveNameServersAsync(child, names, context, cancellationToken).ConfigureAwait(false);
        zone.NameServers = names;
        zone.Addresses = [.. addresses];
        Volatile.Write(ref zone.ExpiresAt, now + ttl * 1000L);
        _options.Emergency?.StoreDelegation(child, parent.Name, names, zone.Addresses);
        TrimZones();
        return zone;
    }

    private void CollectGlue(List<DnsRecord> records, DnsName parentName, DnsName[] names, List<IPEndPoint> addresses)
    {
        for (int i = 0; i < records.Count; i++)
        {
            DnsRecord record = records[i];
            if (!record.Name.IsSubdomainOf(parentName) || Array.IndexOf(names, record.Name) < 0) continue;
            IPEndPoint? endPoint = record.Data switch
            {
                ARecordData a => new IPEndPoint(a.Address, 53),
                AaaaRecordData aaaa => new IPEndPoint(aaaa.Address, 53),
                _ => null,
            };
            if (endPoint is not null && UsesFamily(endPoint) && !addresses.Contains(endPoint)) addresses.Add(endPoint);
        }
    }

    /// <summary>Looks up the addresses of the name servers of a glueless delegation until one has an address.</summary>
    [System.Runtime.CompilerServices.AsyncMethodBuilder(typeof(System.Runtime.CompilerServices.PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<List<IPEndPoint>> ResolveNameServersAsync(DnsName zone, DnsName[] names, Context context, CancellationToken cancellationToken)
    {
        if (context.GluelessDepth >= _options.MaxGluelessDepth)
            throw new DnsClientException($"The name servers of {zone} need more than {_options.MaxGluelessDepth} nested address lookups.");
        var addresses = new List<IPEndPoint>();
        DnsClientException? failure = null;
        context.GluelessDepth++;
        try
        {
            foreach (DnsName name in names)
            {
                // A name server inside the zone itself needs glue; without it the lookup would loop.
                if (name.IsSubdomainOf(zone) || !context.Resolving.Add(name)) continue;
                try
                {
                    DnsRecordType[] queryTypes = _options.UseIPv6 ? AddressTypesV4V6 : AddressTypesV4;
                    foreach (DnsRecordType type in queryTypes)
                    {
                        Resolution result = await ResolveAsync(name, type, context, cancellationToken).ConfigureAwait(false);
                        foreach (DnsRecord record in result.Answers)
                        {
                            if (record.Data is ARecordData a) addresses.Add(new IPEndPoint(a.Address, 53));
                            else if (record.Data is AaaaRecordData aaaa) addresses.Add(new IPEndPoint(aaaa.Address, 53));
                        }
                    }
                }
                catch (DnsClientException e)
                {
                    failure = e;
                }
                finally
                {
                    context.Resolving.Remove(name);
                }
                if (addresses.Count != 0) break;
            }
        }
        finally
        {
            context.GluelessDepth--;
        }
        if (addresses.Count == 0)
            throw new DnsClientException($"No address of a name server of {zone} is known{(failure is null ? "" : ": " + failure.Message)}.", failure);
        return addresses;
    }

    /// <summary>Sends one step query to the servers of a zone through the shared partitioned step cache.</summary>
    [System.Runtime.CompilerServices.AsyncMethodBuilder(typeof(System.Runtime.CompilerServices.PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<DnsMessage> QueryZoneAsync(Zone zone, DnsName name, DnsRecordType type, Context context, CancellationToken cancellationToken)
    {
        if (++context.Queries > _options.MaxQueriesPerRequest)
            throw new DnsClientException($"The resolution needs more than {_options.MaxQueriesPerRequest} queries.");
        Interlocked.Increment(ref _stepQueries);
        Volatile.Write(ref zone.LastUsed, Now);
        byte[] query = ArrayPool<byte>.Shared.Rent(DnsQuery.MaxLength);
        byte[] response = ArrayPool<byte>.Shared.Rent(DnsMessage.MaxLength);
        try
        {
            int queryLength = DnsQuery.Write(query, name, type, recursionDesired: false, dnssecOk: context.DnssecOk);
            int length = 0;
            CachingDnsClient? stepCache = _stepCache;
            if (stepCache is not null)
                length = stepCache.TryGetCachedPartitioned(zone.Id, query.AsSpan(0, queryLength), response);

            if (length == 0)
            {
                try
                {
                    length = await QueryZoneServersAsync(zone, query.AsMemory(0, queryLength), response, cancellationToken).ConfigureAwait(false);
                    if (stepCache is not null)
                    {
                        if (CachingDnsClient.IsServerFailure(response.AsSpan(0, length)))
                        {
                            int stale = stepCache.TryGetStalePartitioned(zone.Id, query.AsSpan(0, queryLength), response);
                            if (stale > 0) length = stale;
                        }
                        else
                        {
                            stepCache.StorePartitioned(zone.Id, query.AsSpan(0, queryLength), response.AsSpan(0, length));
                        }
                    }
                }
                catch (DnsClientException) when (!cancellationToken.IsCancellationRequested && stepCache is not null)
                {
                    int stale = stepCache.TryGetStalePartitioned(zone.Id, query.AsSpan(0, queryLength), response);
                    if (stale > 0) length = stale;
                    else throw;
                }
            }

            if (!DnsMessage.TryParse(response.AsSpan(0, length), out DnsMessage? message))
                throw new DnsClientException($"A name server of {Display(zone.Name)} sent a response that is not valid.");
            if (message.IsTruncated) throw new DnsClientException($"The response of a name server of {Display(zone.Name)} is truncated.");
            return message;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(query);
            ArrayPool<byte>.Shared.Return(response);
        }
    }

    /// <summary>Sends a step query directly to the servers of one zone, the fastest first.</summary>
    [System.Runtime.CompilerServices.AsyncMethodBuilder(typeof(System.Runtime.CompilerServices.PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<int> QueryZoneServersAsync(Zone zone, ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _serverQueries);
        IPEndPoint[] addresses = zone.Addresses;
        if (addresses.Length == 0) throw new DnsClientException($"No address of a name server of {Display(zone.Name)} is known.");
        int tries = Math.Min(addresses.Length, Math.Max(1, _options.MaxServersPerStep));
        bool useBitmask = addresses.Length <= 64;
        IPEndPoint[]? ordered = useBitmask ? null : Order(addresses);
        ulong tried = 0;
        DnsClientException? failure = null;
        for (int i = 0; i < tries; i++)
        {
            IPEndPoint server;
            if (useBitmask)
            {
                int idx = PickFastestUntried(addresses, tried);
                tried |= 1UL << idx;
                server = addresses[idx];
            }
            else
            {
                server = ordered![i];
            }
            long start = Stopwatch.GetTimestamp();
            try
            {
                int length = await GetTransport(server).QueryAsync(query, responseBuffer, cancellationToken).ConfigureAwait(false);
                RecordTime(server, Stopwatch.GetElapsedTime(start).TotalMilliseconds);
                var code = (DnsResponseCode)(responseBuffer.Span[3] & 0x0F);
                if (code is DnsResponseCode.ServerFailure or DnsResponseCode.NotImplemented or DnsResponseCode.Refused)
                {
                    failure = new DnsClientException($"The name server {server} of {Display(zone.Name)} answered {code.ToMnemonic()}.");
                    continue;
                }
                return length;
            }
            catch (DnsClientException e)
            {
                RecordTime(server, _options.Timeout.TotalMilliseconds * 2);
                failure = e;
            }
        }
        throw failure ?? new DnsClientException($"No name server of {Display(zone.Name)} answered.");
    }

    private int PickFastestUntried(IPEndPoint[] servers, ulong tried)
    {
        int bestIdx = -1;
        double bestTime = double.PositiveInfinity;
        for (int i = 0; i < servers.Length; i++)
        {
            if ((tried & (1UL << i)) != 0) continue;
            double time = _serverTimes.TryGetValue(servers[i], out double known) ? known : Random.Shared.NextDouble() * 5;
            if (time < bestTime || bestIdx < 0)
            {
                bestTime = time;
                bestIdx = i;
            }
        }
        return bestIdx;
    }

    /// <summary>Removes older zones when there are too many, using a sampled timestamp cutoff to avoid sorting the whole table.</summary>
    private void TrimZones()
    {
        int max = Math.Max(16, _options.MaxZones);
        if (_zones.Count <= max || Interlocked.Exchange(ref _trimming, 1) != 0) return;
        try
        {
            int target = max - Math.Max(1, max / 10);
            Span<long> sample = stackalloc long[64];
            int sampleCount = 0;
            foreach (KeyValuePair<DnsName, Zone> pair in _zones)
            {
                sample[sampleCount++] = Volatile.Read(ref pair.Value.LastUsed);
                if (sampleCount == sample.Length) break;
            }
            if (sampleCount == 0) return;
            sample[..sampleCount].Sort();
            long cutoff = sample[Math.Max(0, sampleCount / 5)];

            foreach (KeyValuePair<DnsName, Zone> pair in _zones)
            {
                if (_zones.Count <= target) return;
                if (Volatile.Read(ref pair.Value.LastUsed) <= cutoff)
                    _zones.TryRemove(pair);
            }
            // Fallback pass if timestamps were all equal or clustered above the sample cutoff.
            foreach (KeyValuePair<DnsName, Zone> pair in _zones)
            {
                if (_zones.Count <= target) return;
                _zones.TryRemove(pair);
            }
        }
        finally
        {
            Volatile.Write(ref _trimming, 0);
        }
    }

    // ----- Servers -----

    private IDnsClient GetTransport(IPEndPoint server)
    {
        long now = Now;
        if (!_transports.TryGetValue(server, out Transport? transport))
        {
            transport = _transports.GetOrAdd(server, endPoint => new Transport(_options.TransportFactory?.Invoke(endPoint) ?? CreateTransport(endPoint)));
            if (_transports.Count > MaxTransports) TrimTransports(now);
        }
        Volatile.Write(ref transport.LastUsed, now);
        return transport.Client;
    }

    private IDnsClient CreateTransport(IPEndPoint server)
    {
        var options = new DnsClientOptions
        {
            Timeout = _options.Timeout,
            Attempts = 1,
            FailoverOnServerFailure = false,
            MaxConcurrentQueriesPerServer = 64,
            MaxTcpConnectionsPerServer = 4,
        };
        options.Servers.Add(new DnsServerAddress(server));
        return new DnsClient(options);
    }

    /// <summary>Disposes the transports that were not used for a minute, after the queries that still use them have ended.</summary>
    private void TrimTransports(long now)
    {
        var removed = new List<IDnsClient>();
        foreach (KeyValuePair<IPEndPoint, Transport> pair in _transports)
        {
            if (now - Volatile.Read(ref pair.Value.LastUsed) > 60_000 && _transports.TryRemove(pair))
            {
                _serverTimes.TryRemove(pair.Key, out _);
                removed.Add(pair.Value.Client);
            }
        }
        if (_serverTimes.Count > MaxTransports * 2)
        {
            foreach (KeyValuePair<IPEndPoint, double> pair in _serverTimes)
                if (!_transports.ContainsKey(pair.Key)) _serverTimes.TryRemove(pair.Key, out _);
        }
        if (removed.Count == 0) return;
        _ = Task.Run(async () =>
        {
            await Task.Delay(TimeSpan.FromSeconds(30)).ConfigureAwait(false);
            foreach (IDnsClient client in removed) await client.DisposeAsync().ConfigureAwait(false);
        });
    }

    /// <summary>Updates the smoothed response time of a server. A failure counts as twice the timeout.</summary>
    private void RecordTime(IPEndPoint server, double milliseconds)
        => _serverTimes.AddOrUpdate(server, static (_, ms) => ms, static (_, old, ms) => old * 0.7 + ms * 0.3, milliseconds);

    /// <summary>The servers by smoothed response time; a server without a time gets a small random time, so that each is tried.</summary>
    private IPEndPoint[] Order(IPEndPoint[] servers)
    {
        if (servers.Length <= 1) return servers;
        var keys = new double[servers.Length];
        for (int i = 0; i < servers.Length; i++)
            keys[i] = _serverTimes.TryGetValue(servers[i], out double time) ? time : Random.Shared.NextDouble() * 5;
        IPEndPoint[] ordered = [.. servers];
        Array.Sort(keys, ordered);
        return ordered;
    }

    // ----- Cache control -----

    /// <summary>Removes all delegations and the entries of the step cache. The root servers stay.</summary>
    public void Clear()
    {
        _stepCache?.Clear();
        _zones.Clear();
    }

    /// <summary>
    /// Removes the step cache entries of the names that match the pattern, and the delegations of the zones whose name
    /// matches. "*" removes everything (but the root servers).
    /// </summary>
    /// <returns>The number of removed entries and delegations.</returns>
    public int Remove(DnsNamePattern pattern)
    {
        ArgumentNullException.ThrowIfNull(pattern);
        if (pattern.MatchesAll)
        {
            int total = (_stepCache?.Count ?? 0) + _zones.Count;
            Clear();
            return total;
        }
        int removed = _stepCache?.Remove(pattern) ?? 0;
        foreach (KeyValuePair<DnsName, Zone> pair in _zones)
        {
            if (pattern.IsMatch(pair.Key) && _zones.TryRemove(pair))
            {
                removed++;
                removed += _stepCache?.RemovePartition(pair.Value.Id) ?? 0;
            }
        }
        return removed;
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed) return;
        _disposed = true;
        if (_stepCache is not null) await _stepCache.DisposeAsync().ConfigureAwait(false);
        _zones.Clear();
        foreach (Transport transport in _transports.Values) await transport.Client.DisposeAsync().ConfigureAwait(false);
        _transports.Clear();
        _serverTimes.Clear();
    }
}
