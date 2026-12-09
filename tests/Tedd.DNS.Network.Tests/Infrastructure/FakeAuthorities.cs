using System.Collections.Concurrent;
using System.Net;

namespace Tedd.DNS.Network.Tests.Infrastructure;

/// <summary>A zone of a fake authoritative server. With a key, the server signs its answers and proves absence with NSEC.</summary>
public sealed class FakeZone
{
    public FakeZone(string apex, DnssecSigningKey? key = null)
    {
        Apex = DnsName.Parse(apex);
        Key = key;
        string origin = Apex.IsRoot ? "." : Apex.ToString(true);
        Add($"{origin} 3600 IN SOA ns.invalid. hostmaster.invalid. 1 3600 600 86400 300");
    }

    public DnsName Apex { get; }
    public DnssecSigningKey? Key { get; set; }
    public List<DnsRecord> Records { get; } = [];

    public FakeZone Add(string text)
    {
        Records.Add(DnsRecord.Parse(text));
        return this;
    }

    /// <summary>Adds the DS record of a signed child zone.</summary>
    public FakeZone AddDs(FakeZone child, DnssecSigningKey? key = null)
    {
        DsRecordData ds = Dnssec.CreateDs(child.Apex, (key ?? child.Key!).PublicKey);
        Records.Add(new DnsRecord(child.Apex, 3600, ds));
        return this;
    }
}

/// <summary>
/// Fake authoritative servers in memory, for <see cref="RecursiveDnsClientOptions.TransportFactory"/>. Each address
/// serves some zones and logs each question.
/// </summary>
public sealed class FakeAuthorities
{
    public sealed record Query(IPAddress Server, DnsName Name, DnsRecordType Type, bool DnssecOk);

    private readonly ConcurrentDictionary<IPAddress, List<FakeZone>> _servers = new();

    public ConcurrentQueue<Query> Log { get; } = new();

    /// <summary>Addresses that do not answer: each query to them times out.</summary>
    public HashSet<IPAddress> Down { get; } = [];

    public FakeAuthorities Serve(string address, params FakeZone[] zones)
    {
        _servers.GetOrAdd(IPAddress.Parse(address), _ => []).AddRange(zones);
        return this;
    }

    public IDnsClient CreateTransport(IPEndPoint endPoint) => new Transport(this, endPoint.Address);

    public int Count(string server, string name, DnsRecordType type)
        => Log.Count(q => q.Server.Equals(IPAddress.Parse(server)) && q.Name == DnsName.Parse(name) && q.Type == type);

    public int CountTo(string server) => Log.Count(q => q.Server.Equals(IPAddress.Parse(server)));

    private sealed class Transport(FakeAuthorities owner, IPAddress address) : IDnsClient
    {
        public ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
        {
            DnsMessage request = DnsMessage.Parse(query.Span);
            DnsQuestion q = request.Questions[0];
            bool dnssecOk = request.Edns?.DnssecOk == true;
            owner.Log.Enqueue(new Query(address, q.Name, q.Type, dnssecOk));
            if (owner.Down.Contains(address)) throw new DnsTimeoutException(address.ToString());
            if (request.RecursionDesired) throw new InvalidOperationException("A recursive resolver must not send RD to an authoritative server.");
            DnsMessage response = owner._servers.TryGetValue(address, out List<FakeZone>? zones)
                ? Answer(request, zones, dnssecOk)
                : DnsMessage.CreateResponse(request, DnsResponseCode.Refused);
            response.RecursionDesired = false;
            return ValueTask.FromResult(response.Write(responseBuffer.Span));
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private static readonly DateTimeOffset s_inception = DateTimeOffset.UtcNow.AddHours(-1);
    private static readonly DateTimeOffset s_expiration = DateTimeOffset.UtcNow.AddDays(2);

    private static IEnumerable<DnsRecord> Signed(FakeZone zone, List<DnsRecord> set, bool dnssecOk)
    {
        if (set.Count == 0) return set;
        if (!dnssecOk || zone.Key is null) return set;
        DnsRecord signature;
        lock (zone.Key) signature = zone.Key.Sign(set, zone.Apex, s_inception, s_expiration);
        return [.. set, signature];
    }

    private static DnsMessage Answer(DnsMessage request, List<FakeZone> zones, bool dnssecOk)
    {
        DnsQuestion q = request.Questions[0];
        FakeZone? zone = zones.Where(z => q.Name.IsSubdomainOf(z.Apex)).OrderByDescending(z => z.Apex.LabelCount).FirstOrDefault();
        if (zone is null) return DnsMessage.CreateResponse(request, DnsResponseCode.Refused);
        var response = DnsMessage.CreateResponse(request);
        response.IsAuthoritative = true;

        // A delegation at or above the name (the DS record of the cut itself is answered here, at the parent).
        DnsName? cut = zone.Records.Where(r => r.Type == DnsRecordType.NS && r.Name != zone.Apex && q.Name.IsSubdomainOf(r.Name))
            .Select(r => (DnsName?)r.Name).OrderBy(n => n!.Value.LabelCount).FirstOrDefault();
        if (cut is { } c && !(q.Type == DnsRecordType.DS && q.Name == c))
        {
            response.IsAuthoritative = false;
            List<DnsRecord> ns = zone.Records.FindAll(r => r.Type == DnsRecordType.NS && r.Name == c);
            response.Authorities.AddRange(ns);
            if (dnssecOk && zone.Key is not null)
            {
                List<DnsRecord> ds = zone.Records.FindAll(r => r.Type == DnsRecordType.DS && r.Name == c);
                response.Authorities.AddRange(ds.Count != 0 ? Signed(zone, ds, true) : Signed(zone, [Nsec(zone, c)], true));
            }
            foreach (DnsRecord record in ns)
            {
                DnsName target = ((NameRecordData)record.Data).Target;
                response.Additionals.AddRange(zone.Records.FindAll(r => r.Name == target && r.Type is DnsRecordType.A or DnsRecordType.AAAA));
            }
            return response;
        }

        List<DnsRecord> data = Authoritative(zone).FindAll(r => r.Name == q.Name);
        List<DnsRecord> match = q.Type == DnsRecordType.DNSKEY && q.Name == zone.Apex && zone.Key is not null
            ? [new DnsRecord(zone.Apex, 3600, zone.Key.PublicKey)]
            : data.FindAll(r => r.Type == q.Type);
        if (match.Count != 0)
        {
            response.Answers.AddRange(Signed(zone, match, dnssecOk));
            return response;
        }
        List<DnsRecord> cname = data.FindAll(r => r.Type == DnsRecordType.CNAME);
        if (cname.Count != 0)
        {
            response.Answers.AddRange(Signed(zone, cname, dnssecOk));
            return response;
        }
        bool exists = data.Count != 0 || Authoritative(zone).Exists(r => r.Name != q.Name && r.Name.IsSubdomainOf(q.Name));
        if (!exists) response.ResponseCode = DnsResponseCode.NameError;
        response.Authorities.AddRange(Signed(zone, zone.Records.FindAll(r => r.Type == DnsRecordType.SOA), dnssecOk));
        if (dnssecOk && zone.Key is not null) response.Authorities.AddRange(Signed(zone, [Nsec(zone, q.Name)], true));
        return response;
    }

    /// <summary>The records of the zone without the glue below its delegations.</summary>
    private static List<DnsRecord> Authoritative(FakeZone zone)
    {
        List<DnsName> cuts = [.. zone.Records.Where(r => r.Type == DnsRecordType.NS && r.Name != zone.Apex).Select(r => r.Name)];
        return zone.Records.FindAll(r => !cuts.Exists(c => r.Name.IsSubdomainOf(c) && !(r.Name == c && r.Type is DnsRecordType.NS or DnsRecordType.DS)));
    }

    /// <summary>The NSEC record at the name if it exists, else the record that covers it.</summary>
    private static DnsRecord Nsec(FakeZone zone, DnsName name)
    {
        List<DnsName> owners = [.. Authoritative(zone).Select(r => r.Name).Distinct()];
        owners.Sort((a, b) => a.CompareTo(b));
        int index = owners.FindLastIndex(o => o.CompareTo(name) <= 0);
        if (index < 0) index = owners.Count - 1;
        DnsName owner = owners[index];
        DnsName next = owners[(index + 1) % owners.Count];
        var types = Authoritative(zone).Where(r => r.Name == owner).Select(r => r.Type).Distinct().ToList();
        if (owner == zone.Apex && zone.Key is not null) types.Add(DnsRecordType.DNSKEY);
        types.Add(DnsRecordType.NSEC);
        types.Add(DnsRecordType.RRSIG);
        return new DnsRecord(owner, 300, new NsecRecordData(next, [.. types.Distinct().OrderBy(t => (int)t)]));
    }
}
