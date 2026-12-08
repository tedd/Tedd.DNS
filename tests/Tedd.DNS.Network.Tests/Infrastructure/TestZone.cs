using System.Collections.Concurrent;
using System.Net;

namespace Tedd.DNS.Network.Tests.Infrastructure;

/// <summary>What a handler saw for one request. The server reuses its context object, so the values are copied.</summary>
public sealed record RequestSnapshot(string Name, DnsRecordType Type, ushort Id, IPEndPoint Remote, IPEndPoint Local,
    DnsTransportProtocol Protocol, bool HasServer, int ResponseBufferLength, bool DnssecOk);

/// <summary>
/// A deterministic authoritative handler for the zone "test." and the loopback reverse names.
/// Special names: throw.test (throws synchronously), throwasync.test (throws after a wait), drop.test (no response),
/// slow.test (answers after <see cref="SlowDelay"/>), big.test (a TXT set larger than every UDP limit).
/// </summary>
public sealed class TestZone : IDnsRequestHandler
{
    public const string HostAddress = "192.0.2.10";
    public const string HostAddress6 = "2001:db8::10";
    public const string TtlAddress = "192.0.2.20";
    public const uint DefaultTtl = 300;
    public const uint TtlRecordTtl = 100;
    public const uint SoaSerial = 2026120801;
    public const uint SoaMinimum = 60;
    public const int BigRecordCount = 40;
    public const string HandlerFailureMessage = "The test handler failed on purpose.";

    private static readonly DnsName s_zone = DnsName.Parse("test");
    private static readonly DnsRecord s_soa = new(s_zone, 3600,
        new SoaRecordData(DnsName.Parse("ns1.test"), DnsName.Parse("hostmaster.test"), SoaSerial, 7200, 3600, 1209600, SoaMinimum));

    private readonly Dictionary<DnsName, List<DnsRecord>> _records = [];
    private readonly ConcurrentDictionary<string, int> _callsByName = new(StringComparer.OrdinalIgnoreCase);
    private long _calls;

    public TestZone()
    {
        Add("host.test", new ARecordData(IPAddress.Parse(HostAddress)));
        Add("host.test", new AaaaRecordData(IPAddress.Parse(HostAddress6)));
        Add("host.test", new MxRecordData(10, DnsName.Parse("mail.test")));
        Add("host.test", new TextRecordData("hello world"));
        Add("mail.test", new ARecordData(IPAddress.Parse("192.0.2.25")));
        Add("_sip._tcp.test", new SrvRecordData(1, 2, 5060, DnsName.Parse("sip.test")));
        Add("www.test", new NameRecordData(DnsRecordType.CNAME, DnsName.Parse("host.test")));
        _records[s_zone] = [s_soa];
        Add("test", new NameRecordData(DnsRecordType.NS, DnsName.Parse("ns1.test")));
        Add("test", new NameRecordData(DnsRecordType.NS, DnsName.Parse("ns2.test")));
        Add("10.2.0.192.in-addr.arpa", new NameRecordData(DnsRecordType.PTR, DnsName.Parse("host.test")));
        Add("ttl.test", new ARecordData(IPAddress.Parse(TtlAddress)), TtlRecordTtl);
        Add("slow.test", new ARecordData(IPAddress.Parse("192.0.2.30")));
        // nslookup asks for the name of its server before every query.
        Add(DnsClientExtensions.GetReverseName(IPAddress.Loopback).ToString(), new NameRecordData(DnsRecordType.PTR, DnsName.Parse("localhost")));
        Add(DnsClientExtensions.GetReverseName(IPAddress.IPv6Loopback).ToString(), new NameRecordData(DnsRecordType.PTR, DnsName.Parse("localhost")));
        for (int i = 0; i < BigRecordCount; i++) Add("big.test", new TextRecordData(BigText(i)));
    }

    /// <summary>The text of TXT record <paramref name="index"/> of big.test: 60 characters.</summary>
    public static string BigText(int index) => $"chunk-{index:D2}-".PadRight(60, (char)('a' + index % 26));

    /// <summary>The wait before the answer for slow.test.</summary>
    public TimeSpan SlowDelay { get; set; } = TimeSpan.FromMilliseconds(150);

    /// <summary>All requests that had a parsable question, in order of arrival.</summary>
    public ConcurrentQueue<RequestSnapshot> Requests { get; } = new();

    /// <summary>The number of handler calls, including calls for malformed requests.</summary>
    public long Calls => Interlocked.Read(ref _calls);

    public int CallsFor(string name) => _callsByName.TryGetValue(name, out int count) ? count : 0;

    private void Add(string name, DnsRecordData data, uint ttl = DefaultTtl)
    {
        DnsName owner = DnsName.Parse(name);
        if (!_records.TryGetValue(owner, out List<DnsRecord>? list)) _records[owner] = list = [];
        list.Add(new DnsRecord(owner, ttl, data));
    }

    public ValueTask<int> HandleAsync(DnsRequestContext context, Memory<byte> request, Memory<byte> response, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _calls);
        if (!DnsMessage.TryParse(request.Span, out DnsMessage? message) || message.Questions.Count != 1)
            return new ValueTask<int>(DnsResponses.WriteEmpty(request.Span, response.Span, DnsResponseCode.FormatError));

        DnsQuestion question = message.Questions[0];
        string name = question.Name.ToString().ToLowerInvariant();
        _callsByName.AddOrUpdate(name, 1, static (_, count) => count + 1);
        Requests.Enqueue(new RequestSnapshot(name, question.Type, message.Id, context.RemoteEndPoint.ToIPEndPoint(), context.LocalEndPoint.ToIPEndPoint(),
            context.Protocol, context.Server is not null, response.Length, message.Edns?.DnssecOk ?? false));

        return name switch
        {
            "throw.test" => throw new InvalidOperationException(HandlerFailureMessage),
            "throwasync.test" => ThrowLaterAsync(),
            "drop.test" => new ValueTask<int>(0),
            "slow.test" => AnswerLaterAsync(message, response, cancellationToken),
            _ => new ValueTask<int>(Answer(message).Write(response.Span)),
        };
    }

    private static async ValueTask<int> ThrowLaterAsync()
    {
        await Task.Yield();
        throw new InvalidOperationException(HandlerFailureMessage);
    }

    private async ValueTask<int> AnswerLaterAsync(DnsMessage request, Memory<byte> response, CancellationToken cancellationToken)
    {
        await Task.Delay(SlowDelay, cancellationToken).ConfigureAwait(false);
        return Answer(request).Write(response.Span);
    }

    private DnsMessage Answer(DnsMessage request)
    {
        DnsQuestion question = request.Questions[0];
        DnsMessage reply = DnsMessage.CreateResponse(request);
        reply.IsAuthoritative = true;
        reply.RecursionAvailable = true;

        if (!_records.TryGetValue(question.Name, out List<DnsRecord>? records))
        {
            reply.ResponseCode = DnsResponseCode.NameError;
            reply.Authorities.Add(s_soa);
            return reply;
        }
        // One CNAME link is enough for this zone.
        for (int hop = 0; hop < 2 && records is not null; hop++)
        {
            DnsRecord? alias = null;
            bool matched = false;
            foreach (DnsRecord record in records)
            {
                if (record.Type == question.Type || question.Type == DnsRecordType.ANY)
                {
                    reply.Answers.Add(record);
                    matched = true;
                }
                else if (record.Type == DnsRecordType.CNAME) alias = record;
            }
            if (matched || alias is null) break;
            reply.Answers.Add(alias);
            records = _records.GetValueOrDefault(((NameRecordData)alias.Data).Target);
        }
        if (reply.Answers.Count == 0) reply.Authorities.Add(s_soa);
        return reply;
    }
}

/// <summary>
/// A buffer-level handler that allocates nothing: the name "q&lt;n&gt;.anything" has the A record 10.x.y.z where
/// x.y.z are the low 24 bits of n. All other names have 192.0.2.1.
/// </summary>
public sealed class FastHandler : IDnsRequestHandler
{
    private long _calls;

    public long Calls => Interlocked.Read(ref _calls);

    public static IPAddress AddressFor(int n) => new([10, (byte)(n >> 16), (byte)(n >> 8), (byte)n]);

    public ValueTask<int> HandleAsync(DnsRequestContext context, Memory<byte> request, Memory<byte> response, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _calls);
        ReadOnlySpan<byte> message = request.Span;
        Span<byte> address = [192, 0, 2, 1];
        if (message.Length > DnsHeader.Size + 2)
        {
            int labelLength = message[DnsHeader.Size];
            ReadOnlySpan<byte> label = labelLength <= 63 && DnsHeader.Size + 1 + labelLength <= message.Length
                ? message.Slice(DnsHeader.Size + 1, labelLength) : default;
            if (label.Length > 1 && label[0] == (byte)'q')
            {
                uint n = 0;
                bool numeric = true;
                foreach (byte c in label[1..])
                {
                    if (c is < (byte)'0' or > (byte)'9')
                    {
                        numeric = false;
                        break;
                    }
                    n = n * 10 + (uint)(c - '0');
                }
                if (numeric)
                {
                    address[0] = 10;
                    address[1] = (byte)(n >> 16);
                    address[2] = (byte)(n >> 8);
                    address[3] = (byte)n;
                }
            }
        }
        return new ValueTask<int>(DnsResponses.WriteAddresses(message, response.Span, address, 4, 60));
    }
}
