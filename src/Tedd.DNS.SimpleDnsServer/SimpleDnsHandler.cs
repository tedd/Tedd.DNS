using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using Tedd.DNS.Client;
using Tedd.DNS.Server;

namespace Tedd.DNS.SimpleDnsServer;

/// <summary>
/// Answers from local records where a name matches, and forwards all other requests to the upstream client.
/// Both paths work on the request and response buffers of the server: the local path completes synchronously
/// without allocation, and the forward path receives the upstream response directly into the response buffer.
/// </summary>
public sealed class SimpleDnsHandler : IDnsRequestHandler
{
    /// <summary>Compares lower-case wire-format names by content and permits lookups with a span.</summary>
    private sealed class NameKeyComparer : IEqualityComparer<byte[]>, IAlternateEqualityComparer<ReadOnlySpan<byte>, byte[]>
    {
        public bool Equals(byte[]? x, byte[]? y) => x.AsSpan().SequenceEqual(y);
        public int GetHashCode([DisallowNull] byte[] obj) => GetHashCode(obj.AsSpan());
        public bool Equals(ReadOnlySpan<byte> alternate, byte[] other) => alternate.SequenceEqual(other);
        public byte[] Create(ReadOnlySpan<byte> alternate) => alternate.ToArray();

        public int GetHashCode(ReadOnlySpan<byte> alternate)
        {
            var hash = new HashCode();
            hash.AddBytes(alternate);
            return hash.ToHashCode();
        }
    }

    private readonly IDnsClient _upstream;
    private readonly Dictionary<byte[], DnsRecord[]> _records;
    private readonly Dictionary<byte[], DnsRecord[]>.AlternateLookup<ReadOnlySpan<byte>> _lookup;
    private long _local, _forwarded, _failed;

    public SimpleDnsHandler(IDnsClient upstream, IEnumerable<DnsRecord> localRecords)
    {
        _upstream = upstream;
        _records = localRecords
            .GroupBy(r => r.Name)
            .ToDictionary(g => g.Key.ToLowerInvariant().Wire.ToArray(), g => g.ToArray(), new NameKeyComparer());
        _lookup = _records.GetAlternateLookup<ReadOnlySpan<byte>>();
    }

    public long LocalAnswers => Interlocked.Read(ref _local);
    public long ForwardedAnswers => Interlocked.Read(ref _forwarded);
    public long FailedForwards => Interlocked.Read(ref _failed);
    public int LocalNameCount => _records.Count;

    public ValueTask<int> HandleAsync(DnsRequestContext context, Memory<byte> request, Memory<byte> response, CancellationToken cancellationToken)
    {
        if (!DnsHeader.TryRead(request.Span, out DnsHeader header)) return new ValueTask<int>(0);
        if (header.OpCode != DnsOpCode.Query)
            return new ValueTask<int>(DnsResponses.WriteEmpty(request.Span, response.Span, DnsResponseCode.NotImplemented));
        if (header.QuestionCount != 1)
            return new ValueTask<int>(DnsResponses.WriteEmpty(request.Span, response.Span, DnsResponseCode.FormatError));

        if (_records.Count != 0)
        {
            int length = TryAnswerLocally(request.Span, response.Span, header);
            if (length != 0)
            {
                Interlocked.Increment(ref _local);
                return new ValueTask<int>(length);
            }
        }
        return ForwardAsync(request, response, cancellationToken);
    }

    /// <summary>Writes a response from the local records. Returns 0 if no local record has the question name.</summary>
    private int TryAnswerLocally(ReadOnlySpan<byte> request, Span<byte> response, in DnsHeader header)
    {
        if (!DnsMessageInfo.TryGetQuestion(request, out DnsQuestionView question)) return DnsResponses.WriteEmpty(request, response, DnsResponseCode.FormatError);
        Span<byte> name = stackalloc byte[DnsName.MaxWireLength];
        if (!question.TryGetName(name, out int nameLength)) return DnsResponses.WriteEmpty(request, response, DnsResponseCode.FormatError);
        Span<byte> key = stackalloc byte[nameLength];
        DnsNameWire.ToLower(name[..nameLength], key);
        if (!_lookup.TryGetValue(key, out DnsRecord[]? records)) return 0;

        DnsMessageWriter writer = DnsMessageWriter.CreateResponse(response, header, DnsResponseCode.NoError,
            DnsHeaderFlags.AuthoritativeAnswer | DnsHeaderFlags.RecursionAvailable);
        bool hasEdns = DnsMessageInfo.TryGetEdns(request, out DnsEdnsView edns);
        if (hasEdns) writer.Reserve(11);
        writer.TryAddQuestion(name[..nameLength], question.Type, question.Class);

        // Follow CNAME records inside the local data. Eight links are enough for every sane configuration.
        DnsRecord[]? current = records;
        Span<byte> target = stackalloc byte[DnsName.MaxWireLength];
        for (int hop = 0; hop < 8 && current is not null; hop++)
        {
            DnsRecord? alias = null;
            bool matched = false;
            foreach (DnsRecord record in current)
            {
                if (record.Class != question.Class && question.Class != DnsClass.Any) continue;
                if (record.Type == question.Type || question.Type == DnsRecordType.ANY)
                {
                    writer.TryAddRecord(DnsSection.Answer, record);
                    matched = true;
                }
                else if (record.Type == DnsRecordType.CNAME) alias = record;
            }
            if (matched || alias is null) break;
            writer.TryAddRecord(DnsSection.Answer, alias);
            DnsName targetName = ((NameRecordData)alias.Data).Target;
            DnsNameWire.ToLower(targetName.Wire, target);
            current = _lookup.TryGetValue(target[..targetName.WireLength], out DnsRecord[]? next) ? next : null;
        }

        if (hasEdns)
        {
            writer.Release(11);
            writer.TryAddOpt(DnsEdns.DefaultUdpPayloadSize, 0, edns.DnssecOk);
        }
        return writer.Complete();
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<int> ForwardAsync(Memory<byte> request, Memory<byte> response, CancellationToken cancellationToken)
    {
        try
        {
            int length = await _upstream.ForwardAsync(request, response, cancellationToken).ConfigureAwait(false);
            Interlocked.Increment(ref _forwarded);
            return length;
        }
        catch (DnsClientException)
        {
            Interlocked.Increment(ref _failed);
            return DnsResponses.WriteEmpty(request.Span, response.Span, DnsResponseCode.ServerFailure);
        }
    }
}
