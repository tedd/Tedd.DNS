using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Text;

namespace Tedd.DNS.Server.Mdns;

/// <summary>Describes a DNS-SD (RFC 6763) service advertised by <see cref="MdnsRecordResponder"/>.</summary>
public sealed class MdnsServiceDefinition
{
    /// <summary>Human-readable service instance label, for example <c>"My NAS"</c>.</summary>
    public required string InstanceName { get; init; }

    /// <summary>Service type under <c>.local</c>, for example <c>"_http._tcp.local"</c>.</summary>
    public required string ServiceType { get; init; }

    /// <summary>Target host name under <c>.local</c>, for example <c>"nas.local"</c>.</summary>
    public required string HostName { get; init; }

    /// <summary>TCP or UDP port number of the service.</summary>
    public ushort Port { get; init; }

    /// <summary>SRV priority (default 0).</summary>
    public ushort Priority { get; init; }

    /// <summary>SRV weight (default 0).</summary>
    public ushort Weight { get; init; }

    /// <summary>Record TTL in seconds (default 120 per RFC 6762 §10).</summary>
    public uint Ttl { get; init; } = 120;

    /// <summary>Host IPv4/IPv6 addresses to register alongside the service.</summary>
    public IReadOnlyList<IPAddress> Addresses { get; init; } = [];

    /// <summary>Optional TXT key=value strings (RFC 6763 §6).</summary>
    public IReadOnlyList<string> TxtRecords { get; init; } = [];
}

/// <summary>
/// High-performance, thread-safe in-memory mDNS and DNS-SD responder.
/// Reads use an immutable snapshot array with zero locking and zero heap allocation on the request path.
/// Implements RFC 6762 cache-flush bits, Known-Answer Suppression (§7.1), legacy unicast responses (§6.7),
/// RFC 6763 additional-record inclusion (§12), unsolicited announcements, and TTL=0 goodbye packets (§10.1).
/// </summary>
public sealed class MdnsRecordResponder : IMdnsRequestHandler
{
    private const ushort CacheFlushBit = 0x8000;
    private const ushort ClassMask = 0x7FFF;
    private const uint LegacyUnicastMaxTtl = 10;
    private static readonly DnsName ServicesMetaName = DnsName.Parse("_services._dns-sd._udp.local");

    private sealed record Entry(DnsRecord Record, bool IsUnique);

    private readonly Lock _writeLock = new();
    private volatile Entry[] _entries = [];

    /// <summary>Number of records currently registered.</summary>
    public int Count => _entries.Length;

    /// <summary>Registers an arbitrary DNS record.</summary>
    /// <param name="record">The record to serve.</param>
    /// <param name="isUnique">True for unique RRsets (A, AAAA, SRV, TXT) that should carry the RFC 6762 cache-flush bit; false for shared RRsets (PTR).</param>
    public void AddRecord(DnsRecord record, bool isUnique = true)
    {
        ArgumentNullException.ThrowIfNull(record);
        lock (_writeLock)
        {
            Entry[] current = _entries;
            foreach (Entry existing in current)
            {
                if (existing.Record.Type == record.Type
                    && existing.Record.Name.Equals(record.Name)
                    && existing.Record.Data.ToString().Equals(record.Data.ToString(), StringComparison.OrdinalIgnoreCase))
                    return;
            }
            Entry[] next = new Entry[current.Length + 1];
            Array.Copy(current, next, current.Length);
            next[^1] = new Entry(record, isUnique);
            _entries = next;
        }
    }

    /// <summary>Registers a host <c>A</c> or <c>AAAA</c> record and optionally its reverse <c>PTR</c> record.</summary>
    public void AddHost(string hostName, IPAddress address, uint ttl = 120, bool addReversePtr = true)
    {
        ArgumentNullException.ThrowIfNull(address);
        DnsName name = DnsName.Parse(hostName);
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        DnsRecordData data = address.AddressFamily == AddressFamily.InterNetwork
            ? new ARecordData(address)
            : new AaaaRecordData(address);
        AddRecord(new DnsRecord(name, ttl, data), isUnique: true);

        if (addReversePtr)
        {
            DnsName reverse = GetReverseName(address);
            AddRecord(new DnsRecord(reverse, ttl, new NameRecordData(DnsRecordType.PTR, name)), isUnique: false);
        }
    }

    /// <summary>
    /// Registers all records for a DNS-SD service: <c>_services._dns-sd._udp.local</c> PTR, service type PTR,
    /// instance SRV, instance TXT, and host A/AAAA + reverse PTR records.
    /// </summary>
    public void AddService(MdnsServiceDefinition service)
    {
        ArgumentNullException.ThrowIfNull(service);
        DnsName serviceType = DnsName.Parse(service.ServiceType);
        DnsName instanceName = DnsName.Parse($"{EscapeInstanceLabel(service.InstanceName)}.{serviceType.ToString(trailingDot: false)}");
        DnsName hostName = DnsName.Parse(service.HostName);

        // Shared PTR records (no cache-flush bit).
        AddRecord(new DnsRecord(ServicesMetaName, service.Ttl, new NameRecordData(DnsRecordType.PTR, serviceType)), isUnique: false);
        AddRecord(new DnsRecord(serviceType, service.Ttl, new NameRecordData(DnsRecordType.PTR, instanceName)), isUnique: false);

        // Unique instance records (cache-flush bit set).
        AddRecord(new DnsRecord(instanceName, service.Ttl, new SrvRecordData(service.Priority, service.Weight, service.Port, hostName)), isUnique: true);
        byte[][] txtBytes = service.TxtRecords.Count == 0
            ? [[]]
            : [.. service.TxtRecords.Select(Encoding.UTF8.GetBytes)];
        AddRecord(new DnsRecord(instanceName, service.Ttl, new TextRecordData(DnsRecordType.TXT, txtBytes)), isUnique: true);

        foreach (IPAddress address in service.Addresses)
            AddHost(hostName.ToString(trailingDot: false), address, service.Ttl, addReversePtr: true);
    }

    /// <summary>Removes all records with the given owner name.</summary>
    public void RemoveRecords(DnsName name)
    {
        lock (_writeLock)
        {
            _entries = [.. _entries.Where(e => !e.Record.Name.Equals(name))];
        }
    }

    /// <summary>Removes all registered records.</summary>
    public void Clear()
    {
        lock (_writeLock) _entries = [];
    }

    /// <summary>Handles an incoming mDNS query without heap allocation.</summary>
    [SkipLocalsInit]
    public ValueTask<int> HandleAsync(MdnsRequestContext context, Memory<byte> request, Memory<byte> response, CancellationToken cancellationToken)
    {
        Entry[] entries = _entries;
        if (entries.Length == 0) return ValueTask.FromResult(0);
        if (!DnsMessageReader.TryCreate(request.Span, out DnsMessageReader reader)) return ValueTask.FromResult(0);
        if (reader.Header.IsResponse || reader.Header.OpCode != DnsOpCode.Query || reader.Header.QuestionCount == 0)
            return ValueTask.FromResult(0);

        Span<byte> matchedFlags = entries.Length <= 256 ? stackalloc byte[entries.Length] : new byte[entries.Length];
        matchedFlags.Clear();
        const byte MatchAnswer = 1;
        const byte MatchAdditional = 2;

        bool anyMatch = false;
        while (reader.TryReadQuestion(out DnsQuestionView question))
        {
            if (((ushort)question.Class & ClassMask) is not ((ushort)DnsClass.IN or 255)) continue;
            for (int i = 0; i < entries.Length; i++)
            {
                DnsRecord rec = entries[i].Record;
                if (question.Type != rec.Type && question.Type != DnsRecordType.ANY) continue;
                if (!question.NameEquals(rec.Name.Wire)) continue;
                matchedFlags[i] = MatchAnswer;
                anyMatch = true;
            }
        }
        if (reader.IsMalformed || !anyMatch) return ValueTask.FromResult(0);

        // RFC 6762 §7.1 Known-Answer Suppression: suppress answers already known by the querier with TTL >= half ours.
        while (reader.TryReadRecord(out DnsRecordView known))
        {
            if (known.Section != DnsSection.Answer) continue;
            if (((ushort)known.RawClass & ClassMask) != (ushort)DnsClass.IN) continue;
            for (int i = 0; i < entries.Length; i++)
            {
                if (matchedFlags[i] != MatchAnswer) continue;
                DnsRecord rec = entries[i].Record;
                if (known.Type != rec.Type || !known.NameEquals(rec.Name.Wire)) continue;
                if (known.Ttl >= rec.Ttl / 2 && KnownDataMatches(in known, rec))
                    matchedFlags[i] = 0;
            }
        }

        // Check if anything survived Known-Answer Suppression, and pull in RFC 6763 §12 additional records.
        bool anyAnswer = false;
        for (int i = 0; i < entries.Length; i++)
        {
            if (matchedFlags[i] != MatchAnswer) continue;
            anyAnswer = true;
            MarkRelatedAdditional(entries, matchedFlags, entries[i].Record, MatchAdditional);
        }
        if (!anyAnswer) return ValueTask.FromResult(0);

        bool legacy = context.IsLegacyUnicastQuery;
        var header = new DnsHeader
        {
            Id = legacy ? reader.Header.Id : (ushort)0,
            Flags = DnsHeaderFlags.Response | DnsHeaderFlags.AuthoritativeAnswer,
        };
        var writer = new DnsMessageWriter(response.Span, header.Id, header.RawFlags);
        if (legacy && !writer.TryCopyQuestions(request.Span))
            return ValueTask.FromResult(0);

        for (int i = 0; i < entries.Length; i++)
        {
            if (matchedFlags[i] != MatchAnswer) continue;
            Entry entry = entries[i];
            DnsClass cls = !legacy && entry.IsUnique ? (DnsClass)((ushort)entry.Record.Class | CacheFlushBit) : entry.Record.Class;
            uint ttl = legacy ? Math.Min(entry.Record.Ttl, LegacyUnicastMaxTtl) : entry.Record.Ttl;
            WriteRecord(ref writer, DnsSection.Answer, entry.Record, cls, ttl);
        }

        for (int i = 0; i < entries.Length; i++)
        {
            if (matchedFlags[i] != MatchAdditional) continue;
            Entry entry = entries[i];
            DnsClass cls = !legacy && entry.IsUnique ? (DnsClass)((ushort)entry.Record.Class | CacheFlushBit) : entry.Record.Class;
            uint ttl = legacy ? Math.Min(entry.Record.Ttl, LegacyUnicastMaxTtl) : entry.Record.Ttl;
            WriteRecord(ref writer, DnsSection.Additional, entry.Record, cls, ttl);
        }

        return ValueTask.FromResult(writer.Complete());
    }

    /// <summary>Writes an unsolicited RFC 6762 announcement containing all registered records.</summary>
    public int WriteAnnouncement(Span<byte> destination) => WriteUnsolicited(destination, goodbye: false);

    /// <summary>Writes an RFC 6762 §10.1 goodbye packet (TTL = 0) containing all registered records.</summary>
    public int WriteGoodbye(Span<byte> destination) => WriteUnsolicited(destination, goodbye: true);

    private int WriteUnsolicited(Span<byte> destination, bool goodbye)
    {
        Entry[] entries = _entries;
        if (entries.Length == 0) return 0;

        var header = new DnsHeader
        {
            Id = 0,
            Flags = DnsHeaderFlags.Response | DnsHeaderFlags.AuthoritativeAnswer,
        };
        var writer = new DnsMessageWriter(destination, id: 0, header.RawFlags);
        foreach (Entry entry in entries)
        {
            DnsClass cls = !goodbye && entry.IsUnique ? (DnsClass)((ushort)entry.Record.Class | CacheFlushBit) : entry.Record.Class;
            uint ttl = goodbye ? 0 : entry.Record.Ttl;
            if (!WriteRecord(ref writer, DnsSection.Answer, entry.Record, cls, ttl))
                break;
        }
        return writer.Complete();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool WriteRecord(ref DnsMessageWriter writer, DnsSection section, DnsRecord record, DnsClass cls, uint ttl)
    {
        writer.BeginRecord(section, record.Name.Wire, record.Type, cls, ttl);
        record.Data.Write(ref writer.Data);
        return writer.TryEndRecord();
    }

    private static void MarkRelatedAdditional(Entry[] entries, Span<byte> flags, DnsRecord answer, byte additionalFlag)
    {
        if (answer.Data is NameRecordData { Type: DnsRecordType.PTR } ptr)
        {
            for (int j = 0; j < entries.Length; j++)
            {
                if (flags[j] != 0) continue;
                DnsRecord candidate = entries[j].Record;
                if (candidate.Type is DnsRecordType.SRV or DnsRecordType.TXT && candidate.Name.Equals(ptr.Target))
                {
                    flags[j] = additionalFlag;
                    if (candidate.Data is SrvRecordData srv)
                        MarkHostAddresses(entries, flags, srv.Target, additionalFlag);
                }
            }
        }
        else if (answer.Data is SrvRecordData srv)
        {
            MarkHostAddresses(entries, flags, srv.Target, additionalFlag);
        }
    }

    private static void MarkHostAddresses(Entry[] entries, Span<byte> flags, DnsName host, byte additionalFlag)
    {
        for (int k = 0; k < entries.Length; k++)
        {
            if (flags[k] != 0) continue;
            DnsRecord candidate = entries[k].Record;
            if (candidate.Type is DnsRecordType.A or DnsRecordType.AAAA && candidate.Name.Equals(host))
                flags[k] = additionalFlag;
        }
    }

    [SkipLocalsInit]
    private static bool KnownDataMatches(in DnsRecordView known, DnsRecord local)
    {
        switch (local.Data)
        {
            case ARecordData a4 when known.TryGetIPv4(out ReadOnlySpan<byte> v4):
                Span<byte> local4 = stackalloc byte[4];
                return a4.Address.TryWriteBytes(local4, out _) && v4.SequenceEqual(local4);
            case AaaaRecordData a6 when known.TryGetIPv6(out ReadOnlySpan<byte> v6):
                Span<byte> local6 = stackalloc byte[16];
                return a6.Address.TryWriteBytes(local6, out _) && v6.SequenceEqual(local6);
            case NameRecordData nameData:
                return DnsNameWire.CompressedEquals(known.Message, known.DataOffset, nameData.Target.Wire);
            default:
                return false;
        }
    }

    private static DnsName GetReverseName(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        byte[] bytes = address.GetAddressBytes();
        var sb = new StringBuilder(80);
        if (bytes.Length == 4)
        {
            for (int i = 3; i >= 0; i--) sb.Append(bytes[i]).Append('.');
            sb.Append("in-addr.arpa");
        }
        else
        {
            for (int i = 15; i >= 0; i--)
                sb.Append("0123456789abcdef"[bytes[i] & 0xF]).Append('.').Append("0123456789abcdef"[bytes[i] >> 4]).Append('.');
            sb.Append("ip6.arpa");
        }
        return DnsName.Parse(sb.ToString());
    }

    private static string EscapeInstanceLabel(string label) => label.Replace("\\", "\\\\").Replace(".", "\\.");
}
