using System.Buffers.Binary;
using System.Net;
using System.Runtime.CompilerServices;

namespace Tedd.DNS.Client.Mdns;

/// <summary>
/// RFC 6762 (mDNS) and RFC 6763 (DNS-SD) protocol constants and allocation-free wire-format helpers.
/// </summary>
public static class MdnsProtocol
{
    /// <summary>The standard Multicast DNS UDP port (5353).</summary>
    public const int Port = 5353;

    /// <summary>The IPv4 multicast address for mDNS (224.0.0.251).</summary>
    public static readonly IPAddress IPv4MulticastAddress = IPAddress.Parse("224.0.0.251");

    /// <summary>The IPv6 multicast address for mDNS (ff02::fb).</summary>
    public static readonly IPAddress IPv6MulticastAddress = IPAddress.Parse("ff02::fb");

    /// <summary>The standard IPv4 mDNS endpoint (224.0.0.251:5353).</summary>
    public static readonly IPEndPoint IPv4EndPoint = new(IPv4MulticastAddress, Port);

    /// <summary>The standard IPv6 mDNS endpoint ([ff02::fb]:5353).</summary>
    public static readonly IPEndPoint IPv6EndPoint = new(IPv6MulticastAddress, Port);

    /// <summary>The largest mDNS packet size permitted by RFC 6762 §17 (9000 octets).</summary>
    public const int MaxPacketSize = 9000;

    /// <summary>The top bit of QCLASS requesting a unicast response (RFC 6762 §5.4).</summary>
    public const ushort UnicastResponseBit = 0x8000;

    /// <summary>The top bit of RR CLASS requesting cache flush of older records for the same RRSet (RFC 6762 §10.2).</summary>
    public const ushort CacheFlushBit = 0x8000;

    /// <summary>Mask that strips the QU / cache-flush top bit to obtain the base DNS class.</summary>
    public const ushort ClassMask = 0x7FFF;

    /// <summary>The DNS-SD meta-query name that enumerates advertised service types on the local link.</summary>
    public const string ServicesBrowseName = "_services._dns-sd._udp.local";

    /// <summary>True if the QCLASS has the QU (unicast response requested) bit set.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool IsUnicastResponse(DnsClass qclass) => ((ushort)qclass & UnicastResponseBit) != 0;

    /// <summary>Returns <paramref name="qclass"/> with the QU bit set.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static DnsClass WithUnicastResponse(DnsClass qclass) => (DnsClass)((ushort)qclass | UnicastResponseBit);

    /// <summary>True if the RR CLASS has the cache-flush bit set.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool IsCacheFlush(ushort rawClass) => (rawClass & CacheFlushBit) != 0;

    /// <summary>Returns <paramref name="cls"/> with the cache-flush bit set.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static DnsClass WithCacheFlush(DnsClass cls) => (DnsClass)((ushort)cls | CacheFlushBit);

    /// <summary>Strips the top flag bit (QU or cache-flush) from a raw CLASS value.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static DnsClass StripClassFlags(ushort rawClass) => (DnsClass)(rawClass & ClassMask);

    /// <summary>Strips the top flag bit (QU or cache-flush) from a <see cref="DnsClass"/> value.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static DnsClass StripClassFlags(DnsClass cls) => (DnsClass)((ushort)cls & ClassMask);

    /// <summary>
    /// Writes a single-question RFC 6762 mDNS query (<c>ID = 0</c>, <c>Flags = 0</c>) into <paramref name="destination"/>
    /// without heap allocation.
    /// </summary>
    [SkipLocalsInit]
    public static int WriteQuery(Span<byte> destination, DnsName name, DnsRecordType type, bool unicastResponse = false, DnsClass cls = DnsClass.IN)
    {
        ReadOnlySpan<byte> wire = name.Wire;
        int totalLength = DnsHeader.Size + wire.Length + 4;
        if (destination.Length < totalLength)
            throw new ArgumentException("The destination buffer is too small for the mDNS query.", nameof(destination));

        // RFC 6762 §18: ID = 0, Flags = 0, QDCOUNT = 1, ANCOUNT = NSCOUNT = ARCOUNT = 0.
        destination[..DnsHeader.Size].Clear();
        BinaryPrimitives.WriteUInt16BigEndian(destination[4..], 1);
        wire.CopyTo(destination[DnsHeader.Size..]);
        int trailer = DnsHeader.Size + wire.Length;
        BinaryPrimitives.WriteUInt16BigEndian(destination[trailer..], (ushort)type);
        ushort qclass = unicastResponse ? (ushort)((ushort)cls | UnicastResponseBit) : (ushort)((ushort)cls & ClassMask);
        BinaryPrimitives.WriteUInt16BigEndian(destination[(trailer + 2)..], qclass);
        return totalLength;
    }

    /// <summary>
    /// Writes a multi-question RFC 6762 mDNS query (<c>ID = 0</c>, <c>Flags = 0</c>) into <paramref name="destination"/>
    /// without heap allocation.
    /// </summary>
    [SkipLocalsInit]
    public static int WriteQuery(Span<byte> destination, ReadOnlySpan<(DnsName Name, DnsRecordType Type, bool UnicastResponse)> questions)
    {
        if (questions.IsEmpty) throw new ArgumentException("At least one question is required.", nameof(questions));
        var writer = new DnsMessageWriter(destination, id: 0, rawFlags: 0);
        foreach ((DnsName name, DnsRecordType type, bool qu) in questions)
        {
            DnsClass qclass = qu ? WithUnicastResponse(DnsClass.IN) : DnsClass.IN;
            if (!writer.TryAddQuestion(name, type, qclass))
                throw new ArgumentException("The destination buffer is too small for the mDNS query.", nameof(destination));
        }
        return writer.Complete();
    }

    /// <summary>
    /// Checks without heap allocation whether <paramref name="packet"/> is an mDNS response containing at least one
    /// answer or additional record that matches <paramref name="questionWireName"/> and <paramref name="questionType"/>.
    /// </summary>
    public static bool MatchesQuestion(ReadOnlySpan<byte> packet, ReadOnlySpan<byte> questionWireName, DnsRecordType questionType)
    {
        if (!DnsMessageReader.TryCreate(packet, out DnsMessageReader reader)) return false;
        if (!reader.Header.IsResponse || reader.Header.ResponseCode != DnsResponseCode.NoError) return false;
        while (reader.TryReadQuestion(out _)) { }
        if (reader.IsMalformed) return false;

        while (reader.TryReadRecord(out DnsRecordView record))
        {
            if (record.Section is not (DnsSection.Answer or DnsSection.Additional)) continue;
            if (StripClassFlags(record.RawClass) != DnsClass.IN) continue;
            if (record.Type != questionType && questionType != DnsRecordType.ANY && record.Type != DnsRecordType.CNAME) continue;
            if (record.NameEquals(questionWireName)) return true;
        }
        return false;
    }

    /// <summary>
    /// Extracts the first question's uncompressed wire name and type from a DNS/mDNS query packet without heap allocation.
    /// </summary>
    public static bool TryReadFirstQuestion(ReadOnlySpan<byte> query, Span<byte> wireNameBuffer, out int wireNameLength, out DnsRecordType type)
    {
        wireNameLength = 0;
        type = default;
        if (!DnsMessageReader.TryCreate(query, out DnsMessageReader reader)) return false;
        if (!reader.TryReadQuestion(out DnsQuestionView question)) return false;
        if (!question.TryGetName(wireNameBuffer, out wireNameLength)) return false;
        type = question.Type;
        return true;
    }
}
