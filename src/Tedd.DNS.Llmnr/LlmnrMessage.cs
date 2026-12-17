using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace Tedd.DNS.Llmnr;

/// <summary>
/// Allocation-free wire-level helpers for building and validating RFC 4795 LLMNR queries and responses.
/// </summary>
public static class LlmnrMessage
{
    /// <summary>Maximum wire size of a single-question LLMNR query (12-byte header + 255-byte name + 4-byte QTYPE/QCLASS).</summary>
    public const int MaxQueryLength = LlmnrHeader.Size + DnsName.MaxWireLength + 4;

    /// <summary>Generates a cryptographically random 16-bit LLMNR transaction identifier.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ushort NextId()
    {
        Span<byte> bytes = stackalloc byte[2];
        RandomNumberGenerator.Fill(bytes);
        return (ushort)((bytes[0] << 8) | bytes[1]);
    }

    /// <summary>Writes an RFC 4795 LLMNR query into <paramref name="buffer"/> without allocation.</summary>
    /// <returns>The number of octets written.</returns>
    public static int WriteQuery(Span<byte> buffer, ushort id, DnsName name, DnsRecordType type, DnsClass cls = DnsClass.IN, bool conflict = false)
        => WriteQuery(buffer, id, name.Wire, type, cls, conflict);

    /// <summary>Writes an RFC 4795 LLMNR query into <paramref name="buffer"/> from an uncompressed wire-format name.</summary>
    /// <returns>The number of octets written.</returns>
    public static int WriteQuery(Span<byte> buffer, ushort id, ReadOnlySpan<byte> wireName, DnsRecordType type, DnsClass cls = DnsClass.IN, bool conflict = false)
    {
        var header = new LlmnrHeader
        {
            Id = id,
            IsConflict = conflict,
        };
        var writer = new DnsMessageWriter(buffer, id, header.RawFlags, compress: false);
        if (!writer.TryAddQuestion(wireName, type, cls))
            throw new ArgumentException("The destination buffer is too small for the LLMNR query.", nameof(buffer));
        return writer.Complete();
    }

    /// <summary>Validates that <paramref name="packet"/> has a valid RFC 4795 §2.1.1 LLMNR query header.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryValidateQuery(ReadOnlySpan<byte> packet, out LlmnrHeader header)
        => LlmnrHeader.TryRead(packet, out header) && header.IsValidQuery;

    /// <summary>Validates that <paramref name="packet"/> is a valid RFC 4795 §2.1.1 LLMNR response matching <paramref name="expectedId"/>.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryValidateResponse(ReadOnlySpan<byte> packet, ushort expectedId, out LlmnrHeader header)
        => LlmnrHeader.TryRead(packet, out header) && header.IsValidResponse && header.Id == expectedId;

    /// <summary>
    /// Creates an allocation-free <see cref="DnsMessageWriter"/> initialized with an RFC 4795 LLMNR response header
    /// for <paramref name="request"/>.
    /// </summary>
    public static DnsMessageWriter CreateResponseWriter(Span<byte> buffer, LlmnrHeader request,
        bool conflict = false, bool tentative = false, DnsResponseCode responseCode = DnsResponseCode.NoError, bool compress = true)
    {
        var header = new LlmnrHeader
        {
            Id = request.Id,
            IsResponse = true,
            OpCode = DnsOpCode.Query,
            IsConflict = conflict,
            IsTentative = tentative,
            ResponseCode = responseCode,
        };
        return new DnsMessageWriter(buffer, request.Id, header.RawFlags, compress);
    }

    /// <summary>Creates an object-model <see cref="DnsMessage"/> response skeleton with RFC 4795 LLMNR flags.</summary>
    public static DnsMessage CreateResponse(DnsMessage request, bool conflict = false, bool tentative = false, DnsResponseCode responseCode = DnsResponseCode.NoError)
    {
        ArgumentNullException.ThrowIfNull(request);
        var header = new LlmnrHeader
        {
            Id = request.Id,
            IsResponse = true,
            OpCode = DnsOpCode.Query,
            IsConflict = conflict,
            IsTentative = tentative,
            ResponseCode = responseCode,
        };
        var reply = new DnsMessage
        {
            Id = request.Id,
            Flags = (DnsHeaderFlags)header.RawFlags,
            ResponseCode = responseCode,
        };
        foreach (DnsQuestion q in request.Questions) reply.Questions.Add(q);
        return reply;
    }

    /// <summary>Computes the reverse-lookup domain name (<c>in-addr.arpa</c> or <c>ip6.arpa</c>) for an IP address.</summary>
    public static DnsName GetReverseName(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        Span<byte> bytes = stackalloc byte[16];
        if (!address.TryWriteBytes(bytes, out int length))
            throw new ArgumentException("Unsupported IP address.", nameof(address));

        if (length == 4)
            return DnsName.Parse($"{bytes[3]}.{bytes[2]}.{bytes[1]}.{bytes[0]}.in-addr.arpa");

        Span<char> chars = stackalloc char[72];
        const string Hex = "0123456789abcdef";
        int pos = 0;
        for (int i = 15; i >= 0; i--)
        {
            chars[pos++] = Hex[bytes[i] & 0xF];
            chars[pos++] = '.';
            chars[pos++] = Hex[bytes[i] >> 4];
            chars[pos++] = '.';
        }
        "ip6.arpa".AsSpan().CopyTo(chars.Slice(pos));
        return DnsName.Parse(chars[..(pos + 8)]);
    }
}
