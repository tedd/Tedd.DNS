using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Net;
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

    private static ReadOnlySpan<byte> HexDigits => "0123456789abcdef"u8;
    private static ReadOnlySpan<byte> InAddrArpaWire => [7, (byte)'i', (byte)'n', (byte)'-', (byte)'a', (byte)'d', (byte)'d', (byte)'r', 4, (byte)'a', (byte)'r', (byte)'p', (byte)'a', 0];
    private static ReadOnlySpan<byte> Ip6ArpaWire => [3, (byte)'i', (byte)'p', (byte)'6', 4, (byte)'a', (byte)'r', (byte)'p', (byte)'a', 0];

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
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int WriteQuery(Span<byte> buffer, ushort id, DnsName name, DnsRecordType type, DnsClass cls = DnsClass.IN, bool conflict = false)
        => WriteQuery(buffer, id, name.Wire, type, cls, conflict);

    /// <summary>Writes an RFC 4795 LLMNR query into <paramref name="buffer"/> from an uncompressed wire-format name.</summary>
    /// <returns>The number of octets written.</returns>
    public static int WriteQuery(Span<byte> buffer, ushort id, ReadOnlySpan<byte> wireName, DnsRecordType type, DnsClass cls = DnsClass.IN, bool conflict = false)
    {
        int total = LlmnrHeader.Size + wireName.Length + 4;
        if ((uint)total > (uint)buffer.Length)
            ThrowQueryBufferTooSmall();

        BinaryPrimitives.WriteUInt16BigEndian(buffer, id);
        BinaryPrimitives.WriteUInt16BigEndian(buffer.Slice(2), conflict ? (ushort)LlmnrHeaderFlags.Conflict : (ushort)0);
        BinaryPrimitives.WriteUInt16BigEndian(buffer.Slice(4), 1); // QDCOUNT = 1
        BinaryPrimitives.WriteUInt32BigEndian(buffer.Slice(6), 0); // ANCOUNT = 0, NSCOUNT = 0
        BinaryPrimitives.WriteUInt16BigEndian(buffer.Slice(10), 0); // ARCOUNT = 0
        wireName.CopyTo(buffer.Slice(LlmnrHeader.Size));
        int trailer = LlmnrHeader.Size + wireName.Length;
        BinaryPrimitives.WriteUInt16BigEndian(buffer.Slice(trailer), (ushort)type);
        BinaryPrimitives.WriteUInt16BigEndian(buffer.Slice(trailer + 2), (ushort)cls);
        return total;
    }

    [DoesNotReturn]
    private static void ThrowQueryBufferTooSmall()
        => throw new ArgumentException("The destination buffer is too small for the LLMNR query.", "buffer");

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

    /// <summary>Computes the reverse-lookup domain name (<c>in-addr.arpa</c> or <c>ip6.arpa</c>) directly in DNS wire format.</summary>
    [SkipLocalsInit]
    public static DnsName GetReverseName(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        Span<byte> bytes = stackalloc byte[16];
        if (!address.TryWriteBytes(bytes, out int length))
            ThrowUnsupportedAddress();

        if (length == 4)
        {
            int len3 = DecimalLabelLength(bytes[3]);
            int len2 = DecimalLabelLength(bytes[2]);
            int len1 = DecimalLabelLength(bytes[1]);
            int len0 = DecimalLabelLength(bytes[0]);
            byte[] wire = GC.AllocateUninitializedArray<byte>(len3 + len2 + len1 + len0 + 14);
            Span<byte> dst = wire;
            int pos = 0;
            pos = WriteDecimalLabel(dst, pos, bytes[3]);
            pos = WriteDecimalLabel(dst, pos, bytes[2]);
            pos = WriteDecimalLabel(dst, pos, bytes[1]);
            pos = WriteDecimalLabel(dst, pos, bytes[0]);
            InAddrArpaWire.CopyTo(dst.Slice(pos));
            return DnsName.FromWireUnchecked(wire);
        }

        // IPv6: 32 labels of [1, hexDigit] (64 bytes) + "\x03ip6\x04arpa\0" (10 bytes) = 74 bytes.
        byte[] wire6 = GC.AllocateUninitializedArray<byte>(74);
        Span<byte> dst6 = wire6;
        ReadOnlySpan<byte> hex = HexDigits;
        int p = 0;
        for (int i = 15; i >= 0; i--)
        {
            byte b = bytes[i];
            dst6[p] = 1;
            dst6[p + 1] = hex[b & 0xF];
            dst6[p + 2] = 1;
            dst6[p + 3] = hex[b >> 4];
            p += 4;
        }
        Ip6ArpaWire.CopyTo(dst6.Slice(64));
        return DnsName.FromWireUnchecked(wire6);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int DecimalLabelLength(byte value) => value >= 100 ? 4 : value >= 10 ? 3 : 2;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int WriteDecimalLabel(Span<byte> dst, int pos, byte value)
    {
        if (value >= 100)
        {
            int q = value / 100;
            int rem = value - (q * 100);
            int tens = rem / 10;
            dst[pos] = 3;
            dst[pos + 1] = (byte)('0' + q);
            dst[pos + 2] = (byte)('0' + tens);
            dst[pos + 3] = (byte)('0' + (rem - tens * 10));
            return pos + 4;
        }
        if (value >= 10)
        {
            int tens = value / 10;
            dst[pos] = 2;
            dst[pos + 1] = (byte)('0' + tens);
            dst[pos + 2] = (byte)('0' + (value - tens * 10));
            return pos + 3;
        }
        dst[pos] = 1;
        dst[pos + 1] = (byte)('0' + value);
        return pos + 2;
    }

    [DoesNotReturn]
    private static void ThrowUnsupportedAddress()
        => throw new ArgumentException("Unsupported IP address.", "address");
}
