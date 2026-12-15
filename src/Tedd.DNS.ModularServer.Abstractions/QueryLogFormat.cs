using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Tedd.DNS.Modular;

/// <summary>What the server did with a query. Scripts set it; the query log stores it in four bits.</summary>
public enum DnsQueryStatus : byte
{
    Unknown = 0,
    /// <summary>Answered by an upstream server.</summary>
    Forwarded = 1,
    /// <summary>Answered from the response cache.</summary>
    Cached = 2,
    /// <summary>Answered from local data by a script.</summary>
    Local = 3,
    /// <summary>Blocked by a subscribed block list.</summary>
    BlockedList = 4,
    /// <summary>Blocked by an exact domain rule.</summary>
    BlockedExact = 5,
    /// <summary>Blocked by a regular expression rule.</summary>
    BlockedRegex = 6,
    /// <summary>Refused.</summary>
    Refused = 7,
    /// <summary>The server could not answer (for example, no upstream server replied).</summary>
    Error = 8,
    /// <summary>No response was sent.</summary>
    Dropped = 9,
    /// <summary>Rejected by a rate limit.</summary>
    RateLimited = 10,
    /// <summary>Permitted by an allow rule that overrode a block rule, then forwarded.</summary>
    Allowed = 11,
    Custom1 = 12,
    Custom2 = 13,
    Custom3 = 14,
    Custom4 = 15,
}

/// <summary>Helpers for <see cref="DnsQueryStatus"/>.</summary>
public static class DnsQueryStatusExtensions
{
    public static bool IsBlocked(this DnsQueryStatus status) => status is DnsQueryStatus.BlockedList or DnsQueryStatus.BlockedExact or DnsQueryStatus.BlockedRegex;
}

/// <summary>
/// The compact binary query log. One record, all integers big-endian:
/// <code>
/// u16  length of the rest of the record
/// u32  time, Unix seconds
/// u16  time, milliseconds of that second (0 to 999)
/// u16  time to answer, units of 100 microseconds (saturates at 6.5 s)
/// u8   flags: bit 0 = IPv6 source, bits 1-2 = transport (0 UDP, 1 TCP, 2 TLS, 3 HTTPS), bits 4-7 = DnsQueryStatus
/// u8   tag, a value the script chooses
/// 4|16 source address
/// u16  question type
/// n    question name, lower-case wire format (it ends with the root label)
/// u16  response length, then the response octets (the full response, or only its 12-octet header)
/// </code>
/// A batch is a sequence of records without a header, so batches can be joined.
/// </summary>
public static class DnsQueryLogFormat
{
    /// <summary>The largest record without the response octets.</summary>
    public const int MaxOverhead = 2 + 4 + 2 + 2 + 1 + 1 + 16 + 2 + DnsName.MaxWireLength + 2;

    /// <summary>Writes one record.</summary>
    /// <param name="unixMilliseconds">The time of the query in Unix milliseconds.</param>
    /// <param name="questionName">The question name in wire format. The record stores it as given; pass a lower-case name.</param>
    /// <param name="response">The response octets to store. Can be empty.</param>
    /// <returns>The record length, or 0 if <paramref name="destination"/> is too small. Nothing is written in that case.</returns>
    public static int Write(Span<byte> destination, long unixMilliseconds, long elapsedTicks, NetAddress source, DnsTransportProtocol protocol,
        DnsQueryStatus status, byte tag, DnsRecordType questionType, ReadOnlySpan<byte> questionName, ReadOnlySpan<byte> response)
    {
        int addressLength = source.IsIPv6 ? 16 : 4;
        if (questionName.IsEmpty) questionName = [0];
        if (response.Length > ushort.MaxValue) response = response[..DnsHeader.Size];
        int length = 2 + 4 + 2 + 2 + 1 + 1 + addressLength + 2 + questionName.Length + 2 + response.Length;
        if (length > destination.Length || length - 2 > ushort.MaxValue) return 0;

        ulong elapsedUnits = elapsedTicks <= 0 ? 0UL : (ulong)elapsedTicks / (ulong)(TimeSpan.TicksPerMicrosecond * 100);
        int transport = protocol switch { DnsTransportProtocol.Tcp => 1, DnsTransportProtocol.Tls => 2, DnsTransportProtocol.Https => 3, _ => 0 };
        ulong unixMs = unixMilliseconds <= 0 ? 0UL : (ulong)unixMilliseconds;
        ulong seconds = unixMs / 1000UL;
        uint milliseconds = (uint)(unixMs - seconds * 1000UL);

        ref byte dst = ref MemoryMarshal.GetReference(destination);
        ushort bodyLen = (ushort)(length - 2);
        uint sec32 = seconds >= uint.MaxValue ? uint.MaxValue : (uint)seconds;
        ushort ms16 = (ushort)milliseconds;
        ushort elapsed16 = elapsedUnits >= ushort.MaxValue ? ushort.MaxValue : (ushort)elapsedUnits;
        byte flags = (byte)((source.IsIPv6 ? 1 : 0) | (transport << 1) | ((int)status << 4));

        Unsafe.WriteUnaligned(ref dst, BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(bodyLen) : bodyLen);
        Unsafe.WriteUnaligned(ref Unsafe.Add(ref dst, 2), BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(sec32) : sec32);
        Unsafe.WriteUnaligned(ref Unsafe.Add(ref dst, 6), BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(ms16) : ms16);
        Unsafe.WriteUnaligned(ref Unsafe.Add(ref dst, 8), BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(elapsed16) : elapsed16);
        Unsafe.Add(ref dst, 10) = flags;
        Unsafe.Add(ref dst, 11) = tag;

        int position = 12;
        if (source.IsEmpty) Unsafe.WriteUnaligned(ref Unsafe.Add(ref dst, 12), 0u);
        else source.WriteBytes(destination.Slice(12, addressLength));
        position += addressLength;
        ushort qType = (ushort)questionType;
        Unsafe.WriteUnaligned(ref Unsafe.Add(ref dst, position), BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(qType) : qType);
        position += 2;
        Unsafe.CopyBlockUnaligned(ref Unsafe.Add(ref dst, position), ref MemoryMarshal.GetReference(questionName), (uint)questionName.Length);
        position += questionName.Length;
        ushort respLen = (ushort)response.Length;
        Unsafe.WriteUnaligned(ref Unsafe.Add(ref dst, position), BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(respLen) : respLen);
        position += 2;
        if (respLen != 0)
            Unsafe.CopyBlockUnaligned(ref Unsafe.Add(ref dst, position), ref MemoryMarshal.GetReference(response), respLen);
        return length;
    }

    /// <summary>Reads the first record of <paramref name="source"/>.</summary>
    /// <param name="consumed">The length of the record. Continue with <c>source[consumed..]</c>.</param>
    /// <returns>False at the end of the data or for a malformed record.</returns>
    public static bool TryRead(ReadOnlySpan<byte> source, out DnsQueryLogRecord record, out int consumed)
    {
        record = default;
        consumed = 0;
        if (source.Length < 2) return false;
        ref byte src = ref MemoryMarshal.GetReference(source);
        ushort rawBodyLen = Unsafe.ReadUnaligned<ushort>(ref src);
        int length = (BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(rawBodyLen) : rawBodyLen) + 2;
        if (length > source.Length || length < 2 + 4 + 2 + 2 + 1 + 1 + 4 + 2 + 1 + 2) return false;

        byte flags = Unsafe.Add(ref src, 10);
        int addressLength = (flags & 1) != 0 ? 16 : 4;
        int position = 12;
        if (position + addressLength + 2 > length) return false;
        ReadOnlySpan<byte> address = MemoryMarshal.CreateReadOnlySpan(ref Unsafe.Add(ref src, position), addressLength);
        position += addressLength;
        ushort rawType = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref src, position));
        ushort type = BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(rawType) : rawType;
        position += 2;
        int nameStart = position;
        // The name is uncompressed: labels until the root label.
        while (true)
        {
            if (position >= length) return false;
            int label = Unsafe.Add(ref src, position);
            if (label > 63) return false;
            position += 1 + label;
            if (label == 0) break;
        }
        if (position - nameStart > DnsName.MaxWireLength || position + 2 > length) return false;
        ReadOnlySpan<byte> name = MemoryMarshal.CreateReadOnlySpan(ref Unsafe.Add(ref src, nameStart), position - nameStart);
        ushort rawRespLen = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref src, position));
        int responseLength = BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(rawRespLen) : rawRespLen;
        position += 2;
        if (position + responseLength != length) return false;

        ulong secMsElapsed = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref src, 2));
        if (BitConverter.IsLittleEndian) secMsElapsed = BinaryPrimitives.ReverseEndianness(secMsElapsed);
        uint seconds = (uint)(secMsElapsed >> 32);
        ushort milliseconds = (ushort)(secMsElapsed >> 16);
        if (milliseconds > 999) return false;
        ushort elapsed = (ushort)secMsElapsed;

        record = new DnsQueryLogRecord(seconds, milliseconds, elapsed,
            ((flags >> 1) & 3) switch { 1 => DnsTransportProtocol.Tcp, 2 => DnsTransportProtocol.Tls, 3 => DnsTransportProtocol.Https, _ => DnsTransportProtocol.Udp },
            (DnsQueryStatus)(flags >> 4), Unsafe.Add(ref src, 11), address, (DnsRecordType)type, name,
            MemoryMarshal.CreateReadOnlySpan(ref Unsafe.Add(ref src, position), responseLength));
        consumed = length;
        return true;
    }

    /// <summary>Counts the records of a batch. Stops at the first malformed record.</summary>
    public static int Count(ReadOnlySpan<byte> batch)
    {
        int count = 0;
        while (TryRead(batch, out _, out int consumed))
        {
            count++;
            batch = batch[consumed..];
        }
        return count;
    }
}

/// <summary>A view of one query log record. It refers to the batch memory and does not copy.</summary>
public readonly ref struct DnsQueryLogRecord
{
    internal DnsQueryLogRecord(uint unixSeconds, ushort milliseconds, ushort elapsedUnits, DnsTransportProtocol protocol, DnsQueryStatus status, byte tag,
        ReadOnlySpan<byte> sourceAddress, DnsRecordType questionType, ReadOnlySpan<byte> questionName, ReadOnlySpan<byte> response)
    {
        UnixSeconds = unixSeconds;
        Milliseconds = milliseconds;
        ElapsedUnits = elapsedUnits;
        Protocol = protocol;
        Status = status;
        Tag = tag;
        SourceAddress = sourceAddress;
        QuestionType = questionType;
        QuestionName = questionName;
        Response = response;
    }

    /// <summary>The time of the query in Unix seconds.</summary>
    public uint UnixSeconds { get; }
    /// <summary>The milliseconds of the second of <see cref="UnixSeconds"/>: 0 to 999.</summary>
    public ushort Milliseconds { get; }
    /// <summary>The time of the query in Unix milliseconds.</summary>
    public long UnixMilliseconds => UnixSeconds * 1000L + Milliseconds;
    /// <summary>The time to answer in units of 100 microseconds.</summary>
    public ushort ElapsedUnits { get; }
    public DnsTransportProtocol Protocol { get; }
    public DnsQueryStatus Status { get; }
    public byte Tag { get; }
    /// <summary>The source address: 4 or 16 octets.</summary>
    public ReadOnlySpan<byte> SourceAddress { get; }
    public DnsRecordType QuestionType { get; }
    /// <summary>The question name in wire format.</summary>
    public ReadOnlySpan<byte> QuestionName { get; }
    /// <summary>The stored response octets: empty, a 12-octet header, or the full response.</summary>
    public ReadOnlySpan<byte> Response { get; }

    public DateTimeOffset Time => DateTimeOffset.FromUnixTimeMilliseconds(UnixMilliseconds);
    public TimeSpan Elapsed => TimeSpan.FromMicroseconds(ElapsedUnits * 100.0);
    public NetAddress Source => new(SourceAddress);

    /// <summary>The response code from the stored response header, or null if no response is stored.</summary>
    public DnsResponseCode? ResponseCode => Response.Length >= DnsHeader.Size ? (DnsResponseCode)(Response[3] & 0x0F) : null;

    /// <summary>The question name as text without the last period. The root is ".".</summary>
    public string GetQuestionName()
    {
        Span<char> buffer = stackalloc char[DnsName.MaxWireLength * 4];
        return DnsNameWire.TryFormat(QuestionName, buffer, out int written) && written > 0 ? new string(buffer[..written]) : ".";
    }
}
