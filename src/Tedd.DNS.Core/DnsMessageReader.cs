using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;

namespace Tedd.DNS;

/// <summary>A question in a message buffer. The view owns no memory.</summary>
public readonly ref struct DnsQuestionView
{
    private readonly ReadOnlySpan<byte> _message;

    internal DnsQuestionView(ReadOnlySpan<byte> message, int nameOffset, DnsRecordType type, DnsClass cls)
    {
        _message = message;
        NameOffset = nameOffset;
        Type = type;
        Class = cls;
    }

    public int NameOffset { get; }
    public DnsRecordType Type { get; }
    public DnsClass Class { get; }

    /// <summary>Writes the uncompressed owner name to <paramref name="destination"/> (255 octets is always sufficient).</summary>
    public bool TryGetName(Span<byte> destination, out int written)
        => DnsNameWire.TryRead(_message, NameOffset, destination, out written, out _);

    /// <summary>Compares the name with an uncompressed wire-format name. No buffer is used.</summary>
    public bool NameEquals(ReadOnlySpan<byte> wireName) => DnsNameWire.CompressedEquals(_message, NameOffset, wireName);

    /// <summary>Returns the name as an object that owns its memory. Allocates.</summary>
    public DnsName GetName()
    {
        Span<byte> buffer = stackalloc byte[DnsName.MaxWireLength];
        return TryGetName(buffer, out int written) && written > 1 ? DnsName.FromWireUnchecked(buffer[..written].ToArray()) : DnsName.Root;
    }

    public DnsQuestion ToQuestion() => new(GetName(), Type, Class);
}

/// <summary>A resource record in a message buffer. The view owns no memory.</summary>
public readonly ref struct DnsRecordView
{
    private readonly ReadOnlySpan<byte> _message;

    internal DnsRecordView(ReadOnlySpan<byte> message, DnsSection section, int nameOffset, DnsRecordType type, ushort cls, uint ttl, int dataOffset, int dataLength)
    {
        _message = message;
        Section = section;
        NameOffset = nameOffset;
        Type = type;
        RawClass = cls;
        Ttl = ttl;
        DataOffset = dataOffset;
        DataLength = dataLength;
    }

    public DnsSection Section { get; }
    public int NameOffset { get; }
    public DnsRecordType Type { get; }
    /// <summary>The CLASS field. For an OPT record this field is the requester's UDP payload size.</summary>
    public ushort RawClass { get; }
    public DnsClass Class => (DnsClass)RawClass;
    /// <summary>The TTL field. For an OPT record this field holds the extended RCODE, version, and flags.</summary>
    public uint Ttl { get; }
    public int DataOffset { get; }
    public int DataLength { get; }

    /// <summary>The message that contains this record.</summary>
    public ReadOnlySpan<byte> Message => _message;

    /// <summary>The RDATA octets. Names inside can contain compression pointers into <see cref="Message"/>.</summary>
    public ReadOnlySpan<byte> Data => _message.Slice(DataOffset, DataLength);

    public bool TryGetName(Span<byte> destination, out int written)
        => DnsNameWire.TryRead(_message, NameOffset, destination, out written, out _);

    public bool NameEquals(ReadOnlySpan<byte> wireName) => DnsNameWire.CompressedEquals(_message, NameOffset, wireName);

    public DnsName GetName()
    {
        Span<byte> buffer = stackalloc byte[DnsName.MaxWireLength];
        return TryGetName(buffer, out int written) && written > 1 ? DnsName.FromWireUnchecked(buffer[..written].ToArray()) : DnsName.Root;
    }

    /// <summary>For an A record: the four address octets.</summary>
    public bool TryGetIPv4(out ReadOnlySpan<byte> address)
    {
        if (Type == DnsRecordType.A && DataLength == 4)
        {
            address = Data;
            return true;
        }
        address = default;
        return false;
    }

    /// <summary>For an AAAA record: the sixteen address octets.</summary>
    public bool TryGetIPv6(out ReadOnlySpan<byte> address)
    {
        if (Type == DnsRecordType.AAAA && DataLength == 16)
        {
            address = Data;
            return true;
        }
        address = default;
        return false;
    }

    /// <summary>
    /// Reads a possibly compressed name that starts at <paramref name="dataOffset"/> octets into the RDATA,
    /// for example the target of a CNAME (offset 0) or the exchange of an MX (offset 2).
    /// </summary>
    public bool TryGetNameInData(int dataOffset, Span<byte> destination, out int written, out int consumed)
    {
        written = consumed = 0;
        if ((uint)dataOffset >= (uint)DataLength) return false;
        return DnsNameWire.TryRead(_message, DataOffset + dataOffset, destination, out written, out consumed)
               && dataOffset + consumed <= DataLength;
    }

    /// <summary>A reader limited to the RDATA of this record.</summary>
    public DnsWireReader GetDataReader() => new(_message, DataOffset, DataOffset + DataLength);

    /// <summary>Converts the record to an object that owns its memory. Allocates.</summary>
    public DnsRecord ToRecord()
    {
        DnsWireReader reader = GetDataReader();
        return new DnsRecord(GetName(), Ttl, DnsRecordData.Read(Type, ref reader, DataLength), Class);
    }
}

/// <summary>
/// Allocation-free sequential reader for a DNS message. Read all questions first, then the records.
/// The reader never throws on malformed input: a read method returns false and <see cref="IsMalformed"/> is set.
/// </summary>
public ref struct DnsMessageReader
{
    private readonly ReadOnlySpan<byte> _message;
    private readonly DnsHeader _header;
    private int _pos;
    private int _questionsRead;
    private int _recordsRead;

    private DnsMessageReader(ReadOnlySpan<byte> message, DnsHeader header)
    {
        _message = message;
        _header = header;
        _pos = DnsHeader.Size;
    }

    /// <summary>Creates a reader. Returns false if the buffer is shorter than a header.</summary>
    public static bool TryCreate(ReadOnlySpan<byte> message, out DnsMessageReader reader)
    {
        if (!DnsHeader.TryRead(message, out DnsHeader header))
        {
            reader = default;
            return false;
        }
        reader = new DnsMessageReader(message, header);
        return true;
    }

    public readonly DnsHeader Header => _header;
    public readonly ReadOnlySpan<byte> Message => _message;
    public readonly int Position => _pos;
    public bool IsMalformed { readonly get; private set; }

    private readonly int TotalRecords => _header.AnswerCount + _header.AuthorityCount + _header.AdditionalCount;

    /// <summary>Reads the next question. Returns false when all questions are read or the data is malformed.</summary>
    public bool TryReadQuestion(out DnsQuestionView question)
    {
        question = default;
        if (IsMalformed || _questionsRead >= _header.QuestionCount) return false;
        // The name is validated in full here, pointers included, so that a view never holds a name that cannot be read.
        if (!DnsNameWire.TryMeasure(_message, _pos, out int nameLength) || _pos + nameLength + 4 > _message.Length)
        {
            IsMalformed = true;
            return false;
        }
        int p = _pos + nameLength;
        question = new DnsQuestionView(_message, _pos,
            (DnsRecordType)BinaryPrimitives.ReadUInt16BigEndian(_message[p..]),
            (DnsClass)BinaryPrimitives.ReadUInt16BigEndian(_message[(p + 2)..]));
        _pos = p + 4;
        _questionsRead++;
        return true;
    }

    /// <summary>Reads the next record of any section. Unread questions are skipped first.</summary>
    public bool TryReadRecord(out DnsRecordView record)
    {
        record = default;
        while (_questionsRead < _header.QuestionCount)
        {
            if (!TryReadQuestion(out _)) return false;
        }
        if (IsMalformed || _recordsRead >= TotalRecords) return false;
        if (!DnsNameWire.TryMeasure(_message, _pos, out int nameLength) || _pos + nameLength + 10 > _message.Length)
        {
            IsMalformed = true;
            return false;
        }
        int p = _pos + nameLength;
        var type = (DnsRecordType)BinaryPrimitives.ReadUInt16BigEndian(_message[p..]);
        ushort cls = BinaryPrimitives.ReadUInt16BigEndian(_message[(p + 2)..]);
        uint ttl = BinaryPrimitives.ReadUInt32BigEndian(_message[(p + 4)..]);
        int dataLength = BinaryPrimitives.ReadUInt16BigEndian(_message[(p + 8)..]);
        int dataOffset = p + 10;
        if (dataOffset + dataLength > _message.Length)
        {
            IsMalformed = true;
            return false;
        }
        DnsSection section = _recordsRead < _header.AnswerCount ? DnsSection.Answer
            : _recordsRead < _header.AnswerCount + _header.AuthorityCount ? DnsSection.Authority
            : DnsSection.Additional;
        record = new DnsRecordView(_message, section, _pos, type, cls, ttl, dataOffset, dataLength);
        _pos = dataOffset + dataLength;
        _recordsRead++;
        return true;
    }
}

/// <summary>EDNS(0) parameters from an OPT record, read without allocation.</summary>
public readonly ref struct DnsEdnsView
{
    internal DnsEdnsView(ushort udpPayloadSize, uint ttl, ReadOnlySpan<byte> options)
    {
        UdpPayloadSize = udpPayloadSize;
        ExtendedRCode = (byte)(ttl >> 24);
        Version = (byte)(ttl >> 16);
        Flags = (ushort)ttl;
        Options = options;
    }

    public ushort UdpPayloadSize { get; }
    /// <summary>The upper eight bits of the 12-bit response code.</summary>
    public byte ExtendedRCode { get; }
    public byte Version { get; }
    public ushort Flags { get; }
    /// <summary>The DO bit: the requester accepts DNSSEC records.</summary>
    public bool DnssecOk => (Flags & 0x8000) != 0;
    /// <summary>The raw option list: code, length, and value for each option.</summary>
    public ReadOnlySpan<byte> Options { get; }

    /// <summary>Finds one option in the raw option list.</summary>
    public bool TryGetOption(EdnsOptionCode code, out ReadOnlySpan<byte> value)
    {
        ReadOnlySpan<byte> o = Options;
        while (o.Length >= 4)
        {
            ushort c = BinaryPrimitives.ReadUInt16BigEndian(o);
            int len = BinaryPrimitives.ReadUInt16BigEndian(o[2..]);
            if (4 + len > o.Length) break;
            if (c == (ushort)code)
            {
                value = o.Slice(4, len);
                return true;
            }
            o = o[(4 + len)..];
        }
        value = default;
        return false;
    }
}

/// <summary>Fast inspection of a message buffer without an object model.</summary>
public static class DnsMessageInfo
{
    /// <summary>The largest UDP response that a requester without EDNS(0) accepts.</summary>
    public const int ClassicUdpSize = 512;

    /// <summary>Reads the first question of a message.</summary>
    public static bool TryGetQuestion(ReadOnlySpan<byte> message, out DnsQuestionView question)
    {
        question = default;
        return DnsMessageReader.TryCreate(message, out DnsMessageReader reader) && reader.TryReadQuestion(out question);
    }

    /// <summary>Finds the OPT record of a message.</summary>
    public static bool TryGetEdns(ReadOnlySpan<byte> message, out DnsEdnsView edns)
    {
        edns = default;
        if (!DnsMessageReader.TryCreate(message, out DnsMessageReader reader) || reader.Header.AdditionalCount == 0) return false;
        while (reader.TryReadRecord(out DnsRecordView record))
        {
            if (record.Type == DnsRecordType.OPT && record.Section == DnsSection.Additional)
            {
                edns = new DnsEdnsView(record.RawClass, record.Ttl, record.Data);
                return true;
            }
        }
        return false;
    }

    /// <summary>
    /// Finds the EDNS(0) UDP payload size and its offset in the message, so that a forwarder can change it in place.
    /// </summary>
    public static bool TryGetEdnsPayloadSize(ReadOnlySpan<byte> message, out ushort payloadSize, out int offset)
    {
        payloadSize = 0;
        offset = 0;
        if (!DnsMessageReader.TryCreate(message, out DnsMessageReader reader) || reader.Header.AdditionalCount == 0) return false;
        while (reader.TryReadRecord(out DnsRecordView record))
        {
            if (record.Type != DnsRecordType.OPT || record.Section != DnsSection.Additional) continue;
            payloadSize = record.RawClass;
            // The CLASS field is 8 octets before the RDATA: CLASS (2), TTL (4), RDLENGTH (2).
            offset = record.DataOffset - 8;
            return true;
        }
        return false;
    }

    /// <summary>The largest UDP response the requester accepts: its EDNS(0) payload size, or 512 without EDNS(0).</summary>
    public static int GetMaxUdpResponseSize(ReadOnlySpan<byte> request)
        => TryGetEdns(request, out DnsEdnsView edns) ? Math.Max((int)edns.UdpPayloadSize, ClassicUdpSize) : ClassicUdpSize;

    /// <summary>The complete 12-bit response code, including the EDNS(0) extension.</summary>
    public static DnsResponseCode GetResponseCode(ReadOnlySpan<byte> message)
    {
        if (!DnsHeader.TryRead(message, out DnsHeader header)) return DnsResponseCode.FormatError;
        int code = (int)header.ResponseCode;
        if (header.AdditionalCount != 0 && TryGetEdns(message, out DnsEdnsView edns)) code |= edns.ExtendedRCode << 4;
        return (DnsResponseCode)code;
    }

    /// <summary>
    /// The lowest TTL of the answer and authority records, limited to <paramref name="maximum"/>. Use it as a cache lifetime.
    /// For a negative response the SOA minimum applies (RFC 2308).
    /// </summary>
    public static uint GetMinimumTtl(ReadOnlySpan<byte> message, uint maximum = 86400)
    {
        uint min = maximum;
        if (!DnsMessageReader.TryCreate(message, out DnsMessageReader reader)) return 0;
        bool any = false;
        while (reader.TryReadRecord(out DnsRecordView record))
        {
            if (record.Type == DnsRecordType.OPT || record.Section == DnsSection.Additional) continue;
            any = true;
            uint ttl = record.Ttl;
            if (record.Type == DnsRecordType.SOA && record.Section == DnsSection.Authority && record.DataLength >= 20)
                ttl = Math.Min(ttl, BinaryPrimitives.ReadUInt32BigEndian(record.Data[^4..]));
            if (ttl < min) min = ttl;
        }
        return any ? min : 0;
    }

    /// <summary>
    /// Verifies that <paramref name="response"/> answers <paramref name="query"/>: same identifier, the QR bit set,
    /// and an identical first question. A response without a question section is accepted on the identifier alone.
    /// </summary>
    public static bool IsResponseTo(ReadOnlySpan<byte> query, ReadOnlySpan<byte> response)
    {
        if (!DnsHeader.TryRead(query, out DnsHeader q) || !DnsHeader.TryRead(response, out DnsHeader r)) return false;
        if (q.Id != r.Id || !r.IsResponse) return false;
        if (r.QuestionCount == 0 || q.QuestionCount == 0) return true;
        if (!DnsNameWire.TrySkip(query, DnsHeader.Size, out int qLength) || !DnsNameWire.TrySkip(response, DnsHeader.Size, out int rLength)) return false;
        int qEnd = DnsHeader.Size + qLength + 4, rEnd = DnsHeader.Size + rLength + 4;
        if (qEnd > query.Length || rEnd > response.Length) return false;
        // Compare type and class exactly, and the name without regard to case or compression.
        if (!query.Slice(qEnd - 4, 4).SequenceEqual(response.Slice(rEnd - 4, 4))) return false;
        if (qLength == rLength && DnsNameWire.EqualsIgnoreCase(query.Slice(DnsHeader.Size, qLength), response.Slice(DnsHeader.Size, rLength))) return true;
        Span<byte> name = stackalloc byte[DnsName.MaxWireLength];
        return DnsNameWire.TryRead(query, DnsHeader.Size, name, out int written, out _)
               && DnsNameWire.CompressedEquals(response, DnsHeader.Size, name[..written]);
    }
}
