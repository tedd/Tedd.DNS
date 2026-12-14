using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;

namespace Tedd.DNS;

/// <summary>
/// Allocation-free builder that writes a DNS message into a caller-owned buffer.
/// Add questions first, then answer, authority, and additional records in that order.
/// A record that does not fit is removed completely and the Try method returns false;
/// <see cref="Complete"/> then sets the TC bit unless the record was in the additional section.
/// </summary>
public ref struct DnsMessageWriter
{
    private DnsWireWriter _writer;
    private DnsHeader _header;
    private DnsSection _section;
    private int _recordStart;
    private int _dataLengthPosition;
    private bool _truncated;

    /// <param name="buffer">The destination. For UDP, slice it to the maximum response size.</param>
    /// <param name="id">The message identifier.</param>
    /// <param name="rawFlags">The second header word. Use <see cref="DnsHeader"/> to compose it.</param>
    /// <param name="compress">Use name compression.</param>
    [SkipLocalsInit]
    public DnsMessageWriter(Span<byte> buffer, ushort id, ushort rawFlags, bool compress = true)
    {
        if (buffer.Length < DnsHeader.Size) throw new ArgumentException("The buffer is smaller than a DNS header.", nameof(buffer));
        _writer = new DnsWireWriter(buffer, compress);
        _header = new DnsHeader { Id = id, RawFlags = rawFlags };
        _section = DnsSection.Question;
        _recordStart = 0;
        _dataLengthPosition = 0;
        _truncated = false;
        // Reserve the header. The counts are written by Complete().
        _writer.WriteEmptyHeader();
    }

    /// <summary>Starts a response to <paramref name="request"/>: copies the identifier, opcode, RD bit and CD bit, and sets QR.</summary>
    public static DnsMessageWriter CreateResponse(Span<byte> buffer, in DnsHeader request, DnsResponseCode responseCode = DnsResponseCode.NoError,
        DnsHeaderFlags flags = DnsHeaderFlags.RecursionAvailable)
    {
        var header = new DnsHeader
        {
            OpCode = request.OpCode,
            ResponseCode = responseCode,
        };
        header.Flags = DnsHeaderFlags.Response | flags | (request.Flags & (DnsHeaderFlags.RecursionDesired | DnsHeaderFlags.CheckingDisabled));
        return new DnsMessageWriter(buffer, request.Id, header.RawFlags);
    }

    /// <summary>The header that <see cref="Complete"/> writes. Change flags or the response code here.</summary>
    [UnscopedRef]
    public ref DnsHeader Header => ref _header;

    /// <summary>The octets written so far.</summary>
    public readonly int Length => _writer.Position;

    /// <summary>A record in the question, answer, or authority section did not fit.</summary>
    public readonly bool IsTruncated => _truncated;

    /// <summary>Reserves octets at the end of the buffer, for example for an OPT record that must always fit.</summary>
    public void Reserve(int bytes) => _writer.Limit = _writer.Limit - bytes;

    /// <summary>Releases a reservation made with <see cref="Reserve"/>.</summary>
    public void Release(int bytes) => _writer.Limit = _writer.Limit + bytes;

    public bool TryAddQuestion(DnsName name, DnsRecordType type, DnsClass cls = DnsClass.IN) => TryAddQuestion(name.Wire, type, cls);

    public bool TryAddQuestion(scoped ReadOnlySpan<byte> wireName, DnsRecordType type, DnsClass cls = DnsClass.IN)
    {
        if (_section != DnsSection.Question) throw new InvalidOperationException("Questions must be written before records.");
        int start = _writer.Position;
        _writer.WriteName(wireName);
        _writer.WriteUInt16((ushort)type);
        _writer.WriteUInt16((ushort)cls);
        if (_writer.Overflowed)
        {
            _writer.Rollback(start);
            _truncated = true;
            return false;
        }
        _header.QuestionCount++;
        return true;
    }

    /// <summary>Copies the question section of <paramref name="request"/> into this message.</summary>
    [SkipLocalsInit]
    public bool TryCopyQuestions(scoped ReadOnlySpan<byte> request)
    {
        if (!DnsMessageReader.TryCreate(request, out DnsMessageReader reader)) return false;
        Span<byte> name = stackalloc byte[DnsName.MaxWireLength];
        while (reader.TryReadQuestion(out DnsQuestionView q))
        {
            if (!q.TryGetName(name, out int written) || !TryAddQuestion(name[..written], q.Type, q.Class)) return false;
        }
        return !reader.IsMalformed;
    }

    /// <summary>
    /// Starts a record. Write the RDATA through <see cref="Data"/>, then call <see cref="TryEndRecord"/>.
    /// </summary>
    public void BeginRecord(DnsSection section, scoped ReadOnlySpan<byte> wireName, DnsRecordType type, DnsClass cls, uint ttl)
        => BeginRecordRaw(section, wireName, type, (ushort)cls, ttl);

    private void BeginRecordRaw(DnsSection section, scoped ReadOnlySpan<byte> wireName, DnsRecordType type, ushort cls, uint ttl)
    {
        if (section == DnsSection.Question || section < _section) throw new InvalidOperationException("Sections must be written in order.");
        _section = section;
        _recordStart = _writer.Position;
        _writer.WriteName(wireName);
        _writer.WriteUInt16((ushort)type);
        _writer.WriteUInt16(cls);
        _writer.WriteUInt32(ttl);
        _dataLengthPosition = _writer.Position;
        _writer.WriteUInt16(0);
    }

    /// <summary>The writer for the RDATA of the record that <see cref="BeginRecord"/> started.</summary>
    [UnscopedRef]
    public ref DnsWireWriter Data => ref _writer;

    /// <summary>Completes the current record. If the record did not fit, it is removed and the result is false.</summary>
    public bool TryEndRecord()
    {
        int dataLength = _writer.Position - _dataLengthPosition - 2;
        if (_writer.Overflowed || dataLength > ushort.MaxValue)
        {
            _writer.Rollback(_recordStart);
            if (_section != DnsSection.Additional) _truncated = true;
            return false;
        }
        _writer.PatchUInt16(_dataLengthPosition, (ushort)dataLength);
        switch (_section)
        {
            case DnsSection.Answer: _header.AnswerCount++; break;
            case DnsSection.Authority: _header.AuthorityCount++; break;
            default: _header.AdditionalCount++; break;
        }
        return true;
    }

    /// <summary>Adds a record with RDATA that needs no name compression.</summary>
    public bool TryAddRecord(DnsSection section, scoped ReadOnlySpan<byte> wireName, DnsRecordType type, DnsClass cls, uint ttl, scoped ReadOnlySpan<byte> data)
    {
        BeginRecord(section, wireName, type, cls, ttl);
        _writer.WriteBytes(data);
        return TryEndRecord();
    }

    public bool TryAddRecord(DnsSection section, DnsName name, DnsRecordType type, DnsClass cls, uint ttl, scoped ReadOnlySpan<byte> data)
        => TryAddRecord(section, name.Wire, type, cls, ttl, data);

    /// <summary>Adds an A record (4 address octets) or an AAAA record (16 address octets).</summary>
    public bool TryAddAddress(DnsSection section, scoped ReadOnlySpan<byte> wireName, uint ttl, scoped ReadOnlySpan<byte> address)
    {
        DnsRecordType type = address.Length == 4 ? DnsRecordType.A
            : address.Length == 16 ? DnsRecordType.AAAA
            : throw new ArgumentException("An address must have 4 or 16 octets.", nameof(address));
        return TryAddRecord(section, wireName, type, DnsClass.IN, ttl, address);
    }

    /// <summary>Adds a record whose RDATA is one domain name: NS, CNAME, PTR, or DNAME.</summary>
    public bool TryAddNameRecord(DnsSection section, scoped ReadOnlySpan<byte> wireName, DnsRecordType type, uint ttl, scoped ReadOnlySpan<byte> targetWireName)
    {
        BeginRecord(section, wireName, type, DnsClass.IN, ttl);
        _writer.WriteName(targetWireName, allowCompression: type != DnsRecordType.DNAME);
        return TryEndRecord();
    }

    /// <summary>Adds an object-model record.</summary>
    public bool TryAddRecord(DnsSection section, DnsRecord record)
    {
        BeginRecord(section, record.Name.Wire, record.Type, record.Class, record.Ttl);
        record.Data.Write(ref _writer);
        return TryEndRecord();
    }

    /// <summary>
    /// Copies a record from another message. Names inside the RDATA of well-known types are expanded and compressed again;
    /// all other RDATA is copied as it is, which is correct for every type that forbids compression.
    /// </summary>
    public bool TryCopyRecord(scoped in DnsRecordView record) => TryCopyRecord(record.Section, record, record.Ttl);

    [SkipLocalsInit]
    public bool TryCopyRecord(DnsSection section, scoped in DnsRecordView record, uint ttl)
    {
        Span<byte> name = stackalloc byte[DnsName.MaxWireLength];
        if (!record.TryGetName(name, out int nameLength)) return false;
        BeginRecordRaw(section, name[..nameLength], record.Type, record.RawClass, ttl);
        if (!DnsRecordData.TryRewriteData(record, ref _writer))
        {
            _writer.Rollback(_recordStart);
            return false;
        }
        return TryEndRecord();
    }

    /// <summary>Adds the EDNS(0) OPT record. It must be the last record or among the last additional records.</summary>
    /// <param name="udpPayloadSize">The largest UDP message this sender accepts.</param>
    /// <param name="extendedRCode">The upper eight bits of the response code.</param>
    /// <param name="dnssecOk">The DO bit.</param>
    /// <param name="options">The raw option list, or empty.</param>
    public bool TryAddOpt(ushort udpPayloadSize, byte extendedRCode = 0, bool dnssecOk = false, scoped ReadOnlySpan<byte> options = default, byte version = 0)
    {
        uint ttl = ((uint)extendedRCode << 24) | ((uint)version << 16) | (dnssecOk ? 0x8000u : 0u);
        ReadOnlySpan<byte> root = [0];
        BeginRecordRaw(DnsSection.Additional, root, DnsRecordType.OPT, udpPayloadSize, ttl);
        _writer.WriteBytes(options);
        return TryEndRecord();
    }

    /// <summary>Writes the header and returns the message length. Sets the TC bit if a required record did not fit.</summary>
    public int Complete()
    {
        if (_truncated) _header.RawFlags |= (ushort)DnsHeaderFlags.Truncated;
        _header.Write(_writer.Buffer);
        return _writer.Position;
    }
}
