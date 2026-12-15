using System.Buffers;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace Tedd.DNS;

/// <summary>A question: name, type, and class.</summary>
public readonly record struct DnsQuestion(DnsName Name, DnsRecordType Type, DnsClass Class = DnsClass.IN)
{
    public override string ToString() => $"{Name.ToString(true)}\t{Class.ToMnemonic()}\t{Type.ToMnemonic()}";
}

/// <summary>A resource record that owns its memory.</summary>
public sealed class DnsRecord
{
    public DnsRecord(DnsName name, uint ttl, DnsRecordData data, DnsClass cls = DnsClass.IN)
    {
        Name = name;
        Ttl = ttl;
        Data = data ?? throw new ArgumentNullException(nameof(data));
        Class = cls;
    }

    public DnsName Name { get; set; }
    public DnsRecordType Type => Data.Type;
    public DnsClass Class { get; set; }
    public uint Ttl { get; set; }
    public DnsRecordData Data { get; set; }

    /// <summary>Parses one zone-file line without directives: "name [ttl] [class] type rdata".</summary>
    public static DnsRecord Parse(string text, uint defaultTtl = 3600)
    {
        List<PresentationToken> tokens = PresentationToken.Tokenize(text);
        if (tokens.Count < 2) DnsFormatException.Throw("A record needs a name, a type, and data.");
        DnsName name = DnsName.Parse(tokens[0].Text);
        int i = 1;
        uint ttl = defaultTtl;
        DnsClass cls = DnsClass.IN;
        DnsRecordType type = DnsRecordType.None;
        for (; i < tokens.Count; i++)
        {
            string t = tokens[i].Text;
            if (uint.TryParse(t, System.Globalization.NumberStyles.None, null, out uint parsedTtl)) { ttl = parsedTtl; continue; }
            if (DnsMnemonics.TryParseRecordType(t, out type)) { i++; break; }
            if (DnsMnemonics.TryParseClass(t, out DnsClass parsedClass)) { cls = parsedClass; continue; }
            DnsFormatException.Throw($"Unknown record type or class '{t}'.");
        }
        if (type == DnsRecordType.None) DnsFormatException.Throw("The record type is missing.");
        return new DnsRecord(name, ttl, DnsRecordData.Parse(type, tokens, i), cls);
    }

    public override string ToString()
        => $"{Name.ToString(true)}\t{Ttl}\t{Class.ToMnemonic()}\t{Type.ToMnemonic()}\t{Data}";
}

/// <summary>
/// A DNS message as an object graph. This is the convenient API: it allocates.
/// For high-volume paths use <see cref="DnsMessageReader"/> and <see cref="DnsMessageWriter"/>.
/// </summary>
public sealed class DnsMessage
{
    /// <summary>The largest possible DNS message.</summary>
    public const int MaxLength = 65535;

    private DnsHeader _header;

    public ushort Id { get => _header.Id; set => _header.Id = value; }
    public DnsHeaderFlags Flags { get => _header.Flags; set => _header.Flags = value; }
    public DnsOpCode OpCode { get => _header.OpCode; set => _header.OpCode = value; }

    public bool IsResponse { get => GetFlag(DnsHeaderFlags.Response); set => SetFlag(DnsHeaderFlags.Response, value); }
    public bool IsAuthoritative { get => GetFlag(DnsHeaderFlags.AuthoritativeAnswer); set => SetFlag(DnsHeaderFlags.AuthoritativeAnswer, value); }
    public bool IsTruncated { get => GetFlag(DnsHeaderFlags.Truncated); set => SetFlag(DnsHeaderFlags.Truncated, value); }
    public bool RecursionDesired { get => GetFlag(DnsHeaderFlags.RecursionDesired); set => SetFlag(DnsHeaderFlags.RecursionDesired, value); }
    public bool RecursionAvailable { get => GetFlag(DnsHeaderFlags.RecursionAvailable); set => SetFlag(DnsHeaderFlags.RecursionAvailable, value); }
    public bool AuthenticData { get => GetFlag(DnsHeaderFlags.AuthenticData); set => SetFlag(DnsHeaderFlags.AuthenticData, value); }
    public bool CheckingDisabled { get => GetFlag(DnsHeaderFlags.CheckingDisabled); set => SetFlag(DnsHeaderFlags.CheckingDisabled, value); }

    /// <summary>The complete response code. A value above 15 needs <see cref="Edns"/>; it is created on write if absent.</summary>
    public DnsResponseCode ResponseCode { get; set; }

    public DnsMessage()
    {
        Questions = new List<DnsQuestion>(1);
        Answers = [];
        Authorities = [];
        Additionals = [];
    }

    private DnsMessage(DnsHeader header, int qCap, int aCap, int authCap, int addCap)
    {
        _header = header;
        Questions = qCap > 0 ? new List<DnsQuestion>(qCap) : [];
        Answers = aCap > 0 ? new List<DnsRecord>(aCap) : [];
        Authorities = authCap > 0 ? new List<DnsRecord>(authCap) : [];
        Additionals = addCap > 0 ? new List<DnsRecord>(addCap) : [];
    }

    public List<DnsQuestion> Questions { get; }
    public List<DnsRecord> Answers { get; }
    public List<DnsRecord> Authorities { get; }
    /// <summary>Additional records without the OPT pseudo-record, which is <see cref="Edns"/>.</summary>
    public List<DnsRecord> Additionals { get; }

    /// <summary>EDNS(0) parameters, or null if the message has no OPT record.</summary>
    public DnsEdns? Edns { get; set; }

    private bool GetFlag(DnsHeaderFlags flag) => (_header.Flags & flag) != 0;
    private void SetFlag(DnsHeaderFlags flag, bool value) => _header.Flags = value ? _header.Flags | flag : _header.Flags & ~flag;

    /// <summary>All records of the answer, authority, and additional sections.</summary>
    public IEnumerable<DnsRecord> AllRecords => Answers.Concat(Authorities).Concat(Additionals);

    /// <summary>Creates a recursive query with a random identifier.</summary>
    /// <param name="edns">Add an OPT record with a 1232-octet payload size.</param>
    /// <param name="dnssecOk">Set the DO bit. Implies <paramref name="edns"/>.</param>
    public static DnsMessage CreateQuery(DnsName name, DnsRecordType type, DnsClass cls = DnsClass.IN, bool edns = true, bool dnssecOk = false)
    {
        var message = new DnsMessage
        {
            Id = (ushort)RandomNumberGenerator.GetInt32(65536),
            RecursionDesired = true,
        };
        message.Questions.Add(new DnsQuestion(name, type, cls));
        if (edns || dnssecOk) message.Edns = new DnsEdns { DnssecOk = dnssecOk };
        return message;
    }

    /// <summary>Creates a response skeleton: same identifier, opcode, questions, RD and CD bits; QR set.</summary>
    public static DnsMessage CreateResponse(DnsMessage request, DnsResponseCode responseCode = DnsResponseCode.NoError)
    {
        var response = new DnsMessage
        {
            Id = request.Id,
            OpCode = request.OpCode,
            IsResponse = true,
            RecursionDesired = request.RecursionDesired,
            CheckingDisabled = request.CheckingDisabled,
            ResponseCode = responseCode,
        };
        response.Questions.AddRange(request.Questions);
        if (request.Edns is { } e) response.Edns = new DnsEdns { DnssecOk = e.DnssecOk };
        return response;
    }

    /// <summary>Parses a message.</summary>
    /// <exception cref="DnsFormatException">The data is malformed.</exception>
    public static DnsMessage Parse(ReadOnlySpan<byte> data)
    {
        if (!DnsMessageReader.TryCreate(data, out DnsMessageReader reader)) DnsFormatException.Throw("The message is shorter than a DNS header.");
        DnsHeader header = reader.Header;
        // Cap pre-sized capacity by the maximum number of questions/records that can physically fit in data.
        int bodyBytes = data.Length - DnsHeader.Size;
        int maxRecords = bodyBytes / 11 + 1;
        var message = new DnsMessage(
            header,
            Math.Min(header.QuestionCount, bodyBytes / 5 + 1),
            Math.Min(header.AnswerCount, maxRecords),
            Math.Min(header.AuthorityCount, maxRecords),
            header.AdditionalCount > 1 ? Math.Min(header.AdditionalCount - 1, maxRecords) : 0);
        int code = (int)header.ResponseCode;
        while (reader.TryReadQuestion(out DnsQuestionView q)) message.Questions.Add(q.ToQuestion());
        while (reader.TryReadRecord(out DnsRecordView r))
        {
            if (r.Type == DnsRecordType.OPT)
            {
                if (message.Edns is null && r.Section == DnsSection.Additional)
                {
                    message.Edns = DnsEdns.FromRecord(r.RawClass, r.Ttl, r.Data);
                    code |= message.Edns.ExtendedRCode << 4;
                }
                continue;
            }
            DnsRecord record = r.ToRecord();
            switch (r.Section)
            {
                case DnsSection.Answer: message.Answers.Add(record); break;
                case DnsSection.Authority: message.Authorities.Add(record); break;
                default: message.Additionals.Add(record); break;
            }
        }
        if (reader.IsMalformed) DnsFormatException.Throw("The DNS message is malformed.");
        message.ResponseCode = (DnsResponseCode)code;
        return message;
    }

    public static bool TryParse(ReadOnlySpan<byte> data, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out DnsMessage? message)
    {
        try
        {
            message = Parse(data);
            return true;
        }
        catch (DnsFormatException)
        {
            message = null;
            return false;
        }
    }

    /// <summary>
    /// Writes the message. If it does not fit, records are dropped at a record boundary and the TC bit is set.
    /// The OPT record always fits if the buffer can hold the header and the question.
    /// </summary>
    /// <returns>The number of octets written.</returns>
    public int Write(Span<byte> destination, bool compress = true)
    {
        if (destination.Length < DnsHeader.Size) throw new ArgumentException("The buffer is smaller than a DNS header.", nameof(destination));
        DnsHeader header = _header;
        header.ResponseCode = (DnsResponseCode)((int)ResponseCode & 0xF);
        var writer = new DnsMessageWriter(destination, header.Id, header.RawFlags, compress);

        DnsEdns? edns = Edns;
        int extendedRCode = (int)ResponseCode >> 4;
        if (edns is null && extendedRCode != 0) edns = new DnsEdns();
        byte[]? optionBuffer = null;
        int optionLength = 0;
        if (edns is not null)
        {
            optionLength = edns.GetOptionsLength();
            if (optionLength > 0)
            {
                optionBuffer = ArrayPool<byte>.Shared.Rent(optionLength);
                edns.WriteOptions(optionBuffer);
            }
            writer.Reserve(11 + optionLength);
        }
        try
        {
            bool ok = true;
            foreach (DnsQuestion q in Questions) ok = ok && writer.TryAddQuestion(q.Name, q.Type, q.Class);
            if (ok) foreach (DnsRecord r in Answers) if (!writer.TryAddRecord(DnsSection.Answer, r)) { ok = false; break; }
            if (ok) foreach (DnsRecord r in Authorities) if (!writer.TryAddRecord(DnsSection.Authority, r)) { ok = false; break; }
            if (ok) foreach (DnsRecord r in Additionals) if (!writer.TryAddRecord(DnsSection.Additional, r)) break;
            if (edns is not null)
            {
                writer.Release(11 + optionLength);
                writer.TryAddOpt(edns.UdpPayloadSize, (byte)extendedRCode, edns.DnssecOk, optionBuffer.AsSpan(0, optionLength), edns.Version);
            }
            return writer.Complete();
        }
        finally
        {
            if (optionBuffer is not null) ArrayPool<byte>.Shared.Return(optionBuffer);
        }
    }

    /// <summary>Serializes the complete message without truncation.</summary>
    public byte[] ToArray(bool compress = true)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(MaxLength);
        try
        {
            int length = Write(buffer, compress);
            if ((buffer[2] & 0x02) != 0 && !IsTruncated) throw new InvalidOperationException("The message exceeds 65535 octets.");
            return buffer.AsSpan(0, length).ToArray();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    /// <summary>Adds an answer record of type A or AAAA for the first question.</summary>
    public DnsMessage AddAnswer(IPAddress address, uint ttl = 300)
    {
        Answers.Add(new DnsRecord(Questions[0].Name, ttl, address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
            ? new AaaaRecordData(address) : new ARecordData(address)));
        return this;
    }

    /// <summary>A text form similar to the output of dig.</summary>
    public override string ToString()
    {
        var sb = new StringBuilder(512);
        sb.Append(";; ->>HEADER<<- opcode: ").Append(OpCode.ToString().ToUpperInvariant())
          .Append(", status: ").Append(ResponseCode.ToMnemonic())
          .Append(", id: ").Append(Id).AppendLine();
        sb.Append(";; flags:");
        if (IsResponse) sb.Append(" qr");
        if (IsAuthoritative) sb.Append(" aa");
        if (IsTruncated) sb.Append(" tc");
        if (RecursionDesired) sb.Append(" rd");
        if (RecursionAvailable) sb.Append(" ra");
        if (AuthenticData) sb.Append(" ad");
        if (CheckingDisabled) sb.Append(" cd");
        sb.Append("; QUERY: ").Append(Questions.Count).Append(", ANSWER: ").Append(Answers.Count)
          .Append(", AUTHORITY: ").Append(Authorities.Count).Append(", ADDITIONAL: ").Append(Additionals.Count + (Edns is null ? 0 : 1)).AppendLine();
        if (Edns is not null) sb.Append(";; OPT PSEUDOSECTION: ").Append(Edns).AppendLine();
        if (Questions.Count > 0)
        {
            sb.AppendLine(";; QUESTION SECTION:");
            foreach (DnsQuestion q in Questions) sb.Append(';').Append(q).AppendLine();
        }
        AppendSection(sb, ";; ANSWER SECTION:", Answers);
        AppendSection(sb, ";; AUTHORITY SECTION:", Authorities);
        AppendSection(sb, ";; ADDITIONAL SECTION:", Additionals);
        return sb.ToString();
    }

    private static void AppendSection(StringBuilder sb, string title, List<DnsRecord> records)
    {
        if (records.Count == 0) return;
        sb.AppendLine(title);
        foreach (DnsRecord r in records) sb.Append(r).AppendLine();
    }
}
