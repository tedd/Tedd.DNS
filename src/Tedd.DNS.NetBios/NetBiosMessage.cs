using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;

namespace Tedd.DNS.NetBios;

/// <summary>The 12-byte header of a NetBIOS Name Service message (RFC 1002 section 4.2.1.1).</summary>
public readonly record struct NetBiosHeader(
    ushort TransactionId,
    ushort Flags,
    ushort QuestionCount,
    ushort AnswerCount,
    ushort AuthorityCount,
    ushort AdditionalCount)
{
    public bool IsResponse => (Flags & (ushort)NetBiosHeaderFlags.Response) != 0;
    public NetBiosOpcode Opcode => (NetBiosOpcode)((Flags >> 11) & 0x0F);
    public bool IsAuthoritative => (Flags & (ushort)NetBiosHeaderFlags.AuthoritativeAnswer) != 0;
    public bool IsTruncated => (Flags & (ushort)NetBiosHeaderFlags.Truncation) != 0;
    public bool RecursionDesired => (Flags & (ushort)NetBiosHeaderFlags.RecursionDesired) != 0;
    public bool RecursionAvailable => (Flags & (ushort)NetBiosHeaderFlags.RecursionAvailable) != 0;
    public bool IsBroadcast => (Flags & (ushort)NetBiosHeaderFlags.Broadcast) != 0;
    public NetBiosResponseCode ResponseCode => (NetBiosResponseCode)(Flags & 0x000F);

    /// <summary>Builds the 16-bit header flags word from its fields.</summary>
    public static ushort MakeFlags(
        bool isResponse,
        NetBiosOpcode opcode,
        bool authoritative = false,
        bool truncated = false,
        bool recursionDesired = false,
        bool recursionAvailable = false,
        bool broadcast = false,
        NetBiosResponseCode responseCode = NetBiosResponseCode.NoError)
    {
        ushort f = (ushort)(((int)opcode & 0x0F) << 11);
        if (isResponse) f |= (ushort)NetBiosHeaderFlags.Response;
        if (authoritative) f |= (ushort)NetBiosHeaderFlags.AuthoritativeAnswer;
        if (truncated) f |= (ushort)NetBiosHeaderFlags.Truncation;
        if (recursionDesired) f |= (ushort)NetBiosHeaderFlags.RecursionDesired;
        if (recursionAvailable) f |= (ushort)NetBiosHeaderFlags.RecursionAvailable;
        if (broadcast) f |= (ushort)NetBiosHeaderFlags.Broadcast;
        f |= (ushort)((int)responseCode & 0x0F);
        return f;
    }

    public static bool TryRead(ReadOnlySpan<byte> buffer, out NetBiosHeader header)
    {
        if (buffer.Length < NetBiosConstants.HeaderSize)
        {
            header = default;
            return false;
        }
        header = new NetBiosHeader(
            BinaryPrimitives.ReadUInt16BigEndian(buffer),
            BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(2)),
            BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(4)),
            BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(6)),
            BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(8)),
            BinaryPrimitives.ReadUInt16BigEndian(buffer.Slice(10)));
        return true;
    }

    public void Write(Span<byte> destination)
    {
        BinaryPrimitives.WriteUInt16BigEndian(destination, TransactionId);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(2), Flags);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(4), QuestionCount);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(6), AnswerCount);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(8), AuthorityCount);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(10), AdditionalCount);
    }
}

/// <summary>A NetBIOS Name Service question entry.</summary>
public readonly record struct NetBiosQuestion(
    NetBiosName Name,
    NetBiosRecordType Type = NetBiosRecordType.NB,
    NetBiosClass Class = NetBiosClass.IN);

/// <summary>A 6-byte address entry inside an NB resource record (2-byte NB_FLAGS + 4-byte IPv4 address).</summary>
public readonly record struct NetBiosAddressEntry(ushort Flags, uint IPv4BigEndian)
{
    public bool IsGroup => (Flags & (ushort)NetBiosNameFlags.Group) != 0;
    public NetBiosNodeType NodeType => (NetBiosNodeType)((Flags >> 13) & 0x03);

    /// <summary>Returns the IPv4 address as an <see cref="IPAddress"/>.</summary>
    public IPAddress Address
    {
        get
        {
            Span<byte> bytes = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(bytes, IPv4BigEndian);
            return new IPAddress(bytes);
        }
    }

    /// <summary>Creates an address entry from an IPv4 <see cref="IPAddress"/>.</summary>
    public static NetBiosAddressEntry Create(IPAddress address, bool isGroup = false, NetBiosNodeType nodeType = NetBiosNodeType.BNode)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (address.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("NetBIOS Name Service supports IPv4 addresses only.", nameof(address));

        Span<byte> bytes = stackalloc byte[4];
        address.TryWriteBytes(bytes, out _);
        ushort flags = (ushort)(((int)nodeType & 0x03) << 13);
        if (isGroup) flags |= (ushort)NetBiosNameFlags.Group;
        return new NetBiosAddressEntry(flags, BinaryPrimitives.ReadUInt32BigEndian(bytes));
    }

    public void WriteTo(Span<byte> destination)
    {
        BinaryPrimitives.WriteUInt16BigEndian(destination, Flags);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(2), IPv4BigEndian);
    }

    public static NetBiosAddressEntry ReadFrom(ReadOnlySpan<byte> source) =>
        new(BinaryPrimitives.ReadUInt16BigEndian(source), BinaryPrimitives.ReadUInt32BigEndian(source.Slice(2)));
}

/// <summary>An 18-byte name entry inside an NBSTAT node status response.</summary>
public readonly record struct NetBiosNodeNameEntry(string Name, byte Suffix, ushort Flags)
{
    public bool IsGroup => (Flags & (ushort)NetBiosNameFlags.Group) != 0;
    public NetBiosNodeType NodeType => (NetBiosNodeType)((Flags >> 13) & 0x03);
    public bool IsDeregistering => (Flags & (ushort)NetBiosNameFlags.Deregistering) != 0;
    public bool IsConflict => (Flags & (ushort)NetBiosNameFlags.Conflict) != 0;
    public bool IsActive => (Flags & (ushort)NetBiosNameFlags.Active) != 0;
    public bool IsPermanent => (Flags & (ushort)NetBiosNameFlags.Permanent) != 0;

    public static ushort MakeFlags(bool isGroup = false, NetBiosNodeType nodeType = NetBiosNodeType.BNode, bool active = true, bool permanent = false)
    {
        ushort f = (ushort)(((int)nodeType & 0x03) << 13);
        if (isGroup) f |= (ushort)NetBiosNameFlags.Group;
        if (active) f |= (ushort)NetBiosNameFlags.Active;
        if (permanent) f |= (ushort)NetBiosNameFlags.Permanent;
        return f;
    }

    public override string ToString() => $"{Name}<{Suffix:X2}> ({(IsGroup ? "GROUP" : "UNIQUE")})";
}

/// <summary>Parsed payload of an NBSTAT (Node Status) resource record.</summary>
public sealed class NetBiosNodeStatus
{
    public IReadOnlyList<NetBiosNodeNameEntry> Names { get; }

    /// <summary>The 6-byte hardware MAC address (UNIT_ID) reported by the remote node.</summary>
    public byte[] UnitId { get; }

    /// <summary>The MAC address formatted as "AA-BB-CC-DD-EE-FF".</summary>
    public string MacAddress => UnitId.Length == 6
        ? $"{UnitId[0]:X2}-{UnitId[1]:X2}-{UnitId[2]:X2}-{UnitId[3]:X2}-{UnitId[4]:X2}-{UnitId[5]:X2}"
        : string.Empty;

    public NetBiosNodeStatus(IReadOnlyList<NetBiosNodeNameEntry> names, byte[] unitId)
    {
        Names = names;
        UnitId = unitId;
    }

    /// <summary>Returns the primary unique workstation or file server name, if present.</summary>
    public string? PrimaryHostName
    {
        get
        {
            foreach (NetBiosNodeNameEntry entry in Names)
                if (!entry.IsGroup && entry.Suffix == NetBiosSuffix.Workstation && entry.Name.Length > 0)
                    return entry.Name;
            foreach (NetBiosNodeNameEntry entry in Names)
                if (!entry.IsGroup && entry.Suffix == NetBiosSuffix.FileServer && entry.Name.Length > 0)
                    return entry.Name;
            return null;
        }
    }
}

/// <summary>A NetBIOS Name Service resource record (NB, NBSTAT, or raw).</summary>
public sealed class NetBiosResourceRecord
{
    public NetBiosName Name { get; set; }
    public NetBiosRecordType Type { get; set; } = NetBiosRecordType.NB;
    public NetBiosClass Class { get; set; } = NetBiosClass.IN;
    public uint Ttl { get; set; }
    public NetBiosAddressEntry[]? Addresses { get; set; }
    public NetBiosNodeStatus? NodeStatus { get; set; }
    public byte[]? RawData { get; set; }
}

/// <summary>A complete parsed NetBIOS Name Service message.</summary>
public sealed class NetBiosMessage
{
    public NetBiosHeader Header { get; set; }
    public List<NetBiosQuestion> Questions { get; }
    public List<NetBiosResourceRecord> Answers { get; }
    public List<NetBiosResourceRecord> Authorities { get; }
    public List<NetBiosResourceRecord> Additional { get; }

    public NetBiosMessage()
    {
        Questions = [];
        Answers = [];
        Authorities = [];
        Additional = [];
    }

    private NetBiosMessage(NetBiosHeader header)
    {
        Header = header;
        Questions = header.QuestionCount == 0 ? [] : new List<NetBiosQuestion>(Math.Min((int)header.QuestionCount, 16));
        Answers = header.AnswerCount == 0 ? [] : new List<NetBiosResourceRecord>(Math.Min((int)header.AnswerCount, 16));
        Authorities = header.AuthorityCount == 0 ? [] : new List<NetBiosResourceRecord>(Math.Min((int)header.AuthorityCount, 16));
        Additional = header.AdditionalCount == 0 ? [] : new List<NetBiosResourceRecord>(Math.Min((int)header.AdditionalCount, 16));
    }

    /// <summary>Parses a NetBIOS Name Service wire packet.</summary>
    public static NetBiosMessage Parse(ReadOnlySpan<byte> packet)
    {
        if (!TryParse(packet, out NetBiosMessage? message))
            throw new FormatException("Invalid NetBIOS Name Service packet.");
        return message!;
    }

    /// <summary>Tries to parse a NetBIOS Name Service wire packet without throwing.</summary>
    public static bool TryParse(ReadOnlySpan<byte> packet, out NetBiosMessage? message)
    {
        message = null;
        if (!NetBiosHeader.TryRead(packet, out NetBiosHeader header)) return false;

        int offset = NetBiosConstants.HeaderSize;
        var msg = new NetBiosMessage(header);

        for (int i = 0; i < header.QuestionCount; i++)
        {
            if (!NetBiosName.TryReadWire(packet, ref offset, out NetBiosName qname)) return false;
            if (offset + 4 > packet.Length) return false;
            var qtype = (NetBiosRecordType)BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset));
            var qclass = (NetBiosClass)BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 2));
            offset += 4;
            msg.Questions.Add(new NetBiosQuestion(qname, qtype, qclass));
        }

        if (!ReadRecords(packet, ref offset, header.AnswerCount, msg.Answers)) return false;
        if (!ReadRecords(packet, ref offset, header.AuthorityCount, msg.Authorities)) return false;
        if (!ReadRecords(packet, ref offset, header.AdditionalCount, msg.Additional)) return false;

        message = msg;
        return true;
    }

    [SkipLocalsInit]
    private static bool ReadRecords(ReadOnlySpan<byte> packet, ref int offset, ushort count, List<NetBiosResourceRecord> target)
    {
        Span<char> nameChars = stackalloc char[NetBiosConstants.MaxNameLength];
        for (int i = 0; i < count; i++)
        {
            if (!NetBiosName.TryReadWire(packet, ref offset, out NetBiosName rname)) return false;
            if (offset + 10 > packet.Length) return false;
            var rtype = (NetBiosRecordType)BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset));
            var rclass = (NetBiosClass)BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 2));
            uint ttl = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(offset + 4));
            ushort rdlen = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 8));
            offset += 10;
            if (offset + rdlen > packet.Length) return false;

            ReadOnlySpan<byte> rdata = packet.Slice(offset, rdlen);
            offset += rdlen;

            var record = new NetBiosResourceRecord { Name = rname, Type = rtype, Class = rclass, Ttl = ttl };
            if (rtype == NetBiosRecordType.NB && rdlen >= 6 && rdlen % 6 == 0)
            {
                int entryCount = rdlen / 6;
                var entries = new NetBiosAddressEntry[entryCount];
                for (int j = 0; j < entryCount; j++)
                    entries[j] = NetBiosAddressEntry.ReadFrom(rdata.Slice(j * 6, 6));
                record.Addresses = entries;
            }
            else if (rtype == NetBiosRecordType.NBSTAT && rdlen >= 1)
            {
                int nameCount = rdata[0];
                int namesBytes = nameCount * 18;
                if (1 + namesBytes > rdlen) return false;

                var names = new NetBiosNodeNameEntry[nameCount];
                int pos = 1;
                for (int j = 0; j < nameCount; j++)
                {
                    ReadOnlySpan<byte> rawName = rdata.Slice(pos, 15);
                    int end = 15;
                    while (end > 0 && (rawName[end - 1] == (byte)' ' || rawName[end - 1] == 0)) end--;
                    string label;
                    if (end == 0)
                    {
                        label = "";
                    }
                    else
                    {
                        for (int k = 0; k < end; k++) nameChars[k] = (char)rawName[k];
                        label = new string(nameChars[..end]);
                    }
                    byte suffix = rdata[pos + 15];
                    ushort nflags = BinaryPrimitives.ReadUInt16BigEndian(rdata.Slice(pos + 16));
                    names[j] = new NetBiosNodeNameEntry(label, suffix, nflags);
                    pos += 18;
                }

                byte[] unitId = pos + 6 <= rdlen ? rdata.Slice(pos, 6).ToArray() : [];
                record.NodeStatus = new NetBiosNodeStatus(names, unitId);
            }
            else
            {
                record.RawData = rdata.ToArray();
            }

            target.Add(record);
        }
        return true;
    }

    /// <summary>Serializes this message into <paramref name="destination"/> and returns the number of bytes written.</summary>
    public int Write(Span<byte> destination)
    {
        if (destination.Length < NetBiosConstants.HeaderSize)
            throw new ArgumentException("Destination buffer is too small.", nameof(destination));

        var header = new NetBiosHeader(
            Header.TransactionId,
            Header.Flags,
            (ushort)Questions.Count,
            (ushort)Answers.Count,
            (ushort)Authorities.Count,
            (ushort)Additional.Count);
        header.Write(destination);

        int offset = NetBiosConstants.HeaderSize;
        foreach (NetBiosQuestion q in Questions)
        {
            if (!q.Name.TryWriteWire(destination.Slice(offset), out int written))
                throw new ArgumentException("Destination buffer is too small.", nameof(destination));
            offset += written;
            if (offset + 4 > destination.Length) throw new ArgumentException("Destination buffer is too small.", nameof(destination));
            BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset), (ushort)q.Type);
            BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset + 2), (ushort)q.Class);
            offset += 4;
        }

        WriteRecords(destination, ref offset, Answers);
        WriteRecords(destination, ref offset, Authorities);
        WriteRecords(destination, ref offset, Additional);
        return offset;
    }

    /// <summary>Serializes this message to a newly allocated byte array.</summary>
    public byte[] ToArray()
    {
        byte[] buffer = new byte[NetBiosConstants.DefaultBufferSize];
        int len = Write(buffer);
        return buffer.AsSpan(0, len).ToArray();
    }

    private static void WriteRecords(Span<byte> destination, ref int offset, List<NetBiosResourceRecord> records)
    {
        foreach (NetBiosResourceRecord r in records)
        {
            if (!r.Name.TryWriteWire(destination.Slice(offset), out int written))
                throw new ArgumentException("Destination buffer is too small.", nameof(destination));
            offset += written;
            if (offset + 10 > destination.Length) throw new ArgumentException("Destination buffer is too small.", nameof(destination));

            BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset), (ushort)r.Type);
            BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset + 2), (ushort)r.Class);
            BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(offset + 4), r.Ttl);

            int rdlenPos = offset + 8;
            offset += 10;
            int rdataStart = offset;

            if (r.Type == NetBiosRecordType.NB && r.Addresses is { Length: > 0 } addresses)
            {
                int needed = addresses.Length * 6;
                if (offset + needed > destination.Length) throw new ArgumentException("Destination buffer is too small.", nameof(destination));
                foreach (NetBiosAddressEntry entry in addresses)
                {
                    entry.WriteTo(destination.Slice(offset));
                    offset += 6;
                }
            }
            else if (r.Type == NetBiosRecordType.NBSTAT && r.NodeStatus is { } status)
            {
                int needed = 1 + status.Names.Count * 18 + 46;
                if (offset + needed > destination.Length) throw new ArgumentException("Destination buffer is too small.", nameof(destination));
                destination[offset++] = (byte)Math.Min(status.Names.Count, 255);
                foreach (NetBiosNodeNameEntry entry in status.Names)
                {
                    WriteNodeNameEntry(destination.Slice(offset), entry);
                    offset += 18;
                }
                destination.Slice(offset, 46).Clear();
                if (status.UnitId.Length >= 6)
                    status.UnitId.AsSpan(0, 6).CopyTo(destination.Slice(offset, 6));
                offset += 46;
            }
            else if (r.RawData is { Length: > 0 } raw)
            {
                if (offset + raw.Length > destination.Length) throw new ArgumentException("Destination buffer is too small.", nameof(destination));
                raw.CopyTo(destination.Slice(offset));
                offset += raw.Length;
            }

            BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(rdlenPos), (ushort)(offset - rdataStart));
        }
    }

    internal static void WriteNodeNameEntry(Span<byte> dest18, NetBiosNodeNameEntry entry)
    {
        int len = Math.Min(entry.Name.Length, NetBiosConstants.MaxNameLength);
        for (int i = 0; i < len; i++) dest18[i] = (byte)entry.Name[i];
        dest18.Slice(len, NetBiosConstants.MaxNameLength - len).Fill((byte)' ');
        dest18[15] = entry.Suffix;
        BinaryPrimitives.WriteUInt16BigEndian(dest18.Slice(16), entry.Flags);
    }
}

/// <summary>Zero-allocation span-based writers for common NetBIOS Name Service packets.</summary>
public static class NetBiosWire
{
    /// <summary>Writes a NetBIOS Name Query Request (NB) into <paramref name="destination"/>.</summary>
    public static int WriteNameQuery(Span<byte> destination, ushort transactionId, NetBiosName name, bool broadcast = true, bool recursionDesired = true)
    {
        ushort flags = NetBiosHeader.MakeFlags(isResponse: false, NetBiosOpcode.Query, recursionDesired: recursionDesired, broadcast: broadcast);
        new NetBiosHeader(transactionId, flags, QuestionCount: 1, 0, 0, 0).Write(destination);
        int offset = NetBiosConstants.HeaderSize;
        if (!name.TryWriteWire(destination.Slice(offset), out int written))
            throw new ArgumentException("Destination buffer is too small.", nameof(destination));
        offset += written;
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset), (ushort)NetBiosRecordType.NB);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset + 2), (ushort)NetBiosClass.IN);
        return offset + 4;
    }

    /// <summary>Writes a NetBIOS Node Status Query Request (NBSTAT) into <paramref name="destination"/>.</summary>
    public static int WriteNodeStatusQuery(Span<byte> destination, ushort transactionId, NetBiosName? name = null)
    {
        NetBiosName target = name ?? NetBiosName.Wildcard;
        ushort flags = NetBiosHeader.MakeFlags(isResponse: false, NetBiosOpcode.Query, broadcast: false);
        new NetBiosHeader(transactionId, flags, QuestionCount: 1, 0, 0, 0).Write(destination);
        int offset = NetBiosConstants.HeaderSize;
        if (!target.TryWriteWire(destination.Slice(offset), out int written))
            throw new ArgumentException("Destination buffer is too small.", nameof(destination));
        offset += written;
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset), (ushort)NetBiosRecordType.NBSTAT);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset + 2), (ushort)NetBiosClass.IN);
        return offset + 4;
    }

    /// <summary>Writes a NetBIOS Name Registration, Refresh, or Release Request into <paramref name="destination"/>.</summary>
    public static int WriteNameOperation(
        Span<byte> destination,
        ushort transactionId,
        NetBiosOpcode opcode,
        NetBiosName name,
        NetBiosAddressEntry entry,
        uint ttl = NetBiosConstants.DefaultTtl,
        bool broadcast = true,
        bool recursionDesired = true)
    {
        ushort flags = NetBiosHeader.MakeFlags(isResponse: false, opcode, recursionDesired: recursionDesired, broadcast: broadcast);
        new NetBiosHeader(transactionId, flags, QuestionCount: 1, 0, 0, AdditionalCount: 1).Write(destination);
        int offset = NetBiosConstants.HeaderSize;

        if (!name.TryWriteWire(destination.Slice(offset), out int written))
            throw new ArgumentException("Destination buffer is too small.", nameof(destination));
        offset += written;
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset), (ushort)NetBiosRecordType.NB);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset + 2), (ushort)NetBiosClass.IN);
        offset += 4;

        // Additional record uses RFC 1002 compression pointer 0xC00C back to the question name at offset 12.
        destination[offset] = 0xC0;
        destination[offset + 1] = 0x0C;
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset + 2), (ushort)NetBiosRecordType.NB);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset + 4), (ushort)NetBiosClass.IN);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(offset + 6), ttl);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset + 10), 6);
        entry.WriteTo(destination.Slice(offset + 12));
        return offset + 18;
    }

    /// <summary>Writes a Positive Name Query Response (NB) using an already wire-encoded owner name.</summary>
    internal static int WritePositiveQueryResponseRawName(
        Span<byte> destination,
        ushort transactionId,
        ReadOnlySpan<byte> wireName,
        ReadOnlySpan<NetBiosAddressEntry> addresses,
        uint ttl,
        bool recursionDesired,
        bool recursionAvailable = true)
    {
        int rdlen = addresses.Length * 6;
        int total = NetBiosConstants.HeaderSize + wireName.Length + 10 + rdlen;
        if (destination.Length < total)
            throw new ArgumentException("Destination buffer is too small.", nameof(destination));

        ushort flags = NetBiosHeader.MakeFlags(
            isResponse: true,
            NetBiosOpcode.Query,
            authoritative: true,
            recursionDesired: recursionDesired,
            recursionAvailable: recursionAvailable);
        new NetBiosHeader(transactionId, flags, QuestionCount: 0, AnswerCount: 1, 0, 0).Write(destination);
        wireName.CopyTo(destination.Slice(NetBiosConstants.HeaderSize));
        int offset = NetBiosConstants.HeaderSize + wireName.Length;

        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset), (ushort)NetBiosRecordType.NB);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset + 2), (ushort)NetBiosClass.IN);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(offset + 4), ttl);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset + 8), (ushort)rdlen);
        offset += 10;

        for (int i = 0; i < addresses.Length; i++)
        {
            addresses[i].WriteTo(destination.Slice(offset));
            offset += 6;
        }
        return offset;
    }

    /// <summary>Writes a Negative Name Query Response using an already wire-encoded owner name.</summary>
    internal static int WriteNegativeQueryResponseRawName(
        Span<byte> destination,
        ushort transactionId,
        ReadOnlySpan<byte> wireName,
        NetBiosResponseCode responseCode,
        bool recursionDesired,
        bool recursionAvailable = true)
    {
        int total = NetBiosConstants.HeaderSize + wireName.Length + 10;
        if (destination.Length < total)
            throw new ArgumentException("Destination buffer is too small.", nameof(destination));

        ushort flags = NetBiosHeader.MakeFlags(
            isResponse: true,
            NetBiosOpcode.Query,
            authoritative: true,
            recursionDesired: recursionDesired,
            recursionAvailable: recursionAvailable,
            responseCode: responseCode);
        new NetBiosHeader(transactionId, flags, QuestionCount: 0, AnswerCount: 1, 0, 0).Write(destination);
        wireName.CopyTo(destination.Slice(NetBiosConstants.HeaderSize));
        int offset = NetBiosConstants.HeaderSize + wireName.Length;

        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset), (ushort)NetBiosRecordType.NB);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset + 2), (ushort)NetBiosClass.IN);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(offset + 4), 0);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset + 8), 0);
        return offset + 10;
    }

    /// <summary>Writes a Positive Name Query Response (NB) with one or more address entries.</summary>
    public static int WritePositiveQueryResponse(
        Span<byte> destination,
        ushort transactionId,
        NetBiosName name,
        ReadOnlySpan<NetBiosAddressEntry> addresses,
        uint ttl = NetBiosConstants.DefaultTtl,
        bool recursionDesired = true,
        bool recursionAvailable = true)
    {
        ushort flags = NetBiosHeader.MakeFlags(
            isResponse: true,
            NetBiosOpcode.Query,
            authoritative: true,
            recursionDesired: recursionDesired,
            recursionAvailable: recursionAvailable);
        new NetBiosHeader(transactionId, flags, QuestionCount: 0, AnswerCount: 1, 0, 0).Write(destination);
        int offset = NetBiosConstants.HeaderSize;
        if (!name.TryWriteWire(destination.Slice(offset), out int written))
            throw new ArgumentException("Destination buffer is too small.", nameof(destination));
        offset += written;

        int rdlen = addresses.Length * 6;
        if (offset + 10 + rdlen > destination.Length)
            throw new ArgumentException("Destination buffer is too small.", nameof(destination));

        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset), (ushort)NetBiosRecordType.NB);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset + 2), (ushort)NetBiosClass.IN);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(offset + 4), ttl);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset + 8), (ushort)rdlen);
        offset += 10;

        for (int i = 0; i < addresses.Length; i++)
        {
            addresses[i].WriteTo(destination.Slice(offset));
            offset += 6;
        }
        return offset;
    }

    /// <summary>Writes a Negative Name Query Response (e.g. NameError).</summary>
    public static int WriteNegativeQueryResponse(
        Span<byte> destination,
        ushort transactionId,
        NetBiosName name,
        NetBiosResponseCode responseCode = NetBiosResponseCode.NameError,
        bool recursionDesired = true,
        bool recursionAvailable = true)
    {
        ushort flags = NetBiosHeader.MakeFlags(
            isResponse: true,
            NetBiosOpcode.Query,
            authoritative: true,
            recursionDesired: recursionDesired,
            recursionAvailable: recursionAvailable,
            responseCode: responseCode);
        new NetBiosHeader(transactionId, flags, QuestionCount: 0, AnswerCount: 1, 0, 0).Write(destination);
        int offset = NetBiosConstants.HeaderSize;
        if (!name.TryWriteWire(destination.Slice(offset), out int written))
            throw new ArgumentException("Destination buffer is too small.", nameof(destination));
        offset += written;
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset), (ushort)NetBiosRecordType.NB);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset + 2), (ushort)NetBiosClass.IN);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(offset + 4), 0);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset + 8), 0);
        return offset + 10;
    }

    /// <summary>Writes an NBSTAT Node Status Response.</summary>
    public static int WriteNodeStatusResponse(
        Span<byte> destination,
        ushort transactionId,
        NetBiosName queryName,
        ReadOnlySpan<NetBiosNodeNameEntry> entries,
        ReadOnlySpan<byte> unitId)
    {
        ushort flags = NetBiosHeader.MakeFlags(isResponse: true, NetBiosOpcode.Query, authoritative: true);
        new NetBiosHeader(transactionId, flags, QuestionCount: 0, AnswerCount: 1, 0, 0).Write(destination);
        int offset = NetBiosConstants.HeaderSize;
        if (!queryName.TryWriteWire(destination.Slice(offset), out int written))
            throw new ArgumentException("Destination buffer is too small.", nameof(destination));
        offset += written;

        int count = Math.Min(entries.Length, 255);
        int rdlen = 1 + count * 18 + 46;
        if (offset + 10 + rdlen > destination.Length)
            throw new ArgumentException("Destination buffer is too small.", nameof(destination));

        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset), (ushort)NetBiosRecordType.NBSTAT);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset + 2), (ushort)NetBiosClass.IN);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(offset + 4), 0);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset + 8), (ushort)rdlen);
        offset += 10;

        destination[offset++] = (byte)count;
        for (int i = 0; i < count; i++)
        {
            NetBiosMessage.WriteNodeNameEntry(destination.Slice(offset), entries[i]);
            offset += 18;
        }
        destination.Slice(offset, 46).Clear();
        if (unitId.Length >= 6) unitId.Slice(0, 6).CopyTo(destination.Slice(offset, 6));
        return offset + 46;
    }

    /// <summary>Writes a Name Registration or Name Release Response.</summary>
    public static int WriteOperationResponse(
        Span<byte> destination,
        ushort transactionId,
        NetBiosOpcode opcode,
        NetBiosName name,
        NetBiosResponseCode responseCode,
        NetBiosAddressEntry? entry = null,
        uint ttl = NetBiosConstants.DefaultTtl,
        bool recursionDesired = true,
        bool recursionAvailable = true)
    {
        ushort flags = NetBiosHeader.MakeFlags(
            isResponse: true,
            opcode,
            authoritative: true,
            recursionDesired: recursionDesired,
            recursionAvailable: recursionAvailable,
            responseCode: responseCode);
        new NetBiosHeader(transactionId, flags, QuestionCount: 0, AnswerCount: 1, 0, 0).Write(destination);
        int offset = NetBiosConstants.HeaderSize;
        if (!name.TryWriteWire(destination.Slice(offset), out int written))
            throw new ArgumentException("Destination buffer is too small.", nameof(destination));
        offset += written;

        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset), (ushort)NetBiosRecordType.NB);
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset + 2), (ushort)NetBiosClass.IN);
        BinaryPrimitives.WriteUInt32BigEndian(destination.Slice(offset + 4), responseCode == NetBiosResponseCode.NoError ? ttl : 0);
        if (entry is { } e)
        {
            BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset + 8), 6);
            e.WriteTo(destination.Slice(offset + 10));
            return offset + 16;
        }
        BinaryPrimitives.WriteUInt16BigEndian(destination.Slice(offset + 8), 0);
        return offset + 10;
    }
}
