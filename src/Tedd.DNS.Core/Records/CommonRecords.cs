using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Tedd.DNS;

/// <summary>A: an IPv4 host address.</summary>
public sealed class ARecordData : DnsRecordData
{
    public ARecordData(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily != AddressFamily.InterNetwork) throw new ArgumentException("An A record needs an IPv4 address.", nameof(address));
        Address = address;
    }

    public IPAddress Address { get; }
    public override DnsRecordType Type => DnsRecordType.A;

    public override void Write(ref DnsWireWriter writer)
    {
        Span<byte> bytes = stackalloc byte[4];
        Address.TryWriteBytes(bytes, out _);
        writer.WriteBytes(bytes);
    }

    public override string ToString() => Address.ToString();
}

/// <summary>AAAA: an IPv6 host address.</summary>
public sealed class AaaaRecordData : DnsRecordData
{
    public AaaaRecordData(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.AddressFamily != AddressFamily.InterNetworkV6) throw new ArgumentException("An AAAA record needs an IPv6 address.", nameof(address));
        Address = address.ScopeId == 0 ? address : new IPAddress(address.GetAddressBytes());
    }

    public IPAddress Address { get; }
    public override DnsRecordType Type => DnsRecordType.AAAA;

    public override void Write(ref DnsWireWriter writer)
    {
        Span<byte> bytes = stackalloc byte[16];
        Address.TryWriteBytes(bytes, out _);
        writer.WriteBytes(bytes);
    }

    public override string ToString() => Address.ToString();
}

/// <summary>A record whose data is one domain name: NS, CNAME, PTR, DNAME, and the obsolete MB, MD, MF, MG, MR, NSAP-PTR.</summary>
public sealed class NameRecordData : DnsRecordData
{
    private readonly DnsRecordType _type;

    public NameRecordData(DnsRecordType type, DnsName target)
    {
        _type = type;
        Target = target;
    }

    public DnsName Target { get; }
    public override DnsRecordType Type => _type;

    public override void Write(ref DnsWireWriter writer)
        => writer.WriteName(Target, allowCompression: _type is not (DnsRecordType.DNAME or DnsRecordType.NSAPPTR));

    public override string ToString() => Target.ToString(true);
}

/// <summary>SOA: the start of a zone of authority.</summary>
public sealed class SoaRecordData : DnsRecordData
{
    public SoaRecordData(DnsName primaryServer, DnsName responsibleMailbox, uint serial, uint refresh, uint retry, uint expire, uint minimum)
    {
        PrimaryServer = primaryServer;
        ResponsibleMailbox = responsibleMailbox;
        Serial = serial;
        Refresh = refresh;
        Retry = retry;
        Expire = expire;
        Minimum = minimum;
    }

    /// <summary>MNAME: the primary name server of the zone.</summary>
    public DnsName PrimaryServer { get; }
    /// <summary>RNAME: the mailbox of the responsible person, with "@" written as ".".</summary>
    public DnsName ResponsibleMailbox { get; }
    public uint Serial { get; }
    public uint Refresh { get; }
    public uint Retry { get; }
    public uint Expire { get; }
    /// <summary>The TTL of negative responses (RFC 2308).</summary>
    public uint Minimum { get; }
    public override DnsRecordType Type => DnsRecordType.SOA;

    internal static SoaRecordData ReadFrom(ref DnsWireReader r)
        => new(r.ReadName(), r.ReadName(), r.ReadUInt32(), r.ReadUInt32(), r.ReadUInt32(), r.ReadUInt32(), r.ReadUInt32());

    public override void Write(ref DnsWireWriter writer)
    {
        writer.WriteName(PrimaryServer);
        writer.WriteName(ResponsibleMailbox);
        writer.WriteUInt32(Serial);
        writer.WriteUInt32(Refresh);
        writer.WriteUInt32(Retry);
        writer.WriteUInt32(Expire);
        writer.WriteUInt32(Minimum);
    }

    public override string ToString()
        => $"{PrimaryServer.ToString(true)} {ResponsibleMailbox.ToString(true)} {Serial} {Refresh} {Retry} {Expire} {Minimum}";
}

/// <summary>MX: a mail exchange.</summary>
public sealed class MxRecordData : DnsRecordData
{
    public MxRecordData(ushort preference, DnsName exchange)
    {
        Preference = preference;
        Exchange = exchange;
    }

    public ushort Preference { get; }
    public DnsName Exchange { get; }
    public override DnsRecordType Type => DnsRecordType.MX;

    public override void Write(ref DnsWireWriter writer)
    {
        writer.WriteUInt16(Preference);
        writer.WriteName(Exchange);
    }

    public override string ToString() => $"{Preference} {Exchange.ToString(true)}";
}

/// <summary>SRV: the location of a service (RFC 2782).</summary>
public sealed class SrvRecordData : DnsRecordData
{
    public SrvRecordData(ushort priority, ushort weight, ushort port, DnsName target)
    {
        Priority = priority;
        Weight = weight;
        Port = port;
        Target = target;
    }

    public ushort Priority { get; }
    public ushort Weight { get; }
    public ushort Port { get; }
    public DnsName Target { get; }
    public override DnsRecordType Type => DnsRecordType.SRV;

    public override void Write(ref DnsWireWriter writer)
    {
        writer.WriteUInt16(Priority);
        writer.WriteUInt16(Weight);
        writer.WriteUInt16(Port);
        writer.WriteName(Target, allowCompression: false);
    }

    public override string ToString() => $"{Priority} {Weight} {Port} {Target.ToString(true)}";
}

/// <summary>A record whose data is one or more character-strings: TXT, SPF, AVC, NINFO, RESINFO, WALLET, CLA.</summary>
public sealed class TextRecordData : DnsRecordData
{
    private readonly DnsRecordType _type;

    public TextRecordData(DnsRecordType type, IReadOnlyList<byte[]> strings)
    {
        ArgumentNullException.ThrowIfNull(strings);
        if (strings.Count == 0) throw new ArgumentException("At least one character-string is required.", nameof(strings));
        foreach (byte[] s in strings)
            if (s.Length > 255) throw new ArgumentException("A character-string has at most 255 octets.", nameof(strings));
        _type = type;
        Strings = strings;
    }

    /// <summary>Creates a TXT record. Text longer than 255 octets is split into several character-strings.</summary>
    public TextRecordData(string text, DnsRecordType type = DnsRecordType.TXT) : this(type, Split(Encoding.UTF8.GetBytes(text))) { }

    public TextRecordData(params string[] strings) : this(DnsRecordType.TXT, strings.Select(Encoding.UTF8.GetBytes).ToArray()) { }

    public IReadOnlyList<byte[]> Strings { get; }
    public override DnsRecordType Type => _type;

    /// <summary>All character-strings joined and decoded as UTF-8.</summary>
    public string Text
    {
        get
        {
            if (Strings.Count == 1) return Encoding.UTF8.GetString(Strings[0]);
            // Join the octets before the decode: text split at 255 octets can have a character on both sides of a boundary.
            int length = 0;
            foreach (byte[] s in Strings) length += s.Length;
            byte[] all = new byte[length];
            int offset = 0;
            foreach (byte[] s in Strings)
            {
                s.CopyTo(all, offset);
                offset += s.Length;
            }
            return Encoding.UTF8.GetString(all);
        }
    }

    private static byte[][] Split(byte[] data)
    {
        if (data.Length <= 255) return [data];
        var parts = new List<byte[]>();
        for (int i = 0; i < data.Length; i += 255) parts.Add(data.AsSpan(i, Math.Min(255, data.Length - i)).ToArray());
        return parts.ToArray();
    }

    internal static TextRecordData ReadFrom(DnsRecordType type, ref DnsWireReader r)
    {
        var strings = new List<byte[]>(1);
        while (r.Remaining > 0) strings.Add(r.ReadCharString().ToArray());
        return new TextRecordData(type, strings);
    }

    internal static TextRecordData ParseFrom(DnsRecordType type, ref TokenCursor c)
    {
        var strings = new List<byte[]>(1);
        while (c.HasMore)
        {
            byte[] bytes = c.Next().GetBytes();
            if (bytes.Length <= 255) strings.Add(bytes);
            else strings.AddRange(Split(bytes));
        }
        return new TextRecordData(type, strings);
    }

    public override void Write(ref DnsWireWriter writer)
    {
        foreach (byte[] s in Strings) writer.WriteCharString(s);
    }

    public override string ToString()
    {
        var sb = new StringBuilder();
        foreach (byte[] s in Strings)
        {
            if (sb.Length > 0) sb.Append(' ');
            PresentationText.AppendQuoted(sb, s);
        }
        return sb.ToString();
    }
}
