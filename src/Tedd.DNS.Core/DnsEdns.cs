using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Tedd.DNS;

/// <summary>One EDNS(0) option: a code and an opaque value.</summary>
public sealed class EdnsOption
{
    public EdnsOption(EdnsOptionCode code, byte[] data)
    {
        Code = code;
        Data = data ?? [];
    }

    public EdnsOptionCode Code { get; }
    public byte[] Data { get; }

    /// <summary>EDNS Client Subnet (RFC 7871). The address is truncated to the source prefix length.</summary>
    public static EdnsOption ClientSubnet(IPAddress address, byte sourcePrefixLength, byte scopePrefixLength = 0)
    {
        byte[] bytes = address.GetAddressBytes();
        int addressLength = (sourcePrefixLength + 7) / 8;
        if (addressLength > bytes.Length) throw new ArgumentOutOfRangeException(nameof(sourcePrefixLength));
        byte[] data = new byte[4 + addressLength];
        BinaryPrimitives.WriteUInt16BigEndian(data, (ushort)(address.AddressFamily == AddressFamily.InterNetworkV6 ? 2 : 1));
        data[2] = sourcePrefixLength;
        data[3] = scopePrefixLength;
        bytes.AsSpan(0, addressLength).CopyTo(data.AsSpan(4));
        int spare = addressLength * 8 - sourcePrefixLength;
        if (spare > 0) data[^1] &= (byte)(0xFF << spare);
        return new EdnsOption(EdnsOptionCode.ClientSubnet, data);
    }

    /// <summary>Reads an EDNS Client Subnet option.</summary>
    public bool TryGetClientSubnet(out IPAddress? address, out byte sourcePrefixLength, out byte scopePrefixLength)
    {
        address = null;
        sourcePrefixLength = scopePrefixLength = 0;
        if (Code != EdnsOptionCode.ClientSubnet || Data.Length < 4) return false;
        ushort family = BinaryPrimitives.ReadUInt16BigEndian(Data);
        int size = family == 1 ? 4 : family == 2 ? 16 : 0;
        if (size == 0 || Data.Length - 4 > size) return false;
        Span<byte> full = stackalloc byte[size];
        full.Clear();
        Data.AsSpan(4).CopyTo(full);
        address = new IPAddress(full);
        sourcePrefixLength = Data[2];
        scopePrefixLength = Data[3];
        return true;
    }

    /// <summary>DNS Cookie (RFC 7873): an 8-octet client cookie and an optional server cookie of 8 to 32 octets.</summary>
    public static EdnsOption Cookie(ReadOnlySpan<byte> clientCookie, ReadOnlySpan<byte> serverCookie = default)
    {
        if (clientCookie.Length != 8) throw new ArgumentException("A client cookie has 8 octets.", nameof(clientCookie));
        if (serverCookie.Length != 0 && serverCookie.Length is < 8 or > 32) throw new ArgumentException("A server cookie has 8 to 32 octets.", nameof(serverCookie));
        byte[] data = new byte[8 + serverCookie.Length];
        clientCookie.CopyTo(data);
        serverCookie.CopyTo(data.AsSpan(8));
        return new EdnsOption(EdnsOptionCode.Cookie, data);
    }

    /// <summary>Padding (RFC 7830) of <paramref name="length"/> zero octets.</summary>
    public static EdnsOption Padding(int length) => new(EdnsOptionCode.Padding, new byte[length]);

    /// <summary>Name Server Identifier request or value (RFC 5001).</summary>
    public static EdnsOption Nsid(ReadOnlySpan<byte> identifier = default) => new(EdnsOptionCode.Nsid, identifier.ToArray());

    /// <summary>Extended DNS Error (RFC 8914).</summary>
    public static EdnsOption ExtendedError(ushort infoCode, string? extraText = null)
    {
        byte[] text = extraText is null ? [] : Encoding.UTF8.GetBytes(extraText);
        byte[] data = new byte[2 + text.Length];
        BinaryPrimitives.WriteUInt16BigEndian(data, infoCode);
        text.CopyTo(data, 2);
        return new EdnsOption(EdnsOptionCode.ExtendedError, data);
    }

    /// <summary>Reads an Extended DNS Error option.</summary>
    public bool TryGetExtendedError(out ushort infoCode, out string extraText)
    {
        infoCode = 0;
        extraText = "";
        if (Code != EdnsOptionCode.ExtendedError || Data.Length < 2) return false;
        infoCode = BinaryPrimitives.ReadUInt16BigEndian(Data);
        extraText = Encoding.UTF8.GetString(Data, 2, Data.Length - 2);
        return true;
    }

    /// <summary>edns-tcp-keepalive (RFC 7828). The timeout is in units of 100 milliseconds.</summary>
    public static EdnsOption TcpKeepalive(ushort? timeout = null)
    {
        if (timeout is null) return new EdnsOption(EdnsOptionCode.TcpKeepalive, []);
        byte[] data = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(data, timeout.Value);
        return new EdnsOption(EdnsOptionCode.TcpKeepalive, data);
    }

    public override string ToString()
    {
        if (TryGetClientSubnet(out IPAddress? address, out byte source, out byte scope)) return $"CLIENT-SUBNET: {address}/{source}/{scope}";
        if (TryGetExtendedError(out ushort info, out string text)) return text.Length == 0 ? $"EDE: {info}" : $"EDE: {info} ({text})";
        string name = Enum.IsDefined(Code) ? Code.ToString().ToUpperInvariant() : "OPT" + (ushort)Code;
        return Data.Length == 0 ? name : $"{name}: {Convert.ToHexString(Data)}";
    }
}

/// <summary>EDNS(0) parameters of a message (RFC 6891): the content of the OPT pseudo-record.</summary>
public sealed class DnsEdns
{
    /// <summary>The recommended payload size that avoids IP fragmentation (DNS Flag Day 2020).</summary>
    public const ushort DefaultUdpPayloadSize = 1232;

    /// <summary>The largest UDP message the sender accepts.</summary>
    public ushort UdpPayloadSize { get; set; } = DefaultUdpPayloadSize;

    public byte Version { get; set; }

    /// <summary>The DO bit: the sender accepts DNSSEC records.</summary>
    public bool DnssecOk { get; set; }

    /// <summary>The upper eight bits of the response code as received. On write, <see cref="DnsMessage.ResponseCode"/> supplies them.</summary>
    public byte ExtendedRCode { get; internal set; }

    public List<EdnsOption> Options { get; } = [];

    public EdnsOption? GetOption(EdnsOptionCode code)
    {
        foreach (EdnsOption o in Options) if (o.Code == code) return o;
        return null;
    }

    internal static DnsEdns FromRecord(ushort rawClass, uint ttl, ReadOnlySpan<byte> data)
    {
        var edns = new DnsEdns
        {
            UdpPayloadSize = rawClass,
            ExtendedRCode = (byte)(ttl >> 24),
            Version = (byte)(ttl >> 16),
            DnssecOk = (ttl & 0x8000) != 0,
        };
        while (data.Length >= 4)
        {
            ushort code = BinaryPrimitives.ReadUInt16BigEndian(data);
            int length = BinaryPrimitives.ReadUInt16BigEndian(data[2..]);
            if (4 + length > data.Length) DnsFormatException.Throw("Invalid EDNS option length.");
            edns.Options.Add(new EdnsOption((EdnsOptionCode)code, data.Slice(4, length).ToArray()));
            data = data[(4 + length)..];
        }
        if (!data.IsEmpty) DnsFormatException.Throw("Trailing octets in the OPT record.");
        return edns;
    }

    internal int GetOptionsLength()
    {
        int length = 0;
        foreach (EdnsOption o in Options) length += 4 + o.Data.Length;
        return length;
    }

    internal void WriteOptions(Span<byte> destination)
    {
        foreach (EdnsOption o in Options)
        {
            BinaryPrimitives.WriteUInt16BigEndian(destination, (ushort)o.Code);
            BinaryPrimitives.WriteUInt16BigEndian(destination[2..], (ushort)o.Data.Length);
            o.Data.CopyTo(destination[4..]);
            destination = destination[(4 + o.Data.Length)..];
        }
    }

    public override string ToString()
    {
        var sb = new StringBuilder();
        sb.Append("EDNS: version: ").Append(Version).Append(", flags:");
        if (DnssecOk) sb.Append(" do");
        sb.Append("; udp: ").Append(UdpPayloadSize);
        foreach (EdnsOption o in Options) sb.Append("; ").Append(o);
        return sb.ToString();
    }
}
