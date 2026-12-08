using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Tedd.DNS;

/// <summary>LOC: a geographical location (RFC 1876).</summary>
public sealed class LocRecordData : DnsRecordData
{
    private const uint Equator = 1u << 31;
    private const long AltitudeBase = 10_000_000;
    private const long MaxLatitude = 90L * 3_600_000;
    private const long MaxLongitude = 180L * 3_600_000;
    private const double MaxSizeMetres = 90_000_000;

    /// <exception cref="ArgumentOutOfRangeException">A size or precision is not a valid encoding, or an angle is beyond the pole or the date line.</exception>
    public LocRecordData(byte size, byte horizontalPrecision, byte verticalPrecision, uint latitude, uint longitude, uint altitude, byte version = 0)
    {
        // RFC 1876 section 2: base and exponent are each 0 to 9; latitude is at most 90 degrees and longitude at most 180.
        // Other values have no presentation format, so they are not valid data (the same rule as in BIND).
        ValidateSize(size, nameof(size));
        ValidateSize(horizontalPrecision, nameof(horizontalPrecision));
        ValidateSize(verticalPrecision, nameof(verticalPrecision));
        if (Math.Abs((long)latitude - Equator) > MaxLatitude) throw new ArgumentOutOfRangeException(nameof(latitude), "The latitude exceeds 90 degrees.");
        if (Math.Abs((long)longitude - Equator) > MaxLongitude) throw new ArgumentOutOfRangeException(nameof(longitude), "The longitude exceeds 180 degrees.");
        Version = version;
        Size = size;
        HorizontalPrecision = horizontalPrecision;
        VerticalPrecision = verticalPrecision;
        Latitude = latitude;
        Longitude = longitude;
        Altitude = altitude;
    }

    /// <summary>Creates a LOC record from degrees and metres.</summary>
    public LocRecordData(double latitudeDegrees, double longitudeDegrees, double altitudeMetres, double sizeMetres = 1, double horizontalPrecisionMetres = 10000, double verticalPrecisionMetres = 10)
        : this(EncodeSize(sizeMetres), EncodeSize(horizontalPrecisionMetres), EncodeSize(verticalPrecisionMetres),
            EncodeAngle(latitudeDegrees * 3_600_000, MaxLatitude, nameof(latitudeDegrees)), EncodeAngle(longitudeDegrees * 3_600_000, MaxLongitude, nameof(longitudeDegrees)),
            EncodeAltitude(altitudeMetres)) { }

    private static void ValidateSize(byte value, string name)
    {
        // A zero base with an exponent is a second encoding of 0, which the presentation format cannot tell from 0x00.
        if (value != 0 && ((value >> 4) is 0 or > 9 || (value & 0x0F) > 9))
            throw new ArgumentOutOfRangeException(name, "A LOC size has a base of 1 to 9 and an exponent of 0 to 9, or is zero.");
    }

    /// <summary>Converts thousandths of a second of arc, relative to the equator or the prime meridian, to the wire value.</summary>
    private static uint EncodeAngle(double milliseconds, long max, string name)
    {
        double rounded = Math.Round(milliseconds);
        // The comparison is written so that it is false for NaN.
        if (!(Math.Abs(rounded) <= max)) throw new ArgumentOutOfRangeException(name, "The angle is out of range.");
        return (uint)(Equator + (long)rounded);
    }

    private static uint EncodeAltitude(double metres)
    {
        double value = AltitudeBase + Math.Round(metres * 100);
        if (!(value >= 0 && value <= uint.MaxValue)) throw new ArgumentOutOfRangeException(nameof(metres), "The altitude is out of range.");
        return (uint)value;
    }

    public byte Version { get; }
    /// <summary>Diameter of the enclosing sphere: mantissa in the high nibble, power of ten in the low nibble, in centimetres.</summary>
    public byte Size { get; }
    public byte HorizontalPrecision { get; }
    public byte VerticalPrecision { get; }
    /// <summary>Thousandths of a second of arc, with 2^31 at the equator.</summary>
    public uint Latitude { get; }
    /// <summary>Thousandths of a second of arc, with 2^31 at the prime meridian.</summary>
    public uint Longitude { get; }
    /// <summary>Centimetres above a base 100 000 m below the WGS 84 spheroid.</summary>
    public uint Altitude { get; }
    public override DnsRecordType Type => DnsRecordType.LOC;

    public double LatitudeDegrees => ((long)Latitude - Equator) / 3_600_000.0;
    public double LongitudeDegrees => ((long)Longitude - Equator) / 3_600_000.0;
    public double AltitudeMetres => (Altitude - AltitudeBase) / 100.0;

    private static double DecodeSize(byte value) => (value >> 4) * Math.Pow(10, value & 0x0F) / 100.0;

    private static byte EncodeSize(double metres)
    {
        if (!(metres >= 0 && metres <= MaxSizeMetres)) throw new ArgumentOutOfRangeException(nameof(metres), "A LOC size is 0 to 90000000 metres.");
        double cm = Math.Round(metres * 100);
        int exponent = 0;
        while (cm >= 10 && exponent < 9)
        {
            cm /= 10;
            exponent++;
        }
        return (byte)(((int)Math.Min(cm, 9) << 4) | exponent);
    }

    internal static LocRecordData ReadFrom(ref DnsWireReader r)
    {
        byte version = r.ReadByte();
        if (version != 0) DnsFormatException.Throw("Unsupported LOC version.");
        return new LocRecordData(r.ReadByte(), r.ReadByte(), r.ReadByte(), r.ReadUInt32(), r.ReadUInt32(), r.ReadUInt32(), version);
    }

    public override void Write(ref DnsWireWriter writer)
    {
        writer.WriteByte(Version);
        writer.WriteByte(Size);
        writer.WriteByte(HorizontalPrecision);
        writer.WriteByte(VerticalPrecision);
        writer.WriteUInt32(Latitude);
        writer.WriteUInt32(Longitude);
        writer.WriteUInt32(Altitude);
    }

    private static void AppendAngle(StringBuilder sb, uint value, char positive, char negative)
    {
        long v = (long)value - Equator;
        char hemisphere = v >= 0 ? positive : negative;
        v = Math.Abs(v);
        sb.Append(CultureInfo.InvariantCulture, $"{v / 3_600_000} {v % 3_600_000 / 60_000} {v % 60_000 / 1000.0:0.000} {hemisphere}");
    }

    public override string ToString()
    {
        var sb = new StringBuilder(64);
        AppendAngle(sb, Latitude, 'N', 'S');
        sb.Append(' ');
        AppendAngle(sb, Longitude, 'E', 'W');
        sb.Append(CultureInfo.InvariantCulture, $" {AltitudeMetres:0.00}m {DecodeSize(Size):0.00}m {DecodeSize(HorizontalPrecision):0.00}m {DecodeSize(VerticalPrecision):0.00}m");
        return sb.ToString();
    }

    private static uint ParseAngle(ref TokenCursor c, char positive, char negative, long max)
    {
        double degrees = 0, minutes = 0, seconds = 0;
        int part = 0;
        while (true)
        {
            string t = c.Next().Text;
            if (t.Length == 1 && (char.ToUpperInvariant(t[0]) == positive || char.ToUpperInvariant(t[0]) == negative))
            {
                if (part == 0) DnsFormatException.Throw("A LOC angle needs degrees.");
                double ms = (degrees * 3600 + minutes * 60 + seconds) * 1000;
                return EncodeAngle(char.ToUpperInvariant(t[0]) == positive ? ms : -ms, max, "angle");
            }
            double v = double.Parse(t, NumberStyles.AllowDecimalPoint, CultureInfo.InvariantCulture);
            switch (part++)
            {
                case 0: degrees = v; break;
                case 1: minutes = v; break;
                case 2: seconds = v; break;
                default: DnsFormatException.Throw("Too many numbers in a LOC angle."); break;
            }
            // Minutes and seconds are below 60 (RFC 1876 section 3).
            if (part > 1 && !(v < 60)) DnsFormatException.Throw("Minutes and seconds of a LOC angle are below 60.");
        }
    }

    private static double ParseMetres(string text)
        => double.Parse(text.EndsWith('m') ? text.AsSpan(0, text.Length - 1) : text, NumberStyles.AllowDecimalPoint | NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture);

    internal static LocRecordData ParseFrom(ref TokenCursor c)
    {
        uint latitude = ParseAngle(ref c, 'N', 'S', MaxLatitude);
        uint longitude = ParseAngle(ref c, 'E', 'W', MaxLongitude);
        uint altitude = EncodeAltitude(ParseMetres(c.Next().Text));
        byte size = c.HasMore ? EncodeSize(ParseMetres(c.Next().Text)) : (byte)0x12;
        byte horizontal = c.HasMore ? EncodeSize(ParseMetres(c.Next().Text)) : (byte)0x16;
        byte vertical = c.HasMore ? EncodeSize(ParseMetres(c.Next().Text)) : (byte)0x13;
        return new LocRecordData(size, horizontal, vertical, latitude, longitude, altitude);
    }
}

/// <summary>One address prefix of an APL record.</summary>
public readonly record struct AplItem(ushort AddressFamily, byte PrefixLength, bool Negation, byte[] AddressPart)
{
    public override string ToString()
    {
        int size = AddressFamily == 1 ? 4 : AddressFamily == 2 ? 16 : AddressPart.Length;
        Span<byte> full = stackalloc byte[Math.Max(size, AddressPart.Length)];
        full.Clear();
        AddressPart.CopyTo(full);
        string address = AddressFamily is 1 or 2 ? new IPAddress(full[..size]).ToString() : Convert.ToHexString(AddressPart);
        return $"{(Negation ? "!" : "")}{AddressFamily}:{address}/{PrefixLength}";
    }
}

/// <summary>APL: lists of address prefixes (RFC 3123).</summary>
public sealed class AplRecordData : DnsRecordData
{
    public AplRecordData(IReadOnlyList<AplItem> items) => Items = items;

    public IReadOnlyList<AplItem> Items { get; }
    public override DnsRecordType Type => DnsRecordType.APL;

    internal static AplRecordData ReadFrom(ref DnsWireReader r)
    {
        var items = new List<AplItem>();
        while (r.Remaining > 0)
        {
            ushort family = r.ReadUInt16();
            byte prefix = r.ReadByte();
            byte n = r.ReadByte();
            int size = AddressSize(family);
            if (size > 0 && ((n & 0x7F) > size || prefix > size * 8)) DnsFormatException.Throw("An APL item exceeds the size of its address family.");
            byte[] part = r.ReadBytes(n & 0x7F).ToArray();
            // RFC 3123 section 4.1: a sender must not include trailing zero octets. The text form cannot express them,
            // so data that has them is kept as it is (as malformed data) and not as an item that would be written differently.
            if (part.Length > 0 && part[^1] == 0) DnsFormatException.Throw("An APL address part has trailing zero octets.");
            items.Add(new AplItem(family, prefix, (n & 0x80) != 0, part));
        }
        return new AplRecordData(items);
    }

    /// <summary>The address size of the families that RFC 3123 defines, or 0.</summary>
    private static int AddressSize(ushort family) => family == 1 ? 4 : family == 2 ? 16 : 0;

    public override void Write(ref DnsWireWriter writer)
    {
        foreach (AplItem item in Items)
        {
            writer.WriteUInt16(item.AddressFamily);
            writer.WriteByte(item.PrefixLength);
            writer.WriteByte((byte)((item.Negation ? 0x80 : 0) | item.AddressPart.Length));
            writer.WriteBytes(item.AddressPart);
        }
    }

    public override string ToString() => string.Join(' ', Items);

    internal static AplRecordData ParseFrom(ref TokenCursor c)
    {
        var items = new List<AplItem>();
        while (c.HasMore)
        {
            ReadOnlySpan<char> t = c.Next().Text;
            bool negation = t.StartsWith("!");
            if (negation) t = t[1..];
            int colon = t.IndexOf(':'), slash = t.LastIndexOf('/');
            if (colon < 0 || slash < colon) DnsFormatException.Throw("An APL item has the form [!]family:address/prefix.");
            ushort family = ushort.Parse(t[..colon], NumberStyles.None, CultureInfo.InvariantCulture);
            byte prefix = byte.Parse(t[(slash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture);
            ReadOnlySpan<char> addressText = t[(colon + 1)..slash];
            int size = AddressSize(family);
            if (size > 0 && prefix > size * 8) DnsFormatException.Throw("An APL prefix exceeds the size of its address family.");
            byte[] bytes = size == 0
                ? Convert.FromHexString(addressText)
                : AddressText.Parse(addressText, size == 4 ? AddressFamily.InterNetwork : AddressFamily.InterNetworkV6).GetAddressBytes();
            if (bytes.Length > 127) DnsFormatException.Throw("An APL address has at most 127 octets.");
            int length = bytes.Length;
            while (length > 0 && bytes[length - 1] == 0) length--;
            items.Add(new AplItem(family, prefix, negation, bytes[..length]));
        }
        return new AplRecordData(items);
    }
}

/// <summary>The gateway or relay field that IPSECKEY and AMTRELAY share: nothing, an IPv4 address, an IPv6 address, or a domain name.</summary>
internal static class GatewayField
{
    public static object? Read(int type, ref DnsWireReader r) => type switch
    {
        0 => null,
        1 => new IPAddress(r.ReadBytes(4)),
        2 => new IPAddress(r.ReadBytes(16)),
        3 => r.ReadName(),
        _ => throw new DnsFormatException("Unknown gateway type."),
    };

    public static void Write(object? gateway, ref DnsWireWriter writer)
    {
        switch (gateway)
        {
            case IPAddress address:
                Span<byte> bytes = stackalloc byte[16];
                address.TryWriteBytes(bytes, out int n);
                writer.WriteBytes(bytes[..n]);
                break;
            case DnsName name:
                writer.WriteName(name, allowCompression: false);
                break;
        }
    }

    public static int TypeOf(object? gateway) => gateway switch
    {
        null => 0,
        IPAddress { AddressFamily: AddressFamily.InterNetwork } => 1,
        IPAddress => 2,
        DnsName => 3,
        _ => throw new ArgumentException("A gateway is null, an IPAddress, or a DnsName."),
    };

    public static string Format(object? gateway) => gateway switch
    {
        null => ".",
        DnsName name => name.ToString(true),
        _ => gateway.ToString()!,
    };

    public static object? Parse(int type, string text) => type switch
    {
        0 => null,
        1 => AddressText.Parse(text, AddressFamily.InterNetwork),
        2 => AddressText.Parse(text, AddressFamily.InterNetworkV6),
        3 => DnsName.Parse(text),
        _ => throw new DnsFormatException("Unknown gateway type."),
    };
}

/// <summary>IPSECKEY: IPsec keying material (RFC 4025).</summary>
public sealed class IpsecKeyRecordData : DnsRecordData
{
    /// <param name="gateway">Null, an <see cref="IPAddress"/>, or a <see cref="DnsName"/>.</param>
    public IpsecKeyRecordData(byte precedence, byte algorithm, object? gateway, byte[] publicKey)
    {
        GatewayType = (byte)GatewayField.TypeOf(gateway);
        Precedence = precedence;
        Algorithm = algorithm;
        Gateway = gateway;
        PublicKey = publicKey;
    }

    public byte Precedence { get; }
    /// <summary>0: no gateway, 1: IPv4, 2: IPv6, 3: domain name.</summary>
    public byte GatewayType { get; }
    public byte Algorithm { get; }
    public object? Gateway { get; }
    public byte[] PublicKey { get; }
    public override DnsRecordType Type => DnsRecordType.IPSECKEY;

    internal static IpsecKeyRecordData ReadFrom(ref DnsWireReader r)
    {
        byte precedence = r.ReadByte(), gatewayType = r.ReadByte(), algorithm = r.ReadByte();
        object? gateway = GatewayField.Read(gatewayType, ref r);
        return new IpsecKeyRecordData(precedence, algorithm, gateway, r.ReadRemaining().ToArray());
    }

    public override void Write(ref DnsWireWriter writer)
    {
        writer.WriteByte(Precedence);
        writer.WriteByte(GatewayType);
        writer.WriteByte(Algorithm);
        GatewayField.Write(Gateway, ref writer);
        writer.WriteBytes(PublicKey);
    }

    public override string ToString()
        => $"{Precedence} {GatewayType} {Algorithm} {GatewayField.Format(Gateway)}{(PublicKey.Length == 0 ? "" : " " + Convert.ToBase64String(PublicKey))}";

    internal static IpsecKeyRecordData ParseFrom(ref TokenCursor c)
    {
        byte precedence = c.NextByte(), gatewayType = c.NextByte(), algorithm = c.NextByte();
        object? gateway = gatewayType == 3 ? c.NextName() : GatewayField.Parse(gatewayType, c.Next().Text);
        return new IpsecKeyRecordData(precedence, algorithm, gateway, Convert.FromBase64String(c.RestConcatenated()));
    }
}

/// <summary>AMTRELAY: an Automatic Multicast Tunneling relay (RFC 8777).</summary>
public sealed class AmtRelayRecordData : DnsRecordData
{
    /// <param name="relay">Null, an <see cref="IPAddress"/>, or a <see cref="DnsName"/>.</param>
    public AmtRelayRecordData(byte precedence, bool discoveryOptional, object? relay)
    {
        RelayType = (byte)GatewayField.TypeOf(relay);
        Precedence = precedence;
        DiscoveryOptional = discoveryOptional;
        Relay = relay;
    }

    public byte Precedence { get; }
    public bool DiscoveryOptional { get; }
    public byte RelayType { get; }
    public object? Relay { get; }
    public override DnsRecordType Type => DnsRecordType.AMTRELAY;

    internal static AmtRelayRecordData ReadFrom(ref DnsWireReader r)
    {
        byte precedence = r.ReadByte(), second = r.ReadByte();
        return new AmtRelayRecordData(precedence, (second & 0x80) != 0, GatewayField.Read(second & 0x7F, ref r));
    }

    public override void Write(ref DnsWireWriter writer)
    {
        writer.WriteByte(Precedence);
        writer.WriteByte((byte)((DiscoveryOptional ? 0x80 : 0) | RelayType));
        GatewayField.Write(Relay, ref writer);
    }

    public override string ToString() => $"{Precedence} {(DiscoveryOptional ? 1 : 0)} {RelayType} {GatewayField.Format(Relay)}";

    internal static AmtRelayRecordData ParseFrom(ref TokenCursor c)
    {
        byte precedence = c.NextByte();
        bool discovery = c.NextInt(0, 1) == 1;
        int relayType = c.NextInt(0, 3);
        return new AmtRelayRecordData(precedence, discovery, relayType == 3 ? c.NextName() : GatewayField.Parse(relayType, c.Next().Text));
    }
}

/// <summary>HIP: a Host Identity Protocol identity (RFC 8005).</summary>
public sealed class HipRecordData : DnsRecordData
{
    public HipRecordData(byte publicKeyAlgorithm, byte[] hit, byte[] publicKey, IReadOnlyList<DnsName> rendezvousServers)
    {
        // The presentation format (RFC 8005 section 6) has no form for an absent HIT or key, so neither can be empty.
        if (hit.Length is 0 or > 255) throw new ArgumentException("A HIT has 1 to 255 octets.", nameof(hit));
        if (publicKey.Length is 0 or > ushort.MaxValue) throw new ArgumentException("A HIP public key has 1 to 65535 octets.", nameof(publicKey));
        // The names are not compressed in the record data, so all of it must fit an RDLENGTH. Data from the network can
        // break this limit with compression pointers: a few thousand pointers stand for megabytes of names.
        int size = 4 + hit.Length + publicKey.Length;
        foreach (DnsName server in rendezvousServers)
        {
            size += server.Wire.Length;
            if (size > ushort.MaxValue) throw new ArgumentException("The HIP record data exceeds 65535 octets.", nameof(rendezvousServers));
        }
        PublicKeyAlgorithm = publicKeyAlgorithm;
        Hit = hit;
        PublicKey = publicKey;
        RendezvousServers = rendezvousServers;
    }

    public byte PublicKeyAlgorithm { get; }
    /// <summary>The Host Identity Tag.</summary>
    public byte[] Hit { get; }
    public byte[] PublicKey { get; }
    public IReadOnlyList<DnsName> RendezvousServers { get; }
    public override DnsRecordType Type => DnsRecordType.HIP;

    internal static HipRecordData ReadFrom(ref DnsWireReader r)
    {
        int hitLength = r.ReadByte();
        byte algorithm = r.ReadByte();
        int keyLength = r.ReadUInt16();
        byte[] hit = r.ReadBytes(hitLength).ToArray();
        byte[] key = r.ReadBytes(keyLength).ToArray();
        var servers = new List<DnsName>();
        int size = 4 + hitLength + keyLength;
        while (r.Remaining > 0)
        {
            DnsName server = r.ReadName();
            // Stop at once when the names no longer fit record data (see the constructor), before more memory is used.
            size += server.Wire.Length;
            if (size > ushort.MaxValue) DnsFormatException.Throw("The HIP record data exceeds 65535 octets.");
            servers.Add(server);
        }
        return new HipRecordData(algorithm, hit, key, servers);
    }

    public override void Write(ref DnsWireWriter writer)
    {
        writer.WriteByte((byte)Hit.Length);
        writer.WriteByte(PublicKeyAlgorithm);
        writer.WriteUInt16((ushort)PublicKey.Length);
        writer.WriteBytes(Hit);
        writer.WriteBytes(PublicKey);
        foreach (DnsName server in RendezvousServers) writer.WriteName(server, allowCompression: false);
    }

    public override string ToString()
    {
        var sb = new StringBuilder();
        sb.Append(PublicKeyAlgorithm).Append(' ').Append(Convert.ToHexString(Hit)).Append(' ').Append(Convert.ToBase64String(PublicKey));
        foreach (DnsName server in RendezvousServers) sb.Append(' ').Append(server.ToString(true));
        return sb.ToString();
    }

    internal static HipRecordData ParseFrom(ref TokenCursor c)
    {
        byte algorithm = c.NextByte();
        byte[] hit = Convert.FromHexString(c.Next().Text);
        byte[] key = Convert.FromBase64String(c.Next().Text);
        var servers = new List<DnsName>();
        while (c.HasMore) servers.Add(c.NextName());
        return new HipRecordData(algorithm, hit, key, servers);
    }
}

/// <summary>SVCB parameter keys (RFC 9460 and later registrations).</summary>
public enum SvcParamKey : ushort
{
    Mandatory = 0, Alpn = 1, NoDefaultAlpn = 2, Port = 3, IPv4Hint = 4, Ech = 5, IPv6Hint = 6, DohPath = 7, Ohttp = 8, TlsSupportedGroups = 9,
}

/// <summary>SVCB and HTTPS: service binding (RFC 9460).</summary>
public sealed class SvcbRecordData : DnsRecordData
{
    private static readonly string[] s_keyNames = ["mandatory", "alpn", "no-default-alpn", "port", "ipv4hint", "ech", "ipv6hint", "dohpath", "ohttp", "tls-supported-groups"];
    private readonly DnsRecordType _type;

    public SvcbRecordData(DnsRecordType type, ushort priority, DnsName target, IEnumerable<KeyValuePair<SvcParamKey, byte[]>>? parameters = null)
    {
        _type = type;
        Priority = priority;
        Target = target;
        var sorted = new SortedDictionary<SvcParamKey, byte[]>();
        if (parameters is not null)
            foreach (KeyValuePair<SvcParamKey, byte[]> p in parameters)
                if (!sorted.TryAdd(p.Key, p.Value)) throw new ArgumentException($"Duplicate SvcParam key {p.Key}.", nameof(parameters));
        Validate(sorted);
        Parameters = sorted;
    }

    /// <summary>
    /// Checks the values of the keys that RFC 9460 defines: a record with a value in the wrong format is malformed
    /// (section 2.2), and a mandatory list must be ascending, without the mandatory key itself, and name only keys
    /// that the record has (section 8).
    /// </summary>
    private static void Validate(SortedDictionary<SvcParamKey, byte[]> parameters)
    {
        foreach (KeyValuePair<SvcParamKey, byte[]> p in parameters)
        {
            byte[] v = p.Value ?? throw new ArgumentException($"SvcParam {KeyName(p.Key)} has no value.", nameof(parameters));
            bool ok = true;
            switch (p.Key)
            {
                case SvcParamKey.Mandatory:
                    ok = v.Length > 0 && v.Length % 2 == 0;
                    for (int i = 0, last = 0; ok && i < v.Length; i += 2)
                    {
                        int key = BinaryPrimitives.ReadUInt16BigEndian(v.AsSpan(i));
                        ok = key > last && parameters.ContainsKey((SvcParamKey)key);
                        last = key;
                    }
                    break;
                case SvcParamKey.Alpn:
                {
                    ok = v.Length > 0;
                    int i = 0;
                    while (ok && i < v.Length)
                    {
                        ok = v[i] > 0 && i + 1 + v[i] <= v.Length;
                        i += 1 + v[i];
                    }
                    break;
                }
                case SvcParamKey.NoDefaultAlpn: ok = v.Length == 0; break;
                case SvcParamKey.Port: ok = v.Length == 2; break;
                case SvcParamKey.IPv4Hint: ok = v.Length > 0 && v.Length % 4 == 0; break;
                case SvcParamKey.IPv6Hint: ok = v.Length > 0 && v.Length % 16 == 0; break;
            }
            if (!ok) throw new ArgumentException($"The value of SvcParam {KeyName(p.Key)} is not valid.", nameof(parameters));
        }
    }

    /// <summary>0 selects AliasMode; any other value selects ServiceMode.</summary>
    public ushort Priority { get; }
    public DnsName Target { get; }
    /// <summary>Parameters in ascending key order, with raw wire-format values.</summary>
    public IReadOnlyDictionary<SvcParamKey, byte[]> Parameters { get; }
    public override DnsRecordType Type => _type;

    /// <summary>The ALPN protocol identifiers, or an empty list.</summary>
    public IReadOnlyList<string> Alpn
    {
        get
        {
            var list = new List<string>();
            if (Parameters.TryGetValue(SvcParamKey.Alpn, out byte[]? v))
                for (int i = 0; i < v.Length && i + 1 + v[i] <= v.Length; i += 1 + v[i]) list.Add(Encoding.UTF8.GetString(v, i + 1, v[i]));
            return list;
        }
    }

    public ushort? Port => Parameters.TryGetValue(SvcParamKey.Port, out byte[]? v) && v.Length == 2 ? BinaryPrimitives.ReadUInt16BigEndian(v) : null;
    public IReadOnlyList<IPAddress> IPv4Hints => Addresses(SvcParamKey.IPv4Hint, 4);
    public IReadOnlyList<IPAddress> IPv6Hints => Addresses(SvcParamKey.IPv6Hint, 16);

    private List<IPAddress> Addresses(SvcParamKey key, int size)
    {
        var list = new List<IPAddress>();
        if (Parameters.TryGetValue(key, out byte[]? v))
            for (int i = 0; i + size <= v.Length; i += size) list.Add(new IPAddress(v.AsSpan(i, size)));
        return list;
    }

    internal static SvcbRecordData ReadFrom(DnsRecordType type, ref DnsWireReader r)
    {
        ushort priority = r.ReadUInt16();
        DnsName target = r.ReadName();
        var parameters = new List<KeyValuePair<SvcParamKey, byte[]>>();
        int last = -1;
        while (r.Remaining > 0)
        {
            int key = r.ReadUInt16();
            if (key <= last) DnsFormatException.Throw("SvcParam keys must be in ascending order.");
            last = key;
            parameters.Add(new((SvcParamKey)key, r.ReadBytes(r.ReadUInt16()).ToArray()));
        }
        return new SvcbRecordData(type, priority, target, parameters);
    }

    public override void Write(ref DnsWireWriter writer)
    {
        writer.WriteUInt16(Priority);
        writer.WriteName(Target, allowCompression: false);
        foreach (KeyValuePair<SvcParamKey, byte[]> p in Parameters)
        {
            writer.WriteUInt16((ushort)p.Key);
            writer.WriteUInt16((ushort)p.Value.Length);
            writer.WriteBytes(p.Value);
        }
    }

    private static string KeyName(SvcParamKey key) => (int)key < s_keyNames.Length ? s_keyNames[(int)key] : "key" + (ushort)key;

    private static bool TryParseKey(ReadOnlySpan<char> text, out SvcParamKey key)
    {
        for (int i = 0; i < s_keyNames.Length; i++)
            if (text.Equals(s_keyNames[i], StringComparison.OrdinalIgnoreCase)) { key = (SvcParamKey)i; return true; }
        if (text.StartsWith("key", StringComparison.OrdinalIgnoreCase) && ushort.TryParse(text[3..], NumberStyles.None, CultureInfo.InvariantCulture, out ushort n)) { key = (SvcParamKey)n; return true; }
        key = default;
        return false;
    }

    public override string ToString()
    {
        var sb = new StringBuilder();
        sb.Append(Priority).Append(' ').Append(Target.ToString(true));
        foreach (KeyValuePair<SvcParamKey, byte[]> p in Parameters)
        {
            byte[] v = p.Value;
            sb.Append(' ').Append(KeyName(p.Key));
            switch (p.Key)
            {
                case SvcParamKey.NoDefaultAlpn: break;
                case SvcParamKey.Mandatory:
                    sb.Append('=');
                    for (int i = 0; i + 2 <= v.Length; i += 2)
                        sb.Append(i > 0 ? "," : "").Append(KeyName((SvcParamKey)BinaryPrimitives.ReadUInt16BigEndian(v.AsSpan(i))));
                    break;
                case SvcParamKey.Alpn:
                {
                    // A comma-separated list inside a character-string: "\" and "," in an identifier are escaped for the list,
                    // and the character-string quoting then escapes the backslashes again (RFC 9460 appendix A.1).
                    var list = new List<byte>(v.Length);
                    for (int i = 0; i < v.Length; i += 1 + v[i])
                    {
                        if (i > 0) list.Add((byte)',');
                        foreach (byte b in v.AsSpan(i + 1, v[i]))
                        {
                            if (b is (byte)',' or (byte)'\\') list.Add((byte)'\\');
                            list.Add(b);
                        }
                    }
                    PresentationText.AppendQuoted(sb.Append('='), System.Runtime.InteropServices.CollectionsMarshal.AsSpan(list));
                    break;
                }
                case SvcParamKey.Port: sb.Append('=').Append(Port); break;
                case SvcParamKey.IPv4Hint: sb.Append('=').AppendJoin(',', IPv4Hints); break;
                case SvcParamKey.IPv6Hint: sb.Append('=').AppendJoin(',', IPv6Hints); break;
                case SvcParamKey.Ech: sb.Append("=\"").Append(Convert.ToBase64String(v)).Append('"'); break;
                default:
                    if (v.Length > 0) PresentationText.AppendQuoted(sb.Append('='), v);
                    break;
            }
        }
        return sb.ToString();
    }

    internal static SvcbRecordData ParseFrom(DnsRecordType type, ref TokenCursor c)
    {
        ushort priority = c.NextUInt16();
        DnsName target = c.NextName();
        var parameters = new List<KeyValuePair<SvcParamKey, byte[]>>();
        while (c.HasMore)
        {
            string token = c.Next().Text;
            int equals = token.IndexOf('=');
            ReadOnlySpan<char> keyText = equals < 0 ? token : token.AsSpan(0, equals);
            string value = equals < 0 ? "" : token[(equals + 1)..];
            if (!TryParseKey(keyText, out SvcParamKey key)) DnsFormatException.Throw($"Unknown SvcParam key '{keyText}'.");
            parameters.Add(new(key, ParseValue(key, value)));
        }
        return new SvcbRecordData(type, priority, target, parameters);
    }

    private static byte[] ParseValue(SvcParamKey key, string value)
    {
        switch (key)
        {
            case SvcParamKey.NoDefaultAlpn:
                if (value.Length != 0) DnsFormatException.Throw("SvcParam no-default-alpn has no value.");
                return [];
            case SvcParamKey.Mandatory:
            {
                var keys = new List<ushort>();
                foreach (string part in value.Split(',', StringSplitOptions.RemoveEmptyEntries))
                {
                    if (!TryParseKey(part, out SvcParamKey k)) DnsFormatException.Throw($"Unknown SvcParam key '{part}'.");
                    keys.Add((ushort)k);
                }
                keys.Sort();
                byte[] data = new byte[keys.Count * 2];
                for (int i = 0; i < keys.Count; i++) BinaryPrimitives.WriteUInt16BigEndian(data.AsSpan(i * 2), keys[i]);
                return data;
            }
            case SvcParamKey.Alpn:
            {
                // The character-string holds a comma-separated list in which "\\" and "\," are escapes (RFC 9460 appendix A.1).
                byte[] list = PresentationText.Unescape(value);
                var data = new List<byte>(list.Length + 1);
                var id = new List<byte>();
                for (int i = 0; i <= list.Length; i++)
                {
                    if (i == list.Length || list[i] == (byte)',')
                    {
                        if (id.Count is 0 or > 255) DnsFormatException.Throw("An ALPN identifier has 1 to 255 octets.");
                        data.Add((byte)id.Count);
                        data.AddRange(id);
                        id.Clear();
                        continue;
                    }
                    if (list[i] == (byte)'\\' && (++i == list.Length || list[i] is not ((byte)'\\' or (byte)',')))
                        DnsFormatException.Throw("Invalid escape in an ALPN list.");
                    id.Add(list[i]);
                }
                return data.ToArray();
            }
            case SvcParamKey.Port:
            {
                byte[] data = new byte[2];
                BinaryPrimitives.WriteUInt16BigEndian(data, ushort.Parse(value, NumberStyles.None, CultureInfo.InvariantCulture));
                return data;
            }
            case SvcParamKey.IPv4Hint or SvcParamKey.IPv6Hint:
            {
                var family = key == SvcParamKey.IPv4Hint ? AddressFamily.InterNetwork : AddressFamily.InterNetworkV6;
                var data = new List<byte>();
                foreach (string part in value.Split(',', StringSplitOptions.RemoveEmptyEntries))
                {
                    data.AddRange(AddressText.Parse(part, family).GetAddressBytes());
                }
                return data.ToArray();
            }
            case SvcParamKey.Ech: return Convert.FromBase64String(value);
            default: return PresentationText.Unescape(value);
        }
    }
}
