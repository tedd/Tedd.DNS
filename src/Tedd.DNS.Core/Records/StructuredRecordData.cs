using System.Collections.Frozen;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Tedd.DNS;

/// <summary>The wire and text encoding of one field of a record.</summary>
public enum DnsFieldKind
{
    /// <summary>8-bit number. Value type: <see cref="byte"/>.</summary>
    UInt8,
    /// <summary>16-bit number. Value type: <see cref="ushort"/>.</summary>
    UInt16,
    /// <summary>32-bit number. Value type: <see cref="uint"/>.</summary>
    UInt32,
    /// <summary>48-bit number. Value type: <see cref="ulong"/>.</summary>
    UInt48,
    /// <summary>64-bit number in decimal text. Value type: <see cref="ulong"/>.</summary>
    UInt64,
    /// <summary>64-bit number written as four groups of hex digits. Value type: <see cref="ulong"/>.</summary>
    UInt64Hex,
    /// <summary>A record type as a 16-bit number, written as a mnemonic. Value type: <see cref="DnsRecordType"/>.</summary>
    RecordType,
    /// <summary>Seconds since 1970 as a 32-bit number, written as YYYYMMDDHHmmSS. Value type: <see cref="uint"/>.</summary>
    Timestamp,
    /// <summary>Value type: <see cref="IPAddress"/>.</summary>
    IPv4,
    /// <summary>Value type: <see cref="IPAddress"/>.</summary>
    IPv6,
    /// <summary>A domain name that can be compressed on the wire. Value type: <see cref="DnsName"/>.</summary>
    Name,
    /// <summary>A domain name that must not be compressed on the wire. Value type: <see cref="DnsName"/>.</summary>
    NameUncompressed,
    /// <summary>One character-string. Value type: byte array.</summary>
    CharString,
    /// <summary>One or more character-strings to the end of the data. Value type: array of byte arrays.</summary>
    CharStrings,
    /// <summary>The rest of the data, written as base64. Value type: byte array.</summary>
    Base64,
    /// <summary>The rest of the data, written as hex. Value type: byte array.</summary>
    Hex,
    /// <summary>Octets with an 8-bit length, written as hex or "-". Value type: byte array.</summary>
    HexLength8,
    /// <summary>Octets with an 8-bit length, written as base32hex. Value type: byte array.</summary>
    Base32HexLength8,
    /// <summary>Octets with a 16-bit length, written as hex or "-". Value type: byte array.</summary>
    HexLength16,
    /// <summary>Octets with a 16-bit length, written as base64 or "-". Value type: byte array.</summary>
    Base64Length16,
    /// <summary>An NSEC type bit map to the end of the data. Value type: array of <see cref="DnsRecordType"/>.</summary>
    TypeBitmap,
    /// <summary>The rest of the data, written as one quoted string. Value type: byte array.</summary>
    Text,
    /// <summary>ASCII text with an 8-bit length, written without quotation marks. Value type: byte array.</summary>
    Tag,
    /// <summary>Six octets written as hex pairs with hyphens. Value type: byte array.</summary>
    Eui48,
    /// <summary>Eight octets written as hex pairs with hyphens. Value type: byte array.</summary>
    Eui64,
}

/// <summary>The field layout of a record type.</summary>
public sealed class DnsRecordSchema
{
    private static readonly FrozenDictionary<DnsRecordType, DnsRecordSchema> s_schemas = DnsRecordSchemas.Build();

    internal DnsRecordSchema(DnsRecordType type, (string Name, DnsFieldKind Kind)[] fields, Func<DnsRecordSchema, object[], StructuredRecordData>? factory)
    {
        Type = type;
        Fields = fields;
        Factory = factory ?? ((s, v) => new StructuredRecordData(s, v));
    }

    public DnsRecordType Type { get; }
    public IReadOnlyList<(string Name, DnsFieldKind Kind)> Fields { get; }
    internal Func<DnsRecordSchema, object[], StructuredRecordData> Factory { get; }

    /// <summary>All record types that have a field schema.</summary>
    public static IEnumerable<DnsRecordType> Types => s_schemas.Keys;

    public static bool TryGet(DnsRecordType type, [NotNullWhen(true)] out DnsRecordSchema? schema) => s_schemas.TryGetValue(type, out schema);

    internal static DnsRecordSchema Get(DnsRecordType type)
        => s_schemas.TryGetValue(type, out DnsRecordSchema? s) ? s : throw new ArgumentException($"Type {type.ToMnemonic()} has no field schema.", nameof(type));

    public int IndexOf(string fieldName)
    {
        for (int i = 0; i < Fields.Count; i++)
            if (string.Equals(Fields[i].Name, fieldName, StringComparison.OrdinalIgnoreCase)) return i;
        return -1;
    }
}

/// <summary>
/// RDATA that is a fixed sequence of typed fields. Access fields by index or by name.
/// Frequently used types have derived classes with named properties, for example <see cref="DsRecordData"/>.
/// </summary>
public class StructuredRecordData : DnsRecordData
{
    private readonly object[] _values;

    internal StructuredRecordData(DnsRecordSchema schema, object[] values)
    {
        Schema = schema;
        _values = values;
        if (values.Length != schema.Fields.Count) throw new ArgumentException($"{schema.Type.ToMnemonic()} has {schema.Fields.Count} fields.", nameof(values));
        for (int i = 0; i < values.Length; i++) Validate(schema.Fields[i], values[i]);
    }

    /// <summary>Creates record data from field values in schema order. See <see cref="DnsFieldKind"/> for the value types.</summary>
    public static StructuredRecordData Create(DnsRecordType type, params object[] values)
    {
        DnsRecordSchema schema = DnsRecordSchema.Get(type);
        return schema.Factory(schema, values);
    }

    public DnsRecordSchema Schema { get; }
    public override DnsRecordType Type => Schema.Type;
    public IReadOnlyList<object> Values => _values;
    public object this[int index] => _values[index];

    public object this[string fieldName]
    {
        get
        {
            int i = Schema.IndexOf(fieldName);
            return i >= 0 ? _values[i] : throw new KeyNotFoundException($"{Type.ToMnemonic()} has no field '{fieldName}'.");
        }
    }

    public T Get<T>(int index) => (T)_values[index];
    public T Get<T>(string fieldName) => (T)this[fieldName];

    private static readonly System.Buffers.SearchValues<byte> s_tagOctets =
        System.Buffers.SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"u8);

    private static void Validate((string Name, DnsFieldKind Kind) field, object value)
    {
        bool ok = field.Kind switch
        {
            DnsFieldKind.UInt8 => value is byte,
            DnsFieldKind.UInt16 => value is ushort,
            DnsFieldKind.UInt32 or DnsFieldKind.Timestamp => value is uint,
            DnsFieldKind.UInt48 or DnsFieldKind.UInt64 or DnsFieldKind.UInt64Hex => value is ulong,
            DnsFieldKind.RecordType => value is DnsRecordType,
            DnsFieldKind.IPv4 => value is IPAddress { AddressFamily: AddressFamily.InterNetwork },
            DnsFieldKind.IPv6 => value is IPAddress { AddressFamily: AddressFamily.InterNetworkV6 },
            DnsFieldKind.Name or DnsFieldKind.NameUncompressed => value is DnsName,
            DnsFieldKind.CharString or DnsFieldKind.HexLength8 => value is byte[] { Length: <= 255 },
            // A tag is letters and digits, at least one (RFC 8659 section 4.1). Other octets have no presentation format.
            DnsFieldKind.Tag => value is byte[] { Length: >= 1 and <= 255 } tag && !tag.AsSpan().ContainsAnyExcept(s_tagOctets),
            // Base32hex has no text for zero octets, and a hash is never empty (RFC 5155 section 3.2: hash length 1 to 255).
            DnsFieldKind.Base32HexLength8 => value is byte[] { Length: >= 1 and <= 255 },
            DnsFieldKind.CharStrings => value is byte[][] { Length: > 0 } a && a.All(s => s.Length <= 255),
            DnsFieldKind.TypeBitmap => value is DnsRecordType[],
            DnsFieldKind.Eui48 => value is byte[] { Length: 6 },
            DnsFieldKind.Eui64 => value is byte[] { Length: 8 },
            _ => value is byte[],
        };
        if (!ok) throw new ArgumentException($"The value of field '{field.Name}' does not match its kind {field.Kind}.");
    }

    internal static StructuredRecordData ReadFrom(DnsRecordSchema schema, ref DnsWireReader r)
    {
        object[] values = new object[schema.Fields.Count];
        for (int i = 0; i < values.Length; i++)
        {
            values[i] = schema.Fields[i].Kind switch
            {
                DnsFieldKind.UInt8 => r.ReadByte(),
                DnsFieldKind.UInt16 => r.ReadUInt16(),
                DnsFieldKind.UInt32 or DnsFieldKind.Timestamp => r.ReadUInt32(),
                DnsFieldKind.UInt48 => r.ReadUInt48(),
                DnsFieldKind.UInt64 or DnsFieldKind.UInt64Hex => r.ReadUInt64(),
                DnsFieldKind.RecordType => (DnsRecordType)r.ReadUInt16(),
                DnsFieldKind.IPv4 => new IPAddress(r.ReadBytes(4)),
                DnsFieldKind.IPv6 => new IPAddress(r.ReadBytes(16)),
                DnsFieldKind.Name or DnsFieldKind.NameUncompressed => r.ReadName(),
                DnsFieldKind.CharString or DnsFieldKind.Tag or DnsFieldKind.HexLength8 or DnsFieldKind.Base32HexLength8 => r.ReadCharString().ToArray(),
                DnsFieldKind.CharStrings => ReadCharStrings(ref r),
                DnsFieldKind.HexLength16 or DnsFieldKind.Base64Length16 => r.ReadBytes(r.ReadUInt16()).ToArray(),
                DnsFieldKind.TypeBitmap => DnsTypeBitmap.Read(r.ReadRemaining()),
                DnsFieldKind.Eui48 => r.ReadBytes(6).ToArray(),
                DnsFieldKind.Eui64 => r.ReadBytes(8).ToArray(),
                _ => r.ReadRemaining().ToArray(),
            };
        }
        return schema.Factory(schema, values);
    }

    private static byte[][] ReadCharStrings(ref DnsWireReader r)
    {
        var list = new List<byte[]>(2);
        do list.Add(r.ReadCharString().ToArray());
        while (r.Remaining > 0);
        return list.ToArray();
    }

    public override void Write(ref DnsWireWriter writer)
    {
        for (int i = 0; i < _values.Length; i++)
        {
            object v = _values[i];
            switch (Schema.Fields[i].Kind)
            {
                case DnsFieldKind.UInt8: writer.WriteByte((byte)v); break;
                case DnsFieldKind.UInt16: writer.WriteUInt16((ushort)v); break;
                case DnsFieldKind.UInt32 or DnsFieldKind.Timestamp: writer.WriteUInt32((uint)v); break;
                case DnsFieldKind.UInt48: writer.WriteUInt48((ulong)v); break;
                case DnsFieldKind.UInt64 or DnsFieldKind.UInt64Hex: writer.WriteUInt64((ulong)v); break;
                case DnsFieldKind.RecordType: writer.WriteUInt16((ushort)(DnsRecordType)v); break;
                case DnsFieldKind.IPv4 or DnsFieldKind.IPv6:
                {
                    Span<byte> bytes = stackalloc byte[16];
                    ((IPAddress)v).TryWriteBytes(bytes, out int n);
                    writer.WriteBytes(bytes[..n]);
                    break;
                }
                case DnsFieldKind.Name: writer.WriteName((DnsName)v); break;
                case DnsFieldKind.NameUncompressed: writer.WriteName((DnsName)v, allowCompression: false); break;
                case DnsFieldKind.CharString or DnsFieldKind.Tag or DnsFieldKind.HexLength8 or DnsFieldKind.Base32HexLength8:
                    writer.WriteCharString((byte[])v);
                    break;
                case DnsFieldKind.CharStrings:
                    foreach (byte[] s in (byte[][])v) writer.WriteCharString(s);
                    break;
                case DnsFieldKind.HexLength16 or DnsFieldKind.Base64Length16:
                    writer.WriteUInt16((ushort)((byte[])v).Length);
                    writer.WriteBytes((byte[])v);
                    break;
                case DnsFieldKind.TypeBitmap: DnsTypeBitmap.Write((DnsRecordType[])v, ref writer); break;
                default: writer.WriteBytes((byte[])v); break;
            }
        }
    }

    public override string ToString()
    {
        var sb = new StringBuilder();
        for (int i = 0; i < _values.Length; i++)
        {
            int before = sb.Length;
            if (i > 0) sb.Append(' ');
            object v = _values[i];
            switch (Schema.Fields[i].Kind)
            {
                case DnsFieldKind.UInt64Hex:
                {
                    ulong u = (ulong)v;
                    sb.Append(CultureInfo.InvariantCulture, $"{(ushort)(u >> 48):x}:{(ushort)(u >> 32):x}:{(ushort)(u >> 16):x}:{(ushort)u:x}");
                    break;
                }
                case DnsFieldKind.RecordType: sb.Append(((DnsRecordType)v).ToMnemonic()); break;
                case DnsFieldKind.Timestamp:
                    sb.Append(DateTime.UnixEpoch.AddSeconds((uint)v).ToString("yyyyMMddHHmmss", CultureInfo.InvariantCulture));
                    break;
                case DnsFieldKind.Name or DnsFieldKind.NameUncompressed: sb.Append(((DnsName)v).ToString(true)); break;
                case DnsFieldKind.CharString or DnsFieldKind.Text: PresentationText.AppendQuoted(sb, (byte[])v); break;
                case DnsFieldKind.Tag: sb.Append(Encoding.ASCII.GetString((byte[])v)); break;
                case DnsFieldKind.CharStrings:
                {
                    byte[][] strings = (byte[][])v;
                    for (int k = 0; k < strings.Length; k++)
                    {
                        if (k > 0) sb.Append(' ');
                        PresentationText.AppendQuoted(sb, strings[k]);
                    }
                    break;
                }
                case DnsFieldKind.Base64:
                    if (((byte[])v).Length == 0) sb.Length = before;
                    else sb.Append(Convert.ToBase64String((byte[])v));
                    break;
                case DnsFieldKind.Hex:
                    if (((byte[])v).Length == 0) sb.Length = before;
                    else sb.Append(Convert.ToHexString((byte[])v));
                    break;
                case DnsFieldKind.HexLength8 or DnsFieldKind.HexLength16:
                    sb.Append(((byte[])v).Length == 0 ? "-" : Convert.ToHexString((byte[])v));
                    break;
                case DnsFieldKind.Base64Length16:
                    sb.Append(((byte[])v).Length == 0 ? "-" : Convert.ToBase64String((byte[])v));
                    break;
                case DnsFieldKind.Base32HexLength8: sb.Append(PresentationText.ToBase32Hex((byte[])v)); break;
                case DnsFieldKind.TypeBitmap:
                {
                    var types = (DnsRecordType[])v;
                    if (types.Length == 0) sb.Length = before;
                    for (int k = 0; k < types.Length; k++)
                    {
                        if (k > 0) sb.Append(' ');
                        sb.Append(types[k].ToMnemonic());
                    }
                    break;
                }
                case DnsFieldKind.Eui48 or DnsFieldKind.Eui64: sb.Append(FormatEui((byte[])v)); break;
                default: sb.Append(Convert.ToString(v, CultureInfo.InvariantCulture)); break;
            }
        }
        return sb.ToString();
    }

    internal static StructuredRecordData ParseFrom(DnsRecordSchema schema, ref TokenCursor c)
    {
        object[] values = new object[schema.Fields.Count];
        for (int i = 0; i < values.Length; i++)
        {
            values[i] = schema.Fields[i].Kind switch
            {
                DnsFieldKind.UInt8 => c.NextByte(),
                DnsFieldKind.UInt16 => c.NextUInt16(),
                DnsFieldKind.UInt32 => c.NextUInt32(),
                DnsFieldKind.UInt48 => ParseUInt48(ref c),
                DnsFieldKind.UInt64 => c.NextUInt64(),
                DnsFieldKind.UInt64Hex => ParseUInt64Hex(c.Next().Text),
                DnsFieldKind.RecordType => ParseType(c.Next().Text),
                DnsFieldKind.Timestamp => ParseTimestamp(c.Next().Text),
                DnsFieldKind.IPv4 => c.NextAddress(AddressFamily.InterNetwork),
                DnsFieldKind.IPv6 => c.NextAddress(AddressFamily.InterNetworkV6),
                DnsFieldKind.Name or DnsFieldKind.NameUncompressed => c.NextName(),
                DnsFieldKind.CharString or DnsFieldKind.Tag => c.Next().GetBytes(),
                DnsFieldKind.Text => c.Next().GetBytes(),
                DnsFieldKind.CharStrings => ParseCharStrings(ref c),
                DnsFieldKind.Base64 => Convert.FromBase64String(c.RestConcatenated()),
                DnsFieldKind.Hex => Convert.FromHexString(StripHexPrefix(c.RestConcatenated())),
                DnsFieldKind.HexLength8 or DnsFieldKind.HexLength16 => ParseOptional(c.Next().Text, hex: true),
                DnsFieldKind.Base64Length16 => ParseOptional(c.Next().Text, hex: false),
                DnsFieldKind.Base32HexLength8 => PresentationText.FromBase32Hex(c.Next().Text),
                DnsFieldKind.TypeBitmap => ParseTypes(ref c),
                DnsFieldKind.Eui48 or DnsFieldKind.Eui64 => Convert.FromHexString(c.Next().Text.Replace("-", "").Replace(":", "")),
                _ => throw new NotSupportedException(),
            };
        }
        return schema.Factory(schema, values);
    }

    private static object ParseUInt48(ref TokenCursor c)
    {
        ulong value = c.NextUInt64();
        if (value > 0xFFFFFFFFFFFF) DnsFormatException.Throw("The value exceeds 48 bits.");
        return value;
    }

    private static byte[] ParseOptional(string text, bool hex)
        => text == "-" ? Array.Empty<byte>() : hex ? Convert.FromHexString(text) : Convert.FromBase64String(text);

    private static string FormatEui(byte[] value)
    {
        var sb = new StringBuilder(value.Length * 3);
        for (int i = 0; i < value.Length; i++)
        {
            if (i > 0) sb.Append('-');
            sb.Append(value[i].ToString("x2", CultureInfo.InvariantCulture));
        }
        return sb.ToString();
    }

    private static string StripHexPrefix(string s) => s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? s[2..].Replace(".", "") : s;

    private static object ParseUInt64Hex(string text)
    {
        string[] parts = text.Split(':');
        if (parts.Length != 4) DnsFormatException.Throw("A 64-bit value needs four groups of hex digits.");
        ulong value = 0;
        foreach (string p in parts) value = (value << 16) | ushort.Parse(p, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
        return value;
    }

    private static object ParseType(string text)
    {
        if (!DnsMnemonics.TryParseRecordType(text, out DnsRecordType type)) DnsFormatException.Throw($"Unknown record type '{text}'.");
        return type;
    }

    private static object ParseTimestamp(string text)
    {
        if (text.Length == 14 && DateTime.TryParseExact(text, "yyyyMMddHHmmss", CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out DateTime dt))
            return (uint)(dt - DateTime.UnixEpoch).TotalSeconds;
        return uint.Parse(text, NumberStyles.None, CultureInfo.InvariantCulture);
    }

    private static byte[][] ParseCharStrings(ref TokenCursor c)
    {
        var list = new List<byte[]>(2);
        do list.Add(c.Next().GetBytes());
        while (c.HasMore);
        return list.ToArray();
    }

    private static DnsRecordType[] ParseTypes(ref TokenCursor c)
    {
        var list = new List<DnsRecordType>();
        while (c.HasMore) list.Add((DnsRecordType)ParseType(c.Next().Text));
        return list.ToArray();
    }
}

/// <summary>The NSEC and NSEC3 type bit map encoding (RFC 4034 section 4.1.2).</summary>
public static class DnsTypeBitmap
{
    public static DnsRecordType[] Read(ReadOnlySpan<byte> data)
    {
        var types = new List<DnsRecordType>();
        int lastWindow = -1;
        while (!data.IsEmpty)
        {
            if (data.Length < 2) DnsFormatException.Throw("Truncated type bit map.");
            int window = data[0], length = data[1];
            if (length is 0 or > 32 || 2 + length > data.Length || window <= lastWindow) DnsFormatException.Throw("Invalid type bit map window.");
            lastWindow = window;
            for (int i = 0; i < length; i++)
            {
                byte b = data[2 + i];
                for (int bit = 0; bit < 8; bit++)
                    if ((b & (0x80 >> bit)) != 0) types.Add((DnsRecordType)(window * 256 + i * 8 + bit));
            }
            data = data[(2 + length)..];
        }
        return types.ToArray();
    }

    public static void Write(scoped ReadOnlySpan<DnsRecordType> types, ref DnsWireWriter writer)
    {
        if (types.IsEmpty) return;
        Span<ushort> sorted = types.Length <= 128 ? stackalloc ushort[types.Length] : new ushort[types.Length];
        for (int i = 0; i < types.Length; i++) sorted[i] = (ushort)types[i];
        sorted.Sort();
        Span<byte> bitmap = stackalloc byte[32];
        int index = 0;
        while (index < sorted.Length)
        {
            int window = sorted[index] >> 8;
            bitmap.Clear();
            int length = 0;
            while (index < sorted.Length && sorted[index] >> 8 == window)
            {
                int low = sorted[index] & 0xFF;
                bitmap[low >> 3] |= (byte)(0x80 >> (low & 7));
                length = (low >> 3) + 1;
                index++;
            }
            writer.WriteByte((byte)window);
            writer.WriteByte((byte)length);
            writer.WriteBytes(bitmap[..length]);
        }
    }

    /// <summary>Tests one type in an encoded bit map without a decode of the complete map.</summary>
    public static bool Contains(ReadOnlySpan<byte> data, DnsRecordType type)
    {
        int window = (ushort)type >> 8, low = (ushort)type & 0xFF;
        while (data.Length >= 2)
        {
            int length = data[1];
            if (2 + length > data.Length) return false;
            if (data[0] == window) return (low >> 3) < length && (data[2 + (low >> 3)] & (0x80 >> (low & 7))) != 0;
            data = data[(2 + length)..];
        }
        return false;
    }
}
