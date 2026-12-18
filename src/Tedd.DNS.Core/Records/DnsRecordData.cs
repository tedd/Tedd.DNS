using System.Buffers;
using System.Globalization;
using System.Text;

namespace Tedd.DNS;

/// <summary>
/// The RDATA of a resource record. Each derived class reads and writes wire format and presentation (zone-file) format.
/// Types without a dedicated class use <see cref="StructuredRecordData"/>; unassigned types use <see cref="UnknownRecordData"/>.
/// </summary>
public abstract class DnsRecordData : IEquatable<DnsRecordData>
{
    public abstract DnsRecordType Type { get; }

    /// <summary>Writes the RDATA without the length prefix.</summary>
    public abstract void Write(ref DnsWireWriter writer);

    /// <summary>The RDATA in presentation format.</summary>
    public abstract override string ToString();

    /// <summary>The RDATA in uncompressed wire format.</summary>
    public byte[] ToArray() => ToArray(lowercaseNames: false);

    internal byte[] ToArray(bool lowercaseNames)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(DnsMessage.MaxLength);
        try
        {
            // The pool can return a larger array: limit the writer to what an RDLENGTH field can express.
            var writer = new DnsWireWriter(buffer.AsSpan(0, DnsMessage.MaxLength), compress: false) { LowercaseNames = lowercaseNames };
            Write(ref writer);
            if (writer.Overflowed) throw new InvalidOperationException("The record data exceeds 65535 octets.");
            return writer.WrittenSpan.ToArray();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    /// <summary>True if the uncompressed wire format is at most 65535 octets.</summary>
    private bool FitsRecordDataLength()
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(DnsMessage.MaxLength);
        try
        {
            var writer = new DnsWireWriter(buffer.AsSpan(0, DnsMessage.MaxLength), compress: false);
            Write(ref writer);
            return !writer.Overflowed;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private const int StackWireBufferSize = 512;

    public bool Equals(DnsRecordData? other)
    {
        if (other is null || other.Type != Type) return false;
        if (ReferenceEquals(this, other)) return true;

        Span<byte> stackA = stackalloc byte[StackWireBufferSize];
        Span<byte> stackB = stackalloc byte[StackWireBufferSize];
        byte[]? rentedA = null;
        byte[]? rentedB = null;
        try
        {
            ReadOnlySpan<byte> bytesA = WriteCanonical(stackA, ref rentedA);
            ReadOnlySpan<byte> bytesB = other.WriteCanonical(stackB, ref rentedB);
            return bytesA.SequenceEqual(bytesB);
        }
        finally
        {
            if (rentedA is not null) ArrayPool<byte>.Shared.Return(rentedA);
            if (rentedB is not null) ArrayPool<byte>.Shared.Return(rentedB);
        }
    }

    public override bool Equals(object? obj) => Equals(obj as DnsRecordData);

    public override int GetHashCode()
    {
        Span<byte> stackBuf = stackalloc byte[StackWireBufferSize];
        byte[]? rented = null;
        try
        {
            ReadOnlySpan<byte> bytes = WriteCanonical(stackBuf, ref rented);
            var hash = new HashCode();
            hash.Add(Type);
            hash.AddBytes(bytes);
            return hash.ToHashCode();
        }
        finally
        {
            if (rented is not null) ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private ReadOnlySpan<byte> WriteCanonical(Span<byte> stackBuffer, ref byte[]? rented)
    {
        var writer = new DnsWireWriter(stackBuffer, compress: false) { LowercaseNames = true };
        Write(ref writer);
        if (!writer.Overflowed) return writer.WrittenSpan;

        rented = ArrayPool<byte>.Shared.Rent(DnsMessage.MaxLength);
        var large = new DnsWireWriter(rented.AsSpan(0, DnsMessage.MaxLength), compress: false) { LowercaseNames = true };
        Write(ref large);
        if (large.Overflowed) throw new InvalidOperationException("The record data exceeds 65535 octets.");
        return large.WrittenSpan;
    }

    /// <summary>Reads RDATA that stands alone: it must not contain compression pointers.</summary>
    public static DnsRecordData Read(DnsRecordType type, ReadOnlySpan<byte> data)
    {
        var reader = new DnsWireReader(data);
        return Read(type, ref reader, data.Length);
    }

    /// <summary>
    /// Reads <paramref name="length"/> octets of RDATA at the reader position. RDATA that does not match the
    /// format of its type gives an <see cref="UnknownRecordData"/> with <see cref="UnknownRecordData.IsMalformed"/> set.
    /// </summary>
    public static DnsRecordData Read(DnsRecordType type, ref DnsWireReader reader, int length)
    {
        int start = reader.Position;
        if (length < 0 || length > reader.Remaining) DnsFormatException.Throw("The record data length exceeds the message.");
        DnsRecordData? data = null;
        bool known = true;
        if (length > 0)
        {
            var sub = new DnsWireReader(reader.Message, start, start + length);
            try
            {
                data = ReadCore(type, ref sub, out known);
                if (data is not null && sub.Remaining != 0) data = null;
                // A name that is a compression pointer in the message is written out in the object, so the data can be
                // longer than it was. Data that no longer fits an RDLENGTH field cannot be written, compared, or hashed.
                // Only large data can grow that far (HIP, with its list of names, has its own check).
                if (data is not null && length > DnsMessage.MaxLength / 2 && !data.FitsRecordDataLength()) data = null;
            }
            catch (Exception e) when (e is DnsFormatException or ArgumentException or FormatException)
            {
                data = null;
            }
        }
        reader.Skip(length);
        return data ?? new UnknownRecordData(type, reader.Message.Slice(start, length).ToArray(), isMalformed: known && length > 0);
    }

    private static DnsRecordData? ReadCore(DnsRecordType type, ref DnsWireReader r, out bool known)
    {
        known = true;
        switch (type)
        {
            case DnsRecordType.A: return new ARecordData(new System.Net.IPAddress(r.ReadBytes(4)));
            case DnsRecordType.AAAA: return new AaaaRecordData(new System.Net.IPAddress(r.ReadBytes(16)));
            case DnsRecordType.NS or DnsRecordType.CNAME or DnsRecordType.PTR or DnsRecordType.DNAME or DnsRecordType.MD
                or DnsRecordType.MF or DnsRecordType.MB or DnsRecordType.MG or DnsRecordType.MR or DnsRecordType.NSAPPTR:
                return new NameRecordData(type, r.ReadName());
            case DnsRecordType.SOA: return SoaRecordData.ReadFrom(ref r);
            case DnsRecordType.MX: return new MxRecordData(r.ReadUInt16(), r.ReadName());
            case DnsRecordType.SRV: return new SrvRecordData(r.ReadUInt16(), r.ReadUInt16(), r.ReadUInt16(), r.ReadName());
            case DnsRecordType.TXT or DnsRecordType.SPF or DnsRecordType.AVC or DnsRecordType.NINFO or DnsRecordType.RESINFO
                or DnsRecordType.WALLET or DnsRecordType.CLA:
                return TextRecordData.ReadFrom(type, ref r);
            case DnsRecordType.LOC: return LocRecordData.ReadFrom(ref r);
            case DnsRecordType.APL: return AplRecordData.ReadFrom(ref r);
            case DnsRecordType.IPSECKEY: return IpsecKeyRecordData.ReadFrom(ref r);
            case DnsRecordType.AMTRELAY: return AmtRelayRecordData.ReadFrom(ref r);
            case DnsRecordType.HIP: return HipRecordData.ReadFrom(ref r);
            case DnsRecordType.SVCB or DnsRecordType.HTTPS: return SvcbRecordData.ReadFrom(type, ref r);
        }
        if (DnsRecordSchema.TryGet(type, out DnsRecordSchema? schema)) return StructuredRecordData.ReadFrom(schema, ref r);
        known = false;
        return null;
    }

    /// <summary>Parses RDATA in presentation format, or in the generic RFC 3597 form "\# length hex".</summary>
    /// <exception cref="DnsFormatException">The text is not valid for the type.</exception>
    public static DnsRecordData Parse(DnsRecordType type, string text) => Parse(type, PresentationToken.Tokenize(text), 0);

    /// <summary>
    /// Parses RDATA of a zone file: a domain name without a period at its end is relative to <paramref name="origin"/>,
    /// "@" is <paramref name="origin"/>, and the timers of an SOA record accept the units of BIND ("1d", "2h").
    /// </summary>
    /// <exception cref="DnsFormatException">The text is not valid for the type.</exception>
    public static DnsRecordData Parse(DnsRecordType type, string text, DnsName origin) => Parse(type, PresentationToken.Tokenize(text), 0, origin);

    /// <summary>
    /// Parses RDATA from the tokens of <see cref="PresentationToken.Tokenize(string)"/>, from the token at <paramref name="start"/>
    /// to the end of the list. With <paramref name="origin"/>, the rules of a zone file apply, as for
    /// <see cref="Parse(DnsRecordType, string, DnsName)"/>.
    /// </summary>
    /// <exception cref="DnsFormatException">The tokens are not valid for the type.</exception>
    public static DnsRecordData Parse(DnsRecordType type, List<PresentationToken> tokens, int start, DnsName? origin = null)
    {
        var cursor = new TokenCursor(tokens, start, origin);
        try
        {
            if (cursor.HasMore && !cursor.Peek().Quoted && cursor.Peek().Text == "\\#")
            {
                cursor.Next();
                int length = cursor.NextInt(0, 65535);
                byte[] raw = Convert.FromHexString(cursor.RestConcatenated());
                if (raw.Length != length) DnsFormatException.Throw("The generic record data length does not match.");
                DnsRecordData generic = Read(type, raw);
                return generic;
            }
            DnsRecordData data = ParseCore(type, ref cursor);
            if (cursor.HasMore) DnsFormatException.Throw($"Unexpected text '{cursor.Peek().Text}' after {type.ToMnemonic()} data.");
            return data;
        }
        catch (Exception e) when (e is FormatException and not DnsFormatException or ArgumentException or OverflowException)
        {
            throw new DnsFormatException($"Invalid {type.ToMnemonic()} record data: {e.Message}", e);
        }
    }

    private static DnsRecordData ParseCore(DnsRecordType type, ref TokenCursor c)
    {
        switch (type)
        {
            case DnsRecordType.A: return new ARecordData(c.NextAddress(System.Net.Sockets.AddressFamily.InterNetwork));
            case DnsRecordType.AAAA: return new AaaaRecordData(c.NextAddress(System.Net.Sockets.AddressFamily.InterNetworkV6));
            case DnsRecordType.NS or DnsRecordType.CNAME or DnsRecordType.PTR or DnsRecordType.DNAME or DnsRecordType.MD
                or DnsRecordType.MF or DnsRecordType.MB or DnsRecordType.MG or DnsRecordType.MR or DnsRecordType.NSAPPTR:
                return new NameRecordData(type, c.NextName());
            case DnsRecordType.SOA:
                // In a zone file the timers accept the units of BIND ("1d", "2h30m"). The serial number is a plain number.
                return new SoaRecordData(c.NextName(), c.NextName(), c.NextUInt32(), c.NextTimer(), c.NextTimer(), c.NextTimer(), c.NextTimer());
            case DnsRecordType.MX: return new MxRecordData(c.NextUInt16(), c.NextName());
            case DnsRecordType.SRV: return new SrvRecordData(c.NextUInt16(), c.NextUInt16(), c.NextUInt16(), c.NextName());
            case DnsRecordType.TXT or DnsRecordType.SPF or DnsRecordType.AVC or DnsRecordType.NINFO or DnsRecordType.RESINFO
                or DnsRecordType.WALLET or DnsRecordType.CLA:
                return TextRecordData.ParseFrom(type, ref c);
            case DnsRecordType.LOC: return LocRecordData.ParseFrom(ref c);
            case DnsRecordType.APL: return AplRecordData.ParseFrom(ref c);
            case DnsRecordType.IPSECKEY: return IpsecKeyRecordData.ParseFrom(ref c);
            case DnsRecordType.AMTRELAY: return AmtRelayRecordData.ParseFrom(ref c);
            case DnsRecordType.HIP: return HipRecordData.ParseFrom(ref c);
            case DnsRecordType.SVCB or DnsRecordType.HTTPS: return SvcbRecordData.ParseFrom(type, ref c);
        }
        if (DnsRecordSchema.TryGet(type, out DnsRecordSchema? schema)) return StructuredRecordData.ParseFrom(schema, ref c);
        DnsFormatException.Throw($"Type {type.ToMnemonic()} has no presentation format. Use the generic form '\\# length hex'.");
        return null!;
    }

    /// <summary>
    /// Copies the RDATA of a record in another message. Domain names that can hold compression pointers are expanded
    /// and written again; compression is used only for the types that RFC 3597 permits.
    /// </summary>
    internal static bool TryRewriteData(scoped in DnsRecordView record, ref DnsWireWriter writer)
    {
        switch (record.Type)
        {
            case DnsRecordType.NS or DnsRecordType.CNAME or DnsRecordType.PTR or DnsRecordType.MD or DnsRecordType.MF
                or DnsRecordType.MB or DnsRecordType.MG or DnsRecordType.MR:
                return CopyWithNames(record, ref writer, 0, 1, true);
            case DnsRecordType.DNAME or DnsRecordType.NSAPPTR or DnsRecordType.NSEC or DnsRecordType.NXT:
                return CopyWithNames(record, ref writer, 0, 1, false);
            case DnsRecordType.MX: return CopyWithNames(record, ref writer, 2, 1, true);
            case DnsRecordType.AFSDB or DnsRecordType.RT or DnsRecordType.KX or DnsRecordType.LP:
                return CopyWithNames(record, ref writer, 2, 1, false);
            case DnsRecordType.SRV: return CopyWithNames(record, ref writer, 6, 1, false);
            case DnsRecordType.SOA or DnsRecordType.MINFO: return CopyWithNames(record, ref writer, 0, 2, true);
            case DnsRecordType.RP or DnsRecordType.TALINK: return CopyWithNames(record, ref writer, 0, 2, false);
            case DnsRecordType.PX: return CopyWithNames(record, ref writer, 2, 2, false);
            case DnsRecordType.RRSIG or DnsRecordType.SIG: return CopyWithNames(record, ref writer, 18, 1, false);
            case DnsRecordType.NAPTR:
            {
                ReadOnlySpan<byte> d = record.Data;
                int p = 4;
                for (int i = 0; i < 3; i++)
                {
                    if (p >= d.Length) return false;
                    p += 1 + d[p];
                }
                return CopyWithNames(record, ref writer, p, 1, false);
            }
            default:
                writer.WriteBytes(record.Data);
                return true;
        }
    }

    [System.Runtime.CompilerServices.SkipLocalsInit]
    private static bool CopyWithNames(scoped in DnsRecordView record, ref DnsWireWriter writer, int prefix, int nameCount, bool compress)
    {
        ReadOnlySpan<byte> data = record.Data;
        if (prefix > data.Length) return false;
        writer.WriteBytes(data[..prefix]);
        Span<byte> name = stackalloc byte[DnsName.MaxWireLength];
        int p = prefix;
        for (int i = 0; i < nameCount; i++)
        {
            if (!record.TryGetNameInData(p, name, out int written, out int consumed)) return false;
            writer.WriteName(name[..written], compress);
            p += consumed;
        }
        writer.WriteBytes(data[p..]);
        return true;
    }
}

/// <summary>RDATA of a type this library has no format for, or RDATA that did not match the format of its type (RFC 3597).</summary>
public sealed class UnknownRecordData : DnsRecordData
{
    private readonly DnsRecordType _type;

    public UnknownRecordData(DnsRecordType type, byte[] data, bool isMalformed = false)
    {
        _type = type;
        Data = data ?? [];
        IsMalformed = isMalformed;
    }

    public override DnsRecordType Type => _type;
    public byte[] Data { get; }

    /// <summary>The type is known, but the data did not match its format.</summary>
    public bool IsMalformed { get; }

    public override void Write(ref DnsWireWriter writer) => writer.WriteBytes(Data);

    public override string ToString()
        => Data.Length == 0 ? "\\# 0" : $"\\# {Data.Length.ToString(CultureInfo.InvariantCulture)} {Convert.ToHexString(Data)}";
}

/// <summary>One token of presentation-format text.</summary>
public readonly struct PresentationToken
{
    /// <summary>A token with backslash escapes intact and without enclosing quotation marks.</summary>
    /// <param name="quoted">True if the text was in quotation marks.</param>
    public PresentationToken(string text, bool quoted)
    {
        Text = text;
        Quoted = quoted;
    }

    /// <summary>The token text with backslash escapes intact and without enclosing quotation marks.</summary>
    public string Text { get; }
    public bool Quoted { get; }

    /// <summary>The token as octets: "\DDD" and "\X" escapes decoded, other characters as UTF-8.</summary>
    public byte[] GetBytes() => PresentationText.Unescape(Text);

    /// <summary>
    /// Splits zone-file text into tokens. White space separates tokens, parentheses are ignored,
    /// a semicolon starts a comment, and quotation marks group text.
    /// </summary>
    public static List<PresentationToken> Tokenize(string text)
    {
        var tokens = new List<PresentationToken>(8);
        Tokenize(text.AsSpan(), tokens);
        return tokens;
    }

    private static string InternCommonToken(ReadOnlySpan<char> span) => span.Length switch
    {
        1 => span[0] switch
        {
            'A' => "A",
            '@' => "@",
            _ => span.ToString(),
        },
        2 => span switch
        {
            "IN" => "IN",
            "NS" => "NS",
            "MX" => "MX",
            "DS" => "DS",
            _ => span.ToString(),
        },
        3 => span switch
        {
            "TXT" => "TXT",
            "SOA" => "SOA",
            "PTR" => "PTR",
            "SRV" => "SRV",
            "CAA" => "CAA",
            _ => span.ToString(),
        },
        4 => span switch
        {
            "AAAA" => "AAAA",
            "NSEC" => "NSEC",
            "SVCB" => "SVCB",
            _ => span.ToString(),
        },
        5 => span switch
        {
            "CNAME" => "CNAME",
            "HTTPS" => "HTTPS",
            "RRSIG" => "RRSIG",
            "NSEC3" => "NSEC3",
            _ => span.ToString(),
        },
        _ => span.ToString(),
    };

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveInlining)]
    private static bool IsTokenSpace(char c) => c is ' ' or '\t' or '\r' or '\n' || (c > '\x7F' && char.IsWhiteSpace(c));

    /// <summary>
    /// Splits zone-file text into tokens, appending them to <paramref name="tokens"/>.
    /// </summary>
    public static void Tokenize(ReadOnlySpan<char> text, List<PresentationToken> tokens)
    {
        StringBuilder? sb = null;
        int i = 0;
        int len = text.Length;
        while (i < len)
        {
            char c = text[i];
            if (IsTokenSpace(c) || c is '(' or ')')
            {
                i++;
                continue;
            }
            if (c == ';')
            {
                int nl = text[i..].IndexOf('\n');
                if (nl < 0) break;
                i += nl + 1;
                continue;
            }
            if (c == '"')
            {
                i++;
                int qStart = i;
                while (i < len)
                {
                    int next = text[i..].IndexOfAny('"', '\\');
                    if (next < 0) { i = len; break; }
                    i += next;
                    if (text[i] == '"') break;
                    i += (i + 1 < len) ? 2 : 1;
                }
                if (i >= len) DnsFormatException.Throw("Unterminated quotation mark.");
                tokens.Add(new PresentationToken(text.Slice(qStart, i - qStart).ToString(), true));
                i++;
                continue;
            }
            int tokStart = i;
            bool hasQuote = false;
            while (i < len)
            {
                c = text[i];
                if (c == '"')
                {
                    hasQuote = true;
                    break;
                }
                if (IsTokenSpace(c) || c is '(' or ')' or ';') break;
                if (c == '\\' && i + 1 < len) i += 2;
                else i++;
            }
            if (!hasQuote)
            {
                tokens.Add(new PresentationToken(InternCommonToken(text.Slice(tokStart, i - tokStart)), false));
                continue;
            }
            sb ??= new StringBuilder(64);
            sb.Clear();
            sb.Append(text.Slice(tokStart, i - tokStart));
            while (i < len)
            {
                c = text[i];
                if (c == '"')
                {
                    i++;
                    while (i < len && text[i] != '"')
                    {
                        if (text[i] == '\\' && i + 1 < len) sb.Append(text[i++]);
                        sb.Append(text[i++]);
                    }
                    if (i >= len) DnsFormatException.Throw("Unterminated quotation mark.");
                    i++;
                    continue;
                }
                if (IsTokenSpace(c) || c is '(' or ')' or ';') break;
                if (c == '\\' && i + 1 < len) sb.Append(text[i++]);
                sb.Append(text[i++]);
            }
            tokens.Add(new PresentationToken(sb.ToString(), false));
        }
    }
}

/// <summary>Helpers for presentation-format text.</summary>
public static class PresentationText
{
    /// <summary>Appends octets as a quoted character-string with RFC 1035 escapes.</summary>
    public static StringBuilder AppendQuoted(StringBuilder sb, ReadOnlySpan<byte> value)
    {
        sb.Append('"');
        foreach (byte b in value)
        {
            if (b is (byte)'"' or (byte)'\\') sb.Append('\\').Append((char)b);
            else if (b is < 0x20 or > 0x7E) sb.Append('\\').Append((char)('0' + b / 100)).Append((char)('0' + b / 10 % 10)).Append((char)('0' + b % 10));
            else sb.Append((char)b);
        }
        return sb.Append('"');
    }

    public static string Quote(ReadOnlySpan<byte> value) => AppendQuoted(new StringBuilder(value.Length + 2), value).ToString();

    /// <summary>Decodes "\DDD" and "\X" escapes. Characters above U+007F are encoded as UTF-8.</summary>
    public static byte[] Unescape(string text)
    {
        if (!text.Contains('\\') && Ascii.IsValid(text)) return Encoding.ASCII.GetBytes(text);
        var bytes = new List<byte>(text.Length);
        Span<byte> utf8 = stackalloc byte[4];
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (c == '\\' && i + 1 < text.Length)
            {
                if (i + 3 < text.Length && char.IsAsciiDigit(text[i + 1]) && char.IsAsciiDigit(text[i + 2]) && char.IsAsciiDigit(text[i + 3]))
                {
                    int value = (text[i + 1] - '0') * 100 + (text[i + 2] - '0') * 10 + (text[i + 3] - '0');
                    if (value > 255) DnsFormatException.Throw("An escape value exceeds 255.");
                    bytes.Add((byte)value);
                    i += 3;
                    continue;
                }
                c = text[++i];
            }
            if (c < 0x80) bytes.Add((byte)c);
            else if (char.IsHighSurrogate(c) && i + 1 < text.Length && char.IsLowSurrogate(text[i + 1]))
            {
                int n = new Rune(c, text[++i]).EncodeToUtf8(utf8);
                for (int k = 0; k < n; k++) bytes.Add(utf8[k]);
            }
            else if (Rune.TryCreate(c, out Rune rune))
            {
                int n = rune.EncodeToUtf8(utf8);
                for (int k = 0; k < n; k++) bytes.Add(utf8[k]);
            }
        }
        return bytes.ToArray();
    }

    private const string Base32HexAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUV";

    /// <summary>Base32 with the extended hex alphabet and without padding (RFC 4648 section 7), as NSEC3 uses it.</summary>
    public static string ToBase32Hex(ReadOnlySpan<byte> data)
    {
        var sb = new StringBuilder((data.Length * 8 + 4) / 5);
        int buffer = 0, bits = 0;
        foreach (byte b in data)
        {
            buffer = (buffer << 8) | b;
            bits += 8;
            while (bits >= 5)
            {
                sb.Append(Base32HexAlphabet[(buffer >> (bits - 5)) & 31]);
                bits -= 5;
            }
        }
        if (bits > 0) sb.Append(Base32HexAlphabet[(buffer << (5 - bits)) & 31]);
        return sb.ToString();
    }

    public static byte[] FromBase32Hex(ReadOnlySpan<char> text)
    {
        text = text.TrimEnd('=');
        byte[] result = new byte[text.Length * 5 / 8];
        int buffer = 0, bits = 0, w = 0;
        foreach (char raw in text)
        {
            char c = char.ToUpperInvariant(raw);
            int v = c is >= '0' and <= '9' ? c - '0' : c is >= 'A' and <= 'V' ? c - 'A' + 10 : -1;
            if (v < 0) DnsFormatException.Throw("Invalid base32hex character.");
            buffer = (buffer << 5) | v;
            bits += 5;
            if (bits >= 8)
            {
                result[w++] = (byte)(buffer >> (bits - 8));
                bits -= 8;
            }
        }
        return result;
    }
}

/// <summary>Strict parsing of IP addresses in presentation format.</summary>
internal static class AddressText
{
    /// <summary>
    /// Parses an address of one family. IPv4 is exactly four decimal numbers without leading zeros: the shorthand,
    /// octal, and hexadecimal forms that <see cref="System.Net.IPAddress"/> accepts are not valid in a zone file.
    /// IPv6 has no brackets, port, prefix length, or scope.
    /// </summary>
    public static bool TryParse(ReadOnlySpan<char> text, System.Net.Sockets.AddressFamily family, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out System.Net.IPAddress? address)
    {
        address = null;
        if (family == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            Span<byte> bytes = stackalloc byte[4];
            int part = 0, digits = 0, value = 0;
            foreach (char c in text)
            {
                if (c == '.')
                {
                    if (digits == 0 || part == 3) return false;
                    bytes[part++] = (byte)value;
                    digits = 0;
                    value = 0;
                }
                else if (char.IsAsciiDigit(c))
                {
                    if (digits > 0 && value == 0) return false;
                    value = value * 10 + (c - '0');
                    digits++;
                    if (value > 255) return false;
                }
                else return false;
            }
            if (part != 3 || digits == 0) return false;
            bytes[3] = (byte)value;
            address = new System.Net.IPAddress(bytes);
            return true;
        }
        if (family != System.Net.Sockets.AddressFamily.InterNetworkV6 || text.IndexOfAny("[]%/") >= 0 || !text.Contains(':')) return false;
        if (!System.Net.IPAddress.TryParse(text, out System.Net.IPAddress? parsed) || parsed.AddressFamily != family) return false;
        address = parsed;
        return true;
    }

    /// <exception cref="DnsFormatException">The text is not an address of the family.</exception>
    public static System.Net.IPAddress Parse(ReadOnlySpan<char> text, System.Net.Sockets.AddressFamily family)
    {
        if (!TryParse(text, family, out System.Net.IPAddress? address))
            DnsFormatException.Throw($"'{text}' is not a valid {(family == System.Net.Sockets.AddressFamily.InterNetwork ? "IPv4" : "IPv6")} address.");
        return address!;
    }
}

/// <summary>A cursor over presentation tokens with typed read methods.</summary>
internal struct TokenCursor
{
    private readonly List<PresentationToken> _tokens;
    private readonly DnsName? _origin;
    private int _index;

    /// <param name="origin">The origin of a zone file for relative names, or null: each name is complete.</param>
    public TokenCursor(List<PresentationToken> tokens, int start, DnsName? origin = null)
    {
        _tokens = tokens;
        _index = start;
        _origin = origin;
    }

    public readonly bool HasMore => _index < _tokens.Count;
    public readonly int Remaining => _tokens.Count - _index;
    public readonly PresentationToken Peek() => _tokens[_index];

    public PresentationToken Next()
    {
        if (_index >= _tokens.Count) DnsFormatException.Throw("The record data is incomplete.");
        return _tokens[_index++];
    }

    public int NextInt(long min, long max)
    {
        string t = Next().Text;
        if (!long.TryParse(t, NumberStyles.None, CultureInfo.InvariantCulture, out long v) || v < min || v > max)
            DnsFormatException.Throw($"'{t}' is not a number in the range {min} to {max}.");
        return (int)v;
    }

    public byte NextByte() => (byte)NextInt(0, 255);
    public ushort NextUInt16() => (ushort)NextInt(0, 65535);

    public uint NextUInt32()
    {
        string t = Next().Text;
        if (!uint.TryParse(t, NumberStyles.None, CultureInfo.InvariantCulture, out uint v)) DnsFormatException.Throw($"'{t}' is not a 32-bit number.");
        return v;
    }

    public ulong NextUInt64()
    {
        string t = Next().Text;
        if (!ulong.TryParse(t, NumberStyles.None, CultureInfo.InvariantCulture, out ulong v)) DnsFormatException.Throw($"'{t}' is not a number.");
        return v;
    }

    /// <summary>
    /// A number of seconds. For a zone file (the cursor has an origin) the units of BIND are accepted: "3600", "1h",
    /// "1d12h". Outside a zone file the presentation format has only the plain number.
    /// </summary>
    public uint NextTimer()
    {
        if (_origin is null) return NextUInt32();
        string t = Next().Text;
        if (!DnsMnemonics.TryParseTtl(t, out uint v)) DnsFormatException.Throw($"'{t}' is not a time in seconds.");
        return v;
    }

    public DnsName NextName() => _origin is { } origin ? DnsName.Parse(Next().Text, origin) : DnsName.Parse(Next().Text);

    public System.Net.IPAddress NextAddress(System.Net.Sockets.AddressFamily family) => AddressText.Parse(Next().Text, family);

    /// <summary>All remaining tokens joined without separators: for base64 and hex data that white space can split.</summary>
    public string RestConcatenated()
    {
        if (_index >= _tokens.Count) return "";
        if (_index == _tokens.Count - 1) return _tokens[_index++].Text;
        var sb = new StringBuilder();
        while (_index < _tokens.Count) sb.Append(_tokens[_index++].Text);
        return sb.ToString();
    }
}
