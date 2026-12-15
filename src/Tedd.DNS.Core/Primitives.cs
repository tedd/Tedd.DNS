using System.Buffers.Binary;
using System.Collections.Frozen;
using System.Globalization;
using System.Runtime.CompilerServices;

namespace Tedd.DNS;

/// <summary>Resource record TYPE and QTYPE values (IANA DNS parameters registry).</summary>
public enum DnsRecordType : ushort
{
    None = 0,
    A = 1, NS = 2, MD = 3, MF = 4, CNAME = 5, SOA = 6, MB = 7, MG = 8, MR = 9, NULL = 10,
    WKS = 11, PTR = 12, HINFO = 13, MINFO = 14, MX = 15, TXT = 16, RP = 17, AFSDB = 18, X25 = 19, ISDN = 20,
    RT = 21, NSAP = 22, NSAPPTR = 23, SIG = 24, KEY = 25, PX = 26, GPOS = 27, AAAA = 28, LOC = 29, NXT = 30,
    EID = 31, NIMLOC = 32, SRV = 33, ATMA = 34, NAPTR = 35, KX = 36, CERT = 37, A6 = 38, DNAME = 39, SINK = 40,
    OPT = 41, APL = 42, DS = 43, SSHFP = 44, IPSECKEY = 45, RRSIG = 46, NSEC = 47, DNSKEY = 48, DHCID = 49, NSEC3 = 50,
    NSEC3PARAM = 51, TLSA = 52, SMIMEA = 53, HIP = 55, NINFO = 56, RKEY = 57, TALINK = 58, CDS = 59, CDNSKEY = 60,
    OPENPGPKEY = 61, CSYNC = 62, ZONEMD = 63, SVCB = 64, HTTPS = 65, DSYNC = 66,
    SPF = 99, UINFO = 100, UID = 101, GID = 102, UNSPEC = 103, NID = 104, L32 = 105, L64 = 106, LP = 107,
    EUI48 = 108, EUI64 = 109, NXNAME = 128,
    TKEY = 249, TSIG = 250, IXFR = 251, AXFR = 252, MAILB = 253, MAILA = 254, ANY = 255,
    URI = 256, CAA = 257, AVC = 258, DOA = 259, AMTRELAY = 260, RESINFO = 261, WALLET = 262, CLA = 263, IPN = 264,
    TA = 32768, DLV = 32769,
}

/// <summary>Resource record CLASS and QCLASS values.</summary>
public enum DnsClass : ushort
{
    IN = 1, CS = 2, CH = 3, HS = 4, None = 254, Any = 255,
}

/// <summary>Header OPCODE values.</summary>
public enum DnsOpCode : byte
{
    Query = 0, InverseQuery = 1, Status = 2, Notify = 4, Update = 5, StatefulOperations = 6,
}

/// <summary>Response codes. Values above 15 need EDNS(0) or TSIG to carry the upper bits.</summary>
public enum DnsResponseCode : ushort
{
    NoError = 0, FormatError = 1, ServerFailure = 2, NameError = 3, NotImplemented = 4, Refused = 5,
    YXDomain = 6, YXRRSet = 7, NXRRSet = 8, NotAuth = 9, NotZone = 10, DsoTypeNotImplemented = 11,
    BadVersion = 16, BadKey = 17, BadTime = 18, BadMode = 19, BadName = 20, BadAlgorithm = 21, BadTruncation = 22, BadCookie = 23,
}

/// <summary>Header flag bits in the second 16-bit word of the header.</summary>
[Flags]
public enum DnsHeaderFlags : ushort
{
    None = 0,
    Response = 0x8000,
    AuthoritativeAnswer = 0x0400,
    Truncated = 0x0200,
    RecursionDesired = 0x0100,
    RecursionAvailable = 0x0080,
    Reserved = 0x0040,
    AuthenticData = 0x0020,
    CheckingDisabled = 0x0010,
}

/// <summary>Message sections.</summary>
public enum DnsSection : byte
{
    Question = 0, Answer = 1, Authority = 2, Additional = 3,
}

/// <summary>EDNS(0) option codes.</summary>
public enum EdnsOptionCode : ushort
{
    Llq = 1, UpdateLease = 2, Nsid = 3, Dau = 5, Dhu = 6, N3u = 7, ClientSubnet = 8, Expire = 9, Cookie = 10,
    TcpKeepalive = 11, Padding = 12, Chain = 13, KeyTag = 14, ExtendedError = 15, ClientTag = 16, ServerTag = 17,
    ReportChannel = 18, ZoneVersion = 19,
}

/// <summary>DNSSEC algorithm numbers.</summary>
public enum DnssecAlgorithm : byte
{
    RsaMd5 = 1, DiffieHellman = 2, Dsa = 3, RsaSha1 = 5, DsaNsec3Sha1 = 6, RsaSha1Nsec3Sha1 = 7, RsaSha256 = 8,
    RsaSha512 = 10, EccGost = 12, EcdsaP256Sha256 = 13, EcdsaP384Sha384 = 14, Ed25519 = 15, Ed448 = 16,
}

/// <summary>DS digest type numbers.</summary>
public enum DnssecDigestType : byte
{
    Sha1 = 1, Sha256 = 2, Gost = 3, Sha384 = 4,
}

/// <summary>Transport that carried a DNS message.</summary>
public enum DnsTransportProtocol : byte
{
    Udp = 0, Tcp = 1, Tls = 2, Https = 3,
}

/// <summary>Malformed DNS wire data or presentation text.</summary>
public sealed class DnsFormatException : FormatException
{
    public DnsFormatException(string message) : base(message) { }
    public DnsFormatException(string message, Exception inner) : base(message, inner) { }

    [System.Diagnostics.CodeAnalysis.DoesNotReturn]
    internal static void Throw(string message) => throw new DnsFormatException(message);
}

/// <summary>Mnemonic conversion for record types and classes, and times with the units of BIND.</summary>
public static class DnsMnemonics
{
    /// <summary>
    /// Parses a time in seconds, with the optional units of BIND: w (weeks), d (days), h (hours), m (minutes), s (seconds).
    /// "3600", "1h", "1H30M", and "1w2d" are valid. Case is ignored.
    /// </summary>
    public static bool TryParseTtl(ReadOnlySpan<char> text, out uint seconds)
    {
        seconds = 0;
        if (text.IsEmpty) return false;
        ulong total = 0, number = 0;
        bool hasDigit = false;
        foreach (char c in text)
        {
            if (char.IsAsciiDigit(c))
            {
                number = number * 10 + (uint)(c - '0');
                if (number > uint.MaxValue) return false;
                hasDigit = true;
                continue;
            }
            if (!hasDigit) return false;
            ulong unit = (c | 0x20) switch { 'w' => 604_800, 'd' => 86_400, 'h' => 3600, 'm' => 60, 's' => 1, _ => 0 };
            if (unit == 0) return false;
            total += number * unit;
            if (total > uint.MaxValue) return false;
            number = 0;
            hasDigit = false;
        }
        // A number without a unit at the end is a number of seconds.
        total += number;
        if (total > uint.MaxValue) return false;
        seconds = (uint)total;
        return true;
    }

    /// <summary>Returns the mnemonic (for example "AAAA"), or the RFC 3597 form "TYPE123" for an unassigned value.</summary>
    public static string ToMnemonic(this DnsRecordType type)
    {
        if (type == DnsRecordType.NSAPPTR) return "NSAP-PTR";
        if (type != DnsRecordType.None && Enum.IsDefined(type)) return type.ToString();
        return "TYPE" + ((ushort)type).ToString(System.Globalization.CultureInfo.InvariantCulture);
    }

    private static readonly FrozenDictionary<string, DnsRecordType> RecordTypeByName = BuildRecordTypeLookup();

    private static FrozenDictionary<string, DnsRecordType> BuildRecordTypeLookup()
    {
        var map = new Dictionary<string, DnsRecordType>(StringComparer.OrdinalIgnoreCase);
        foreach (DnsRecordType value in Enum.GetValues<DnsRecordType>())
        {
            if (value == DnsRecordType.None) continue;
            map[value.ToString()] = value;
        }
        map["NSAP-PTR"] = DnsRecordType.NSAPPTR;
        return map.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>Parses a mnemonic or the RFC 3597 form "TYPE123".</summary>
    public static bool TryParseRecordType(ReadOnlySpan<char> text, out DnsRecordType type)
    {
        type = DnsRecordType.None;
        if (text.IsEmpty) return false;
        if (RecordTypeByName.GetAlternateLookup<ReadOnlySpan<char>>().TryGetValue(text, out DnsRecordType parsed))
        {
            type = parsed;
            return true;
        }
        if (text.Length > 4 && text.StartsWith("TYPE", StringComparison.OrdinalIgnoreCase) && ushort.TryParse(text[4..], NumberStyles.None, null, out ushort n))
        {
            type = (DnsRecordType)n;
            return true;
        }
        return false;
    }

    public static string ToMnemonic(this DnsClass cls)
        => Enum.IsDefined(cls) ? (cls switch { DnsClass.None => "NONE", DnsClass.Any => "ANY", _ => cls.ToString() })
                               : "CLASS" + ((ushort)cls).ToString(CultureInfo.InvariantCulture);

    public static bool TryParseClass(ReadOnlySpan<char> text, out DnsClass cls)
    {
        cls = DnsClass.IN;
        if (text.Length == 2)
        {
            if (text.Equals("IN", StringComparison.OrdinalIgnoreCase)) { cls = DnsClass.IN; return true; }
            if (text.Equals("CH", StringComparison.OrdinalIgnoreCase)) { cls = DnsClass.CH; return true; }
            if (text.Equals("HS", StringComparison.OrdinalIgnoreCase)) { cls = DnsClass.HS; return true; }
            if (text.Equals("CS", StringComparison.OrdinalIgnoreCase)) { cls = DnsClass.CS; return true; }
            return false;
        }
        if (text.Length == 3 && text.Equals("ANY", StringComparison.OrdinalIgnoreCase)) { cls = DnsClass.Any; return true; }
        if (text.Length == 4 && text.Equals("NONE", StringComparison.OrdinalIgnoreCase)) { cls = DnsClass.None; return true; }
        if (text.Length > 5 && text.StartsWith("CLASS", StringComparison.OrdinalIgnoreCase) && ushort.TryParse(text[5..], NumberStyles.None, null, out ushort n))
        {
            cls = (DnsClass)n;
            return true;
        }
        return false;
    }

    public static string ToMnemonic(this DnsResponseCode code) => code switch
    {
        DnsResponseCode.NoError => "NOERROR",
        DnsResponseCode.FormatError => "FORMERR",
        DnsResponseCode.ServerFailure => "SERVFAIL",
        DnsResponseCode.NameError => "NXDOMAIN",
        DnsResponseCode.NotImplemented => "NOTIMP",
        DnsResponseCode.Refused => "REFUSED",
        DnsResponseCode.YXDomain => "YXDOMAIN",
        DnsResponseCode.YXRRSet => "YXRRSET",
        DnsResponseCode.NXRRSet => "NXRRSET",
        DnsResponseCode.NotAuth => "NOTAUTH",
        DnsResponseCode.NotZone => "NOTZONE",
        DnsResponseCode.BadVersion => "BADVERS",
        DnsResponseCode.BadCookie => "BADCOOKIE",
        _ => "RCODE" + ((ushort)code).ToString(System.Globalization.CultureInfo.InvariantCulture),
    };
}

/// <summary>The fixed 12-byte DNS message header.</summary>
public struct DnsHeader
{
    /// <summary>Header length in bytes.</summary>
    public const int Size = 12;

    private const ushort OpCodeMask = 0x7800;
    private const ushort RCodeMask = 0x000F;

    public ushort Id;
    /// <summary>The raw second header word: QR, OPCODE, AA, TC, RD, RA, Z, AD, CD, RCODE.</summary>
    public ushort RawFlags;
    public ushort QuestionCount;
    public ushort AnswerCount;
    public ushort AuthorityCount;
    public ushort AdditionalCount;

    public DnsHeaderFlags Flags
    {
        readonly get => (DnsHeaderFlags)(RawFlags & ~(OpCodeMask | RCodeMask));
        set => RawFlags = (ushort)((RawFlags & (OpCodeMask | RCodeMask)) | ((ushort)value & ~(OpCodeMask | RCodeMask)));
    }

    public readonly bool IsResponse => (RawFlags & (ushort)DnsHeaderFlags.Response) != 0;
    public readonly bool IsTruncated => (RawFlags & (ushort)DnsHeaderFlags.Truncated) != 0;

    public DnsOpCode OpCode
    {
        readonly get => (DnsOpCode)((RawFlags & OpCodeMask) >> 11);
        set => RawFlags = (ushort)((RawFlags & ~OpCodeMask) | (((ushort)value << 11) & OpCodeMask));
    }

    /// <summary>The low four bits of the response code. EDNS(0) carries the upper bits.</summary>
    public DnsResponseCode ResponseCode
    {
        readonly get => (DnsResponseCode)(RawFlags & RCodeMask);
        set => RawFlags = (ushort)((RawFlags & ~RCodeMask) | ((ushort)value & RCodeMask));
    }

    /// <summary>Reads a header. Returns false if fewer than 12 bytes are available.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryRead(ReadOnlySpan<byte> source, out DnsHeader header)
    {
        if (source.Length < Size)
        {
            header = default;
            return false;
        }
        header.Id = BinaryPrimitives.ReadUInt16BigEndian(source);
        header.RawFlags = BinaryPrimitives.ReadUInt16BigEndian(source[2..]);
        header.QuestionCount = BinaryPrimitives.ReadUInt16BigEndian(source[4..]);
        header.AnswerCount = BinaryPrimitives.ReadUInt16BigEndian(source[6..]);
        header.AuthorityCount = BinaryPrimitives.ReadUInt16BigEndian(source[8..]);
        header.AdditionalCount = BinaryPrimitives.ReadUInt16BigEndian(source[10..]);
        return true;
    }

    /// <summary>Writes the header to the first 12 bytes of <paramref name="destination"/>.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly void Write(Span<byte> destination)
    {
        BinaryPrimitives.WriteUInt16BigEndian(destination[10..], AdditionalCount);
        BinaryPrimitives.WriteUInt16BigEndian(destination, Id);
        BinaryPrimitives.WriteUInt16BigEndian(destination[2..], RawFlags);
        BinaryPrimitives.WriteUInt16BigEndian(destination[4..], QuestionCount);
        BinaryPrimitives.WriteUInt16BigEndian(destination[6..], AnswerCount);
        BinaryPrimitives.WriteUInt16BigEndian(destination[8..], AuthorityCount);
    }

    /// <summary>Reads the message identifier without a full header parse.</summary>
    public static ushort ReadId(ReadOnlySpan<byte> message) => BinaryPrimitives.ReadUInt16BigEndian(message);

    /// <summary>Overwrites the message identifier in place.</summary>
    public static void WriteId(Span<byte> message, ushort id) => BinaryPrimitives.WriteUInt16BigEndian(message, id);
}
