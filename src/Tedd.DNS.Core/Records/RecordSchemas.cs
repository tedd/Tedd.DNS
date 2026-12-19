using System.Collections.Frozen;
using System.Text;
using K = Tedd.DNS.DnsFieldKind;
using T = Tedd.DNS.DnsRecordType;

namespace Tedd.DNS;

/// <summary>The field schemas of all record types that are a fixed sequence of fields.</summary>
internal static class DnsRecordSchemas
{
    internal static FrozenDictionary<T, DnsRecordSchema> Build()
    {
        var d = new Dictionary<T, DnsRecordSchema>();
        void Add(T type, Func<DnsRecordSchema, object[], StructuredRecordData>? factory, params (string, K)[] fields)
            => d.Add(type, new DnsRecordSchema(type, fields, factory));

        // RFC 1035 and other early types.
        Add(T.NULL, null, ("Data", K.Hex));
        Add(T.WKS, null, ("Address", K.IPv4), ("Protocol", K.UInt8), ("Bitmap", K.Hex));
        Add(T.HINFO, (s, v) => new HinfoRecordData(s, v), ("Cpu", K.CharString), ("Os", K.CharString));
        Add(T.MINFO, null, ("ResponsibleMailbox", K.Name), ("ErrorMailbox", K.Name));
        Add(T.RP, null, ("Mailbox", K.NameUncompressed), ("TextName", K.NameUncompressed));
        Add(T.AFSDB, null, ("Subtype", K.UInt16), ("Hostname", K.NameUncompressed));
        Add(T.X25, null, ("PsdnAddress", K.CharString));
        Add(T.ISDN, null, ("Address", K.CharStrings));
        Add(T.RT, null, ("Preference", K.UInt16), ("IntermediateHost", K.NameUncompressed));
        Add(T.NSAP, null, ("Address", K.Hex));
        Add(T.PX, null, ("Preference", K.UInt16), ("Map822", K.NameUncompressed), ("MapX400", K.NameUncompressed));
        Add(T.GPOS, null, ("Longitude", K.CharString), ("Latitude", K.CharString), ("Altitude", K.CharString));
        Add(T.NXT, null, ("NextDomain", K.NameUncompressed), ("Bitmap", K.Hex));
        Add(T.EID, null, ("EndpointIdentifier", K.Hex));
        Add(T.NIMLOC, null, ("Locator", K.Hex));
        Add(T.ATMA, null, ("Address", K.Hex));
        Add(T.NAPTR, (s, v) => new NaptrRecordData(s, v), ("Order", K.UInt16), ("Preference", K.UInt16), ("Flags", K.CharString),
            ("Services", K.CharString), ("Regexp", K.CharString), ("Replacement", K.NameUncompressed));
        Add(T.KX, null, ("Preference", K.UInt16), ("Exchanger", K.NameUncompressed));
        Add(T.CERT, null, ("CertificateType", K.UInt16), ("KeyTag", K.UInt16), ("Algorithm", K.UInt8), ("Certificate", K.Base64));
        Add(T.A6, null, ("Data", K.Hex));
        Add(T.SINK, null, ("Data", K.Hex));
        Add(T.UINFO, null, ("Data", K.Hex));
        Add(T.UID, null, ("Data", K.Hex));
        Add(T.GID, null, ("Data", K.Hex));
        Add(T.UNSPEC, null, ("Data", K.Hex));

        // DNSSEC.
        foreach (T t in new[] { T.DS, T.CDS, T.DLV, T.TA })
            Add(t, (s, v) => new DsRecordData(s, v), ("KeyTag", K.UInt16), ("Algorithm", K.UInt8), ("DigestType", K.UInt8), ("Digest", K.Hex));
        foreach (T t in new[] { T.DNSKEY, T.CDNSKEY, T.KEY, T.RKEY })
            Add(t, (s, v) => new DnsKeyRecordData(s, v), ("Flags", K.UInt16), ("Protocol", K.UInt8), ("Algorithm", K.UInt8), ("PublicKey", K.Base64));
        foreach (T t in new[] { T.RRSIG, T.SIG })
            Add(t, (s, v) => new RrsigRecordData(s, v), ("TypeCovered", K.RecordType), ("Algorithm", K.UInt8), ("Labels", K.UInt8),
                ("OriginalTtl", K.UInt32), ("Expiration", K.Timestamp), ("Inception", K.Timestamp), ("KeyTag", K.UInt16),
                ("SignerName", K.NameUncompressed), ("Signature", K.Base64));
        Add(T.NSEC, (s, v) => new NsecRecordData(s, v), ("NextDomain", K.NameUncompressed), ("Types", K.TypeBitmap));
        Add(T.NSEC3, (s, v) => new Nsec3RecordData(s, v), ("HashAlgorithm", K.UInt8), ("Flags", K.UInt8), ("Iterations", K.UInt16),
            ("Salt", K.HexLength8), ("NextHashedOwner", K.Base32HexLength8), ("Types", K.TypeBitmap));
        Add(T.NSEC3PARAM, (s, v) => new Nsec3ParamRecordData(s, v), ("HashAlgorithm", K.UInt8), ("Flags", K.UInt8), ("Iterations", K.UInt16), ("Salt", K.HexLength8));
        Add(T.CSYNC, null, ("Serial", K.UInt32), ("Flags", K.UInt16), ("Types", K.TypeBitmap));
        Add(T.ZONEMD, null, ("Serial", K.UInt32), ("Scheme", K.UInt8), ("HashAlgorithm", K.UInt8), ("Digest", K.Hex));
        Add(T.DSYNC, null, ("RecordType", K.RecordType), ("Scheme", K.UInt8), ("Port", K.UInt16), ("Target", K.NameUncompressed));

        // Security and identity.
        Add(T.SSHFP, (s, v) => new SshfpRecordData(s, v), ("Algorithm", K.UInt8), ("FingerprintType", K.UInt8), ("Fingerprint", K.Hex));
        foreach (T t in new[] { T.TLSA, T.SMIMEA })
            Add(t, (s, v) => new TlsaRecordData(s, v), ("CertificateUsage", K.UInt8), ("Selector", K.UInt8), ("MatchingType", K.UInt8), ("CertificateData", K.Hex));
        Add(T.DHCID, null, ("Data", K.Base64));
        Add(T.OPENPGPKEY, null, ("PublicKey", K.Base64));
        Add(T.TALINK, null, ("Previous", K.NameUncompressed), ("Next", K.NameUncompressed));
        Add(T.CAA, (s, v) => new CaaRecordData(s, v), ("Flags", K.UInt8), ("Tag", K.Tag), ("Value", K.Text));
        Add(T.URI, (s, v) => new UriRecordData(s, v), ("Priority", K.UInt16), ("Weight", K.UInt16), ("Target", K.Text));
        Add(T.DOA, null, ("Enterprise", K.UInt32), ("DoaType", K.UInt32), ("Location", K.UInt8), ("MediaType", K.CharString), ("Data", K.Base64));

        // Identifier-locator and hardware addresses.
        Add(T.NID, null, ("Preference", K.UInt16), ("NodeId", K.UInt64Hex));
        Add(T.L32, null, ("Preference", K.UInt16), ("Locator", K.IPv4));
        Add(T.L64, null, ("Preference", K.UInt16), ("Locator", K.UInt64Hex));
        Add(T.LP, null, ("Preference", K.UInt16), ("Fqdn", K.NameUncompressed));
        Add(T.EUI48, null, ("Address", K.Eui48));
        Add(T.EUI64, null, ("Address", K.Eui64));
        Add(T.IPN, null, ("NodeNumber", K.UInt64));

        // Transaction security.
        Add(T.TKEY, null, ("Algorithm", K.NameUncompressed), ("Inception", K.UInt32), ("Expiration", K.UInt32), ("Mode", K.UInt16),
            ("Error", K.UInt16), ("Key", K.HexLength16), ("OtherData", K.HexLength16));
        Add(T.TSIG, (s, v) => new TsigRecordData(s, v), ("Algorithm", K.NameUncompressed), ("TimeSigned", K.UInt48), ("Fudge", K.UInt16),
            ("Mac", K.Base64Length16), ("OriginalId", K.UInt16), ("Error", K.UInt16), ("OtherData", K.Base64Length16));

        return d.ToFrozenDictionary();
    }
}

/// <summary>DS, CDS, DLV, TA: a digest of a DNSKEY (RFC 4034).</summary>
public sealed class DsRecordData : StructuredRecordData
{
    internal DsRecordData(DnsRecordSchema schema, object[] values) : base(schema, values) { }

    public DsRecordData(ushort keyTag, DnssecAlgorithm algorithm, DnssecDigestType digestType, byte[] digest, DnsRecordType type = DnsRecordType.DS)
        : base(DnsRecordSchema.Get(type), [keyTag, (byte)algorithm, (byte)digestType, digest]) { }

    public ushort KeyTag => Get<ushort>(0);
    public DnssecAlgorithm Algorithm => (DnssecAlgorithm)Get<byte>(1);
    public DnssecDigestType DigestType => (DnssecDigestType)Get<byte>(2);
    public byte[] Digest => Get<byte[]>(3);
}

/// <summary>DNSKEY, CDNSKEY, KEY, RKEY: a public key (RFC 4034).</summary>
public sealed class DnsKeyRecordData : StructuredRecordData
{
    /// <summary>Flags bit: the key signs zone data.</summary>
    public const ushort ZoneKeyFlag = 0x0100;
    /// <summary>Flags bit: the key is a secure entry point (key-signing key).</summary>
    public const ushort SecureEntryPointFlag = 0x0001;
    /// <summary>Flags bit: the key is revoked (RFC 5011).</summary>
    public const ushort RevokeFlag = 0x0080;

    internal DnsKeyRecordData(DnsRecordSchema schema, object[] values) : base(schema, values) { }

    public DnsKeyRecordData(ushort flags, DnssecAlgorithm algorithm, byte[] publicKey, byte protocol = 3, DnsRecordType type = DnsRecordType.DNSKEY)
        : base(DnsRecordSchema.Get(type), [flags, protocol, (byte)algorithm, publicKey]) { }

    public ushort Flags => Get<ushort>(0);
    public byte Protocol => Get<byte>(1);
    public DnssecAlgorithm Algorithm => (DnssecAlgorithm)Get<byte>(2);
    public byte[] PublicKey => Get<byte[]>(3);
    public bool IsZoneKey => (Flags & ZoneKeyFlag) != 0;
    public bool IsSecureEntryPoint => (Flags & SecureEntryPointFlag) != 0;
    public bool IsRevoked => (Flags & RevokeFlag) != 0;

    private int _keyTag = -1;

    /// <summary>The key tag (RFC 4034 appendix B).</summary>
    public ushort KeyTag
    {
        get
        {
            if (_keyTag < 0) _keyTag = Dnssec.ComputeKeyTag(Flags, Protocol, Algorithm, PublicKey);
            return (ushort)_keyTag;
        }
    }
}

/// <summary>RRSIG, SIG: a signature over a record set (RFC 4034).</summary>
public sealed class RrsigRecordData : StructuredRecordData
{
    internal RrsigRecordData(DnsRecordSchema schema, object[] values) : base(schema, values) { }

    public RrsigRecordData(DnsRecordType typeCovered, DnssecAlgorithm algorithm, byte labels, uint originalTtl, uint expiration, uint inception,
        ushort keyTag, DnsName signerName, byte[] signature)
        : base(DnsRecordSchema.Get(DnsRecordType.RRSIG), [typeCovered, (byte)algorithm, labels, originalTtl, expiration, inception, keyTag, signerName, signature]) { }

    public DnsRecordType TypeCovered => Get<DnsRecordType>(0);
    public DnssecAlgorithm Algorithm => (DnssecAlgorithm)Get<byte>(1);
    public byte Labels => Get<byte>(2);
    public uint OriginalTtl => Get<uint>(3);
    /// <summary>Seconds since 1970, modulo 2^32 (serial number arithmetic).</summary>
    public uint Expiration => Get<uint>(4);
    public uint Inception => Get<uint>(5);
    public ushort KeyTag => Get<ushort>(6);
    public DnsName SignerName => Get<DnsName>(7);
    public byte[] Signature => Get<byte[]>(8);
}

/// <summary>NSEC: authenticated denial of existence (RFC 4034).</summary>
public sealed class NsecRecordData : StructuredRecordData
{
    internal NsecRecordData(DnsRecordSchema schema, object[] values) : base(schema, values) { }

    public NsecRecordData(DnsName nextDomain, params DnsRecordType[] types) : base(DnsRecordSchema.Get(DnsRecordType.NSEC), [nextDomain, types]) { }

    public DnsName NextDomain => Get<DnsName>(0);
    public DnsRecordType[] Types => Get<DnsRecordType[]>(1);
}

/// <summary>NSEC3: hashed authenticated denial of existence (RFC 5155).</summary>
public sealed class Nsec3RecordData : StructuredRecordData
{
    internal Nsec3RecordData(DnsRecordSchema schema, object[] values) : base(schema, values) { }

    public Nsec3RecordData(byte hashAlgorithm, byte flags, ushort iterations, byte[] salt, byte[] nextHashedOwner, params DnsRecordType[] types)
        : base(DnsRecordSchema.Get(DnsRecordType.NSEC3), [hashAlgorithm, flags, iterations, salt, nextHashedOwner, types]) { }

    public byte HashAlgorithm => Get<byte>(0);
    public byte Flags => Get<byte>(1);
    public bool OptOut => (Flags & 1) != 0;
    public ushort Iterations => Get<ushort>(2);
    public byte[] Salt => Get<byte[]>(3);
    public byte[] NextHashedOwner => Get<byte[]>(4);
    public DnsRecordType[] Types => Get<DnsRecordType[]>(5);
}

/// <summary>NSEC3PARAM: the NSEC3 parameters of a zone (RFC 5155).</summary>
public sealed class Nsec3ParamRecordData : StructuredRecordData
{
    internal Nsec3ParamRecordData(DnsRecordSchema schema, object[] values) : base(schema, values) { }

    public Nsec3ParamRecordData(byte hashAlgorithm, byte flags, ushort iterations, byte[] salt)
        : base(DnsRecordSchema.Get(DnsRecordType.NSEC3PARAM), [hashAlgorithm, flags, iterations, salt]) { }

    public byte HashAlgorithm => Get<byte>(0);
    public byte Flags => Get<byte>(1);
    public ushort Iterations => Get<ushort>(2);
    public byte[] Salt => Get<byte[]>(3);
}

/// <summary>TLSA, SMIMEA: a certificate association (RFC 6698, RFC 8162).</summary>
public sealed class TlsaRecordData : StructuredRecordData
{
    internal TlsaRecordData(DnsRecordSchema schema, object[] values) : base(schema, values) { }

    public TlsaRecordData(byte certificateUsage, byte selector, byte matchingType, byte[] certificateData, DnsRecordType type = DnsRecordType.TLSA)
        : base(DnsRecordSchema.Get(type), [certificateUsage, selector, matchingType, certificateData]) { }

    public byte CertificateUsage => Get<byte>(0);
    public byte Selector => Get<byte>(1);
    public byte MatchingType => Get<byte>(2);
    public byte[] CertificateData => Get<byte[]>(3);
}

/// <summary>SSHFP: an SSH public key fingerprint (RFC 4255).</summary>
public sealed class SshfpRecordData : StructuredRecordData
{
    internal SshfpRecordData(DnsRecordSchema schema, object[] values) : base(schema, values) { }

    public SshfpRecordData(byte algorithm, byte fingerprintType, byte[] fingerprint)
        : base(DnsRecordSchema.Get(DnsRecordType.SSHFP), [algorithm, fingerprintType, fingerprint]) { }

    public byte Algorithm => Get<byte>(0);
    public byte FingerprintType => Get<byte>(1);
    public byte[] Fingerprint => Get<byte[]>(2);
}

/// <summary>CAA: certification authority authorization (RFC 8659).</summary>
public sealed class CaaRecordData : StructuredRecordData
{
    internal CaaRecordData(DnsRecordSchema schema, object[] values) : base(schema, values) { }

    public CaaRecordData(byte flags, string tag, string value)
        : base(DnsRecordSchema.Get(DnsRecordType.CAA), [flags, Encoding.ASCII.GetBytes(tag), Encoding.UTF8.GetBytes(value)]) { }

    public byte Flags => Get<byte>(0);
    public bool IsCritical => (Flags & 0x80) != 0;
    public string Tag => Encoding.ASCII.GetString(Get<byte[]>(1));
    public string Value => Encoding.UTF8.GetString(Get<byte[]>(2));
}

/// <summary>NAPTR: naming authority pointer (RFC 3403).</summary>
public sealed class NaptrRecordData : StructuredRecordData
{
    internal NaptrRecordData(DnsRecordSchema schema, object[] values) : base(schema, values) { }

    public NaptrRecordData(ushort order, ushort preference, string flags, string services, string regexp, DnsName replacement)
        : base(DnsRecordSchema.Get(DnsRecordType.NAPTR), [order, preference, Encoding.UTF8.GetBytes(flags), Encoding.UTF8.GetBytes(services), Encoding.UTF8.GetBytes(regexp), replacement]) { }

    public ushort Order => Get<ushort>(0);
    public ushort Preference => Get<ushort>(1);
    public string Flags => Encoding.UTF8.GetString(Get<byte[]>(2));
    public string Services => Encoding.UTF8.GetString(Get<byte[]>(3));
    public string Regexp => Encoding.UTF8.GetString(Get<byte[]>(4));
    public DnsName Replacement => Get<DnsName>(5);
}

/// <summary>URI: a uniform resource identifier (RFC 7553).</summary>
public sealed class UriRecordData : StructuredRecordData
{
    internal UriRecordData(DnsRecordSchema schema, object[] values) : base(schema, values) { }

    public UriRecordData(ushort priority, ushort weight, string target)
        : base(DnsRecordSchema.Get(DnsRecordType.URI), [priority, weight, Encoding.UTF8.GetBytes(target)]) { }

    public ushort Priority => Get<ushort>(0);
    public ushort Weight => Get<ushort>(1);
    public string Target => Encoding.UTF8.GetString(Get<byte[]>(2));
}

/// <summary>HINFO: host information. Also the content of a minimal ANY response (RFC 8482).</summary>
public sealed class HinfoRecordData : StructuredRecordData
{
    internal HinfoRecordData(DnsRecordSchema schema, object[] values) : base(schema, values) { }

    public HinfoRecordData(string cpu, string os)
        : base(DnsRecordSchema.Get(DnsRecordType.HINFO), [Encoding.UTF8.GetBytes(cpu), Encoding.UTF8.GetBytes(os)]) { }

    public string Cpu => Encoding.UTF8.GetString(Get<byte[]>(0));
    public string Os => Encoding.UTF8.GetString(Get<byte[]>(1));
}

/// <summary>TSIG: a transaction signature (RFC 8945).</summary>
public sealed class TsigRecordData : StructuredRecordData
{
    internal TsigRecordData(DnsRecordSchema schema, object[] values) : base(schema, values) { }

    public TsigRecordData(DnsName algorithm, ulong timeSigned, ushort fudge, byte[] mac, ushort originalId, ushort error, byte[] otherData)
        : base(DnsRecordSchema.Get(DnsRecordType.TSIG), [algorithm, timeSigned, fudge, mac, originalId, error, otherData]) { }

    public DnsName Algorithm => Get<DnsName>(0);
    public ulong TimeSigned => Get<ulong>(1);
    public ushort Fudge => Get<ushort>(2);
    public byte[] Mac => Get<byte[]>(3);
    public ushort OriginalId => Get<ushort>(4);
    public ushort Error => Get<ushort>(5);
    public byte[] OtherData => Get<byte[]>(6);
}
