using System.Buffers;
using System.Security.Cryptography;

namespace Tedd.DNS;

/// <summary>The result of a signature verification.</summary>
public enum DnssecVerifyResult
{
    Valid,
    /// <summary>The signature does not match the data.</summary>
    InvalidSignature,
    /// <summary>The platform has no implementation of the algorithm. A validator treats the zone as insecure (RFC 4035 section 5.2).</summary>
    UnsupportedAlgorithm,
    /// <summary>The key does not match the algorithm, key tag, or signer of the signature, or is not a zone key.</summary>
    KeyMismatch,
    Expired,
    NotYetValid,
    /// <summary>The record set or the key material is malformed.</summary>
    Malformed,
}

/// <summary>DNSSEC primitives: key tags, DS digests, signature verification, and NSEC3 hashes (RFC 4034, RFC 5155, RFC 6605).</summary>
public static class Dnssec
{
    /// <summary>The key tag of DNSKEY RDATA (RFC 4034 appendix B).</summary>
    public static ushort ComputeKeyTag(ReadOnlySpan<byte> dnsKeyData)
    {
        uint sum = 0;
        for (int i = 0; i < dnsKeyData.Length; i++) sum += (i & 1) == 0 ? (uint)dnsKeyData[i] << 8 : dnsKeyData[i];
        sum += (sum >> 16) & 0xFFFF;
        return (ushort)sum;
    }

    /// <summary>The key tag of DNSKEY fields without serializing RDATA (RFC 4034 appendix B).</summary>
    public static ushort ComputeKeyTag(ushort flags, byte protocol, DnssecAlgorithm algorithm, ReadOnlySpan<byte> publicKey)
    {
        uint sum = flags + ((uint)protocol << 8) + (byte)algorithm;
        for (int i = 0; i < publicKey.Length; i++) sum += (i & 1) == 0 ? (uint)publicKey[i] << 8 : publicKey[i];
        sum += (sum >> 16) & 0xFFFF;
        return (ushort)sum;
    }

    /// <summary>True if this platform can verify signatures of the algorithm. Ed25519 and Ed448 are not available in the .NET base class library.</summary>
    public static bool IsSupported(DnssecAlgorithm algorithm) => algorithm is DnssecAlgorithm.RsaSha1 or DnssecAlgorithm.RsaSha1Nsec3Sha1
        or DnssecAlgorithm.RsaSha256 or DnssecAlgorithm.RsaSha512 or DnssecAlgorithm.EcdsaP256Sha256 or DnssecAlgorithm.EcdsaP384Sha384;

    public static bool IsSupported(DnssecDigestType digestType)
        => digestType is DnssecDigestType.Sha1 or DnssecDigestType.Sha256 or DnssecDigestType.Sha384;

    /// <summary>The DS digest of a DNSKEY: hash(owner name in canonical form | DNSKEY RDATA).</summary>
    public static byte[] ComputeDsDigest(DnsName owner, DnsKeyRecordData key, DnssecDigestType digestType)
    {
        int digestLength = digestType switch
        {
            DnssecDigestType.Sha1 => SHA1.HashSizeInBytes,
            DnssecDigestType.Sha256 => SHA256.HashSizeInBytes,
            DnssecDigestType.Sha384 => SHA384.HashSizeInBytes,
            _ => throw new NotSupportedException($"DS digest type {(byte)digestType} is not supported."),
        };
        byte[] result = new byte[digestLength];
        ComputeDsDigest(owner, key, digestType, result);
        return result;
    }

    private static int ComputeDsDigest(DnsName owner, DnsKeyRecordData key, DnssecDigestType digestType, Span<byte> destination)
    {
        byte[] publicKey = key.PublicKey;
        int totalLength = owner.WireLength + 4 + publicKey.Length;
        byte[]? rented = totalLength > 1024 ? ArrayPool<byte>.Shared.Rent(totalLength) : null;
        try
        {
            Span<byte> input = rented is not null ? rented.AsSpan(0, totalLength) : stackalloc byte[totalLength];
            DnsNameWire.ToLower(owner.Wire, input);
            int pos = owner.WireLength;
            ushort flags = key.Flags;
            input[pos++] = (byte)(flags >> 8);
            input[pos++] = (byte)flags;
            input[pos++] = key.Protocol;
            input[pos++] = (byte)key.Algorithm;
            publicKey.CopyTo(input[pos..]);
            return digestType switch
            {
                DnssecDigestType.Sha1 => SHA1.HashData(input, destination),
                DnssecDigestType.Sha256 => SHA256.HashData(input, destination),
                DnssecDigestType.Sha384 => SHA384.HashData(input, destination),
                _ => throw new NotSupportedException($"DS digest type {(byte)digestType} is not supported."),
            };
        }
        finally
        {
            if (rented is not null) ArrayPool<byte>.Shared.Return(rented);
        }
    }

    public static DsRecordData CreateDs(DnsName owner, DnsKeyRecordData key, DnssecDigestType digestType = DnssecDigestType.Sha256)
        => new(key.KeyTag, key.Algorithm, digestType, ComputeDsDigest(owner, key, digestType));

    /// <summary>True if <paramref name="ds"/> is a digest of <paramref name="key"/>.</summary>
    public static bool VerifyDs(DsRecordData ds, DnsName owner, DnsKeyRecordData key)
    {
        if (ds.Algorithm != key.Algorithm || ds.KeyTag != key.KeyTag || !IsSupported(ds.DigestType)) return false;
        Span<byte> digest = stackalloc byte[SHA384.HashSizeInBytes];
        int written = ComputeDsDigest(owner, key, ds.DigestType, digest);
        return CryptographicOperations.FixedTimeEquals(digest[..written], ds.Digest);
    }

    /// <summary>The NSEC3 hash of a name: iterated SHA-1 over the canonical name and the salt (RFC 5155 section 5).</summary>
    public static byte[] ComputeNsec3Hash(DnsName name, ReadOnlySpan<byte> salt, int iterations)
    {
        byte[] result = new byte[SHA1.HashSizeInBytes];
        ComputeNsec3Hash(name, salt, iterations, result);
        return result;
    }

    /// <summary>Writes the 20-byte NSEC3 hash of a name into <paramref name="destination"/> without heap allocation.</summary>
    public static void ComputeNsec3Hash(DnsName name, ReadOnlySpan<byte> salt, int iterations, Span<byte> destination)
    {
        Span<byte> buffer = stackalloc byte[DnsName.MaxWireLength + 255];
        DnsNameWire.ToLower(name.Wire, buffer);
        int length = name.WireLength;
        salt.CopyTo(buffer[length..]);
        Span<byte> hash = destination[..SHA1.HashSizeInBytes];
        SHA1.HashData(buffer[..(length + salt.Length)], hash);
        for (int i = 0; i < iterations; i++)
        {
            hash.CopyTo(buffer);
            salt.CopyTo(buffer[SHA1.HashSizeInBytes..]);
            SHA1.HashData(buffer[..(SHA1.HashSizeInBytes + salt.Length)], hash);
        }
    }

    /// <summary>Types whose RDATA contains names that are folded to lower case in canonical form (RFC 4034 section 6.2, RFC 6840 section 5.1).</summary>
    private static bool HasCanonicalNames(DnsRecordType type) => type is DnsRecordType.NS or DnsRecordType.MD or DnsRecordType.MF
        or DnsRecordType.CNAME or DnsRecordType.SOA or DnsRecordType.MB or DnsRecordType.MG or DnsRecordType.MR or DnsRecordType.PTR
        or DnsRecordType.MINFO or DnsRecordType.MX or DnsRecordType.RP or DnsRecordType.AFSDB or DnsRecordType.RT or DnsRecordType.SIG
        or DnsRecordType.PX or DnsRecordType.NXT or DnsRecordType.NAPTR or DnsRecordType.KX or DnsRecordType.SRV or DnsRecordType.DNAME
        or DnsRecordType.A6 or DnsRecordType.RRSIG;

    /// <summary>The RDATA of a record in DNSSEC canonical form.</summary>
    public static byte[] GetCanonicalData(DnsRecordData data) => data.ToArray(HasCanonicalNames(data.Type));

    /// <summary>
    /// Builds the octets that a signature covers: the RRSIG RDATA without the signature, then the record set in
    /// canonical form and canonical order (RFC 4034 section 3.1.8.1).
    /// </summary>
    public static byte[] BuildSignedData(IReadOnlyList<DnsRecord> recordSet, RrsigRecordData rrsig)
    {
        if (recordSet.Count == 0) throw new ArgumentException("The record set is empty.", nameof(recordSet));
        DnsRecord first = recordSet[0];
        DnsName owner = first.Name.ToLowerInvariant();
        int ownerLabels = owner.LabelCount - (owner.IsWildcard ? 1 : 0);
        if (rrsig.Labels > ownerLabels) throw new ArgumentException("The RRSIG label count exceeds the owner name.", nameof(rrsig));
        if (rrsig.Labels < owner.LabelCount)
        {
            // The answer came from a wildcard: the signed owner name is "*." and the rightmost labels.
            owner = owner.GetSuffix(rrsig.Labels).Prepend("*"u8);
        }

        var canonical = new List<byte[]>(recordSet.Count);
        foreach (DnsRecord record in recordSet)
        {
            if (record.Type != rrsig.TypeCovered || record.Class != first.Class || record.Name != first.Name)
                throw new ArgumentException("All records of a record set have the same name, class, and type as the RRSIG covers.", nameof(recordSet));
            canonical.Add(GetCanonicalData(record.Data));
        }
        canonical.Sort(static (a, b) => a.AsSpan().SequenceCompareTo(b));

        // The canonical form writes every name out. A record set that takes a few kilobytes of a message with name
        // compression can be many times the largest message here, so the buffer has the size of the data.
        long size = 18 + rrsig.SignerName.WireLength;
        foreach (byte[] rdata in canonical) size += owner.WireLength + 10 + rdata.Length;
        if (size > Array.MaxLength) throw new InvalidOperationException("The record set is too large to sign.");

        byte[] buffer = ArrayPool<byte>.Shared.Rent((int)size);
        try
        {
            var writer = new DnsWireWriter(buffer, compress: false) { LowercaseNames = true };
            writer.WriteUInt16((ushort)rrsig.TypeCovered);
            writer.WriteByte((byte)rrsig.Algorithm);
            writer.WriteByte(rrsig.Labels);
            writer.WriteUInt32(rrsig.OriginalTtl);
            writer.WriteUInt32(rrsig.Expiration);
            writer.WriteUInt32(rrsig.Inception);
            writer.WriteUInt16(rrsig.KeyTag);
            writer.WriteName(rrsig.SignerName);
            byte[]? previous = null;
            foreach (byte[] rdata in canonical)
            {
                if (previous is not null && previous.AsSpan().SequenceEqual(rdata)) continue;
                previous = rdata;
                writer.WriteName(owner);
                writer.WriteUInt16((ushort)rrsig.TypeCovered);
                writer.WriteUInt16((ushort)first.Class);
                writer.WriteUInt32(rrsig.OriginalTtl);
                writer.WriteUInt16((ushort)rdata.Length);
                writer.WriteBytes(rdata);
            }
            if (writer.Overflowed) throw new InvalidOperationException("The record set is too large to sign.");
            return writer.WrittenSpan.ToArray();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    /// <summary>
    /// Verifies the signature <paramref name="rrsig"/> over <paramref name="recordSet"/> with <paramref name="key"/>.
    /// The caller establishes that the key is trusted and that its owner is the signer name.
    /// </summary>
    /// <param name="now">The validation time. Null uses the system clock.</param>
    public static DnssecVerifyResult VerifyRecordSet(IReadOnlyList<DnsRecord> recordSet, RrsigRecordData rrsig, DnsKeyRecordData key, DateTimeOffset? now = null)
    {
        if (rrsig.Algorithm != key.Algorithm || rrsig.KeyTag != key.KeyTag || !key.IsZoneKey || key.Protocol != 3 || key.IsRevoked)
            return DnssecVerifyResult.KeyMismatch;
        if (!IsSupported(rrsig.Algorithm)) return DnssecVerifyResult.UnsupportedAlgorithm;

        // Serial number arithmetic (RFC 1982): the 32-bit times wrap.
        uint time = (uint)(now ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds();
        if ((int)(rrsig.Expiration - time) < 0) return DnssecVerifyResult.Expired;
        if ((int)(time - rrsig.Inception) < 0) return DnssecVerifyResult.NotYetValid;

        byte[] data;
        try
        {
            data = BuildSignedData(recordSet, rrsig);
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException)
        {
            // Not one record set, more labels than the owner name has, or more data than an array holds.
            return DnssecVerifyResult.Malformed;
        }

        try
        {
            return VerifySignature(rrsig.Algorithm, key.PublicKey, data, rrsig.Signature) ? DnssecVerifyResult.Valid : DnssecVerifyResult.InvalidSignature;
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException or NotSupportedException)
        {
            // A key from the network that the platform cannot load, for example a point that is not on the curve
            // (PlatformNotSupportedException on Windows), is malformed data and not a failure of the caller.
            return DnssecVerifyResult.Malformed;
        }
    }

    private static bool VerifySignature(DnssecAlgorithm algorithm, byte[] publicKey, byte[] data, byte[] signature)
    {
        switch (algorithm)
        {
            case DnssecAlgorithm.RsaSha1 or DnssecAlgorithm.RsaSha1Nsec3Sha1 or DnssecAlgorithm.RsaSha256 or DnssecAlgorithm.RsaSha512:
            {
                using RSA rsa = RSA.Create(DecodeRsaKey(publicKey));
                HashAlgorithmName hash = algorithm switch
                {
                    DnssecAlgorithm.RsaSha256 => HashAlgorithmName.SHA256,
                    DnssecAlgorithm.RsaSha512 => HashAlgorithmName.SHA512,
                    _ => HashAlgorithmName.SHA1,
                };
                return rsa.VerifyData(data, signature, hash, RSASignaturePadding.Pkcs1);
            }
            case DnssecAlgorithm.EcdsaP256Sha256 or DnssecAlgorithm.EcdsaP384Sha384:
            {
                bool p256 = algorithm == DnssecAlgorithm.EcdsaP256Sha256;
                int size = p256 ? 32 : 48;
                if (publicKey.Length != size * 2 || signature.Length != size * 2) return false;
                using ECDsa ecdsa = ECDsa.Create(new ECParameters
                {
                    Curve = p256 ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384,
                    Q = new ECPoint { X = publicKey[..size], Y = publicKey[size..] },
                });
                // DNSSEC and .NET both use the fixed-size r|s signature format.
                return ecdsa.VerifyData(data, signature, p256 ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA384);
            }
            default:
                return false;
        }
    }

    /// <summary>Decodes an RSA public key in DNSKEY format (RFC 3110): exponent length, exponent, modulus.</summary>
    internal static RSAParameters DecodeRsaKey(byte[] key)
    {
        if (key.Length < 3) throw new CryptographicException("The RSA key is too short.");
        int exponentLength = key[0], offset = 1;
        if (exponentLength == 0)
        {
            exponentLength = (key[1] << 8) | key[2];
            offset = 3;
        }
        if (exponentLength == 0 || offset + exponentLength >= key.Length) throw new CryptographicException("The RSA key is malformed.");
        ReadOnlySpan<byte> exponent = key.AsSpan(offset, exponentLength);
        ReadOnlySpan<byte> modulus = key.AsSpan(offset + exponentLength).TrimStart((byte)0);
        // An exponent or a modulus of zero is not a key. The check is here because the platforms do not agree on the
        // exception for such a key: the OpenSSL implementation of .NET fails with an IndexOutOfRangeException.
        if (modulus.IsEmpty || exponent.TrimStart((byte)0).IsEmpty) throw new CryptographicException("The RSA key is malformed.");
        return new RSAParameters
        {
            Exponent = exponent.ToArray(),
            Modulus = modulus.ToArray(),
        };
    }

    internal static byte[] EncodeRsaKey(RSAParameters parameters)
    {
        byte[] exponent = parameters.Exponent!, modulus = parameters.Modulus!;
        int prefix = exponent.Length <= 255 ? 1 : 3;
        byte[] key = new byte[prefix + exponent.Length + modulus.Length];
        if (prefix == 1) key[0] = (byte)exponent.Length;
        else
        {
            key[1] = (byte)(exponent.Length >> 8);
            key[2] = (byte)exponent.Length;
        }
        exponent.CopyTo(key, prefix);
        modulus.CopyTo(key, prefix + exponent.Length);
        return key;
    }
}

/// <summary>A DNSSEC private key that signs record sets. Supports RSA/SHA-256, RSA/SHA-512, ECDSA P-256, and ECDSA P-384.</summary>
public sealed class DnssecSigningKey : IDisposable
{
    private readonly AsymmetricAlgorithm _key;

    private DnssecSigningKey(AsymmetricAlgorithm key, DnssecAlgorithm algorithm, ushort flags)
    {
        _key = key;
        byte[] publicKey;
        if (key is RSA rsa) publicKey = Dnssec.EncodeRsaKey(rsa.ExportParameters(false));
        else
        {
            ECParameters p = ((ECDsa)key).ExportParameters(false);
            publicKey = [.. p.Q.X!, .. p.Q.Y!];
        }
        PublicKey = new DnsKeyRecordData(flags, algorithm, publicKey);
    }

    /// <summary>The DNSKEY record data for this key.</summary>
    public DnsKeyRecordData PublicKey { get; }

    /// <summary>Generates a key pair.</summary>
    /// <param name="keySigningKey">Set the secure entry point flag (flags 257 instead of 256).</param>
    public static DnssecSigningKey Generate(DnssecAlgorithm algorithm = DnssecAlgorithm.EcdsaP256Sha256, bool keySigningKey = false, int rsaKeySize = 2048)
    {
        ushort flags = (ushort)(DnsKeyRecordData.ZoneKeyFlag | (keySigningKey ? DnsKeyRecordData.SecureEntryPointFlag : 0));
        AsymmetricAlgorithm key = algorithm switch
        {
            DnssecAlgorithm.RsaSha256 or DnssecAlgorithm.RsaSha512 => RSA.Create(rsaKeySize),
            DnssecAlgorithm.EcdsaP256Sha256 => ECDsa.Create(ECCurve.NamedCurves.nistP256),
            DnssecAlgorithm.EcdsaP384Sha384 => ECDsa.Create(ECCurve.NamedCurves.nistP384),
            _ => throw new NotSupportedException($"Algorithm {algorithm} is not supported for signing."),
        };
        return new DnssecSigningKey(key, algorithm, flags);
    }

    /// <summary>Imports a private key in PKCS #8 format.</summary>
    public static DnssecSigningKey ImportPkcs8(ReadOnlySpan<byte> pkcs8, DnssecAlgorithm algorithm, bool keySigningKey = false)
    {
        ushort flags = (ushort)(DnsKeyRecordData.ZoneKeyFlag | (keySigningKey ? DnsKeyRecordData.SecureEntryPointFlag : 0));
        AsymmetricAlgorithm key = algorithm switch
        {
            DnssecAlgorithm.RsaSha256 or DnssecAlgorithm.RsaSha512 => RSA.Create(),
            DnssecAlgorithm.EcdsaP256Sha256 or DnssecAlgorithm.EcdsaP384Sha384 => ECDsa.Create(),
            _ => throw new NotSupportedException($"Algorithm {algorithm} is not supported for signing."),
        };
        try
        {
            key.ImportPkcs8PrivateKey(pkcs8, out _);
            // RFC 6605 ties each ECDSA algorithm number to one curve: a key on another curve gives a DNSKEY that nothing can verify.
            int curveSize = algorithm == DnssecAlgorithm.EcdsaP256Sha256 ? 256 : algorithm == DnssecAlgorithm.EcdsaP384Sha384 ? 384 : 0;
            if (curveSize != 0 && key.KeySize != curveSize) throw new CryptographicException($"The key is not on the curve of algorithm {algorithm}.");
            return new DnssecSigningKey(key, algorithm, flags);
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    public byte[] ExportPkcs8() => _key.ExportPkcs8PrivateKey();

    /// <summary>Signs a record set and returns the RRSIG record.</summary>
    public DnsRecord Sign(IReadOnlyList<DnsRecord> recordSet, DnsName signerName, DateTimeOffset inception, DateTimeOffset expiration)
    {
        DnsRecord first = recordSet[0];
        byte labels = (byte)(first.Name.LabelCount - (first.Name.IsWildcard ? 1 : 0));
        var template = new RrsigRecordData(first.Type, PublicKey.Algorithm, labels, first.Ttl,
            (uint)expiration.ToUnixTimeSeconds(), (uint)inception.ToUnixTimeSeconds(), PublicKey.KeyTag, signerName, []);
        byte[] data = Dnssec.BuildSignedData(recordSet, template);
        byte[] signature = _key switch
        {
            RSA rsa => rsa.SignData(data, PublicKey.Algorithm == DnssecAlgorithm.RsaSha512 ? HashAlgorithmName.SHA512 : HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
            ECDsa ecdsa => ecdsa.SignData(data, PublicKey.Algorithm == DnssecAlgorithm.EcdsaP384Sha384 ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA256),
            _ => throw new NotSupportedException(),
        };
        var rrsig = new RrsigRecordData(first.Type, PublicKey.Algorithm, labels, first.Ttl, template.Expiration, template.Inception, PublicKey.KeyTag, signerName, signature);
        return new DnsRecord(first.Name, first.Ttl, rrsig, first.Class);
    }

    public void Dispose() => _key.Dispose();
}
