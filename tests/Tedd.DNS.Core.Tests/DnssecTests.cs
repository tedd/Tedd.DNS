using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace Tedd.DNS.Core.Tests;

/// <summary>Key tags, DS digests, NSEC3 hashes, and signatures (RFC 4034, RFC 5155, RFC 6605, RFC 6840).</summary>
[TestClass]
public sealed class DnssecTests
{
    /// <summary>The root zone key-signing key of 2017, key tag 20326.</summary>
    private const string RootKsk2017 =
        "AwEAAaz/tAm8yTn4Mfeh5eyI96WSVexTBAvkMgJzkKTOiW1vkIbzxeF3+/4RgWOq7HrxRixHlFlExOLAJr5emLvN7SWXgnLh4+B5xQlNVz8Og8kvArMtNROxVQuCaSnIDdD5LKyWbRd2n9WGe2R8PzgCmr3EgVLrjyBxWezF0jLHwVN8efS3rCj/EWgvIWgb9tarpVUDK/b58Da+sqqls3eNbuv7pr+eoZG+SrDK6nWeL3c6H5Apxz7LjVc1uTIdsIXxuOLYA4/ilBmSVIzuDWfdRUfhHdY6+cn8HFRm+2hM8AnXGXws9555KrUB5qihylGa8subX2Nn6UwNR1AkUTV74bU=";

    private const string RootDsDigest = "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D";

    /// <summary>RFC 4034 section 5.4: the key of dskey.example.com, key tag 60485.</summary>
    private const string DsKeyExample =
        "AQOeiiR0GOMYkDshWoSKz9XzfwJr1AYtsmx3TGkJaNXVbfi/2pHm822aJ5iI9BMzNXxeYCmZDRD99WYwYqUSdjMmmAphXdvxegXd/M5+X7OrzKBaMbCVdFLUUh6DhweJBjEVv5f2wwjM9XzcnOf+EPbtG9DMBmADjFDc2w/rljwvFw==";

    // RFC 6605 section 6.1 and 6.2: keys, DS records, and signatures of example.net.
    internal const string Rfc6605P256Key = "GojIhhXUN/u4v54ZQqGSnyhWJwaubCvTmeexv7bR6edbkrSqQpF64cYbcB7wNcP+e+MAnLr+Wi9xMWyQLc8NAA==";
    internal const string Rfc6605P256Private = "GU6SnQ/Ou+xC5RumuIUIuJZteXT2z0O/ok1s38Et6mQ=";
    internal const string Rfc6605P256Signature = "qx6wLYqmh+l9oCKTN6qIc+bw6ya+KJ8oMz0YP107epXAyGmt+3SNruPFKG7tZoLBLlUzGGus7ZwmwWep666VCw==";
    internal const string Rfc6605P384Key = "xKYaNhWdGOfJ+nPrL8/arkwf2EY3MDJ+SErKivBVSum1w/egsXvSADtNJhyem5RCOpgQ6K8X1DRSEkrbYQ+OB+v8/uX45NBwY8rp65F6Glur8I/mlVNgF6W/qTI37m40";
    internal const string Rfc6605P384Private = "WURgWHCcYIYUPWgeLmiPY2DJJk02vgrmTfitxgqcL4vwW7BOrbawVmVe0d9V94SR";
    internal const string Rfc6605P384Signature = "/L5hDKIvGDyI1fcARX3z65qrmPsVz73QD1Mr5CEqOiLP95hxQouuroGCeZOvzFaxsT8Glr74hbavRKayJNuydCuzWTSSPdz7wnqXL5bdcJzusdnI0RSMROxxwGipWcJm";

    /// <summary>RFC 8080 section 6.1: an Ed25519 key of example.com, key tag 3613.</summary>
    private const string Rfc8080Ed25519Key = "l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=";

    private static readonly DateTimeOffset s_inception = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset s_expiration = new(2026, 3, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset s_now = new(2026, 2, 1, 12, 0, 0, TimeSpan.Zero);

    private static readonly ConcurrentDictionary<DnssecAlgorithm, Lazy<DnssecSigningKey>> s_keys = new();

    /// <summary>One key per algorithm for the whole run: RSA key generation is slow.</summary>
    private static DnssecSigningKey Key(DnssecAlgorithm algorithm)
        => s_keys.GetOrAdd(algorithm, a => new Lazy<DnssecSigningKey>(() => DnssecSigningKey.Generate(a))).Value;

    private static DnsRecord Sign(DnssecAlgorithm algorithm, IReadOnlyList<DnsRecord> set, string signer = "example.com",
        DateTimeOffset? inception = null, DateTimeOffset? expiration = null)
    {
        DnssecSigningKey key = Key(algorithm);
        lock (key) return key.Sign(set, signer, inception ?? s_inception, expiration ?? s_expiration);
    }

    private static RrsigRecordData Rrsig(DnsRecord record) => Assert.IsInstanceOfType<RrsigRecordData>(record.Data);

    private static List<DnsRecord> Addresses(string owner = "www.example.com", uint ttl = 3600) =>
    [
        DnsRecord.Parse($"{owner}. {ttl} IN A 192.0.2.200"),
        DnsRecord.Parse($"{owner}. {ttl} IN A 192.0.2.10"),
        DnsRecord.Parse($"{owner}. {ttl} IN A 10.0.0.1"),
        DnsRecord.Parse($"{owner}. {ttl} IN A 192.0.2.2"),
    ];

    /// <summary>A copy of an RRSIG with some fields replaced.</summary>
    private static RrsigRecordData With(RrsigRecordData r, DnsRecordType? typeCovered = null, DnssecAlgorithm? algorithm = null, byte? labels = null,
        uint? originalTtl = null, uint? expiration = null, uint? inception = null, ushort? keyTag = null, DnsName? signer = null, byte[]? signature = null)
        => new(typeCovered ?? r.TypeCovered, algorithm ?? r.Algorithm, labels ?? r.Labels, originalTtl ?? r.OriginalTtl, expiration ?? r.Expiration,
            inception ?? r.Inception, keyTag ?? r.KeyTag, signer ?? r.SignerName, signature ?? r.Signature);

    // ---- Key tags ----

    [TestMethod]
    public void ComputeKeyTag_RootKsk2017_Is20326()
    {
        var key = new DnsKeyRecordData(257, DnssecAlgorithm.RsaSha256, Convert.FromBase64String(RootKsk2017));
        Assert.AreEqual((ushort)20326, Dnssec.ComputeKeyTag(key.ToArray()));
        Assert.AreEqual((ushort)20326, key.KeyTag);
        Assert.IsTrue(key.IsZoneKey);
        Assert.IsTrue(key.IsSecureEntryPoint);
        Assert.IsFalse(key.IsRevoked);

        DnsKeyRecordData parsed = Assert.IsInstanceOfType<DnsKeyRecordData>(DnsRecord.Parse(". 172800 IN DNSKEY 257 3 8 " + RootKsk2017).Data);
        Assert.AreEqual((ushort)20326, parsed.KeyTag);
    }

    [TestMethod]
    [DataRow(256, 5, RecordDataTests.Rfc4034Key, 2642, DisplayName = "RFC 4034 section 2.3 and 3.3")]
    [DataRow(256, 5, DsKeyExample, 60485, DisplayName = "RFC 4034 section 5.4")]
    [DataRow(257, 13, Rfc6605P256Key, 55648, DisplayName = "RFC 6605 section 6.1")]
    [DataRow(257, 14, Rfc6605P384Key, 10771, DisplayName = "RFC 6605 section 6.2")]
    [DataRow(257, 15, Rfc8080Ed25519Key, 3613, DisplayName = "RFC 8080 section 6.1")]
    [DataRow(257, 8, RootKsk2017, 20326, DisplayName = "Root KSK-2017")]
    public void ComputeKeyTag_KnownKeys(int flags, int algorithm, string publicKey, int expected)
    {
        var key = new DnsKeyRecordData((ushort)flags, (DnssecAlgorithm)algorithm, Convert.FromBase64String(publicKey));
        Assert.AreEqual((ushort)expected, key.KeyTag);
        Assert.AreEqual((ushort)expected, Dnssec.ComputeKeyTag(key.ToArray()));
    }

    [TestMethod]
    public void ComputeKeyTag_EdgeCases_AndReferenceAlgorithm()
    {
        Assert.AreEqual((ushort)0, Dnssec.ComputeKeyTag([]));
        Assert.AreEqual((ushort)0x0100, Dnssec.ComputeKeyTag([0x01]));
        Assert.AreEqual((ushort)0x0102, Dnssec.ComputeKeyTag([0x01, 0x02]));
        Assert.AreEqual((ushort)0x0402, Dnssec.ComputeKeyTag([0x01, 0x02, 0x03]));
        // The carry of the 16-bit sum is added back once: 0xFF00 + 0xFF00 = 0x1FE00, and 0xFE00 + 1.
        Assert.AreEqual((ushort)0xFE01, Dnssec.ComputeKeyTag([0xFF, 0x00, 0xFF, 0x00]));

        // RFC 4034 appendix B.
        static ushort Reference(byte[] key)
        {
            ulong ac = 0;
            for (int i = 0; i < key.Length; i++) ac += (i & 1) != 0 ? key[i] : (ulong)key[i] << 8;
            ac += (ac >> 16) & 0xFFFF;
            return (ushort)(ac & 0xFFFF);
        }
        var random = new Random(4034);
        for (int i = 0; i < 500; i++)
        {
            byte[] data = new byte[random.Next(0, 700)];
            random.NextBytes(data);
            Assert.AreEqual(Reference(data), Dnssec.ComputeKeyTag(data));
        }
        byte[] largest = new byte[65535];
        Array.Fill(largest, (byte)0xFF);
        Assert.AreEqual(Reference(largest), Dnssec.ComputeKeyTag(largest));
    }

    // ---- DS ----

    [TestMethod]
    public void VerifyDs_RootKsk2017()
    {
        var key = new DnsKeyRecordData(257, DnssecAlgorithm.RsaSha256, Convert.FromBase64String(RootKsk2017));
        DsRecordData ds = Assert.IsInstanceOfType<DsRecordData>(DnsRecordData.Parse(DnsRecordType.DS, "20326 8 2 " + RootDsDigest));
        Assert.IsTrue(Dnssec.VerifyDs(ds, DnsName.Root, key));
        Assert.IsTrue(Dnssec.VerifyDs(new DsRecordData(20326, DnssecAlgorithm.RsaSha256, DnssecDigestType.Sha256, H.Hex(RootDsDigest)), DnsName.Root, key));

        H.AssertBytes(H.Hex(RootDsDigest), Dnssec.ComputeDsDigest(DnsName.Root, key, DnssecDigestType.Sha256));
        DsRecordData created = Dnssec.CreateDs(DnsName.Root, key);
        Assert.AreEqual("20326 8 2 " + RootDsDigest, created.ToString());
        Assert.AreEqual(ds, created);

        // The other digest types, computed with an independent implementation.
        Assert.AreEqual("20326 8 1 AE1EA5B974D4C858B740BD03E3CED7EBFCBD1724", Dnssec.CreateDs(DnsName.Root, key, DnssecDigestType.Sha1).ToString());
        Assert.AreEqual("20326 8 4 538F47BA9BB88908E1DC335D6DFD51CA66B4D824192E6E6E210AE8CC18ECE46A0F62B9F0D2F88DFC87D4BB8B8AED21CB",
            Dnssec.CreateDs(DnsName.Root, key, DnssecDigestType.Sha384).ToString());
        Assert.IsTrue(Dnssec.VerifyDs(Dnssec.CreateDs(DnsName.Root, key, DnssecDigestType.Sha1), DnsName.Root, key));
        Assert.IsTrue(Dnssec.VerifyDs(Dnssec.CreateDs(DnsName.Root, key, DnssecDigestType.Sha384), DnsName.Root, key));
    }

    [TestMethod]
    [DataRow("dskey.example.com", 256, 5, DsKeyExample, "60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118", DisplayName = "RFC 4034 section 5.4")]
    [DataRow("example.net", 257, 13, Rfc6605P256Key, "55648 13 2 B4C8C1FE2E7477127B27115656AD6256F424625BF5C1E2770CE6D6E37DF61D17", DisplayName = "RFC 6605 section 6.1")]
    [DataRow("example.net", 257, 14, Rfc6605P384Key,
        "10771 14 4 72D7B62976CE06438E9C0BF319013CF801F09ECC84B8D7E9495F27E305C6A9B0563A9B5F4D288405C3008A946DF983D6", DisplayName = "RFC 6605 section 6.2")]
    [DataRow("example.com", 257, 15, Rfc8080Ed25519Key, "3613 15 2 3AA5AB37EFCE57F737FC1627013FEE07BDF241BD10F3B1964AB55C78E79A304B", DisplayName = "RFC 8080 section 6.1")]
    public void VerifyDs_RfcExamples(string owner, int flags, int algorithm, string publicKey, string dsText)
    {
        var key = new DnsKeyRecordData((ushort)flags, (DnssecAlgorithm)algorithm, Convert.FromBase64String(publicKey));
        DsRecordData ds = Assert.IsInstanceOfType<DsRecordData>(DnsRecordData.Parse(DnsRecordType.DS, dsText));
        Assert.IsTrue(Dnssec.VerifyDs(ds, owner, key));
        Assert.AreEqual(dsText, Dnssec.CreateDs(owner, key, ds.DigestType).ToString());

        // The owner name is hashed in lower case.
        Assert.IsTrue(Dnssec.VerifyDs(ds, owner.ToUpperInvariant(), key));
        H.AssertBytes(ds.Digest, Dnssec.ComputeDsDigest(owner.ToUpperInvariant(), key, ds.DigestType));
    }

    [TestMethod]
    public void VerifyDs_Mismatch_IsFalse()
    {
        var key = new DnsKeyRecordData(257, DnssecAlgorithm.RsaSha256, Convert.FromBase64String(RootKsk2017));
        byte[] digest = H.Hex(RootDsDigest);

        Assert.IsFalse(Dnssec.VerifyDs(new DsRecordData(20326, DnssecAlgorithm.RsaSha256, DnssecDigestType.Sha256, digest), "com", key), "Another owner.");
        Assert.IsFalse(Dnssec.VerifyDs(new DsRecordData(20327, DnssecAlgorithm.RsaSha256, DnssecDigestType.Sha256, digest), DnsName.Root, key), "Another key tag.");
        Assert.IsFalse(Dnssec.VerifyDs(new DsRecordData(20326, DnssecAlgorithm.RsaSha512, DnssecDigestType.Sha256, digest), DnsName.Root, key), "Another algorithm.");
        Assert.IsFalse(Dnssec.VerifyDs(new DsRecordData(20326, DnssecAlgorithm.RsaSha256, DnssecDigestType.Sha384, digest), DnsName.Root, key), "Another digest type.");
        Assert.IsFalse(Dnssec.VerifyDs(new DsRecordData(20326, DnssecAlgorithm.RsaSha256, DnssecDigestType.Gost, digest), DnsName.Root, key), "A digest type without an implementation.");
        Assert.IsFalse(Dnssec.VerifyDs(new DsRecordData(20326, DnssecAlgorithm.RsaSha256, (DnssecDigestType)200, digest), DnsName.Root, key), "An unassigned digest type.");
        Assert.IsFalse(Dnssec.VerifyDs(new DsRecordData(20326, DnssecAlgorithm.RsaSha256, DnssecDigestType.Sha256, digest[..31]), DnsName.Root, key), "A short digest.");
        Assert.IsFalse(Dnssec.VerifyDs(new DsRecordData(20326, DnssecAlgorithm.RsaSha256, DnssecDigestType.Sha256, []), DnsName.Root, key), "An empty digest.");
        for (int i = 0; i < digest.Length; i++)
        {
            byte[] changed = (byte[])digest.Clone();
            changed[i] ^= 0x01;
            Assert.IsFalse(Dnssec.VerifyDs(new DsRecordData(20326, DnssecAlgorithm.RsaSha256, DnssecDigestType.Sha256, changed), DnsName.Root, key), $"Octet {i} changed.");
        }

        // A key with another flags field has another digest (and another key tag).
        var zoneKey = new DnsKeyRecordData(256, DnssecAlgorithm.RsaSha256, Convert.FromBase64String(RootKsk2017));
        Assert.IsFalse(Dnssec.VerifyDs(new DsRecordData(zoneKey.KeyTag, DnssecAlgorithm.RsaSha256, DnssecDigestType.Sha256, digest), DnsName.Root, zoneKey));
    }

    [TestMethod]
    public void IsSupported_Lists()
    {
        foreach (DnssecAlgorithm supported in new[] { DnssecAlgorithm.RsaSha1, DnssecAlgorithm.RsaSha1Nsec3Sha1, DnssecAlgorithm.RsaSha256, DnssecAlgorithm.RsaSha512,
                     DnssecAlgorithm.EcdsaP256Sha256, DnssecAlgorithm.EcdsaP384Sha384 })
            Assert.IsTrue(Dnssec.IsSupported(supported), supported.ToString());
        foreach (DnssecAlgorithm unsupported in new[] { DnssecAlgorithm.RsaMd5, DnssecAlgorithm.DiffieHellman, DnssecAlgorithm.Dsa, DnssecAlgorithm.DsaNsec3Sha1,
                     DnssecAlgorithm.EccGost, DnssecAlgorithm.Ed25519, DnssecAlgorithm.Ed448, (DnssecAlgorithm)0, (DnssecAlgorithm)253, (DnssecAlgorithm)255 })
            Assert.IsFalse(Dnssec.IsSupported(unsupported), unsupported.ToString());

        Assert.IsTrue(Dnssec.IsSupported(DnssecDigestType.Sha1));
        Assert.IsTrue(Dnssec.IsSupported(DnssecDigestType.Sha256));
        Assert.IsTrue(Dnssec.IsSupported(DnssecDigestType.Sha384));
        Assert.IsFalse(Dnssec.IsSupported(DnssecDigestType.Gost));
        Assert.IsFalse(Dnssec.IsSupported((DnssecDigestType)0));

        var key = new DnsKeyRecordData(257, DnssecAlgorithm.RsaSha256, [3, 1, 0, 1, 1, 2, 3]);
        Assert.ThrowsExactly<NotSupportedException>(() => Dnssec.ComputeDsDigest(DnsName.Root, key, DnssecDigestType.Gost));
        Assert.ThrowsExactly<NotSupportedException>(() => Dnssec.CreateDs(DnsName.Root, key, (DnssecDigestType)99));
    }

    // ---- NSEC3 ----

    [TestMethod]
    [DataRow("example", "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom")]
    [DataRow("a.example", "35mthgpgcu1qg68fab165klnsnk3dpvl")]
    [DataRow("ai.example", "gjeqe526plbf1g8mklp59enfd789njgi")]
    [DataRow("ns1.example", "2t7b4g4vsa5smi47k61mv5bv1a22bojr")]
    [DataRow("ns2.example", "q04jkcevqvmu85r014c7dkba38o0ji5r")]
    [DataRow("w.example", "k8udemvp1j2f7eg6jebps17vp3n8i58h")]
    [DataRow("*.w.example", "r53bq7cc2uvmubfu5ocmm6pers9tk9en")]
    [DataRow("x.w.example", "b4um86eghhds6nea196smvmlo4ors995")]
    [DataRow("y.w.example", "ji6neoaepv8b5o6k4ev33abha8ht9fgc")]
    [DataRow("x.y.w.example", "2vptu5timamqttgl4luu9kg21e0aor3s")]
    [DataRow("xx.example", "t644ebqk9bibcna874givr6joj62mlhv")]
    [DataRow("2t7b4g4vsa5smi47k61mv5bv1a22bojr.example", "kohar7mbb8dc2ce8a9qvl8hon4k53uhi")]
    public void ComputeNsec3Hash_Rfc5155AppendixA(string name, string expected)
    {
        byte[] salt = H.Hex("AABBCCDD");
        byte[] hash = Dnssec.ComputeNsec3Hash(name, salt, 12);
        Assert.HasCount(20, hash);
        Assert.AreEqual(expected, PresentationText.ToBase32Hex(hash).ToLowerInvariant());
        H.AssertBytes(PresentationText.FromBase32Hex(expected), hash);

        // The name is hashed in lower case.
        H.AssertBytes(hash, Dnssec.ComputeNsec3Hash(name.ToUpperInvariant(), salt, 12));
        // Another salt or iteration count gives another hash.
        Assert.AreNotEqual(expected, PresentationText.ToBase32Hex(Dnssec.ComputeNsec3Hash(name, salt, 11)).ToLowerInvariant());
        Assert.AreNotEqual(expected, PresentationText.ToBase32Hex(Dnssec.ComputeNsec3Hash(name, H.Hex("AABBCCDE"), 12)).ToLowerInvariant());
    }

    [TestMethod]
    [DataRow("example", "", 0, "3MSEV9USMD4BR9S97V51R2TDVMR9IQO1")]
    [DataRow("example.com", "AABB", 1, "O0NQC6C1HLBFH5NH2V2468LCBCRRRFB4")]
    [DataRow(".", "", 0, "BEKJP7DGPVSJUKLL47BK43I3URMQ4U2F")]
    public void ComputeNsec3Hash_OtherParameters(string name, string saltHex, int iterations, string expected)
    {
        // Expected values come from an independent implementation of RFC 5155 section 5.
        Assert.AreEqual(expected, PresentationText.ToBase32Hex(Dnssec.ComputeNsec3Hash(name, H.Hex(saltHex), iterations)));
    }

    [TestMethod]
    public void ComputeNsec3Hash_LongestNameAndSalt()
    {
        // 255 octets of name and 255 octets of salt: the largest input.
        DnsName name = DnsName.FromWire(H.Cat(H.Label(63), H.Label(63), H.Label(63), H.Label(61), [0]));
        Assert.AreEqual(255, name.WireLength);
        byte[] salt = new byte[255];
        Array.Fill(salt, (byte)0xFF);

        byte[] expected = SHA1.HashData(H.Cat(name.Wire.ToArray(), salt));
        for (int i = 0; i < 3; i++) expected = SHA1.HashData(H.Cat(expected, salt));
        H.AssertBytes(expected, Dnssec.ComputeNsec3Hash(name, salt, 3));
        Assert.AreEqual("GRDGURC918N7EAJKI5GI6PORQHAJ2B5I", PresentationText.ToBase32Hex(Dnssec.ComputeNsec3Hash(DnsName.Root, salt, 3)));
    }

    // ---- Base32hex ----

    [TestMethod]
    [DataRow("", "")]
    [DataRow("f", "CO")]
    [DataRow("fo", "CPNG")]
    [DataRow("foo", "CPNMU")]
    [DataRow("foob", "CPNMUOG")]
    [DataRow("fooba", "CPNMUOJ1")]
    [DataRow("foobar", "CPNMUOJ1E8")]
    public void Base32Hex_Rfc4648Vectors(string text, string encoded)
    {
        byte[] data = System.Text.Encoding.ASCII.GetBytes(text);
        Assert.AreEqual(encoded, PresentationText.ToBase32Hex(data));
        H.AssertBytes(data, PresentationText.FromBase32Hex(encoded));
        H.AssertBytes(data, PresentationText.FromBase32Hex(encoded.ToLowerInvariant()));
        // RFC 4648 padding is accepted.
        H.AssertBytes(data, PresentationText.FromBase32Hex(encoded.PadRight((encoded.Length + 7) / 8 * 8, '=')));
    }

    [TestMethod]
    public void Base32Hex_RoundTrip_ForEveryLength()
    {
        var random = new Random(4648);
        for (int length = 0; length <= 70; length++)
        {
            byte[] data = new byte[length];
            random.NextBytes(data);
            string text = PresentationText.ToBase32Hex(data);
            Assert.AreEqual((length * 8 + 4) / 5, text.Length);
            foreach (char c in text) Assert.Contains(c, "0123456789ABCDEFGHIJKLMNOPQRSTUV", text);
            H.AssertBytes(data, PresentationText.FromBase32Hex(text));
        }
        byte[] ones = new byte[20];
        Array.Fill(ones, (byte)0xFF);
        Assert.AreEqual(new string('V', 32), PresentationText.ToBase32Hex(ones));
        Assert.AreEqual(new string('0', 32), PresentationText.ToBase32Hex(new byte[20]));
    }

    [TestMethod]
    [DataRow("CPNMUOJ1E8W", DisplayName = "W is not in the alphabet")]
    [DataRow("CP NG", DisplayName = "space")]
    [DataRow("CPN-", DisplayName = "punctuation")]
    [DataRow("C=O", DisplayName = "padding in the middle")]
    [DataRow("ÇO", DisplayName = "not ASCII")]
    public void Base32Hex_InvalidText_Throws(string text)
    {
        Assert.ThrowsExactly<DnsFormatException>(() => PresentationText.FromBase32Hex(text));
    }

    // ---- Signatures from RFC 6605 ----

    [TestMethod]
    [DataRow(13, Rfc6605P256Key, "A 13 3 3600 20100909100439 20100812100439 55648 example.net. " + Rfc6605P256Signature, DisplayName = "RFC 6605 section 6.1: P-256")]
    [DataRow(14, Rfc6605P384Key, "A 14 3 3600 20100909102025 20100812102025 10771 example.net. " + Rfc6605P384Signature, DisplayName = "RFC 6605 section 6.2: P-384")]
    public void VerifyRecordSet_Rfc6605Example(int algorithm, string publicKey, string rrsigText)
    {
        var key = new DnsKeyRecordData(257, (DnssecAlgorithm)algorithm, Convert.FromBase64String(publicKey));
        RrsigRecordData rrsig = Assert.IsInstanceOfType<RrsigRecordData>(DnsRecordData.Parse(DnsRecordType.RRSIG, rrsigText));
        DnsRecord[] set = [DnsRecord.Parse("www.example.net. 3600 IN A 192.0.2.1")];
        var during = new DateTimeOffset(2010, 8, 20, 0, 0, 0, TimeSpan.Zero);

        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(set, rrsig, key, during));
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet([DnsRecord.Parse("WWW.Example.NET. 17 IN A 192.0.2.1")], rrsig, key, during));
        Assert.AreEqual(DnssecVerifyResult.InvalidSignature, Dnssec.VerifyRecordSet([DnsRecord.Parse("www.example.net. 3600 IN A 192.0.2.2")], rrsig, key, during));
        Assert.AreEqual(DnssecVerifyResult.InvalidSignature, Dnssec.VerifyRecordSet([DnsRecord.Parse("ww2.example.net. 3600 IN A 192.0.2.1")], rrsig, key, during));
        Assert.AreEqual(DnssecVerifyResult.Expired, Dnssec.VerifyRecordSet(set, rrsig, key, new DateTimeOffset(2010, 9, 10, 0, 0, 0, TimeSpan.Zero)));
        Assert.AreEqual(DnssecVerifyResult.NotYetValid, Dnssec.VerifyRecordSet(set, rrsig, key, new DateTimeOffset(2010, 8, 12, 0, 0, 0, TimeSpan.Zero)));
        // Today the signature of 2010 is expired.
        Assert.AreEqual(DnssecVerifyResult.Expired, Dnssec.VerifyRecordSet(set, rrsig, key));
    }

    [TestMethod]
    [DataRow(DnssecAlgorithm.EcdsaP256Sha256, Rfc6605P256Private, Rfc6605P256Key, 55648)]
    [DataRow(DnssecAlgorithm.EcdsaP384Sha384, Rfc6605P384Private, Rfc6605P384Key, 10771)]
    public void ImportPkcs8_Rfc6605PrivateKey_GivesTheRfcPublicKey(DnssecAlgorithm algorithm, string privateKey, string publicKey, int keyTag)
    {
        byte[] q = Convert.FromBase64String(publicKey);
        int size = q.Length / 2;
        byte[] pkcs8;
        using (ECDsa ecdsa = ECDsa.Create(new ECParameters
               {
                   Curve = size == 32 ? ECCurve.NamedCurves.nistP256 : ECCurve.NamedCurves.nistP384,
                   D = Convert.FromBase64String(privateKey),
                   Q = new ECPoint { X = q[..size], Y = q[size..] },
               }))
        {
            pkcs8 = ecdsa.ExportPkcs8PrivateKey();
        }

        using DnssecSigningKey key = DnssecSigningKey.ImportPkcs8(pkcs8, algorithm, keySigningKey: true);
        Assert.AreEqual($"257 3 {(int)algorithm} {publicKey}", key.PublicKey.ToString());
        Assert.AreEqual((ushort)keyTag, key.PublicKey.KeyTag);

        // ECDSA signatures are randomized: sign the example again and verify it with the public key of the RFC.
        DnsRecord[] set = [DnsRecord.Parse("www.example.net. 3600 IN A 192.0.2.1")];
        DnsRecord signature = key.Sign(set, "example.net", s_inception, s_expiration);
        var rfcKey = new DnsKeyRecordData(257, algorithm, q);
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(set, Rrsig(signature), rfcKey, s_now));
    }

    // ---- Sign and verify ----

    [TestMethod]
    [DataRow(DnssecAlgorithm.RsaSha256, 256)]
    [DataRow(DnssecAlgorithm.RsaSha512, 256)]
    [DataRow(DnssecAlgorithm.EcdsaP256Sha256, 64)]
    [DataRow(DnssecAlgorithm.EcdsaP384Sha384, 96)]
    public void Sign_FillsTheRrsigFields(DnssecAlgorithm algorithm, int signatureLength)
    {
        List<DnsRecord> set = Addresses(ttl: 7200);
        DnsRecord signature = Sign(algorithm, set);
        DnsKeyRecordData key = Key(algorithm).PublicKey;

        Assert.AreEqual(DnsRecordType.RRSIG, signature.Type);
        Assert.AreEqual(DnsName.Parse("www.example.com"), signature.Name);
        Assert.AreEqual(7200u, signature.Ttl);
        Assert.AreEqual(DnsClass.IN, signature.Class);
        RrsigRecordData rrsig = Rrsig(signature);
        Assert.AreEqual(DnsRecordType.A, rrsig.TypeCovered);
        Assert.AreEqual(algorithm, rrsig.Algorithm);
        Assert.AreEqual((byte)3, rrsig.Labels);
        Assert.AreEqual(7200u, rrsig.OriginalTtl);
        Assert.AreEqual((uint)s_expiration.ToUnixTimeSeconds(), rrsig.Expiration);
        Assert.AreEqual((uint)s_inception.ToUnixTimeSeconds(), rrsig.Inception);
        Assert.AreEqual(key.KeyTag, rrsig.KeyTag);
        Assert.AreEqual(DnsName.Parse("example.com"), rrsig.SignerName);
        Assert.HasCount(signatureLength, rrsig.Signature);

        Assert.AreEqual(algorithm, key.Algorithm);
        Assert.AreEqual((ushort)256, key.Flags);
        Assert.AreEqual((byte)3, key.Protocol);
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(set, rrsig, key, s_now));
    }

    [TestMethod]
    [DataRow(DnssecAlgorithm.RsaSha256)]
    [DataRow(DnssecAlgorithm.RsaSha512)]
    [DataRow(DnssecAlgorithm.EcdsaP256Sha256)]
    [DataRow(DnssecAlgorithm.EcdsaP384Sha384)]
    public void Verify_RecordSetInAnyOrder_AndWithDuplicates(DnssecAlgorithm algorithm)
    {
        List<DnsRecord> set = Addresses();
        RrsigRecordData rrsig = Rrsig(Sign(algorithm, set));
        DnsKeyRecordData key = Key(algorithm).PublicKey;

        var random = new Random(6840 + (int)algorithm);
        for (int round = 0; round < 12; round++)
        {
            DnsRecord[] shuffled = set.ToArray();
            random.Shuffle(shuffled);
            Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(shuffled, rrsig, key, s_now), $"round {round}");
        }
        set.Reverse();
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(set, rrsig, key, s_now));

        // RFC 4034 section 6.3: duplicate records are not part of the canonical record set.
        var duplicated = new List<DnsRecord>(set) { DnsRecord.Parse("www.example.com. 3600 IN A 192.0.2.10"), DnsRecord.Parse("www.example.com. 3600 IN A 10.0.0.1") };
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(duplicated, rrsig, key, s_now));
    }

    [TestMethod]
    [DataRow(DnssecAlgorithm.RsaSha256)]
    [DataRow(DnssecAlgorithm.RsaSha512)]
    [DataRow(DnssecAlgorithm.EcdsaP256Sha256)]
    [DataRow(DnssecAlgorithm.EcdsaP384Sha384)]
    public void Verify_CanonicalOrder_IsByRdataOctets_NotByInsertion(DnssecAlgorithm algorithm)
    {
        // TXT records of different lengths and with octets above 0x7F: the order is unsigned and left-justified.
        List<DnsRecord> set =
        [
            DnsRecord.Parse("example.com. 300 IN TXT \"zz\""),
            DnsRecord.Parse("example.com. 300 IN TXT \"a\" \"b\""),
            DnsRecord.Parse("example.com. 300 IN TXT \"\\255\\255\""),
            DnsRecord.Parse("example.com. 300 IN TXT \"a\""),
            DnsRecord.Parse("example.com. 300 IN TXT \"\""),
            DnsRecord.Parse("example.com. 300 IN TXT \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\""),
        ];
        RrsigRecordData rrsig = Rrsig(Sign(algorithm, set));
        DnsKeyRecordData key = Key(algorithm).PublicKey;

        // The signed data lists the RDATA in canonical order.
        byte[] signed = Dnssec.BuildSignedData(set, rrsig);
        byte[][] sorted = set.Select(r => r.Data.ToArray()).OrderBy(d => d, Comparer<byte[]>.Create((x, y) => x.AsSpan().SequenceCompareTo(y))).ToArray();
        H.AssertBytes(H.Hex("00"), sorted[0]);
        H.AssertBytes(H.Hex("0161"), sorted[1]);
        H.AssertBytes(H.Hex("01610162"), sorted[2]);
        H.AssertBytes(H.Hex("027A7A"), sorted[3]);
        H.AssertBytes(H.Hex("02FFFF"), sorted[4]);
        Assert.HasCount(41, sorted[5]);
        int position = 18 + 13;
        foreach (byte[] rdata in sorted)
        {
            H.AssertBytes(H.Cat(H.Wire("example.com"), H.Hex("0010 0001 0000012C"), [(byte)(rdata.Length >> 8), (byte)rdata.Length], rdata),
                signed.AsSpan(position, 13 + 10 + rdata.Length));
            position += 13 + 10 + rdata.Length;
        }
        Assert.AreEqual(signed.Length, position);

        var random = new Random(99);
        for (int round = 0; round < 10; round++)
        {
            DnsRecord[] shuffled = set.ToArray();
            random.Shuffle(shuffled);
            Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(shuffled, rrsig, key, s_now));
        }
    }

    [TestMethod]
    [DataRow(DnssecAlgorithm.RsaSha256)]
    [DataRow(DnssecAlgorithm.RsaSha512)]
    [DataRow(DnssecAlgorithm.EcdsaP256Sha256)]
    [DataRow(DnssecAlgorithm.EcdsaP384Sha384)]
    public void Verify_MixedCaseOwnerAndSigner_IsValid(DnssecAlgorithm algorithm)
    {
        List<DnsRecord> lower = Addresses("www.example.com");
        RrsigRecordData rrsig = Rrsig(Sign(algorithm, lower));
        DnsKeyRecordData key = Key(algorithm).PublicKey;

        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(Addresses("WWW.EXAMPLE.COM"), rrsig, key, s_now));
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(Addresses("wWw.eXaMpLe.CoM"), rrsig, key, s_now));
        List<DnsRecord> mixed = Addresses("www.example.com");
        mixed[1].Name = "WWW.example.com";
        mixed[3].Name = "www.EXAMPLE.com";
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(mixed, rrsig, key, s_now));
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(lower, With(rrsig, signer: "EXAMPLE.Com"), key, s_now));

        // Signed in mixed case, verified in lower case.
        List<DnsRecord> upper = Addresses("WWW.Example.COM");
        DnsRecord upperSignature = Sign(algorithm, upper, signer: "Example.COM");
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(lower, Rrsig(upperSignature), key, s_now));
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(lower, With(Rrsig(upperSignature), signer: "example.com"), key, s_now));
    }

    [TestMethod]
    [DataRow(DnssecAlgorithm.RsaSha256)]
    [DataRow(DnssecAlgorithm.EcdsaP256Sha256)]
    public void Verify_NamesInRdata_AreLowerCasedOnlyForTheTypesOfRfc4034(DnssecAlgorithm algorithm)
    {
        DnsKeyRecordData key = Key(algorithm).PublicKey;

        // MX is in the list of RFC 4034 section 6.2.
        DnsRecord[] mx = [DnsRecord.Parse("example.com. 300 IN MX 10 mail.example.com."), DnsRecord.Parse("example.com. 300 IN MX 20 backup.example.net.")];
        RrsigRecordData mxSignature = Rrsig(Sign(algorithm, mx));
        DnsRecord[] mxUpper = [DnsRecord.Parse("example.com. 300 IN MX 10 MAIL.Example.COM."), DnsRecord.Parse("example.com. 300 IN MX 20 BACKUP.EXAMPLE.NET.")];
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(mxUpper, mxSignature, key, s_now));

        foreach (string line in new[]
                 {
                     "example.com. 300 IN NS NS1.Example.COM.", "example.com. 300 IN CNAME Target.Example.COM.", "example.com. 300 IN SOA NS1.Example.COM. Host.Example.COM. 1 2 3 4 5",
                     "example.com. 300 IN PTR Host.Example.COM.", "example.com. 300 IN SRV 1 2 3 Target.Example.COM.", "example.com. 300 IN DNAME Target.Example.NET.",
                     "example.com. 300 IN RP Mbox.Example.COM. Txt.Example.COM.", "example.com. 300 IN AFSDB 1 Afs.Example.COM.", "example.com. 300 IN KX 1 Kx.Example.COM.",
                     "example.com. 300 IN NAPTR 1 2 \"u\" \"E2U+sip\" \"\" Repl.Example.COM.", "example.com. 300 IN MINFO R.Example.COM. E.Example.COM.",
                     "example.com. 300 IN RT 1 Rt.Example.COM.", "example.com. 300 IN PX 1 A.Example.COM. B.Example.COM.",
                 })
        {
            DnsRecord[] mixedCase = [DnsRecord.Parse(line)];
            DnsRecord[] lowerCase = [DnsRecord.Parse(line.ToLowerInvariant().Replace(" in ", " IN ").Replace("\"u\" \"e2u+sip\"", "\"u\" \"E2U+sip\""))];
            RrsigRecordData signature = Rrsig(Sign(algorithm, mixedCase));
            Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(lowerCase, signature, key, s_now), line);
        }

        // RFC 6840 section 5.1: the next name of NSEC is not lower-cased. HTTPS and others are not in the list either.
        foreach ((string signedLine, string otherLine) in new[]
                 {
                     ("example.com. 300 IN NSEC B.Example.COM. A NSEC", "example.com. 300 IN NSEC b.example.com. A NSEC"),
                     ("example.com. 300 IN HTTPS 1 Svc.Example.COM. alpn=h2", "example.com. 300 IN HTTPS 1 svc.example.com. alpn=h2"),
                     ("example.com. 300 IN TXT \"Text\"", "example.com. 300 IN TXT \"text\""),
                 })
        {
            DnsRecord[] signedSet = [DnsRecord.Parse(signedLine)];
            RrsigRecordData signature = Rrsig(Sign(algorithm, signedSet));
            Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(signedSet, signature, key, s_now), signedLine);
            Assert.AreEqual(DnssecVerifyResult.InvalidSignature, Dnssec.VerifyRecordSet([DnsRecord.Parse(otherLine)], signature, key, s_now), otherLine);
        }
    }

    [TestMethod]
    [DataRow(DnssecAlgorithm.RsaSha256)]
    [DataRow(DnssecAlgorithm.RsaSha512)]
    [DataRow(DnssecAlgorithm.EcdsaP256Sha256)]
    [DataRow(DnssecAlgorithm.EcdsaP384Sha384)]
    public void Verify_WildcardExpandedAnswer(DnssecAlgorithm algorithm)
    {
        DnsRecord[] wildcard = [DnsRecord.Parse("*.example.com. 300 IN TXT \"from the wildcard\"")];
        DnsRecord signature = Sign(algorithm, wildcard);
        RrsigRecordData rrsig = Rrsig(signature);
        DnsKeyRecordData key = Key(algorithm).PublicKey;
        // The asterisk label is not counted (RFC 4034 section 3.1.3).
        Assert.AreEqual((byte)2, rrsig.Labels);
        Assert.AreEqual(DnsName.Parse("*.example.com"), signature.Name);

        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(wildcard, rrsig, key, s_now));
        // The answer for a name that the wildcard matched: the RRSIG has fewer labels than the owner.
        foreach (string owner in new[] { "a.example.com", "A.EXAMPLE.COM", "x.y.example.com", "deep.er.and.deeper.example.com", "*.a.example.com" })
        {
            DnsRecord[] expanded = [DnsRecord.Parse($"{owner}. 300 IN TXT \"from the wildcard\"")];
            Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(expanded, rrsig, key, s_now), owner);
        }

        // Another zone, other data, or an owner with fewer labels than the RRSIG.
        Assert.AreEqual(DnssecVerifyResult.InvalidSignature,
            Dnssec.VerifyRecordSet([DnsRecord.Parse("a.example.org. 300 IN TXT \"from the wildcard\"")], rrsig, key, s_now));
        Assert.AreEqual(DnssecVerifyResult.InvalidSignature,
            Dnssec.VerifyRecordSet([DnsRecord.Parse("a.example.com. 300 IN TXT \"something else\"")], rrsig, key, s_now));
        Assert.AreEqual(DnssecVerifyResult.InvalidSignature,
            Dnssec.VerifyRecordSet([DnsRecord.Parse("example.com. 300 IN TXT \"from the wildcard\"")], rrsig, key, s_now));
        Assert.AreEqual(DnssecVerifyResult.Malformed, Dnssec.VerifyRecordSet([DnsRecord.Parse("com. 300 IN TXT \"from the wildcard\"")], rrsig, key, s_now));

        // A signature of an exact name does not cover an expansion.
        DnsRecord[] exact = [DnsRecord.Parse("a.example.com. 300 IN TXT \"exact\"")];
        RrsigRecordData exactSignature = Rrsig(Sign(algorithm, exact));
        Assert.AreEqual((byte)3, exactSignature.Labels);
        Assert.AreEqual(DnssecVerifyResult.InvalidSignature,
            Dnssec.VerifyRecordSet([DnsRecord.Parse("b.a.example.com. 300 IN TXT \"exact\"")], exactSignature, key, s_now));
    }

    [TestMethod]
    [DataRow(DnssecAlgorithm.RsaSha256)]
    [DataRow(DnssecAlgorithm.RsaSha512)]
    [DataRow(DnssecAlgorithm.EcdsaP256Sha256)]
    [DataRow(DnssecAlgorithm.EcdsaP384Sha384)]
    public void Verify_ChangedData_IsInvalidSignature(DnssecAlgorithm algorithm)
    {
        List<DnsRecord> set = Addresses();
        RrsigRecordData rrsig = Rrsig(Sign(algorithm, set));
        DnsKeyRecordData key = Key(algorithm).PublicKey;
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(set, rrsig, key, s_now));

        List<DnsRecord> changed = Addresses();
        changed[2] = DnsRecord.Parse("www.example.com. 3600 IN A 10.0.0.2");
        Assert.AreEqual(DnssecVerifyResult.InvalidSignature, Dnssec.VerifyRecordSet(changed, rrsig, key, s_now), "A record changed.");

        List<DnsRecord> added = Addresses();
        added.Add(DnsRecord.Parse("www.example.com. 3600 IN A 203.0.113.1"));
        Assert.AreEqual(DnssecVerifyResult.InvalidSignature, Dnssec.VerifyRecordSet(added, rrsig, key, s_now), "A record added.");

        List<DnsRecord> removed = Addresses();
        removed.RemoveAt(0);
        Assert.AreEqual(DnssecVerifyResult.InvalidSignature, Dnssec.VerifyRecordSet(removed, rrsig, key, s_now), "A record removed.");

        Assert.AreEqual(DnssecVerifyResult.InvalidSignature, Dnssec.VerifyRecordSet(Addresses("ww2.example.com"), rrsig, key, s_now), "Another owner.");
        List<DnsRecord> otherClass = Addresses();
        foreach (DnsRecord r in otherClass) r.Class = DnsClass.CH;
        Assert.AreEqual(DnssecVerifyResult.InvalidSignature, Dnssec.VerifyRecordSet(otherClass, rrsig, key, s_now), "Another class.");

        // Every field of the RRSIG is part of the signed data.
        Assert.AreEqual(DnssecVerifyResult.InvalidSignature, Dnssec.VerifyRecordSet(set, With(rrsig, originalTtl: 3601), key, s_now), "Original TTL.");
        Assert.AreEqual(DnssecVerifyResult.InvalidSignature, Dnssec.VerifyRecordSet(set, With(rrsig, expiration: rrsig.Expiration + 1), key, s_now), "Expiration.");
        Assert.AreEqual(DnssecVerifyResult.InvalidSignature, Dnssec.VerifyRecordSet(set, With(rrsig, inception: rrsig.Inception - 1), key, s_now), "Inception.");
        Assert.AreEqual(DnssecVerifyResult.InvalidSignature, Dnssec.VerifyRecordSet(set, With(rrsig, signer: "example.net"), key, s_now), "Signer.");
        Assert.AreEqual(DnssecVerifyResult.InvalidSignature, Dnssec.VerifyRecordSet(set, With(rrsig, labels: 2), key, s_now), "Labels.");

        // The signature itself.
        for (int i = 0; i < rrsig.Signature.Length; i += 7)
        {
            byte[] signature = (byte[])rrsig.Signature.Clone();
            signature[i] ^= 0x10;
            Assert.AreEqual(DnssecVerifyResult.InvalidSignature, Dnssec.VerifyRecordSet(set, With(rrsig, signature: signature), key, s_now), $"Signature octet {i}.");
        }
        foreach (byte[] wrong in new byte[][] { rrsig.Signature[..^1], [.. rrsig.Signature, 0], [], new byte[rrsig.Signature.Length], [0xFF] })
        {
            // A signature of the wrong size is not valid; whether the platform calls it malformed is not important.
            DnssecVerifyResult result = Dnssec.VerifyRecordSet(set, With(rrsig, signature: wrong), key, s_now);
            Assert.IsTrue(result is DnssecVerifyResult.InvalidSignature or DnssecVerifyResult.Malformed, $"Signature of {wrong.Length} octets: {result}");
        }
    }

    [TestMethod]
    [DataRow(DnssecAlgorithm.RsaSha256)]
    [DataRow(DnssecAlgorithm.EcdsaP256Sha256)]
    public void Verify_TtlOfTheRecords_DoesNotMatter(DnssecAlgorithm algorithm)
    {
        // A cache counts the TTL down; the signature covers the original TTL of the RRSIG.
        RrsigRecordData rrsig = Rrsig(Sign(algorithm, Addresses(ttl: 3600)));
        DnsKeyRecordData key = Key(algorithm).PublicKey;
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(Addresses(ttl: 17), rrsig, key, s_now));
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(Addresses(ttl: 0), rrsig, key, s_now));
        List<DnsRecord> uneven = Addresses(ttl: 100);
        uneven[1].Ttl = 5;
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(uneven, rrsig, key, s_now));
    }

    [TestMethod]
    [DataRow(DnssecAlgorithm.RsaSha256)]
    [DataRow(DnssecAlgorithm.RsaSha512)]
    [DataRow(DnssecAlgorithm.EcdsaP256Sha256)]
    [DataRow(DnssecAlgorithm.EcdsaP384Sha384)]
    public void Verify_ThroughAMessage(DnssecAlgorithm algorithm)
    {
        DnssecSigningKey signingKey = Key(algorithm);
        List<DnsRecord> set =
        [
            DnsRecord.Parse("example.com. 300 IN MX 10 Mail.example.com."),
            DnsRecord.Parse("example.com. 300 IN MX 20 mail2.example.com."),
        ];
        DnsRecord signature = Sign(algorithm, set);
        var keyRecord = new DnsRecord("example.com", 3600, signingKey.PublicKey);
        DnsRecord keySignature = Sign(algorithm, [keyRecord]);

        var response = new DnsMessage { Id = 5, IsResponse = true, AuthenticData = true };
        response.Questions.Add(new DnsQuestion("example.com", DnsRecordType.MX));
        response.Answers.AddRange(set);
        response.Answers.Add(signature);
        response.Additionals.Add(keyRecord);
        response.Additionals.Add(keySignature);
        response.Edns = new DnsEdns { DnssecOk = true };

        foreach (bool compress in new[] { true, false })
        {
            DnsMessage parsed = DnsMessage.Parse(response.ToArray(compress));
            List<DnsRecord> answers = parsed.Answers.Where(r => r.Type == DnsRecordType.MX).ToList();
            RrsigRecordData rrsig = Rrsig(parsed.Answers.Single(r => r.Type == DnsRecordType.RRSIG));
            DnsKeyRecordData key = Assert.IsInstanceOfType<DnsKeyRecordData>(parsed.Additionals.Single(r => r.Type == DnsRecordType.DNSKEY).Data);
            RrsigRecordData keyRrsig = Rrsig(parsed.Additionals.Single(r => r.Type == DnsRecordType.RRSIG));

            Assert.AreEqual(signingKey.PublicKey.KeyTag, key.KeyTag);
            Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(answers, rrsig, key, s_now), $"compress={compress}");
            Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(parsed.Additionals.Where(r => r.Type == DnsRecordType.DNSKEY).ToList(), keyRrsig, key, s_now));
            Assert.IsTrue(Dnssec.VerifyDs(Dnssec.CreateDs("example.com", signingKey.PublicKey), "example.com", key));
        }
    }

    [TestMethod]
    [DataRow(DnssecAlgorithm.RsaSha256)]
    [DataRow(DnssecAlgorithm.EcdsaP256Sha256)]
    public void Verify_RecordSetWhoseCanonicalFormIsLargerThanTwoMessages(DnssecAlgorithm algorithm)
    {
        // With name compression a message of a few kilobytes holds a record set whose canonical form, where every name
        // is written out, is more than twice the largest message. A validator gets such a set from the network, so it
        // is verified like any other set and is not a reason for an exception.
        string suffix = $"{new string('a', 63)}.{new string('b', 63)}.{new string('c', 63)}.example";
        DnsName owner = $"{new string('o', 52)}.{suffix}";
        const int Count = 300;
        var set = new List<DnsRecord>();
        for (int i = 0; i < Count; i++)
            set.Add(new DnsRecord(owner, 300, new NameRecordData(DnsRecordType.NS, $"NS{i:000}{new string('n', 45)}.{suffix}")));
        DnsRecord signature = Sign(algorithm, set, signer: "example");
        DnsKeyRecordData key = Key(algorithm).PublicKey;

        var response = new DnsMessage { Id = 9, IsResponse = true };
        response.Answers.AddRange(set);
        response.Answers.Add(signature);
        byte[] wire = response.ToArray();
        Assert.IsLessThan(24000, wire.Length);

        DnsMessage parsed = DnsMessage.Parse(wire);
        List<DnsRecord> answers = parsed.Answers.Where(r => r.Type == DnsRecordType.NS).ToList();
        RrsigRecordData rrsig = Rrsig(parsed.Answers.Single(r => r.Type == DnsRecordType.RRSIG));
        Assert.HasCount(Count, answers);

        byte[] signed = Dnssec.BuildSignedData(answers, rrsig);
        int recordLength = owner.WireLength + 10 + answers[0].Data.ToArray().Length;
        Assert.HasCount(18 + H.Wire("example").Length + Count * recordLength, signed);
        Assert.IsGreaterThan(2 * DnsMessage.MaxLength, signed.Length);
        // Canonical form: the names of the NS data are in lower case. The first 18 octets are left out: the key tag
        // of a generated key can be any two octets.
        Assert.IsFalse(signed.AsSpan(18).ContainsAny((byte)'N', (byte)'S'));

        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(answers, rrsig, key, s_now));
        answers.Reverse();
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(answers, rrsig, key, s_now));
        answers.RemoveAt(17);
        Assert.AreEqual(DnssecVerifyResult.InvalidSignature, Dnssec.VerifyRecordSet(answers, rrsig, key, s_now));
    }

    [TestMethod]
    public void Verify_WithTheSystemClock()
    {
        DnsRecord[] set = [DnsRecord.Parse("www.example.com. 60 IN A 192.0.2.1")];
        DnsKeyRecordData key = Key(DnssecAlgorithm.EcdsaP256Sha256).PublicKey;
        DateTimeOffset now = DateTimeOffset.UtcNow;

        RrsigRecordData current = Rrsig(Sign(DnssecAlgorithm.EcdsaP256Sha256, set, inception: now.AddHours(-1), expiration: now.AddHours(1)));
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(set, current, key));
        RrsigRecordData old = Rrsig(Sign(DnssecAlgorithm.EcdsaP256Sha256, set, inception: now.AddDays(-30), expiration: now.AddDays(-1)));
        Assert.AreEqual(DnssecVerifyResult.Expired, Dnssec.VerifyRecordSet(set, old, key));
        RrsigRecordData future = Rrsig(Sign(DnssecAlgorithm.EcdsaP256Sha256, set, inception: now.AddDays(1), expiration: now.AddDays(30)));
        Assert.AreEqual(DnssecVerifyResult.NotYetValid, Dnssec.VerifyRecordSet(set, future, key));
    }

    // ---- Validity period ----

    [TestMethod]
    public void Verify_ValidityPeriod_Boundaries()
    {
        DnsRecord[] set = [DnsRecord.Parse("www.example.com. 60 IN A 192.0.2.1")];
        RrsigRecordData rrsig = Rrsig(Sign(DnssecAlgorithm.EcdsaP256Sha256, set));
        DnsKeyRecordData key = Key(DnssecAlgorithm.EcdsaP256Sha256).PublicKey;

        Assert.AreEqual(DnssecVerifyResult.NotYetValid, Dnssec.VerifyRecordSet(set, rrsig, key, s_inception.AddSeconds(-1)));
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(set, rrsig, key, s_inception));
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(set, rrsig, key, s_inception.AddSeconds(1)));
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(set, rrsig, key, s_expiration.AddSeconds(-1)));
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(set, rrsig, key, s_expiration));
        Assert.AreEqual(DnssecVerifyResult.Expired, Dnssec.VerifyRecordSet(set, rrsig, key, s_expiration.AddSeconds(1)));
        Assert.AreEqual(DnssecVerifyResult.Expired, Dnssec.VerifyRecordSet(set, rrsig, key, s_expiration.AddYears(10)));
        Assert.AreEqual(DnssecVerifyResult.NotYetValid, Dnssec.VerifyRecordSet(set, rrsig, key, s_inception.AddYears(-10)));
        // A local time is the same instant.
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(set, rrsig, key, s_now.ToOffset(TimeSpan.FromHours(9))));
    }

    [TestMethod]
    public void Verify_ValidityPeriod_UsesSerialNumberArithmetic()
    {
        // A validity period across the wrap of the 32-bit clock on 7 February 2106.
        DateTimeOffset wrap = DateTimeOffset.FromUnixTimeSeconds(1L << 32);
        DnsRecord[] set = [DnsRecord.Parse("www.example.com. 60 IN A 192.0.2.1")];
        RrsigRecordData rrsig = Rrsig(Sign(DnssecAlgorithm.EcdsaP256Sha256, set, inception: wrap.AddDays(-10), expiration: wrap.AddDays(10)));
        DnsKeyRecordData key = Key(DnssecAlgorithm.EcdsaP256Sha256).PublicKey;
        Assert.IsLessThan(rrsig.Inception, rrsig.Expiration, "The expiration wrapped around.");

        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(set, rrsig, key, wrap.AddDays(-5)));
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(set, rrsig, key, wrap));
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(set, rrsig, key, wrap.AddDays(5)));
        Assert.AreEqual(DnssecVerifyResult.NotYetValid, Dnssec.VerifyRecordSet(set, rrsig, key, wrap.AddDays(-11)));
        Assert.AreEqual(DnssecVerifyResult.Expired, Dnssec.VerifyRecordSet(set, rrsig, key, wrap.AddDays(11)));
    }

    // ---- Key mismatch, unsupported algorithm, malformed input ----

    [TestMethod]
    public void Verify_KeyThatDoesNotMatchTheSignature_IsKeyMismatch()
    {
        DnsRecord[] set = [DnsRecord.Parse("www.example.com. 60 IN A 192.0.2.1")];
        RrsigRecordData rrsig = Rrsig(Sign(DnssecAlgorithm.EcdsaP256Sha256, set));
        DnsKeyRecordData key = Key(DnssecAlgorithm.EcdsaP256Sha256).PublicKey;
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(set, rrsig, key, s_now));

        // Another key: the key tag differs.
        DnssecSigningKey other = DnssecSigningKey.Generate(DnssecAlgorithm.EcdsaP256Sha256);
        while (other.PublicKey.KeyTag == key.KeyTag)
        {
            // One pair of keys in 65536 has the same key tag.
            other.Dispose();
            other = DnssecSigningKey.Generate(DnssecAlgorithm.EcdsaP256Sha256);
        }
        using DnssecSigningKey disposeOther = other;
        Assert.AreEqual(DnssecVerifyResult.KeyMismatch, Dnssec.VerifyRecordSet(set, rrsig, other.PublicKey, s_now));
        Assert.AreEqual(DnssecVerifyResult.KeyMismatch, Dnssec.VerifyRecordSet(set, With(rrsig, keyTag: (ushort)(rrsig.KeyTag + 1)), key, s_now));
        // Another key that happens to have the key tag of the signature: the signature decides.
        Assert.AreEqual(DnssecVerifyResult.InvalidSignature, Dnssec.VerifyRecordSet(set, With(rrsig, keyTag: other.PublicKey.KeyTag), other.PublicKey, s_now));

        // Another algorithm number in the RRSIG or in the key.
        Assert.AreEqual(DnssecVerifyResult.KeyMismatch, Dnssec.VerifyRecordSet(set, With(rrsig, algorithm: DnssecAlgorithm.EcdsaP384Sha384), key, s_now));
        var sameKeyOtherAlgorithm = new DnsKeyRecordData(256, DnssecAlgorithm.RsaSha256, key.PublicKey);
        Assert.AreEqual(DnssecVerifyResult.KeyMismatch,
            Dnssec.VerifyRecordSet(set, With(rrsig, keyTag: sameKeyOtherAlgorithm.KeyTag), sameKeyOtherAlgorithm, s_now));

        // The key tag and the algorithm match, but the key is not usable for zone signatures.
        foreach (DnsKeyRecordData unusable in new[]
                 {
                     new DnsKeyRecordData(0, DnssecAlgorithm.EcdsaP256Sha256, key.PublicKey),
                     new DnsKeyRecordData(1, DnssecAlgorithm.EcdsaP256Sha256, key.PublicKey),
                     new DnsKeyRecordData(DnsKeyRecordData.ZoneKeyFlag | DnsKeyRecordData.RevokeFlag, DnssecAlgorithm.EcdsaP256Sha256, key.PublicKey),
                     new DnsKeyRecordData(256, DnssecAlgorithm.EcdsaP256Sha256, key.PublicKey, protocol: 2),
                     new DnsKeyRecordData(256, DnssecAlgorithm.EcdsaP256Sha256, key.PublicKey, protocol: 255),
                 })
        {
            Assert.AreEqual(DnssecVerifyResult.KeyMismatch, Dnssec.VerifyRecordSet(set, With(rrsig, keyTag: unusable.KeyTag), unusable, s_now), unusable.ToString());
        }

        // A key-signing key (flags 257) has the zone key flag: only the key tag changes.
        var ksk = new DnsKeyRecordData(257, DnssecAlgorithm.EcdsaP256Sha256, key.PublicKey);
        Assert.AreEqual(DnssecVerifyResult.InvalidSignature, Dnssec.VerifyRecordSet(set, With(rrsig, keyTag: ksk.KeyTag), ksk, s_now));
    }

    [TestMethod]
    public void Verify_Ed25519_IsUnsupportedAlgorithm()
    {
        // RFC 8080 section 6.1. The .NET base class library has no Ed25519.
        var key = new DnsKeyRecordData(257, DnssecAlgorithm.Ed25519, Convert.FromBase64String(Rfc8080Ed25519Key));
        Assert.AreEqual((ushort)3613, key.KeyTag);
        RrsigRecordData rrsig = Assert.IsInstanceOfType<RrsigRecordData>(DnsRecordData.Parse(DnsRecordType.RRSIG,
            "MX 15 2 3600 1440021600 1438207200 3613 example.com. oL9krJun7xfBOIWcGHi7mag5/hdZrKWw15jPGrHpjQeRAvTdszaPD+QLs3fx8A4M3e23mRZ9VrbpMngwcrqNAg=="));
        DnsRecord[] set = [DnsRecord.Parse("example.com. 3600 IN MX 10 mail.example.com.")];
        Assert.AreEqual(DnssecVerifyResult.UnsupportedAlgorithm, Dnssec.VerifyRecordSet(set, rrsig, key, DateTimeOffset.FromUnixTimeSeconds(1439000000)));
        // The algorithm is reported before the validity period is looked at.
        Assert.AreEqual(DnssecVerifyResult.UnsupportedAlgorithm, Dnssec.VerifyRecordSet(set, rrsig, key));
        // A DS digest does not depend on the algorithm of the key.
        Assert.IsTrue(Dnssec.VerifyDs(Dnssec.CreateDs("example.com", key), "example.com", key));
    }

    [TestMethod]
    [DataRow(DnssecAlgorithm.Ed448)]
    [DataRow(DnssecAlgorithm.RsaMd5)]
    [DataRow(DnssecAlgorithm.Dsa)]
    [DataRow(DnssecAlgorithm.DsaNsec3Sha1)]
    [DataRow(DnssecAlgorithm.EccGost)]
    [DataRow(DnssecAlgorithm.DiffieHellman)]
    [DataRow((DnssecAlgorithm)0)]
    [DataRow((DnssecAlgorithm)17)]
    [DataRow((DnssecAlgorithm)253)]
    public void Verify_AlgorithmWithoutImplementation_IsUnsupportedAlgorithm(DnssecAlgorithm algorithm)
    {
        var key = new DnsKeyRecordData(256, algorithm, new byte[57]);
        var rrsig = new RrsigRecordData(DnsRecordType.A, algorithm, 3, 60, (uint)s_expiration.ToUnixTimeSeconds(), (uint)s_inception.ToUnixTimeSeconds(), key.KeyTag,
            "example.com", new byte[114]);
        DnsRecord[] set = [DnsRecord.Parse("www.example.com. 60 IN A 192.0.2.1")];
        Assert.AreEqual(DnssecVerifyResult.UnsupportedAlgorithm, Dnssec.VerifyRecordSet(set, rrsig, key, s_now));
        Assert.ThrowsExactly<NotSupportedException>(() => DnssecSigningKey.Generate(algorithm));
    }

    [TestMethod]
    [DataRow(DnssecAlgorithm.RsaSha256)]
    [DataRow(DnssecAlgorithm.EcdsaP256Sha256)]
    public void Verify_RecordSetThatTheSignatureCannotCover_IsMalformed(DnssecAlgorithm algorithm)
    {
        List<DnsRecord> set = Addresses();
        RrsigRecordData rrsig = Rrsig(Sign(algorithm, set));
        DnsKeyRecordData key = Key(algorithm).PublicKey;

        Assert.AreEqual(DnssecVerifyResult.Malformed, Dnssec.VerifyRecordSet([], rrsig, key, s_now), "Empty record set.");

        List<DnsRecord> otherType = Addresses();
        otherType.Add(DnsRecord.Parse("www.example.com. 3600 IN AAAA 2001:db8::1"));
        Assert.AreEqual(DnssecVerifyResult.Malformed, Dnssec.VerifyRecordSet(otherType, rrsig, key, s_now), "Two types.");

        List<DnsRecord> otherName = Addresses();
        otherName[3].Name = "ww2.example.com";
        Assert.AreEqual(DnssecVerifyResult.Malformed, Dnssec.VerifyRecordSet(otherName, rrsig, key, s_now), "Two owner names.");

        List<DnsRecord> otherClass = Addresses();
        otherClass[1].Class = DnsClass.CH;
        Assert.AreEqual(DnssecVerifyResult.Malformed, Dnssec.VerifyRecordSet(otherClass, rrsig, key, s_now), "Two classes.");

        Assert.AreEqual(DnssecVerifyResult.Malformed, Dnssec.VerifyRecordSet(set, With(rrsig, typeCovered: DnsRecordType.AAAA), key, s_now), "The RRSIG covers another type.");
        Assert.AreEqual(DnssecVerifyResult.Malformed, Dnssec.VerifyRecordSet(set, With(rrsig, labels: 4), key, s_now), "More labels than the owner name.");
        Assert.AreEqual(DnssecVerifyResult.Malformed, Dnssec.VerifyRecordSet(set, With(rrsig, labels: 255), key, s_now), "Many more labels than the owner name.");
        Assert.AreEqual(DnssecVerifyResult.Malformed,
            Dnssec.VerifyRecordSet([DnsRecord.Parse("*.example.com. 3600 IN A 192.0.2.1")], With(rrsig, labels: 3), key, s_now), "The asterisk label does not count.");

        // The validity period is checked before the record set.
        Assert.AreEqual(DnssecVerifyResult.Expired, Dnssec.VerifyRecordSet([], rrsig, key, s_expiration.AddDays(1)));
    }

    [TestMethod]
    [DataRow("", DisplayName = "empty")]
    [DataRow("03", DisplayName = "exponent length only")]
    [DataRow("0301", DisplayName = "2 octets")]
    [DataRow("03010001", DisplayName = "exponent without modulus")]
    [DataRow("00000001", DisplayName = "long form with exponent length 0")]
    [DataRow("000004010001", DisplayName = "long form, exponent longer than the key")]
    [DataRow("FF010001AABBCCDD", DisplayName = "exponent longer than the key")]
    [DataRow("0301000100000000", DisplayName = "modulus of zero")]
    [DataRow("03000000AABBCCDD", DisplayName = "exponent of zero")]
    [DataRow("03010001AB", DisplayName = "modulus of one octet")]
    public void Verify_RsaKeyThatCannotBeDecoded_IsMalformed(string keyHex)
    {
        DnsRecord[] set = [DnsRecord.Parse("www.example.com. 60 IN A 192.0.2.1")];
        foreach (DnssecAlgorithm algorithm in new[] { DnssecAlgorithm.RsaSha1, DnssecAlgorithm.RsaSha1Nsec3Sha1, DnssecAlgorithm.RsaSha256, DnssecAlgorithm.RsaSha512 })
        {
            var key = new DnsKeyRecordData(256, algorithm, H.Hex(keyHex));
            var rrsig = new RrsigRecordData(DnsRecordType.A, algorithm, 3, 60, (uint)s_expiration.ToUnixTimeSeconds(), (uint)s_inception.ToUnixTimeSeconds(), key.KeyTag,
                "example.com", new byte[256]);
            DnssecVerifyResult result = Dnssec.VerifyRecordSet(set, rrsig, key, s_now);
            Assert.IsTrue(result is DnssecVerifyResult.Malformed or DnssecVerifyResult.InvalidSignature, $"{algorithm}: {result}");
        }
    }

    [TestMethod]
    public void Verify_KeysFromTheNetwork_NeverThrow()
    {
        // A DNSKEY and an RRSIG are attacker-controlled input: random key and signature octets give a result, not an exception.
        DnsRecord[] set = [DnsRecord.Parse("www.example.com. 60 IN A 192.0.2.1")];
        var random = new Random(8624);
        DnssecAlgorithm[] algorithms = [DnssecAlgorithm.RsaSha1, DnssecAlgorithm.RsaSha1Nsec3Sha1, DnssecAlgorithm.RsaSha256, DnssecAlgorithm.RsaSha512,
            DnssecAlgorithm.EcdsaP256Sha256, DnssecAlgorithm.EcdsaP384Sha384];
        byte[] rsaKey = Key(DnssecAlgorithm.RsaSha256).PublicKey.PublicKey;
        byte[] ecKey = Key(DnssecAlgorithm.EcdsaP256Sha256).PublicKey.PublicKey;
        var results = new Dictionary<DnssecVerifyResult, int>();
        for (int i = 0; i < 1500; i++)
        {
            DnssecAlgorithm algorithm = algorithms[random.Next(algorithms.Length)];
            byte[] publicKey;
            switch (random.Next(4))
            {
                case 0:
                    publicKey = new byte[random.Next(0, 300)];
                    random.NextBytes(publicKey);
                    break;
                case 1:
                    publicKey = new byte[random.Next(0, 6) switch { 0 => 64, 1 => 96, 2 => 63, 3 => 97, 4 => 65, _ => 32 }];
                    random.NextBytes(publicKey);
                    break;
                case 2:
                    publicKey = (byte[])rsaKey.Clone();
                    publicKey[random.Next(publicKey.Length)] ^= (byte)(1 << random.Next(8));
                    if (random.Next(3) == 0) publicKey = publicKey[..random.Next(publicKey.Length)];
                    break;
                default:
                    publicKey = (byte[])ecKey.Clone();
                    publicKey[random.Next(publicKey.Length)] ^= (byte)(1 << random.Next(8));
                    break;
            }
            byte[] signature = new byte[random.Next(5) switch { 0 => 64, 1 => 96, 2 => 256, 3 => 0, _ => random.Next(0, 600) }];
            random.NextBytes(signature);
            var key = new DnsKeyRecordData(256, algorithm, publicKey);
            var rrsig = new RrsigRecordData(DnsRecordType.A, algorithm, 3, 60, (uint)s_expiration.ToUnixTimeSeconds(), (uint)s_inception.ToUnixTimeSeconds(), key.KeyTag,
                "example.com", signature);
            DnssecVerifyResult result;
            try
            {
                result = Dnssec.VerifyRecordSet(set, rrsig, key, s_now);
            }
            catch (Exception e)
            {
                Assert.Fail($"Iteration {i}, {algorithm}, key {H.Hex(publicKey)}, signature of {signature.Length} octets: {e}");
                throw;
            }
            Assert.IsTrue(result is DnssecVerifyResult.Malformed or DnssecVerifyResult.InvalidSignature, $"Iteration {i}: {result}");
            results[result] = results.GetValueOrDefault(result) + 1;
        }
        Assert.IsGreaterThan(0, results.GetValueOrDefault(DnssecVerifyResult.InvalidSignature));
    }

    // ---- RSA details ----

    [TestMethod]
    [DataRow(DnssecAlgorithm.RsaSha1)]
    [DataRow(DnssecAlgorithm.RsaSha1Nsec3Sha1)]
    [DataRow(DnssecAlgorithm.RsaSha256)]
    [DataRow(DnssecAlgorithm.RsaSha512)]
    public void Verify_RsaSignatureMadeOutsideTheLibrary(DnssecAlgorithm algorithm)
    {
        // The library signs with SHA-256 and SHA-512 only; SHA-1 signatures of old zones must still verify.
        using RSA rsa = RSA.Create(2048);
        RSAParameters parameters = rsa.ExportParameters(false);
        byte[] publicKey = H.Cat([(byte)parameters.Exponent!.Length], parameters.Exponent, parameters.Modulus!);
        var key = new DnsKeyRecordData(256, algorithm, publicKey);
        List<DnsRecord> set = Addresses();
        var template = new RrsigRecordData(DnsRecordType.A, algorithm, 3, 3600, (uint)s_expiration.ToUnixTimeSeconds(), (uint)s_inception.ToUnixTimeSeconds(), key.KeyTag,
            "example.com", []);
        HashAlgorithmName hash = algorithm switch
        {
            DnssecAlgorithm.RsaSha256 => HashAlgorithmName.SHA256,
            DnssecAlgorithm.RsaSha512 => HashAlgorithmName.SHA512,
            _ => HashAlgorithmName.SHA1,
        };
        byte[] signature = rsa.SignData(Dnssec.BuildSignedData(set, template), hash, RSASignaturePadding.Pkcs1);
        RrsigRecordData rrsig = With(template, signature: signature);

        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(set, rrsig, key, s_now));
        set.Reverse();
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(set, rrsig, key, s_now));
        set[0] = DnsRecord.Parse("www.example.com. 3600 IN A 192.0.2.99");
        Assert.AreEqual(DnssecVerifyResult.InvalidSignature, Dnssec.VerifyRecordSet(set, rrsig, key, s_now));

        // A signature with another hash does not verify.
        HashAlgorithmName otherHash = hash == HashAlgorithmName.SHA256 ? HashAlgorithmName.SHA512 : HashAlgorithmName.SHA256;
        List<DnsRecord> original = Addresses();
        byte[] wrongHash = rsa.SignData(Dnssec.BuildSignedData(original, template), otherHash, RSASignaturePadding.Pkcs1);
        Assert.AreEqual(DnssecVerifyResult.InvalidSignature, Dnssec.VerifyRecordSet(original, With(template, signature: wrongHash), key, s_now));
        // PSS padding is not what RFC 3110 and RFC 5702 use.
        byte[] pss = rsa.SignData(Dnssec.BuildSignedData(original, template), hash, RSASignaturePadding.Pss);
        Assert.AreEqual(DnssecVerifyResult.InvalidSignature, Dnssec.VerifyRecordSet(original, With(template, signature: pss), key, s_now));
    }

    [TestMethod]
    public void Verify_RsaKey_WithTheLongExponentLengthForm_AndLeadingZeroOctets()
    {
        DnsKeyRecordData key = Key(DnssecAlgorithm.RsaSha256).PublicKey;
        List<DnsRecord> set = Addresses();
        RrsigRecordData rrsig = Rrsig(Sign(DnssecAlgorithm.RsaSha256, set));

        // The key that the library made: one length octet, the exponent 65537, and a modulus of 2048 bits.
        byte[] encoded = key.PublicKey;
        Assert.AreEqual(3, encoded[0]);
        H.AssertBytes(H.Hex("010001"), encoded.AsSpan(1, 3));
        Assert.HasCount(4 + 256, encoded);
        Assert.AreNotEqual(0, encoded[4] & 0x80, "The modulus has no leading zero octet.");

        // RFC 3110 section 2: a first octet of zero is followed by a 16-bit exponent length.
        byte[] longForm = H.Cat(H.Hex("00 0003"), encoded[1..]);
        var longKey = new DnsKeyRecordData(256, DnssecAlgorithm.RsaSha256, longForm);
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(set, With(rrsig, keyTag: longKey.KeyTag), longKey, s_now));

        // Leading zero octets in the modulus do not change the number.
        byte[] padded = H.Cat(encoded[..4], [0, 0], encoded[4..]);
        var paddedKey = new DnsKeyRecordData(256, DnssecAlgorithm.RsaSha256, padded);
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(set, With(rrsig, keyTag: paddedKey.KeyTag), paddedKey, s_now));

        // The same modulus with another exponent is another key.
        byte[] otherExponent = H.Cat(H.Hex("01 03"), encoded[4..]);
        var otherKey = new DnsKeyRecordData(256, DnssecAlgorithm.RsaSha256, otherExponent);
        Assert.AreEqual(DnssecVerifyResult.InvalidSignature, Dnssec.VerifyRecordSet(set, With(rrsig, keyTag: otherKey.KeyTag), otherKey, s_now));
    }

    [TestMethod]
    public void Verify_EcdsaKeyOrSignatureOfTheWrongSize_IsNotValid()
    {
        DnsKeyRecordData key = Key(DnssecAlgorithm.EcdsaP256Sha256).PublicKey;
        List<DnsRecord> set = Addresses();
        RrsigRecordData rrsig = Rrsig(Sign(DnssecAlgorithm.EcdsaP256Sha256, set));
        Assert.HasCount(64, key.PublicKey);

        foreach (byte[] wrong in new byte[][] { key.PublicKey[..63], [.. key.PublicKey, 0], [], new byte[64], Key(DnssecAlgorithm.EcdsaP384Sha384).PublicKey.PublicKey })
        {
            var wrongKey = new DnsKeyRecordData(256, DnssecAlgorithm.EcdsaP256Sha256, wrong);
            DnssecVerifyResult result = Dnssec.VerifyRecordSet(set, With(rrsig, keyTag: wrongKey.KeyTag), wrongKey, s_now);
            Assert.IsTrue(result is DnssecVerifyResult.InvalidSignature or DnssecVerifyResult.Malformed, $"Key of {wrong.Length} octets: {result}");
        }

        // A P-256 key and signature labelled as P-384.
        var relabelled = new DnsKeyRecordData(256, DnssecAlgorithm.EcdsaP384Sha384, key.PublicKey);
        Assert.AreEqual(DnssecVerifyResult.InvalidSignature,
            Dnssec.VerifyRecordSet(set, With(rrsig, algorithm: DnssecAlgorithm.EcdsaP384Sha384, keyTag: relabelled.KeyTag), relabelled, s_now));
    }

    // ---- Signing keys ----

    [TestMethod]
    [DataRow(DnssecAlgorithm.RsaSha256)]
    [DataRow(DnssecAlgorithm.RsaSha512)]
    [DataRow(DnssecAlgorithm.EcdsaP256Sha256)]
    [DataRow(DnssecAlgorithm.EcdsaP384Sha384)]
    public void ExportPkcs8_ImportPkcs8_GivesTheSameKey(DnssecAlgorithm algorithm)
    {
        DnssecSigningKey original = Key(algorithm);
        byte[] pkcs8;
        lock (original) pkcs8 = original.ExportPkcs8();
        Assert.IsGreaterThan(60, pkcs8.Length);

        using DnssecSigningKey imported = DnssecSigningKey.ImportPkcs8(pkcs8, algorithm);
        Assert.AreEqual(original.PublicKey, imported.PublicKey);
        Assert.AreEqual(original.PublicKey.ToString(), imported.PublicKey.ToString());
        Assert.AreEqual(original.PublicKey.KeyTag, imported.PublicKey.KeyTag);
        Assert.AreEqual((ushort)256, imported.PublicKey.Flags);

        // Each key verifies what the other signed.
        List<DnsRecord> set = Addresses();
        DnsRecord fromImported = imported.Sign(set, "example.com", s_inception, s_expiration);
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(set, Rrsig(fromImported), original.PublicKey, s_now));
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(set, Rrsig(Sign(algorithm, set)), imported.PublicKey, s_now));
        using DnssecSigningKey again = DnssecSigningKey.ImportPkcs8(imported.ExportPkcs8(), algorithm);
        Assert.AreEqual(original.PublicKey, again.PublicKey);

        // The same private key as a key-signing key.
        using DnssecSigningKey ksk = DnssecSigningKey.ImportPkcs8(pkcs8, algorithm, keySigningKey: true);
        Assert.AreEqual((ushort)257, ksk.PublicKey.Flags);
        Assert.IsTrue(ksk.PublicKey.IsSecureEntryPoint);
        Assert.IsTrue(ksk.PublicKey.IsZoneKey);
        H.AssertBytes(original.PublicKey.PublicKey, ksk.PublicKey.PublicKey);
        Assert.AreNotEqual(original.PublicKey.KeyTag, ksk.PublicKey.KeyTag);
        DnsRecord fromKsk = ksk.Sign(set, "example.com", s_inception, s_expiration);
        Assert.AreEqual(ksk.PublicKey.KeyTag, Rrsig(fromKsk).KeyTag);
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(set, Rrsig(fromKsk), ksk.PublicKey, s_now));
        Assert.AreEqual(DnssecVerifyResult.KeyMismatch, Dnssec.VerifyRecordSet(set, Rrsig(fromKsk), original.PublicKey, s_now));
    }

    [TestMethod]
    public void ImportPkcs8_KeyThatDoesNotFitTheAlgorithm_Throws()
    {
        byte[] p256, p384, rsa;
        DnssecSigningKey k256 = Key(DnssecAlgorithm.EcdsaP256Sha256), k384 = Key(DnssecAlgorithm.EcdsaP384Sha384), kRsa = Key(DnssecAlgorithm.RsaSha256);
        lock (k256) p256 = k256.ExportPkcs8();
        lock (k384) p384 = k384.ExportPkcs8();
        lock (kRsa) rsa = kRsa.ExportPkcs8();

        // RFC 6605: algorithm 13 is P-256 and algorithm 14 is P-384.
        Assert.Throws<CryptographicException>(() => DnssecSigningKey.ImportPkcs8(p256, DnssecAlgorithm.EcdsaP384Sha384));
        Assert.Throws<CryptographicException>(() => DnssecSigningKey.ImportPkcs8(p384, DnssecAlgorithm.EcdsaP256Sha256));
        Assert.Throws<CryptographicException>(() => DnssecSigningKey.ImportPkcs8(rsa, DnssecAlgorithm.EcdsaP256Sha256));
        Assert.Throws<CryptographicException>(() => DnssecSigningKey.ImportPkcs8(p256, DnssecAlgorithm.RsaSha256));
        Assert.Throws<CryptographicException>(() => DnssecSigningKey.ImportPkcs8([1, 2, 3], DnssecAlgorithm.EcdsaP256Sha256));
        Assert.Throws<CryptographicException>(() => DnssecSigningKey.ImportPkcs8([], DnssecAlgorithm.RsaSha256));

        // An RSA key can be used for both RSA algorithms.
        using DnssecSigningKey sha512 = DnssecSigningKey.ImportPkcs8(rsa, DnssecAlgorithm.RsaSha512);
        Assert.AreEqual(DnssecAlgorithm.RsaSha512, sha512.PublicKey.Algorithm);

        // Algorithms that the library cannot sign with.
        Assert.ThrowsExactly<NotSupportedException>(() => DnssecSigningKey.ImportPkcs8(p256, DnssecAlgorithm.Ed25519));
        Assert.ThrowsExactly<NotSupportedException>(() => DnssecSigningKey.ImportPkcs8(rsa, DnssecAlgorithm.RsaSha1));
    }

    [TestMethod]
    public void Generate_Defaults_AndKeySigningKey()
    {
        using DnssecSigningKey zsk = DnssecSigningKey.Generate();
        Assert.AreEqual(DnssecAlgorithm.EcdsaP256Sha256, zsk.PublicKey.Algorithm);
        Assert.AreEqual((ushort)256, zsk.PublicKey.Flags);
        Assert.AreEqual(DnsRecordType.DNSKEY, zsk.PublicKey.Type);
        Assert.HasCount(64, zsk.PublicKey.PublicKey);

        using DnssecSigningKey ksk = DnssecSigningKey.Generate(DnssecAlgorithm.EcdsaP384Sha384, keySigningKey: true);
        Assert.AreEqual((ushort)257, ksk.PublicKey.Flags);
        Assert.HasCount(96, ksk.PublicKey.PublicKey);

        using DnssecSigningKey other = DnssecSigningKey.Generate();
        Assert.AreNotEqual(zsk.PublicKey, other.PublicKey);

        using DnssecSigningKey small = DnssecSigningKey.Generate(DnssecAlgorithm.RsaSha256, rsaKeySize: 1024);
        Assert.HasCount(4 + 128, small.PublicKey.PublicKey);

        // A key signs its own DNSKEY record set, and a DS of the key verifies.
        DnsRecord[] keys = [new DnsRecord("example.com", 3600, ksk.PublicKey), new DnsRecord("example.com", 3600, zsk.PublicKey)];
        DnsRecord signature = ksk.Sign(keys, "example.com", s_inception, s_expiration);
        Assert.AreEqual(DnssecVerifyResult.Valid, Dnssec.VerifyRecordSet(keys, Rrsig(signature), ksk.PublicKey, s_now));
        Assert.AreEqual(DnssecVerifyResult.KeyMismatch, Dnssec.VerifyRecordSet(keys, Rrsig(signature), zsk.PublicKey, s_now));
        DsRecordData ds = Dnssec.CreateDs("example.com", ksk.PublicKey);
        Assert.AreEqual(ksk.PublicKey.KeyTag, ds.KeyTag);
        Assert.AreEqual(DnssecAlgorithm.EcdsaP384Sha384, ds.Algorithm);
        Assert.AreEqual(DnssecDigestType.Sha256, ds.DigestType);
        Assert.IsTrue(Dnssec.VerifyDs(ds, "example.com", ksk.PublicKey));
        Assert.IsFalse(Dnssec.VerifyDs(ds, "example.com", zsk.PublicKey));
        Assert.IsFalse(Dnssec.VerifyDs(ds, "example.net", ksk.PublicKey));
    }

    [TestMethod]
    public void Sign_RecordSetThatIsNotOneSet_Throws()
    {
        DnssecSigningKey key = Key(DnssecAlgorithm.EcdsaP256Sha256);
        List<DnsRecord> mixed = Addresses();
        mixed.Add(DnsRecord.Parse("www.example.com. 3600 IN AAAA 2001:db8::1"));
        Assert.ThrowsExactly<ArgumentException>(() =>
        {
            lock (key) key.Sign(mixed, "example.com", s_inception, s_expiration);
        });
        List<DnsRecord> twoNames = Addresses();
        twoNames[1].Name = "other.example.com";
        Assert.ThrowsExactly<ArgumentException>(() =>
        {
            lock (key) key.Sign(twoNames, "example.com", s_inception, s_expiration);
        });
    }

    // ---- Signed data and canonical form ----

    [TestMethod]
    public void BuildSignedData_Layout()
    {
        var rrsig = new RrsigRecordData(DnsRecordType.MX, DnssecAlgorithm.EcdsaP256Sha256, 2, 3600, 0x11223344, 0x55667788, 0xABCD, "Example.COM", [1, 2, 3]);
        DnsRecord[] set =
        [
            DnsRecord.Parse("Example.Com. 100 IN MX 20 Mail2.Example.COM."),
            DnsRecord.Parse("EXAMPLE.COM. 200 IN MX 10 MAIL.example.com."),
        ];
        byte[] data = Dnssec.BuildSignedData(set, rrsig);
        byte[] expected = H.Cat(
            // The RRSIG RDATA without the signature, with the signer name in lower case.
            H.Hex("000F 0D 02 00000E10 11223344 55667788 ABCD"), H.Wire("example.com"),
            // Each record: owner in lower case, type, class, the original TTL, and the RDATA in canonical form, in canonical order.
            H.Wire("example.com"), H.Hex("000F 0001 00000E10 0014 000A"), H.Wire("mail.example.com"),
            H.Wire("example.com"), H.Hex("000F 0001 00000E10 0015 0014"), H.Wire("mail2.example.com"));
        H.AssertBytes(expected, data);
    }

    [TestMethod]
    public void BuildSignedData_InvalidInput_Throws()
    {
        var rrsig = new RrsigRecordData(DnsRecordType.A, DnssecAlgorithm.EcdsaP256Sha256, 3, 3600, 2, 1, 1, "example.com", []);
        Assert.ThrowsExactly<ArgumentException>(() => Dnssec.BuildSignedData([], rrsig));
        Assert.ThrowsExactly<ArgumentException>(() => Dnssec.BuildSignedData([DnsRecord.Parse("www.example.com. 1 IN AAAA ::1")], rrsig));
        Assert.ThrowsExactly<ArgumentException>(() => Dnssec.BuildSignedData([DnsRecord.Parse("example.com. 1 IN A 192.0.2.1")], rrsig));
        Assert.ThrowsExactly<ArgumentException>(() =>
            Dnssec.BuildSignedData([DnsRecord.Parse("www.example.com. 1 IN A 192.0.2.1"), DnsRecord.Parse("ww2.example.com. 1 IN A 192.0.2.1")], rrsig));
    }

    [TestMethod]
    public void GetCanonicalData_LowerCasesNames_OnlyForTheListedTypes()
    {
        H.AssertBytes(H.Cat(H.Hex("000A"), H.Wire("mail.example.com")), Dnssec.GetCanonicalData(new MxRecordData(10, "MAIL.Example.COM")));
        H.AssertBytes(H.Wire("ns.example.com"), Dnssec.GetCanonicalData(new NameRecordData(DnsRecordType.NS, "NS.Example.COM")));
        H.AssertBytes(H.Wire("t.example.com"), Dnssec.GetCanonicalData(new NameRecordData(DnsRecordType.DNAME, "T.Example.COM")));
        H.AssertBytes(H.Cat(H.Hex("000100020003"), H.Wire("t.example.com")), Dnssec.GetCanonicalData(new SrvRecordData(1, 2, 3, "T.Example.COM")));
        H.AssertBytes(H.Cat(H.Wire("ns.example.com"), H.Wire("host.example.com"), H.Hex("0000000100000002000000030000000400000005")),
            Dnssec.GetCanonicalData(new SoaRecordData("NS.Example.COM", "Host.Example.COM", 1, 2, 3, 4, 5)));

        // RFC 6840 section 5.1: NSEC is not in the list.
        H.AssertBytes(H.Cat(H.Wire("B.Example.COM"), H.Hex("000140")), Dnssec.GetCanonicalData(new NsecRecordData("B.Example.COM", DnsRecordType.A)));
        // Types defined after RFC 3597 are never changed.
        byte[] https = Dnssec.GetCanonicalData(DnsRecordData.Parse(DnsRecordType.HTTPS, "1 Svc.Example.COM."));
        H.AssertBytes(H.Cat(H.Hex("0001"), H.Wire("Svc.Example.COM")), https);
        H.AssertBytes(H.Hex("0548656C6C6F"), Dnssec.GetCanonicalData(new TextRecordData("Hello")));
        H.AssertBytes(H.Hex("C0000201"), Dnssec.GetCanonicalData(DnsRecordData.Parse(DnsRecordType.A, "192.0.2.1")));
    }
}
