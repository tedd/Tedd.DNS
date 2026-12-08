namespace Tedd.DNS.Core.Tests;

[TestClass]
public sealed class DnsNameTests
{
    // ---- Parse and format ----

    [TestMethod]
    [DataRow("example.com", "example.com", 13, 2)]
    [DataRow("example.com.", "example.com", 13, 2)]
    [DataRow("WWW.Example.COM", "WWW.Example.COM", 17, 3)]
    [DataRow("a", "a", 3, 1)]
    [DataRow("a.", "a", 3, 1)]
    [DataRow("*.example.com", "*.example.com", 15, 3)]
    [DataRow("_sip._tcp.example.com", "_sip._tcp.example.com", 23, 4)]
    [DataRow("xn--bcher-kva.example", "xn--bcher-kva.example", 23, 2)]
    [DataRow("1.0.0.127.in-addr.arpa", "1.0.0.127.in-addr.arpa", 24, 6)]
    [DataRow("a.b.c.d.e.f.g", "a.b.c.d.e.f.g", 15, 7)]
    public void Parse_Format_RoundTrip(string text, string expected, int wireLength, int labels)
    {
        DnsName name = DnsName.Parse(text);
        Assert.AreEqual(expected, name.ToString());
        Assert.AreEqual(expected + ".", name.ToString(trailingDot: true));
        Assert.AreEqual(wireLength, name.WireLength);
        Assert.AreEqual(wireLength, name.Wire.Length);
        Assert.AreEqual(wireLength, name.WireMemory.Length);
        Assert.AreEqual(labels, name.LabelCount);
        Assert.IsFalse(name.IsRoot);
        Assert.IsTrue(DnsNameWire.IsValid(name.Wire));
        Assert.AreEqual(name, DnsName.Parse(name.ToString()));
        Assert.AreEqual(name, DnsName.Parse(name.ToString(true)));
    }

    [TestMethod]
    public void Parse_ProducesExpectedWire()
    {
        H.AssertBytes(H.Hex("03777777 076578616D706C65 03636F6D 00"), DnsName.Parse("www.example.com").Wire);
        H.AssertBytes(H.Hex("03777777 076578616D706C65 03636F6D 00"), DnsName.Parse("www.example.com.").Wire);
    }

    [TestMethod]
    [DataRow("")]
    [DataRow(".")]
    public void Root_Parses(string text)
    {
        DnsName name = DnsName.Parse(text);
        Assert.IsTrue(name.IsRoot);
        Assert.AreEqual(1, name.WireLength);
        Assert.AreEqual(0, name.LabelCount);
        Assert.AreEqual(".", name.ToString());
        Assert.AreEqual(".", name.ToString(true));
        H.AssertBytes([0], name.Wire);
        Assert.AreEqual(DnsName.Root, name);
        Assert.AreEqual(default, name);
        Assert.IsFalse(name.IsWildcard);
    }

    [TestMethod]
    public void Default_IsRoot()
    {
        DnsName name = default;
        Assert.IsTrue(name.IsRoot);
        H.AssertBytes([0], name.Wire);
        H.AssertBytes([0], name.WireMemory.Span);
        Assert.AreEqual(1, name.WireLength);
        Assert.AreEqual(DnsName.Root.GetHashCode(), name.GetHashCode());
        Assert.AreEqual(".", name.ToString());
    }

    [TestMethod]
    [DataRow(@"a\.b.example", "03612E62 076578616D706C65 00", @"a\.b.example")]
    [DataRow(@"a\\b.example", "03615C62 076578616D706C65 00", @"a\\b.example")]
    [DataRow(@"\065bc.example", "03416263 076578616D706C65 00", "Abc.example")]
    [DataRow(@"\000.example", "0100 076578616D706C65 00", @"\000.example")]
    [DataRow(@"\255.example", "01FF 076578616D706C65 00", @"\255.example")]
    [DataRow(@"\200.z.example", "01C8 017A 076578616D706C65 00", @"\200.z.example")]
    [DataRow(@"a\ b.example", "03612062 076578616D706C65 00", @"a\032b.example")]
    [DataRow(@"a\032b.example", "03612062 076578616D706C65 00", @"a\032b.example")]
    [DataRow(@"\@.example", "0140 076578616D706C65 00", @"\@.example")]
    [DataRow(@"a\""b", "03612262 00", @"a\""b")]
    [DataRow(@"a\;b", "03613B62 00", @"a\;b")]
    [DataRow(@"a\(b\)", "0461286229 00", @"a\(b\)")]
    [DataRow(@"\$ORIGIN", "07244F524947494E 00", @"\$ORIGIN")]
    [DataRow(@"\a\b\c", "03616263 00", "abc")]
    [DataRow(@"a\046b", "03612E62 00", @"a\.b")]
    [DataRow(@"\127", "017F 00", @"\127")]
    public void Escapes_RoundTrip(string text, string wireHex, string formatted)
    {
        DnsName name = DnsName.Parse(text);
        H.AssertBytes(H.Hex(wireHex), name.Wire);
        Assert.AreEqual(formatted, name.ToString());
        Assert.AreEqual(name, DnsName.Parse(formatted));
        H.AssertBytes(name.Wire, DnsName.Parse(formatted).Wire);
    }

    [TestMethod]
    [DataRow(@"\256.example")]
    [DataRow(@"\999")]
    [DataRow(@"\25.example")]
    [DataRow(@"\2")]
    [DataRow(@"\25")]
    [DataRow(@"a\")]
    [DataRow(@"\")]
    [DataRow(@"\1a2")]
    public void InvalidEscapes_Rejected(string text)
    {
        Assert.IsFalse(DnsName.TryParse(text, out _));
        Assert.ThrowsExactly<DnsFormatException>(() => DnsName.Parse(text));
    }

    [TestMethod]
    [DataRow("a..b")]
    [DataRow(".a")]
    [DataRow("..")]
    [DataRow("a.b..")]
    [DataRow("a..")]
    [DataRow(".a.")]
    [DataRow("...")]
    public void EmptyLabels_Rejected(string text)
    {
        Assert.IsFalse(DnsName.TryParse(text, out DnsName name));
        Assert.IsTrue(name.IsRoot);
        Assert.ThrowsExactly<DnsFormatException>(() => DnsName.Parse(text));
    }

    [TestMethod]
    public void Label_63Octets_Accepted_64_Rejected()
    {
        string ok = new('a', 63);
        string tooLong = new('a', 64);
        Assert.IsTrue(DnsName.TryParse(ok + ".example", out DnsName name));
        Assert.AreEqual(63, name.Wire[0]);
        Assert.IsTrue(DnsName.TryParse(ok, out _));
        Assert.IsTrue(DnsName.TryParse(ok + ".", out _));
        Assert.IsFalse(DnsName.TryParse(tooLong + ".example", out _));
        Assert.IsFalse(DnsName.TryParse(tooLong, out _));
        Assert.IsFalse(DnsName.TryParse("example." + tooLong, out _));
        // Escapes count as one octet each.
        string escaped63 = string.Concat(Enumerable.Repeat(@"\097", 63));
        Assert.IsTrue(DnsName.TryParse(escaped63, out DnsName escaped));
        Assert.AreEqual(DnsName.Parse(ok), escaped);
        Assert.IsFalse(DnsName.TryParse(escaped63 + @"\097", out _));
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void Name_255Octets_Accepted_256_Rejected(bool trailingDot)
    {
        string l63 = new('a', 63);
        string dot = trailingDot ? "." : "";
        // 3 * (1 + 63) + (1 + 61) + 1 = 255 octets on the wire.
        string max = $"{l63}.{l63}.{l63}.{new string('b', 61)}";
        Assert.IsTrue(DnsName.TryParse(max + dot, out DnsName name));
        Assert.AreEqual(DnsName.MaxWireLength, name.WireLength);
        Assert.IsTrue(DnsNameWire.IsValid(name.Wire));
        Assert.AreEqual(max, name.ToString());
        Assert.AreEqual(name, DnsName.Parse(name.ToString(true)));

        string over = $"{l63}.{l63}.{l63}.{new string('b', 62)}";
        Assert.IsFalse(DnsName.TryParse(over + dot, out _));
        // Many short labels: 127 labels of one octet give 127 * 2 + 1 = 255.
        string many = string.Join('.', Enumerable.Repeat("x", 127));
        Assert.IsTrue(DnsName.TryParse(many + dot, out DnsName manyName));
        Assert.AreEqual(255, manyName.WireLength);
        Assert.AreEqual(127, manyName.LabelCount);
        Assert.IsFalse(DnsName.TryParse(many + ".x" + dot, out _));
    }

    [TestMethod]
    public void MaxLengthName_WithEscapes_FormatsWithinBuffer()
    {
        // The worst case for presentation length: every octet needs a "\DDD" escape.
        byte[] wire = H.Cat(H.Label(63, 0x01), H.Label(63, 0x02), H.Label(63, 0x03), H.Label(61, 0x04), [0]);
        Assert.HasCount(255, wire);
        DnsName name = DnsName.FromWire(wire);
        string text = name.ToString();
        Assert.AreEqual(250 * 4 + 3, text.Length);
        Assert.IsLessThanOrEqualTo(DnsNameWire.MaxPresentationLength, text.Length + 1);
        Assert.AreEqual(name, DnsName.Parse(text));
        H.AssertBytes(wire, DnsName.Parse(text).Wire);
    }

    [TestMethod]
    public void NonAscii_RejectedByWireParser_AcceptedAsIdn()
    {
        Span<byte> buffer = stackalloc byte[255];
        Assert.IsFalse(DnsNameWire.TryParse("bücher.example", buffer, out _));
        Assert.IsTrue(DnsName.TryParse("bücher.example", out DnsName idn));
        Assert.AreEqual("xn--bcher-kva.example", idn.ToString());
        Assert.AreEqual(DnsName.Parse("xn--bcher-kva.example"), idn);
        Assert.AreEqual("xn--bcher-kva.example", DnsName.Parse("BÜCHER.example.").ToString());
        Assert.AreEqual("xn--wgv71a119e.jp", DnsName.Parse("日本語.jp").ToString());
        Assert.AreEqual("xn--mnchen-3ya.de", DnsName.Parse("münchen.de").ToString());
    }

    [TestMethod]
    public void NonAscii_InvalidIdn_Rejected()
    {
        Assert.IsFalse(DnsName.TryParse("ü..example", out _));
        Assert.IsFalse(DnsName.TryParse(new string('ü', 300) + ".example", out _));
    }

    [TestMethod]
    public void WireParser_SmallDestination()
    {
        Span<byte> empty = [];
        Assert.IsFalse(DnsNameWire.TryParse("a", empty, out _));
        Span<byte> one = stackalloc byte[1];
        Assert.IsTrue(DnsNameWire.TryParse(".", one, out int written));
        Assert.AreEqual(1, written);
        Assert.IsFalse(DnsNameWire.TryParse("a", one, out _));
        Span<byte> three = stackalloc byte[3];
        Assert.IsTrue(DnsNameWire.TryParse("a", three, out written));
        Assert.AreEqual(3, written);
        Assert.IsTrue(DnsNameWire.TryParse("a.", three, out written));
        Assert.AreEqual(3, written);
        Assert.IsFalse(DnsNameWire.TryParse("ab", three, out _));
        Assert.IsFalse(DnsNameWire.TryParse("a.b", three, out _));
    }

    [TestMethod]
    public void TryFormat_SmallDestination()
    {
        DnsName name = DnsName.Parse("www.example.com");
        Span<char> exact = stackalloc char[15];
        Assert.IsTrue(name.TryFormat(exact, out int written));
        Assert.AreEqual(15, written);
        Assert.AreEqual("www.example.com", new string(exact));
        Assert.IsFalse(name.TryFormat(exact, out _, trailingDot: true));
        Span<char> small = stackalloc char[14];
        Assert.IsFalse(name.TryFormat(small, out _));
        Span<char> none = [];
        Assert.IsFalse(DnsName.Root.TryFormat(none, out _));
        Span<char> sixteen = stackalloc char[16];
        Assert.IsTrue(name.TryFormat(sixteen, out written, trailingDot: true));
        Assert.AreEqual("www.example.com.", new string(sixteen[..written]));
        Assert.IsFalse(DnsName.Parse(@"\000").TryFormat(stackalloc char[3], out _));
    }

    [TestMethod]
    public void ImplicitConversionFromString()
    {
        DnsName name = "Example.Org.";
        Assert.AreEqual(DnsName.Parse("example.org"), name);
        Assert.ThrowsExactly<DnsFormatException>(() => { DnsName bad = "a..b"; _ = bad; });
    }

    // ---- FromWire ----

    [TestMethod]
    public void FromWire_Valid()
    {
        byte[] wire = H.Hex("03777777 076578616D706C65 03636F6D 00");
        DnsName name = DnsName.FromWire(wire);
        Assert.AreEqual("www.example.com", name.ToString());
        Assert.IsTrue(DnsName.FromWire(new byte[] { 0 }).IsRoot);
        Assert.AreEqual(DnsName.Root, DnsName.FromWire(new byte[] { 0 }));
    }

    [TestMethod]
    [DataRow("")]                                  // empty
    [DataRow("03777777")]                          // no terminator
    [DataRow("0377777700 00")]                     // octets after the terminator
    [DataRow("0377777700 03636F6D00")]             // a second name after the terminator
    [DataRow("04777777 00")]                       // label runs past the terminator position
    [DataRow("C000")]                              // compression pointer
    [DataRow("03777777 C000")]                     // compression pointer after a label
    [DataRow("40 00")]                             // extended label type 01
    [DataRow("80 00")]                             // reserved label type 10
    [DataRow("05 6162")]                           // truncated label
    public void FromWire_Invalid_Throws(string hex)
    {
        byte[] wire = H.Hex(hex);
        Assert.IsFalse(DnsNameWire.IsValid(wire));
        Assert.ThrowsExactly<DnsFormatException>(() => DnsName.FromWire(wire));
    }

    [TestMethod]
    public void FromWire_LengthLimits()
    {
        byte[] max = H.Cat(H.Label(63), H.Label(63), H.Label(63), H.Label(61), [0]);
        Assert.HasCount(255, max);
        Assert.IsTrue(DnsNameWire.IsValid(max));
        Assert.AreEqual(255, DnsName.FromWire(max).WireLength);

        byte[] over = H.Cat(H.Label(63), H.Label(63), H.Label(63), H.Label(62), [0]);
        Assert.HasCount(256, over);
        Assert.IsFalse(DnsNameWire.IsValid(over));
        Assert.ThrowsExactly<DnsFormatException>(() => DnsName.FromWire(over));

        byte[] longLabel = H.Cat([(byte)64], new byte[64], [0]);
        Assert.IsFalse(DnsNameWire.IsValid(longLabel));
    }

    // ---- Equality and hashing ----

    [TestMethod]
    [DataRow("example.com", "EXAMPLE.COM")]
    [DataRow("example.com", "ExAmPlE.cOm.")]
    [DataRow("www.example.com", "WWW.example.com")]
    [DataRow("a-z.example", "A-Z.EXAMPLE")]
    [DataRow(".", "")]
    public void Equals_IgnoresAsciiCase(string a, string b)
    {
        DnsName x = DnsName.Parse(a), y = DnsName.Parse(b);
        Assert.IsTrue(x.Equals(y));
        Assert.IsTrue(x == y);
        Assert.IsFalse(x != y);
        Assert.IsTrue(x.Equals((object)y));
        Assert.IsTrue(x.Equals(y.Wire));
        Assert.AreEqual(x.GetHashCode(), y.GetHashCode());
        Assert.AreEqual(0, x.CompareTo(y));
        Assert.AreEqual(DnsNameWire.GetHashCode(x.Wire), DnsNameWire.GetHashCode(y.Wire));
    }

    [TestMethod]
    [DataRow("example.com", "example.org")]
    [DataRow("example.com", "www.example.com")]
    [DataRow("example.com", "com")]
    [DataRow("example.com", ".")]
    [DataRow("ab.c", "a.bc")]
    [DataRow("a.b", "b.a")]
    [DataRow(@"a\.b", "a.b")]
    [DataRow(@"\[", @"\{")]     // 0x5B and 0x7B differ only in bit 0x20 but are not letters
    [DataRow("@", "`")]         // 0x40 and 0x60 likewise
    [DataRow(@"\000", @"\032")]
    public void Equals_DifferentNames(string a, string b)
    {
        DnsName x = DnsName.Parse(a), y = DnsName.Parse(b);
        Assert.IsFalse(x.Equals(y));
        Assert.IsFalse(x == y);
        Assert.IsTrue(x != y);
        Assert.IsFalse(x.Equals((object)y));
        Assert.IsFalse(x.Equals(y.Wire));
        Assert.AreNotEqual(0, x.CompareTo(y));
    }

    [TestMethod]
    public void Equals_Object_OtherType()
    {
        Assert.IsFalse(DnsName.Parse("example.com").Equals((object)"example.com"));
        Assert.IsFalse(DnsName.Parse("example.com").Equals((object?)null));
    }

    [TestMethod]
    public void UsableAsDictionaryKey_CaseInsensitive()
    {
        var map = new Dictionary<DnsName, int>
        {
            [DnsName.Parse("Example.COM")] = 1,
            [DnsName.Parse("example.org")] = 2,
        };
        Assert.AreEqual(1, map[DnsName.Parse("example.com.")]);
        Assert.AreEqual(2, map[DnsName.Parse("EXAMPLE.ORG")]);
        Assert.IsFalse(map.ContainsKey(DnsName.Parse("example.net")));
        var set = new HashSet<DnsName> { "a.example", "A.EXAMPLE", "a.Example." };
        Assert.HasCount(1, set);
    }

    [TestMethod]
    public void ToLowerInvariant_And_Clone()
    {
        DnsName mixed = DnsName.Parse("WWW.Example.COM");
        DnsName lower = mixed.ToLowerInvariant();
        Assert.AreEqual("www.example.com", lower.ToString());
        Assert.AreEqual(mixed, lower);
        Assert.IsTrue(DnsNameWire.HasUpperCase(mixed.Wire));
        Assert.IsFalse(DnsNameWire.HasUpperCase(lower.Wire));
        // Already lower case: the same memory is returned.
        Assert.IsTrue(lower.WireMemory.Equals(lower.ToLowerInvariant().WireMemory));
        Assert.IsTrue(DnsName.Root.ToLowerInvariant().IsRoot);

        byte[] backing = H.Wire("mutable.example");
        DnsName wrapped = DnsName.FromWire(backing);
        DnsName clone = wrapped.Clone();
        backing[1] = (byte)'X';
        Assert.AreEqual("Xutable.example", wrapped.ToString());
        Assert.AreEqual("mutable.example", clone.ToString());
        Assert.IsTrue(DnsName.Root.Clone().IsRoot);
    }

    [TestMethod]
    public void ToLower_Wire_FoldsOnlyLetters()
    {
        byte[] wire = H.Cat([(byte)6], "AZ@[az"u8.ToArray(), [0]);
        byte[] lower = new byte[wire.Length];
        DnsNameWire.ToLower(wire, lower);
        H.AssertBytes(H.Cat([(byte)6], "az@[az"u8.ToArray(), [0]), lower);
    }

    // ---- Canonical ordering ----

    private static readonly string[] s_rfc4034Order =
    [
        "example", "a.example", "yljkjljk.a.example", "Z.a.example", "zABC.a.EXAMPLE", "z.example",
        @"\001.z.example", "*.z.example", @"\200.z.example",
    ];

    [TestMethod]
    public void CanonicalOrder_Rfc4034Section6_1()
    {
        DnsName[] expected = s_rfc4034Order.Select(DnsName.Parse).ToArray();
        var random = new Random(4034);
        for (int round = 0; round < 50; round++)
        {
            DnsName[] shuffled = (DnsName[])expected.Clone();
            random.Shuffle(shuffled);
            Array.Sort(shuffled);
            for (int i = 0; i < expected.Length; i++)
                H.AssertBytes(expected[i].Wire, shuffled[i].Wire, $"Position {i} in round {round}.");
        }
    }

    [TestMethod]
    public void CanonicalOrder_Pairwise()
    {
        DnsName[] names = s_rfc4034Order.Select(DnsName.Parse).ToArray();
        for (int i = 0; i < names.Length; i++)
        {
            for (int j = 0; j < names.Length; j++)
            {
                int c = names[i].CompareTo(names[j]);
                Assert.AreEqual(Math.Sign(i.CompareTo(j)), Math.Sign(c), $"{names[i]} vs {names[j]}");
                Assert.AreEqual(Math.Sign(c), Math.Sign(DnsNameWire.CompareCanonical(names[i].Wire, names[j].Wire)));
            }
        }
    }

    [TestMethod]
    [DataRow(".", "com")]
    [DataRow("com", "example.com")]
    [DataRow("a.example", "b.example")]
    [DataRow("a.example", "aa.example")]
    [DataRow("B.example", "c.example")]
    [DataRow("b.example", "C.example")]
    [DataRow("z.a.example", "a.b.example")]
    [DataRow("example.com", "example.net")]
    [DataRow(@"\000.example", "a.example")]
    [DataRow("a.example", @"\255.example")]
    [DataRow(@"\[.example", "Z.example")]      // 'z' (0x7A) sorts after '[' (0x5B) once folded
    public void CanonicalOrder_Less(string smaller, string larger)
    {
        DnsName a = DnsName.Parse(smaller), b = DnsName.Parse(larger);
        Assert.IsLessThan(0, a.CompareTo(b));
        Assert.IsGreaterThan(0, b.CompareTo(a));
    }

    [TestMethod]
    public void CanonicalOrder_MaxLabels()
    {
        DnsName many = DnsName.Parse(string.Join('.', Enumerable.Repeat("x", 127)));
        DnsName fewer = DnsName.Parse(string.Join('.', Enumerable.Repeat("x", 126)));
        Assert.AreEqual(0, many.CompareTo(many.Clone()));
        Assert.IsGreaterThan(0, many.CompareTo(fewer));
        Assert.IsLessThan(0, fewer.CompareTo(many));
    }

    // ---- Hierarchy ----

    [TestMethod]
    [DataRow("www.example.com", "example.com", true)]
    [DataRow("example.com", "example.com", true)]
    [DataRow("EXAMPLE.com", "example.COM", true)]
    [DataRow("a.b.c.example.com", "example.com", true)]
    [DataRow("a.b.c.example.com", "com", true)]
    [DataRow("example.com", ".", true)]
    [DataRow(".", ".", true)]
    [DataRow("badexample.com", "example.com", false)]
    [DataRow("xexample.com", "example.com", false)]
    [DataRow("example.com", "www.example.com", false)]
    [DataRow("example.com", "example.org", false)]
    [DataRow(".", "com", false)]
    [DataRow("com", "example.com", false)]
    [DataRow("example.com.evil.net", "example.com", false)]
    [DataRow("wwwexample.com", "example.com", false)]
    // One label whose content ends with the octets of the wire form of "example.com".
    [DataRow(@"x\007example\003com", "example.com", false)]
    [DataRow(@"\007example\003com", "example.com", false)]
    [DataRow(@"xx\003com", "com", false)]
    public void IsSubdomainOf(string name, string parent, bool expected)
    {
        Assert.AreEqual(expected, DnsName.Parse(name).IsSubdomainOf(DnsName.Parse(parent)));
        Assert.AreEqual(expected, DnsNameWire.IsSubdomain(H.Wire(name), H.Wire(parent)));
    }

    [TestMethod]
    public void GetParent_WalksToRoot()
    {
        DnsName name = DnsName.Parse("www.example.com");
        Assert.AreEqual("example.com", name.GetParent().ToString());
        Assert.AreEqual("com", name.GetParent().GetParent().ToString());
        Assert.IsTrue(name.GetParent().GetParent().GetParent().IsRoot);
        Assert.IsTrue(DnsName.Root.GetParent().IsRoot);
        Assert.AreEqual(DnsName.Root, name.GetParent().GetParent().GetParent().GetParent());
        Assert.IsTrue(DnsNameWire.IsValid(name.GetParent().Wire));
    }

    [TestMethod]
    [DataRow(0, ".")]
    [DataRow(1, "com")]
    [DataRow(2, "example.com")]
    [DataRow(3, "www.example.com")]
    [DataRow(4, "a.www.example.com")]
    [DataRow(5, "a.www.example.com")]
    [DataRow(100, "a.www.example.com")]
    public void GetSuffix(int labels, string expected)
    {
        DnsName suffix = DnsName.Parse("a.www.example.com").GetSuffix(labels);
        Assert.AreEqual(expected, suffix.ToString());
        Assert.IsTrue(DnsNameWire.IsValid(suffix.Wire));
        Assert.IsTrue(DnsName.Root.GetSuffix(labels).IsRoot);
    }

    [TestMethod]
    public void Prepend()
    {
        DnsName name = DnsName.Parse("example.com").Prepend("www"u8);
        Assert.AreEqual("www.example.com", name.ToString());
        Assert.IsTrue(DnsNameWire.IsValid(name.Wire));
        Assert.AreEqual("www", DnsName.Root.Prepend("www"u8).ToString());
        Assert.AreEqual("*.example.com", DnsName.Parse("example.com").Prepend("*"u8).ToString());
        Assert.IsTrue(DnsName.Parse("example.com").Prepend("*"u8).IsWildcard);
        Assert.AreEqual(@"a\.b.example.com", DnsName.Parse("example.com").Prepend("a.b"u8).ToString());
    }

    [TestMethod]
    public void Prepend_LimitsEnforced()
    {
        Assert.ThrowsExactly<DnsFormatException>(() => DnsName.Parse("example.com").Prepend([]));
        Assert.ThrowsExactly<DnsFormatException>(() => DnsName.Parse("example.com").Prepend(new byte[64]));
        Assert.AreEqual(63, DnsName.Parse("example.com").Prepend(new byte[63]).Wire[0]);

        // 191 octets of name; a 63-octet label gives exactly 255.
        DnsName baseName = DnsName.FromWire(H.Cat(H.Label(63), H.Label(63), H.Label(61), [0]));
        Assert.AreEqual(191, baseName.WireLength);
        DnsName max = baseName.Prepend(new byte[63]);
        Assert.AreEqual(255, max.WireLength);
        Assert.IsTrue(DnsNameWire.IsValid(max.Wire));
        Assert.ThrowsExactly<DnsFormatException>(() => max.Prepend("a"u8));
        DnsName almost = DnsName.FromWire(H.Cat(H.Label(63), H.Label(63), H.Label(62), [0]));
        Assert.ThrowsExactly<DnsFormatException>(() => almost.Prepend(new byte[63]));
        Assert.AreEqual(255, almost.Prepend(new byte[62]).WireLength);
    }

    [TestMethod]
    [DataRow("*.example.com", true)]
    [DataRow("*", true)]
    [DataRow("a.*.example.com", false)]
    [DataRow("**.example.com", false)]
    [DataRow("*a.example.com", false)]
    [DataRow("example.com", false)]
    [DataRow(".", false)]
    public void IsWildcard(string text, bool expected) => Assert.AreEqual(expected, DnsName.Parse(text).IsWildcard);

    [TestMethod]
    public void CountLabels()
    {
        Assert.AreEqual(0, DnsNameWire.CountLabels([0]));
        Assert.AreEqual(3, DnsNameWire.CountLabels(H.Wire("www.example.com")));
        Assert.AreEqual(127, DnsNameWire.CountLabels(H.Wire(string.Join('.', Enumerable.Repeat("x", 127)))));
    }

    // ---- Compressed names in messages ----

    /// <summary>offset 0: example.com; offset 13: www + pointer to 0; offset 19: pointer to 13; offset 21: mail + pointer to 8 ("com").</summary>
    private static byte[] CompressedMessage() => H.Hex("076578616D706C65 03636F6D 00  03777777 C000  C00D  046D61696C C008");

    [TestMethod]
    [DataRow(0, "example.com", 13, 13)]
    [DataRow(8, "com", 5, 5)]
    [DataRow(12, ".", 1, 1)]
    [DataRow(13, "www.example.com", 17, 6)]
    [DataRow(17, "example.com", 13, 2)]
    [DataRow(19, "www.example.com", 17, 2)]
    [DataRow(21, "mail.com", 10, 7)]
    public void TryRead_FollowsCompressionPointers(int offset, string expected, int expectedWritten, int expectedConsumed)
    {
        byte[] message = CompressedMessage();
        Span<byte> buffer = stackalloc byte[255];
        Assert.IsTrue(DnsNameWire.TryRead(message, offset, buffer, out int written, out int consumed));
        Assert.AreEqual(expectedWritten, written);
        Assert.AreEqual(expectedConsumed, consumed);
        Assert.IsTrue(DnsNameWire.IsValid(buffer[..written]));
        Assert.AreEqual(expected, DnsName.FromWire(buffer[..written].ToArray()).ToString());

        Assert.IsTrue(DnsNameWire.TrySkip(message, offset, out int skipped));
        Assert.AreEqual(expectedConsumed, skipped);
        Assert.IsTrue(DnsNameWire.CompressedEquals(message, offset, H.Wire(expected)));
        Assert.IsTrue(DnsNameWire.CompressedEquals(message, offset, H.Wire(expected.ToUpperInvariant())));
        Assert.IsFalse(DnsNameWire.CompressedEquals(message, offset, H.Wire("other." + (expected == "." ? "" : expected))));
    }

    [TestMethod]
    [DataRow("C005 0000000000", 0, DisplayName = "forward pointer")]
    [DataRow("00000000 C004", 4, DisplayName = "pointer to itself")]
    [DataRow("C002 C000", 2, DisplayName = "two-pointer loop, entered at the second")]
    [DataRow("C002 C000", 0, DisplayName = "two-pointer loop, entered at the first")]
    [DataRow("03616263 C000", 0, DisplayName = "label, then pointer back to the label")]
    [DataRow("00 03616263 C001", 1, DisplayName = "label, then pointer back to the label, not at offset 0")]
    [DataRow("03616263 C004", 0, DisplayName = "label, then pointer to the pointer itself")]
    [DataRow("03616263 C006 00", 0, DisplayName = "label, then pointer forward to the terminator")]
    [DataRow("C0FF", 0, DisplayName = "pointer past the end")]
    [DataRow("00 FFFF", 1, DisplayName = "pointer with the maximum offset")]
    [DataRow("4161 00", 0, DisplayName = "label type 01")]
    [DataRow("8161 00", 0, DisplayName = "label type 10")]
    [DataRow("7F 00", 0, DisplayName = "label type 01 with a large length")]
    [DataRow("BF 00", 0, DisplayName = "label type 10 with a large length")]
    [DataRow("03616263 4000", 0, DisplayName = "reserved label type after a normal label")]
    [DataRow("0361", 0, DisplayName = "truncated label")]
    [DataRow("03616263", 0, DisplayName = "no terminator")]
    [DataRow("03616263 C0", 0, DisplayName = "truncated pointer")]
    [DataRow("C0", 0, DisplayName = "truncated pointer alone")]
    [DataRow("", 0, DisplayName = "empty message")]
    [DataRow("00", 1, DisplayName = "offset at the end")]
    [DataRow("00", 5, DisplayName = "offset past the end")]
    [DataRow("00", -1, DisplayName = "negative offset")]
    public void TryRead_RejectsMalformedNames(string hex, int offset)
    {
        byte[] message = H.Hex(hex);
        byte[] buffer = new byte[255];
        Assert.IsFalse(DnsNameWire.TryRead(message, offset, buffer, out _, out _));
        Assert.IsFalse(DnsNameWire.CompressedEquals(message, offset, H.Wire("abc")));
        Assert.IsFalse(DnsNameWire.CompressedEquals(message, offset, [0]));
        // TrySkip does not follow pointers, but it must not throw or run away.
        DnsNameWire.TrySkip(message, offset, out int consumed);
        Assert.IsLessThanOrEqualTo(257, consumed);
    }

    [TestMethod]
    [DataRow("4161 00", DisplayName = "label type 01")]
    [DataRow("8161 00", DisplayName = "label type 10")]
    [DataRow("03616263 8000", DisplayName = "reserved type after a label")]
    [DataRow("0361", DisplayName = "truncated label")]
    [DataRow("03616263", DisplayName = "no terminator")]
    [DataRow("03616263 C0", DisplayName = "truncated pointer")]
    [DataRow("", DisplayName = "empty")]
    public void TrySkip_RejectsMalformedNames(string hex)
    {
        Assert.IsFalse(DnsNameWire.TrySkip(H.Hex(hex), 0, out _));
    }

    [TestMethod]
    public void TrySkip_RejectsOffsetsOutsideTheMessage()
    {
        Assert.IsFalse(DnsNameWire.TrySkip([0], 1, out _));
        Assert.IsFalse(DnsNameWire.TrySkip([0], -1, out _));
        Assert.IsFalse(DnsNameWire.TrySkip([0], int.MaxValue, out _));
    }

    [TestMethod]
    public void TryRead_255Octets_Uncompressed_Accepted_256_Rejected()
    {
        byte[] max = H.Cat(H.Label(63), H.Label(63), H.Label(63), H.Label(61), [0]);
        byte[] buffer = new byte[255];
        Assert.IsTrue(DnsNameWire.TryRead(max, 0, buffer, out int written, out int consumed));
        Assert.AreEqual(255, written);
        Assert.AreEqual(255, consumed);
        Assert.IsTrue(DnsNameWire.TrySkip(max, 0, out int skipped));
        Assert.AreEqual(255, skipped);

        byte[] over = H.Cat(H.Label(63), H.Label(63), H.Label(63), H.Label(62), [0]);
        Assert.IsFalse(DnsNameWire.TryRead(over, 0, new byte[300], out _, out _));
        Assert.IsFalse(DnsNameWire.TrySkip(over, 0, out _));
    }

    [TestMethod]
    public void TryRead_255Octets_AfterDecompression_Accepted_256_Rejected()
    {
        // Offset 0: a name of 191 octets. Then a prefix that points to it.
        byte[] tail = H.Cat(H.Label(63), H.Label(63), H.Label(61), [0]);
        Assert.HasCount(191, tail);

        byte[] ok = H.Cat(tail, H.Label(63, (byte)'p'), [0xC0, 0x00]);
        byte[] buffer = new byte[255];
        Assert.IsTrue(DnsNameWire.TryRead(ok, 191, buffer, out int written, out int consumed));
        Assert.AreEqual(255, written);
        Assert.AreEqual(66, consumed);
        Assert.IsTrue(DnsNameWire.IsValid(buffer));

        byte[] over = H.Cat(tail, H.Label(1, (byte)'q'), H.Label(62, (byte)'p'), [0xC0, 0x00]);
        Assert.IsFalse(DnsNameWire.TryRead(over, 191, new byte[512], out _, out _));
        Assert.IsFalse(DnsNameWire.CompressedEquals(over, 191, buffer));
    }

    [TestMethod]
    public void TryRead_DestinationTooSmall()
    {
        byte[] message = CompressedMessage();
        Assert.IsFalse(DnsNameWire.TryRead(message, 13, new byte[16], out _, out _));
        Assert.IsTrue(DnsNameWire.TryRead(message, 13, new byte[17], out int written, out _));
        Assert.AreEqual(17, written);
        Assert.IsFalse(DnsNameWire.TryRead(message, 12, [], out _, out _));
    }

    [TestMethod]
    public void TryRead_PointerChain_IsBounded()
    {
        // 100 pointers, each to the previous one, ending at a root label.
        var bytes = new List<byte> { 0 };
        for (int i = 0; i < 100; i++)
        {
            int target = i == 0 ? 0 : 1 + (i - 1) * 2;
            bytes.Add((byte)(0xC0 | (target >> 8)));
            bytes.Add((byte)target);
        }
        byte[] message = bytes.ToArray();
        Assert.IsTrue(DnsNameWire.TryRead(message, message.Length - 2, new byte[255], out int written, out int consumed));
        Assert.AreEqual(1, written);
        Assert.AreEqual(2, consumed);
    }

    [TestMethod]
    public void CompressedEquals_Mismatches()
    {
        byte[] message = CompressedMessage();
        Assert.IsFalse(DnsNameWire.CompressedEquals(message, 13, H.Wire("www.example.org")));
        Assert.IsFalse(DnsNameWire.CompressedEquals(message, 13, H.Wire("www.example")));
        Assert.IsFalse(DnsNameWire.CompressedEquals(message, 13, H.Wire("www.example.com.au")));
        Assert.IsFalse(DnsNameWire.CompressedEquals(message, 13, H.Wire("ww.example.com")));
        Assert.IsFalse(DnsNameWire.CompressedEquals(message, 13, []));
        // A wire name without its terminator never matches.
        Assert.IsFalse(DnsNameWire.CompressedEquals(message, 0, H.Wire("example.com")[..12]));
        // A wire name followed by extra octets never matches.
        Assert.IsFalse(DnsNameWire.CompressedEquals(message, 0, H.Cat(H.Wire("example.com"), [0])));
    }

    [TestMethod]
    public void EqualsIgnoreCase_Wire()
    {
        Assert.IsTrue(DnsNameWire.EqualsIgnoreCase(H.Wire("ABC.example"), H.Wire("abc.EXAMPLE")));
        Assert.IsFalse(DnsNameWire.EqualsIgnoreCase(H.Wire("abc.example"), H.Wire("abd.example")));
        Assert.IsFalse(DnsNameWire.EqualsIgnoreCase(H.Wire("abc.example"), H.Wire("abc.examples")));
        Assert.IsTrue(DnsNameWire.EqualsIgnoreCase([], []));
    }
}
