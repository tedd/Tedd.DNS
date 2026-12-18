using System.Text;
using System.Text.RegularExpressions;

namespace Tedd.DNS.ModularServer.Tests;

/// <summary>
/// The UTF-8 storage of value lists: <see cref="Utf8ValueList"/>, <see cref="Utf8SliceSet"/>, and the list views that use
/// them (<see cref="CachedValueList"/> and <see cref="DnsWildcardSet"/>). The differential tests compare each view with a
/// reference implementation of the former string-based logic.
/// </summary>
[TestClass]
public sealed class Utf8ValueListTests
{
    // ---- Utf8ValueList ----

    [TestMethod]
    public void ValueList_KeepsValuesInOrder()
    {
        string[] values = ["b.example", "  A.Example. ", "", "# comment", "blåbær.no", "日本.jp", "😀.example", "b.example"];
        var list = Utf8ValueList.Create(values);
        Assert.HasCount(values.Length, list);
        CollectionAssert.AreEqual(values, list.ToArray());
        for (int i = 0; i < values.Length; i++)
        {
            Assert.AreEqual(values[i], list[i]);
            Assert.IsTrue(list.ValueEquals(i, values[i]));
            Assert.IsFalse(list.ValueEquals(i, values[i] + "x"));
        }
        list.Store.Validate();
    }

    [TestMethod]
    public void ValueList_StoreIsSizedToTheContent()
    {
        var list = Utf8ValueList.Create(["abc", "defg", "é"]);
        Assert.AreEqual(9, list.Store.ChunkSize, "One chunk of the exact size: a small list does not take 8 MiB.");
        Assert.AreEqual(1, list.Store.ChunkCount);
        Assert.AreEqual(9L, list.Store.AllocatedBytes);

        var big = Utf8ValueList.Create(Enumerable.Range(0, 1000).Select(i => new string('x', 10_000)).ToArray());
        Assert.AreEqual(Utf8ValueList.MaxChunkSize, big.Store.ChunkSize, "The chunk size is capped.");
        Assert.AreEqual(2, big.Store.ChunkCount);

        Assert.AreSame(Utf8ValueList.Empty, Utf8ValueList.Create(Array.Empty<string>()));
        Assert.IsEmpty(Utf8ValueList.Empty);
    }

    [TestMethod]
    public void ValueList_LoneSurrogate_IsKeptExactly_AndIgnoredByTheViews()
    {
        string bad = "bad\uD800.example";
        var list = Utf8ValueList.Create(["a.example", bad, "c.example"]);
        Assert.HasCount(3, list);
        Assert.AreEqual(bad, list[1]);
        Assert.IsTrue(list.ValueEquals(1, bad));
        Assert.IsFalse(list.TryGetUtf8(1, out _, out _));
        Assert.IsTrue(list.TryGetUtf8(2, out _, out ReadOnlySpan<byte> utf8));
        Assert.IsTrue(utf8.SequenceEqual("c.example"u8));

        var appended = Utf8ValueList.Concat(list, ["d\uDC00", "e.example"]);
        CollectionAssert.AreEqual(new[] { "a.example", bad, "c.example", "d\uDC00", "e.example" }, appended.ToArray());
        var without = appended.Without("c.example");
        CollectionAssert.AreEqual(new[] { "a.example", bad, "d\uDC00", "e.example" }, without.ToArray());
        CollectionAssert.AreEqual(new[] { "a.example", "d\uDC00", "e.example" }, without.Without(bad).ToArray());

        var wildcards = new DnsWildcardSet(appended);
        Assert.AreEqual(3, wildcards.Count, "The two values with a lone surrogate have no UTF-8 form.");
        Assert.IsTrue(wildcards.IsMatch("e.example"));
        Assert.IsFalse(wildcards.IsMatch(bad));
    }

    [TestMethod]
    public void ValueList_Without_ReturnsSameListWhenNothingMatches()
    {
        var list = Utf8ValueList.Create(["a", "b", "a"]);
        Assert.AreSame(list, list.Without("c"));
        Assert.AreSame(list, list.Without("A"), "Removal is ordinal.");
        CollectionAssert.AreEqual(new[] { "b" }, list.Without("a").ToArray());
        Assert.AreSame(Utf8ValueList.Empty.Without("x"), Utf8ValueList.Empty);
        Assert.IsEmpty(Utf8ValueList.Create(["a"]).Without("a"));
    }

    [TestMethod]
    public void ValueList_RejectsNullValue()
    {
        Assert.Throws<ArgumentException>(() => Utf8ValueList.Create(new string[] { "a", null! }));
    }

    // ---- Utf8SliceSet ----

    [TestMethod]
    public void SliceSet_RangesDuplicatesAndCase()
    {
        string[] values = ["  WWW.Example.COM  ", "www.example.com", "*.ads.example", "blåbær.NO", "x"];
        var list = Utf8ValueList.Create(values);
        var set = new Utf8SliceSet(list);
        Assert.IsTrue(list.TryGetUtf8(0, out Utf8StringHandle h0, out _));
        Assert.IsTrue(set.Add(h0, 2, 15));
        Assert.IsTrue(list.TryGetUtf8(1, out Utf8StringHandle h1, out _));
        Assert.IsFalse(set.Add(h1, 0, 15), "A duplicate that differs in ASCII case is not added.");
        Assert.IsTrue(list.TryGetUtf8(2, out Utf8StringHandle h2, out _));
        Assert.IsTrue(set.Add(h2, 2, 11));
        Assert.IsTrue(list.TryGetUtf8(3, out Utf8StringHandle h3, out ReadOnlySpan<byte> b3));
        Assert.IsTrue(set.Add(h3, 0, b3.Length));
        Assert.AreEqual(3, set.Count);
        Assert.AreEqual(11, set.MinByteLength);
        Assert.AreEqual(15, set.MaxByteLength);

        Assert.IsTrue(set.TryGetValue("www.EXAMPLE.com"u8, out ReadOnlySpan<byte> stored));
        Assert.IsTrue(stored.SequenceEqual("WWW.Example.COM"u8), "The first value keeps its case.");
        Assert.IsTrue(set.Contains("ADS.example"u8));
        Assert.IsFalse(set.Contains("*.ads.example"u8));
        Assert.IsTrue(set.Contains(Encoding.UTF8.GetBytes("BLåBæR.no")));
        Assert.IsFalse(set.Contains(Encoding.UTF8.GetBytes("BLÅBÆR.NO")), "Non-ASCII letters compare exactly.");
        Assert.IsFalse(set.Contains("x"u8), "Not added.");
        Assert.IsFalse(set.Contains(""u8));
        CollectionAssert.AreEquivalent(new[] { "WWW.Example.COM", "ads.example", "blåbær.NO" }, set.GetStrings().ToArray());
    }

    [TestMethod]
    public void Hash_IgnoresAsciiCase_AtEveryLengthAndPosition()
    {
        var rng = new Random(7);
        for (int length = 0; length <= 40; length++)
        {
            for (int trial = 0; trial < 50; trial++)
            {
                byte[] a = new byte[length];
                for (int i = 0; i < length; i++) a[i] = (byte)rng.Next(256);
                byte[] b = (byte[])a.Clone();
                for (int i = 0; i < length; i++)
                {
                    if (b[i] is >= (byte)'a' and <= (byte)'z' && rng.Next(2) == 0) b[i] -= 0x20;
                    else if (b[i] is >= (byte)'A' and <= (byte)'Z' && rng.Next(2) == 0) b[i] += 0x20;
                }
                Assert.IsTrue(Utf8Text.EqualsIgnoreAsciiCase(a, b), $"length {length}");
                Assert.AreEqual(Utf8Text.HashIgnoreAsciiCase(a), Utf8Text.HashIgnoreAsciiCase(b), $"length {length}");
            }
        }
        // Bytes that differ only in bit 0x20 but are not letters must not fold.
        for (int x = 0; x < 256; x++)
        {
            int y = x ^ 0x20;
            bool letters = x is >= 'A' and <= 'Z' or >= 'a' and <= 'z';
            Assert.AreEqual(letters, Utf8Text.EqualsIgnoreAsciiCase([(byte)x], [(byte)y]), $"0x{x:X2}");
            if (!letters)
            {
                // Different keys may share a hash, but the fold itself must not merge them: check through a longer key.
                byte[] kx = [.. "abcdefgh"u8, (byte)x], ky = [.. "abcdefgh"u8, (byte)y];
                Assert.IsFalse(Utf8Text.EqualsIgnoreAsciiCase(kx, ky), $"0x{x:X2}");
            }
        }
    }

    [TestMethod]
    public void SliceSet_EmptyFindsNothing()
    {
        var set = new Utf8SliceSet(Utf8ValueList.Empty);
        Assert.AreEqual(0, set.Count);
        Assert.IsFalse(set.Contains(""u8));
        Assert.IsFalse(set.Contains("a"u8));
        Assert.IsFalse(set.TryGetValue("a"u8, out _));
    }

    [TestMethod]
    public void SliceSet_GrowsAndFindsEveryEntry()
    {
        string[] values = Enumerable.Range(0, 50_000).Select(i => $"host{i}.Example{i % 7}.com").ToArray();
        var list = Utf8ValueList.Create(values);
        var set = new Utf8SliceSet(list); // starts at 4 entries: many resizes
        for (int i = 0; i < values.Length; i++)
        {
            Assert.IsTrue(list.TryGetUtf8(i, out Utf8StringHandle h, out ReadOnlySpan<byte> b));
            Assert.IsTrue(set.Add(h, 0, b.Length));
        }
        Assert.AreEqual(values.Length, set.Count);
        for (int i = 0; i < values.Length; i++)
        {
            Assert.IsTrue(set.Contains(Encoding.UTF8.GetBytes(values[i].ToUpperInvariant())), values[i]);
            Assert.IsFalse(set.Contains(Encoding.UTF8.GetBytes(values[i] + "x")), values[i]);
        }
    }

    // ---- CachedValueList ----

    [TestMethod]
    public async Task CachedList_LookupsMatchTheFormerLogic()
    {
        var io = new MemoryIoModule();
        var list = new CachedValueList(io, "blocked");
        string[] values =
        [
            "Ads.Example.com", " tracker.example.net. ", "*.wild.example", "# comment", "", "   ", ".", "blåbær.no", "x", "日本.jp",
        ];
        await list.ReplaceAsync(values);
        var reference = new ReferenceList(values);
        string[] queries =
        [
            "ads.example.com", "ADS.EXAMPLE.COM.", "a.b.ads.example.com", "example.com", "tracker.example.net", "x.tracker.example.net.",
            "wild.example", "a.wild.example", "*.wild.example", ".", "", "x", "y.x", "blåbær.no", "a.BLåBæR.no", "日本.jp", "# comment",
            "comment", " ads.example.com ", "ads.example.com..",
        ];
        foreach (string q in queries)
        {
            Assert.AreEqual(reference.Contains(q), list.Contains(q), $"Contains '{q}'");
            Assert.AreEqual(reference.ContainsDomain(q), list.ContainsDomain(q), $"ContainsDomain '{q}'");
        }
        CollectionAssert.AreEqual(values, list.Values.ToArray());
        Assert.AreEqual(values.Length, list.Count);
    }

    [TestMethod]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    [DataRow(4)]
    [DataRow(5)]
    public async Task CachedList_RandomChanges_MatchReference(int seed)
    {
        var rng = new Random(seed);
        var io = new MemoryIoModule();
        var list = new CachedValueList(io, "random");
        var values = new List<string>();
        for (int round = 0; round < 60; round++)
        {
            string where = $"seed {seed}, round {round}";
            switch (rng.Next(6))
            {
                case 0:
                {
                    string v = RandomValue(rng);
                    await list.AddAsync(v);
                    values.Add(v);
                    break;
                }
                case 1:
                {
                    string[] added = Enumerable.Range(0, rng.Next(1, 200)).Select(_ => RandomValue(rng)).ToArray();
                    await list.AddRangeAsync(added);
                    values.AddRange(added);
                    break;
                }
                case 2 when values.Count > 0:
                {
                    string v = values[rng.Next(values.Count)];
                    int removed = await list.RemoveAsync(v);
                    Assert.AreEqual(values.Count(x => x == v), removed, where);
                    values.RemoveAll(x => x == v);
                    break;
                }
                case 3:
                {
                    string[] replacement = Enumerable.Range(0, rng.Next(0, 400)).Select(_ => RandomValue(rng)).ToArray();
                    await list.ReplaceAsync(replacement);
                    values = [.. replacement];
                    break;
                }
                default:
                    await list.ReloadAsync();
                    break;
            }

            CollectionAssert.AreEqual(values, list.Values.ToList(), where);
            Assert.AreEqual(values.Count, list.Count, where);
            var reference = new ReferenceList(values);
            var wildcards = new ReferenceWildcards(values);
            for (int q = 0; q < 150; q++)
            {
                string query = RandomQuery(rng, values);
                Assert.AreEqual(reference.Contains(query), list.Contains(query), $"{where}: Contains '{query}'");
                Assert.AreEqual(reference.ContainsDomain(query), list.ContainsDomain(query), $"{where}: ContainsDomain '{query}'");
                Assert.AreEqual(wildcards.FindMatch(query) is not null, list.IsWildcardMatch(query), $"{where}: IsWildcardMatch '{query}'");
            }
        }
    }

    [TestMethod]
    public async Task CachedList_LoneSurrogateValue_DoesNotBreakTheList()
    {
        var io = new MemoryIoModule();
        var list = new CachedValueList(io, "mixed");
        string bad = "x\uD800.example";
        await list.ReplaceAsync(["good.example", bad, "*.wild.example"]);
        await list.ReloadAsync();
        CollectionAssert.AreEqual(new[] { "good.example", bad, "*.wild.example" }, list.Values.ToArray());
        Assert.IsTrue(list.ContainsDomain("a.good.example"));
        Assert.IsTrue(list.Contains("wild.example"));
        Assert.IsTrue(list.IsWildcardMatch("a.wild.example"));
        Assert.IsFalse(list.Contains(bad), "A value without a UTF-8 form is not in the set view.");
        Assert.IsFalse(list.ContainsDomain(bad));
        Assert.AreEqual(1, await list.RemoveAsync(bad));
        CollectionAssert.AreEqual(new[] { "good.example", "*.wild.example" }, list.Values.ToArray());
    }

    [TestMethod]
    public async Task CachedList_LongNames_UsePooledBuffers()
    {
        var io = new MemoryIoModule();
        var list = new CachedValueList(io, "long");
        string longLabel = string.Concat(Enumerable.Repeat("ab€", 600)); // 3000 bytes
        await list.ReplaceAsync([longLabel + ".example", "short.example"]);
        Assert.IsTrue(list.Contains(longLabel.ToUpperInvariant().Replace("€", "€") + ".example"));
        Assert.IsTrue(list.ContainsDomain("x." + longLabel + ".example"));
        Assert.IsTrue(list.ContainsDomain(new string('q', 2000) + ".short.example"));
        Assert.IsFalse(list.ContainsDomain(new string('q', 2000) + ".other.example"));
    }

    [TestMethod]
    public async Task CachedList_LookupsDoNotAllocate()
    {
        var io = new MemoryIoModule();
        var list = new CachedValueList(io, "alloc");
        await list.ReplaceAsync(Enumerable.Range(0, 10_000).Select(i => $"ads{i}.example.com").Append("blåbær.no").ToArray());
        char[] hit = "a.b.ads9999.example.com".ToCharArray(), miss = "a.b.nothing.example.org".ToCharArray(), exact = "BLÅbær.no".Replace("Å", "å").ToCharArray();
        for (int i = 0; i < 100; i++)
        {
            list.ContainsDomain(hit);
            list.ContainsDomain(miss);
            list.Contains(exact);
        }
        long before = GC.GetAllocatedBytesForCurrentThread();
        int found = 0;
        for (int i = 0; i < 1000; i++)
        {
            if (list.ContainsDomain(hit)) found++;
            if (list.ContainsDomain(miss)) found++;
            if (list.Contains(exact)) found++;
        }
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.AreEqual(2000, found);
        Assert.AreEqual(0L, allocated);
    }

    // ---- DnsWildcardSet ----

    [TestMethod]
    [DataRow(11)]
    [DataRow(12)]
    [DataRow(13)]
    [DataRow(14)]
    public void Wildcards_RandomPatterns_MatchReference(int seed)
    {
        var rng = new Random(seed);
        for (int round = 0; round < 30; round++)
        {
            var patterns = Enumerable.Range(0, rng.Next(0, 300)).Select(_ => RandomValue(rng)).ToList();
            var set = new DnsWildcardSet(patterns);
            var reference = new ReferenceWildcards(patterns);
            Assert.AreEqual(reference.Count, set.Count, $"seed {seed}, round {round}: Count");
            for (int q = 0; q < 200; q++)
            {
                string query = RandomQuery(rng, patterns);
                bool expectedMatch = reference.IsMatch(query);
                string? actual = set.FindMatch(query);
                Assert.AreEqual(expectedMatch, set.IsMatch(query), $"seed {seed}, round {round}: IsMatch '{query}'");
                Assert.AreEqual(expectedMatch, actual is not null, $"seed {seed}, round {round}: FindMatch nullness '{query}'");
                if (actual is not null)
                    Assert.IsTrue(reference.PatternMatches(actual, query), $"seed {seed}, round {round}: FindMatch '{actual}' should match '{query}'");
            }
        }
    }

    [TestMethod]
    public void Wildcards_RejectNull()
    {
        Assert.Throws<ArgumentNullException>(() => new DnsWildcardSet((IEnumerable<string>)null!));
        Assert.Throws<ArgumentNullException>(() => new DnsWildcardSet((Utf8ValueList)null!));
    }

    [TestMethod]
    public void Wildcards_IgnoreNullPatterns()
    {
        var set = new DnsWildcardSet(new[] { "a.example", null!, "*.b.example" });
        Assert.AreEqual(2, set.Count);
        Assert.IsTrue(set.IsMatch("x.b.example"));
        Assert.AreEqual(1, new DnsWildcardSet(new List<string> { null!, "c.example" }.Where(_ => true)).Count);
    }

    /// <summary>
    /// The set and wildcard views fold ASCII case only. That is equal to the former OrdinalIgnoreCase lookup for query
    /// names because a query name in presentation form is ASCII: a label byte of 0x80 or more is written as an escape.
    /// </summary>
    [TestMethod]
    public void QueryNames_AreAsciiInPresentationForm()
    {
        byte[] label = new byte[63];
        for (int i = 0; i < label.Length; i++) label[i] = (byte)(0x80 + i * 2);
        byte[] wire = [(byte)label.Length, .. label, 3, (byte)'c', (byte)'o', (byte)'m', 0];
        char[] text = new char[DnsName.MaxWireLength * 4];
        Assert.IsTrue(DnsNameWire.TryFormat(wire, text, out int written));
        Assert.IsTrue(System.Text.Ascii.IsValid(text.AsSpan(0, written)), new string(text, 0, written));

        byte[] utf8Label = Encoding.UTF8.GetBytes("blåbær");
        byte[] wire2 = [(byte)utf8Label.Length, .. utf8Label, 2, (byte)'n', (byte)'o', 0];
        Assert.IsTrue(DnsNameWire.TryFormat(wire2, text, out written));
        Assert.IsTrue(System.Text.Ascii.IsValid(text.AsSpan(0, written)), new string(text, 0, written));
    }

    [TestMethod]
    public void Wildcards_AcceptAnEnumerableThatIsNotAList()
    {
        var set = new DnsWildcardSet(Enumerable.Range(0, 3).Select(i => $"*.h{i}.example"));
        Assert.AreEqual(3, set.Count);
        Assert.AreEqual("*.h2.example", set.FindMatch("a.H2.example"));
    }

    // ---- Random data ----

    private static readonly string[] s_labels = ["ads", "cdn", "x", "tracker", "blåbær", "日本", "a-b", "xn--bcher-kva", "Mail", "WWW", "😀"];
    private static readonly string[] s_tlds = ["com", "net", "no", "example"];

    private static string RandomDomain(Random rng)
    {
        int labels = rng.Next(1, 4);
        var sb = new StringBuilder();
        for (int i = 0; i < labels; i++) sb.Append(s_labels[rng.Next(s_labels.Length)]).Append('.');
        sb.Append(s_tlds[rng.Next(s_tlds.Length)]);
        return sb.ToString();
    }

    private static string FlipAsciiCase(Random rng, string s)
    {
        char[] chars = s.ToCharArray();
        for (int i = 0; i < chars.Length; i++)
        {
            if (chars[i] < 0x80 && char.IsLetter(chars[i]) && rng.Next(3) == 0) chars[i] ^= (char)0x20;
        }
        return new string(chars);
    }

    private static string RandomValue(Random rng)
    {
        string domain = RandomDomain(rng);
        string value = rng.Next(14) switch
        {
            0 => "*." + domain,
            1 => "# " + domain,
            2 => "",
            3 => "   ",
            4 => "ad*." + domain,
            5 => "track?." + domain,
            6 => "*-metrics.*",
            7 => domain + ".",
            8 => ".",
            9 => "*." + domain + ".",
            _ => domain,
        };
        if (rng.Next(5) == 0) value = " " + value + (rng.Next(2) == 0 ? "\t" : " ");
        return FlipAsciiCase(rng, value);
    }

    private static string RandomQuery(Random rng, IReadOnlyList<string> values)
    {
        string q;
        if (values.Count > 0 && rng.Next(3) > 0)
        {
            q = values[rng.Next(values.Count)].Trim();
            if (q.StartsWith("*.")) q = q[2..];
            q = q.Replace("*", "zz").Replace("?", "1");
            if (rng.Next(3) == 0) q = RandomDomain(rng).Split('.')[0] + "." + q;
        }
        else
        {
            q = RandomDomain(rng);
        }
        if (rng.Next(6) == 0) q += ".";
        if (rng.Next(10) == 0) q = " " + q;
        return FlipAsciiCase(rng, q);
    }

    // ---- Reference implementations: the former string-based logic ----

    /// <summary>The former set view of CachedValueList: a HashSet with OrdinalIgnoreCase over the normalized values.</summary>
    private sealed class ReferenceList
    {
        private readonly HashSet<string> _set = new(StringComparer.OrdinalIgnoreCase);

        public ReferenceList(IEnumerable<string> values)
        {
            foreach (string v in values)
            {
                string? n = Normalize(v);
                if (n is not null) _set.Add(n);
            }
        }

        private static string? Normalize(string value)
        {
            value = value.Trim();
            if (value.Length == 0 || value[0] == '#') return null;
            if (value.StartsWith("*.")) value = value[2..];
            if (value.Length > 1 && value[^1] == '.') value = value[..^1];
            return value;
        }

        public bool Contains(string value)
        {
            string? n = Normalize(value);
            return n is not null && _set.Contains(n);
        }

        public bool ContainsDomain(string name)
        {
            if (name.Length > 1 && name[^1] == '.') name = name[..^1];
            if (name.Length == 0) return false;
            while (true)
            {
                if (_set.Contains(name)) return true;
                int dot = name.IndexOf('.');
                if (dot < 0 || dot == name.Length - 1) return false;
                name = name[(dot + 1)..];
            }
        }
    }

    /// <summary>The former DnsWildcardSet: exact names first, then "*." suffixes from the longest parent, then the other patterns in order.</summary>
    private sealed class ReferenceWildcards
    {
        private readonly List<string> _exact = [];
        private readonly List<string> _suffix = [];
        private readonly List<(string Pattern, Regex Regex)> _scanned = [];

        public ReferenceWildcards(IEnumerable<string> patterns)
        {
            foreach (string value in patterns)
            {
                string? p = Normalize(value);
                if (p is null) continue;
                if (p.IndexOfAny(['*', '?']) < 0)
                {
                    if (!_exact.Contains(p, StringComparer.OrdinalIgnoreCase)) _exact.Add(p);
                }
                else if (p.Length > 2 && p.StartsWith("*.") && p[2..].IndexOfAny(['*', '?']) < 0)
                {
                    if (!_suffix.Contains(p[2..], StringComparer.OrdinalIgnoreCase)) _suffix.Add(p[2..]);
                }
                else if (!_scanned.Any(s => string.Equals(s.Pattern, p, StringComparison.OrdinalIgnoreCase)))
                {
                    string regex = "^" + Regex.Escape(p).Replace("\\*", ".*").Replace("\\?", ".") + "$";
                    _scanned.Add((p, new Regex(regex, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline)));
                }
            }
        }

        public int Count => _exact.Count + _suffix.Count + _scanned.Count;

        public bool IsMatch(string name) => FindMatch(name) is not null;

        public bool PatternMatches(string pattern, string name)
        {
            string? n = Normalize(name);
            if (n is null) return false;
            string regex = "^" + Regex.Escape(pattern).Replace("\\*", ".*").Replace("\\?", ".") + "$";
            return Regex.IsMatch(n, regex, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline);
        }

        private static string? Normalize(string value)
        {
            value = value.Trim();
            if (value.Length == 0 || value[0] == '#') return null;
            if (value.Length > 1 && value[^1] == '.') value = value[..^1];
            return value;
        }

        public string? FindMatch(string name)
        {
            string? n = Normalize(name);
            if (n is null) return null;
            string? exact = _exact.FirstOrDefault(e => string.Equals(e, n, StringComparison.OrdinalIgnoreCase));
            if (exact is not null) return exact;
            string rest = n;
            while (true)
            {
                int dot = rest.IndexOf('.');
                if (dot < 0 || dot == rest.Length - 1) break;
                rest = rest[(dot + 1)..];
                string? parent = _suffix.FirstOrDefault(s => string.Equals(s, rest, StringComparison.OrdinalIgnoreCase));
                if (parent is not null) return "*." + parent;
            }
            foreach ((string pattern, Regex regex) in _scanned)
                if (regex.IsMatch(n)) return pattern;
            return null;
        }
    }
}
