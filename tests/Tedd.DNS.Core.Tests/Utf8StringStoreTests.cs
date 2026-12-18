using System.Text;

namespace Tedd.DNS.Core.Tests;

[TestClass]
public sealed class Utf8StringStoreTests
{
    private static readonly string[] s_samples =
    [
        "", "a", "example.com", "WWW.Example.COM", "blåbærsyltetøy.no", "€", "日本語.jp", "😀", "a😀b", "xn--bcher-kva.example",
        new string('x', 300), "ä" + new string('ö', 100) + "😀😀",
    ];

    // ---- Construction ----

    [TestMethod]
    public void Constructor_Defaults()
    {
        var store = new Utf8StringStore();
        Assert.AreEqual(Utf8StringStore.DefaultChunkSize, store.ChunkSize);
        Assert.AreEqual(8 * 1024 * 1024, store.ChunkSize);
        Assert.AreEqual(0, store.Count);
        Assert.AreEqual(0, store.ChunkCount);
        Assert.AreEqual(0L, store.AllocatedBytes);
        Assert.AreEqual(0L, store.LiveBytes);
        Assert.AreEqual(0L, store.DeadBytes);
        store.Validate();
    }

    [TestMethod]
    public void Constructor_RejectsBadArguments()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new Utf8StringStore(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new Utf8StringStore(-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new Utf8StringStore(16, -1));
    }

    [TestMethod]
    public void Constructor_InitialCapacity_PreallocatesSlots()
    {
        var store = new Utf8StringStore(64, 1000);
        Assert.AreEqual(1000, store.SlotCapacity);
        for (int i = 0; i < 1000; i++) store.Add("v" + i);
        Assert.AreEqual(1000, store.SlotCapacity);
        store.Validate();
    }

    // ---- Add and read ----

    [TestMethod]
    public void Add_Chars_RoundTrips()
    {
        var store = new Utf8StringStore(64);
        var handles = s_samples.Select(s => store.Add(s.AsSpan())).ToArray();
        for (int i = 0; i < s_samples.Length; i++) AssertValue(store, handles[i], s_samples[i]);
        Assert.AreEqual(s_samples.Length, store.Count);
        Assert.AreEqual(s_samples.Sum(s => (long)Encoding.UTF8.GetByteCount(s)), store.LiveBytes);
        store.Validate();
    }

    [TestMethod]
    public void Add_Bytes_RoundTrips()
    {
        var store = new Utf8StringStore(64);
        var handles = s_samples.Select(s => store.Add(Encoding.UTF8.GetBytes(s).AsSpan())).ToArray();
        for (int i = 0; i < s_samples.Length; i++) AssertValue(store, handles[i], s_samples[i]);
        store.Validate();
    }

    [TestMethod]
    public void Add_String_RejectsNull()
    {
        var store = new Utf8StringStore(64);
        Assert.Throws<ArgumentNullException>(() => store.Add((string)null!));
        Assert.AreEqual(0, store.Count);
    }

    [TestMethod]
    public void Add_CopiesInput()
    {
        var store = new Utf8StringStore(64);
        byte[] bytes = "abc"u8.ToArray();
        char[] chars = "def".ToCharArray();
        Utf8StringHandle hb = store.Add(bytes.AsSpan());
        Utf8StringHandle hc = store.Add(chars.AsSpan());
        bytes[0] = (byte)'X';
        chars[0] = 'Y';
        AssertValue(store, hb, "abc");
        AssertValue(store, hc, "def");
    }

    [TestMethod]
    public void Add_DuplicatesGetDistinctHandles()
    {
        var store = new Utf8StringStore(64);
        Utf8StringHandle a = store.Add("same");
        Utf8StringHandle b = store.Add("same");
        Assert.AreNotEqual(a, b);
        Assert.IsTrue(store.Equals(a, b));
        Assert.IsTrue(store.Remove(a));
        AssertValue(store, b, "same");
    }

    [TestMethod]
    public void EmptyString_HasValidHandleAndNoChunk()
    {
        var store = new Utf8StringStore(16);
        Utf8StringHandle e1 = store.Add("");
        Utf8StringHandle e2 = store.Add(ReadOnlySpan<byte>.Empty);
        Assert.IsFalse(e1.IsDefault);
        Assert.AreNotEqual(default, e1);
        Assert.AreNotEqual(e1, e2);
        Assert.IsTrue(store.Contains(e1));
        Assert.AreEqual(0, store.GetUtf8(e1).Length);
        Assert.AreEqual("", store.GetString(e1));
        Assert.AreEqual(0, store.GetCharCount(e1));
        Assert.IsTrue(store.Equals(e1, ""));
        Assert.IsFalse(store.Equals(e1, "a"));
        Assert.AreEqual(0, store.ChunkCount);
        Assert.AreEqual(2, store.Count);
        store.Validate();
        store.Compact();
        Assert.IsTrue(store.Contains(e1));
        Assert.IsTrue(store.Remove(e1));
        Assert.IsTrue(store.Remove(e2));
        Assert.AreEqual(0, store.Count);
        store.Validate();
    }

    // ---- Default and stale handles ----

    [TestMethod]
    public void DefaultHandle_IsRejectedEverywhere()
    {
        var store = new Utf8StringStore(64);
        store.Add("x");
        Utf8StringHandle d = default;
        Assert.IsTrue(d.IsDefault);
        Assert.IsFalse(store.Contains(d));
        Assert.IsFalse(store.Remove(d));
        Assert.IsFalse(store.TryGetUtf8(d, out ReadOnlySpan<byte> span));
        Assert.AreEqual(0, span.Length);
        AssertRejected(store, d);
        Assert.AreEqual(1, store.Count);
    }

    [TestMethod]
    public void RemovedHandle_IsStale_AndNotConfusedWithSlotReuse()
    {
        var store = new Utf8StringStore(64);
        Utf8StringHandle old = store.Add("first");
        Assert.IsTrue(store.Remove(old));
        Assert.IsFalse(store.Remove(old));
        Assert.IsFalse(store.Contains(old));
        AssertRejected(store, old);

        Utf8StringHandle reused = store.Add("second");
        Assert.AreNotEqual(old, reused);
        Assert.IsFalse(store.Contains(old));
        AssertRejected(store, old);
        Assert.IsFalse(store.Remove(old));
        AssertValue(store, reused, "second");
        store.Validate();
    }

    [TestMethod]
    public void SlotReuse_ManyGenerations_AllOldHandlesStale()
    {
        var store = new Utf8StringStore(32);
        var old = new List<Utf8StringHandle>();
        for (int i = 0; i < 5000; i++)
        {
            Utf8StringHandle h = store.Add("gen" + i);
            if (old.Count > 0) Assert.AreNotEqual(old[^1], h);
            Assert.IsTrue(store.Remove(h));
            old.Add(h);
        }
        Assert.AreEqual(old.Count, old.Distinct().Count());
        Utf8StringHandle live = store.Add("live");
        foreach (Utf8StringHandle h in old) Assert.IsFalse(store.Contains(h));
        AssertValue(store, live, "live");
        Assert.AreEqual(16, store.SlotCapacity, "One slot is reused; the table must not grow.");
        store.Validate();
    }

    [TestMethod]
    public void HandleOutOfRange_IsRejected()
    {
        var store = new Utf8StringStore(64);
        Utf8StringHandle h = store.Add("x");
        store.Clear();
        Assert.IsFalse(store.Contains(h));
        store.TrimExcess();
        Assert.IsFalse(store.Contains(h));
        AssertRejected(store, h);
    }

    // ---- Chunks ----

    [TestMethod]
    public void Chunks_GrowWhenFull_AndNoValueSpansChunks()
    {
        const int chunk = 10;
        var store = new Utf8StringStore(chunk);
        var handles = new List<Utf8StringHandle>();
        for (int i = 0; i < 100; i++) handles.Add(store.Add(new string((char)('a' + i % 26), 3)));
        // Three 3-byte values fit in a 10-byte chunk.
        Assert.AreEqual(34, store.ChunkCount);
        Assert.AreEqual(34L * chunk, store.AllocatedBytes);
        Assert.AreEqual(300L, store.LiveBytes);
        Assert.AreEqual(0L, store.DeadBytes);
        for (int i = 0; i < 100; i++) AssertValue(store, handles[i], new string((char)('a' + i % 26), 3));
        store.Validate();
    }

    [TestMethod]
    public void Chunks_ValueOfExactChunkSize_UsesNormalChunk()
    {
        var store = new Utf8StringStore(8);
        Utf8StringHandle h = store.Add("12345678");
        Assert.AreEqual(1, store.ChunkCount);
        Assert.AreEqual(8L, store.AllocatedBytes);
        Utf8StringHandle h2 = store.Add("9");
        Assert.AreEqual(2, store.ChunkCount);
        AssertValue(store, h, "12345678");
        AssertValue(store, h2, "9");
        store.Validate();
    }

    [TestMethod]
    public void Chunks_OversizedValue_GetsDedicatedChunk_ReleasedOnRemove()
    {
        var store = new Utf8StringStore(8);
        Utf8StringHandle small = store.Add("abc");
        string bigText = new('B', 100);
        Utf8StringHandle big = store.Add(bigText);
        Assert.AreEqual(2, store.ChunkCount);
        Assert.AreEqual(108L, store.AllocatedBytes);
        // The current chunk keeps taking small values after the dedicated chunk.
        Utf8StringHandle small2 = store.Add("de");
        Assert.AreEqual(2, store.ChunkCount);
        AssertValue(store, big, bigText);
        store.Validate();

        Assert.IsTrue(store.Remove(big));
        Assert.AreEqual(1, store.ChunkCount);
        Assert.AreEqual(8L, store.AllocatedBytes);
        AssertValue(store, small, "abc");
        AssertValue(store, small2, "de");
        store.Validate();
    }

    [TestMethod]
    public void Chunks_EmptiedNonCurrentChunk_IsReleasedImmediately()
    {
        var store = new Utf8StringStore(4);
        Utf8StringHandle a = store.Add("aaaa");
        Utf8StringHandle b = store.Add("bbbb");
        Assert.AreEqual(2, store.ChunkCount);
        Assert.IsTrue(store.Remove(a));
        Assert.AreEqual(1, store.ChunkCount);
        Assert.AreEqual(0L, store.DeadBytes);
        // The current chunk stays when it empties: it may take the next value.
        Assert.IsTrue(store.Remove(b));
        Assert.AreEqual(1, store.ChunkCount);
        Assert.AreEqual(4L, store.DeadBytes);
        store.Validate();
        store.Compact();
        Assert.AreEqual(0, store.ChunkCount);
        Assert.AreEqual(0L, store.AllocatedBytes);
        store.Validate();
    }

    [TestMethod]
    public void Chunks_ReleasedEntriesAreReused()
    {
        var store = new Utf8StringStore(4);
        var handles = Enumerable.Range(0, 20).Select(i => store.Add($"{i,4}")).ToList();
        Assert.AreEqual(20, store.ChunkCount);
        for (int i = 0; i < 19; i++) store.Remove(handles[i]);
        Assert.AreEqual(1, store.ChunkCount);
        store.Validate();
        for (int i = 0; i < 19; i++) handles[i] = store.Add($"{i,4}");
        Assert.AreEqual(20, store.ChunkCount);
        for (int i = 0; i < 20; i++) AssertValue(store, handles[i], $"{i,4}");
        store.Validate();
    }

    // ---- Remove ----

    [TestMethod]
    public void Remove_MarksBytesDead_AndKeepsOthers()
    {
        var store = new Utf8StringStore(64);
        Utf8StringHandle a = store.Add("alpha");
        Utf8StringHandle b = store.Add("beta");
        Utf8StringHandle c = store.Add("gamma");
        Assert.IsTrue(store.Remove(b));
        Assert.AreEqual(2, store.Count);
        Assert.AreEqual(10L, store.LiveBytes);
        Assert.AreEqual(4L, store.DeadBytes);
        AssertValue(store, a, "alpha");
        AssertValue(store, c, "gamma");
        store.Validate();
    }

    // ---- Set ----

    [TestMethod]
    public void Set_Shorter_IsInPlace()
    {
        var store = new Utf8StringStore(64);
        Utf8StringHandle h = store.Add("abcdefgh");
        long allocated = store.AllocatedBytes;
        store.Set(h, "xyz");
        AssertValue(store, h, "xyz");
        Assert.AreEqual(3L, store.LiveBytes);
        Assert.AreEqual(5L, store.DeadBytes);
        Assert.AreEqual(allocated, store.AllocatedBytes);
        store.Validate();
    }

    [TestMethod]
    public void Set_Longer_Relocates_AcrossChunks()
    {
        var store = new Utf8StringStore(8);
        Utf8StringHandle h = store.Add("ab");
        Utf8StringHandle other = store.Add("cd");
        store.Set(h, "0123456"); // does not fit in the 4 free bytes
        AssertValue(store, h, "0123456");
        AssertValue(store, other, "cd");
        Assert.AreEqual(2, store.ChunkCount);
        Assert.AreEqual(9L, store.LiveBytes);
        store.Validate();

        store.Set(h, new string('z', 50)); // oversized
        AssertValue(store, h, new string('z', 50));
        store.Validate();
        store.Set(h, "q"); // shrinks in the dedicated chunk
        AssertValue(store, h, "q");
        store.Validate();
        store.Compact();
        AssertValue(store, h, "q");
        AssertValue(store, other, "cd");
        Assert.AreEqual(0L, store.DeadBytes);
        store.Validate();
    }

    [TestMethod]
    public void Set_ToEmptyAndBack()
    {
        var store = new Utf8StringStore(8);
        Utf8StringHandle h = store.Add("abcd");
        store.Set(h, "");
        AssertValue(store, h, "");
        Assert.AreEqual(0L, store.LiveBytes);
        store.Validate();
        store.Set(h, "efgh"u8);
        AssertValue(store, h, "efgh");
        store.Validate();
    }

    [TestMethod]
    public void Set_FromOwnSpan_HandlesOverlap()
    {
        var store = new Utf8StringStore(64);
        Utf8StringHandle h = store.Add("hello world");
        store.Set(h, store.GetUtf8(h)[6..]);
        AssertValue(store, h, "world");
        Utf8StringHandle g = store.Add("abc");
        store.Set(g, store.GetUtf8(h)); // longer: relocation, source is another value
        AssertValue(store, g, "world");
        store.Set(g, store.GetUtf8(g)); // same value
        AssertValue(store, g, "world");
        store.Validate();
    }

    [TestMethod]
    public void Set_StaleHandle_Throws_AndChangesNothing()
    {
        var store = new Utf8StringStore(64);
        Utf8StringHandle h = store.Add("x");
        store.Remove(h);
        Assert.Throws<ArgumentException>(() => store.Set(h, "y"));
        Assert.Throws<ArgumentException>(() => store.Set(h, "y"u8));
        Assert.AreEqual(0, store.Count);
        store.Validate();
    }

    [TestMethod]
    public void Set_InvalidInput_Throws_AndKeepsOldValue()
    {
        var store = new Utf8StringStore(64);
        Utf8StringHandle h = store.Add("keep");
        Assert.Throws<ArgumentException>(() => store.Set(h, "a\uD800b"));
        Assert.Throws<ArgumentException>(() => store.Set(h, new byte[] { 0x61, 0xFF }));
        AssertValue(store, h, "keep");
        store.Validate();
    }

    // ---- Invalid input ----

    // MSTest serializes DataRow strings and replaces lone surrogates with U+FFFD, so the cases are built in code.
    private static readonly string[] s_loneSurrogates = ["\uD800", "\uDC00", "a\uD83Db", "abc\uDE00", "\uDE00\uD83D"];

    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    [DataRow(4)]
    public void Add_LoneSurrogate_Throws(int index)
    {
        string text = s_loneSurrogates[index];
        Assert.AreEqual(System.Buffers.OperationStatus.InvalidData,
            System.Text.Unicode.Utf8.FromUtf16(text, new byte[64], out _, out _, replaceInvalidSequences: false), "The test input must be invalid UTF-16.");
        var store = new Utf8StringStore(64);
        Assert.Throws<ArgumentException>(() => store.Add(text));
        Assert.AreEqual(0, store.Count);
        Assert.AreEqual(0, store.ChunkCount);
        store.Validate();
        AssertValue(store, store.Add("ok"), "ok");
    }

    [TestMethod]
    [DataRow(new byte[] { 0xFF })]
    [DataRow(new byte[] { 0xC3 })]
    [DataRow(new byte[] { 0x61, 0x80 })]
    [DataRow(new byte[] { 0xED, 0xA0, 0x80 })] // encoded surrogate
    [DataRow(new byte[] { 0xC0, 0xAF })] // overlong
    public void Add_InvalidUtf8_Throws(byte[] bytes)
    {
        var store = new Utf8StringStore(64);
        Assert.Throws<ArgumentException>(() => store.Add(bytes.AsSpan()));
        Assert.AreEqual(0, store.Count);
        store.Validate();
    }

    // ---- Compare, copy and hash ----

    [TestMethod]
    public void Equals_Ordinal()
    {
        var store = new Utf8StringStore(64);
        Utf8StringHandle h = store.Add("Blåbær😀");
        Assert.IsTrue(store.Equals(h, "Blåbær😀"));
        Assert.IsTrue(store.Equals(h, "Blåbær😀"u8));
        Assert.IsFalse(store.Equals(h, "blåbær😀"));
        Assert.IsFalse(store.Equals(h, "Blåbær😁"));
        Assert.IsFalse(store.Equals(h, "Blåbær"));
        Assert.IsFalse(store.Equals(h, "Blåbær😀x"));
        Assert.IsFalse(store.Equals(h, ""));
        Assert.IsFalse(store.Equals(h, "Blåbær😀"u8[..^1]));
    }

    [TestMethod]
    public void Equals_LongValue_CrossesStackBuffer()
    {
        var store = new Utf8StringStore(256);
        string text = string.Concat(Enumerable.Repeat("ab€😀", 400));
        Utf8StringHandle h = store.Add(text);
        Assert.IsTrue(store.Equals(h, text));
        Assert.IsFalse(store.Equals(h, text[..^2] + "😁"));
        Assert.IsFalse(store.Equals(h, "X" + text[1..]));
        Assert.IsTrue(store.EqualsIgnoreAsciiCase(h, text.ToUpperInvariant().Replace("€", "€")));
    }

    [TestMethod]
    public void EqualsIgnoreAsciiCase_Bytes()
    {
        var store = new Utf8StringStore(64);
        Utf8StringHandle h = store.Add("WWW.Example.COM");
        Assert.IsTrue(store.EqualsIgnoreAsciiCase(h, "www.example.com"u8));
        Assert.IsTrue(store.EqualsIgnoreAsciiCase(h, "WWW.EXAMPLE.COM"u8));
        Assert.IsFalse(store.EqualsIgnoreAsciiCase(h, "www.example.co"u8));
        Assert.IsFalse(store.EqualsIgnoreAsciiCase(h, "www.example.con"u8));
        // '@' (0x40) and '`' (0x60) differ only in bit 0x20 but are not letters.
        Utf8StringHandle at = store.Add("a@b[");
        Assert.IsFalse(store.EqualsIgnoreAsciiCase(at, "a`b["u8));
        Assert.IsFalse(store.EqualsIgnoreAsciiCase(at, "a@b{"u8));
        Assert.IsTrue(store.EqualsIgnoreAsciiCase(at, "A@B["u8));
    }

    [TestMethod]
    public void EqualsIgnoreAsciiCase_Chars()
    {
        var store = new Utf8StringStore(64);
        Utf8StringHandle ascii = store.Add("WWW.Example.COM");
        Assert.IsTrue(store.EqualsIgnoreAsciiCase(ascii, "www.example.com"));
        Assert.IsFalse(store.EqualsIgnoreAsciiCase(ascii, "www.example.co"));
        Assert.IsFalse(store.EqualsIgnoreAsciiCase(ascii, "www.example.cöm"));

        Utf8StringHandle mixed = store.Add("Blåbær.NO");
        Assert.IsTrue(store.EqualsIgnoreAsciiCase(mixed, "bLåBæR.no"));
        Assert.IsFalse(store.EqualsIgnoreAsciiCase(mixed, "BLÅBÆR.NO"), "Non-ASCII letters compare exactly.");
        Assert.IsFalse(store.EqualsIgnoreAsciiCase(mixed, "blåbær.n"));
        Assert.IsFalse(store.EqualsIgnoreAsciiCase(mixed, "blåbær.noo"));

        Utf8StringHandle at = store.Add("ø@");
        Assert.IsFalse(store.EqualsIgnoreAsciiCase(at, "ø`"));
    }

    [TestMethod]
    public void Equals_TwoHandles()
    {
        var store = new Utf8StringStore(8);
        Utf8StringHandle a = store.Add("abcdef");
        Utf8StringHandle b = store.Add("abcdef"); // other chunk
        Utf8StringHandle c = store.Add("abcdeg");
        Assert.IsTrue(store.Equals(a, b));
        Assert.IsFalse(store.Equals(a, c));
    }

    [TestMethod]
    public void HashCodes_ConsistentWithEquality()
    {
        var store = new Utf8StringStore(16);
        Utf8StringHandle a = store.Add("Example.COM");
        Utf8StringHandle b = store.Add("Example.COM");
        Utf8StringHandle c = store.Add("example.com");
        Utf8StringHandle d = store.Add("blåbær" + new string('x', 200));
        Assert.AreEqual(store.GetHashCode(a), store.GetHashCode(b));
        Assert.AreEqual(store.GetHashCodeIgnoreAsciiCase(a), store.GetHashCodeIgnoreAsciiCase(c));
        Assert.AreEqual(Utf8StringStore.HashIgnoreAsciiCase("EXAMPLE.com"u8), store.GetHashCodeIgnoreAsciiCase(a));
        Assert.AreEqual(Utf8StringStore.HashIgnoreAsciiCase(Encoding.UTF8.GetBytes("BLÅBÆR".ToLowerInvariant().ToUpperInvariant().Replace("Å", "å").Replace("Æ", "æ") + new string('X', 200))),
            store.GetHashCodeIgnoreAsciiCase(d), "The hash folds only ASCII letters, across the 64-byte block boundary.");
        int before = store.GetHashCode(a);
        store.Remove(c);
        store.Compact();
        Assert.AreEqual(before, store.GetHashCode(a), "Compaction does not change the hash.");
    }

    [TestMethod]
    public void TryCopyTo_And_GetCharCount()
    {
        var store = new Utf8StringStore(64);
        foreach (string s in s_samples)
        {
            Utf8StringHandle h = store.Add(s);
            Assert.AreEqual(s.Length, store.GetCharCount(h));
            Assert.AreEqual(Encoding.UTF8.GetByteCount(s), store.GetByteLength(h));
            char[] exact = new char[s.Length];
            Assert.IsTrue(store.TryCopyTo(h, exact, out int written));
            Assert.AreEqual(s.Length, written);
            Assert.AreEqual(s, new string(exact));
            if (s.Length > 0)
            {
                char[] small = new char[s.Length - 1];
                Assert.IsFalse(store.TryCopyTo(h, small, out written));
                Assert.AreEqual(0, written);
            }
        }
    }

    // ---- Zero allocation ----

    [TestMethod]
    public void HotPaths_AllocateNothing()
    {
        var store = new Utf8StringStore(1 << 20, 4096);
        const string text = "www.blåbær-example.com";
        byte[] utf8 = Encoding.UTF8.GetBytes(text);
        char[] copy = new char[64];
        // Warm up: first chunk, JIT, static encoder.
        Utf8StringHandle warm = store.Add(text);
        RunHotPaths(store, warm, text, utf8, copy);
        store.Remove(store.Add(utf8.AsSpan()));

        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 1000; i++)
        {
            Utf8StringHandle h = store.Add(text.AsSpan());
            Utf8StringHandle hb = store.Add(utf8.AsSpan());
            RunHotPaths(store, h, text, utf8, copy);
            store.Set(hb, "short".AsSpan());
            store.Remove(h);
            store.Remove(hb);
        }
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.AreEqual(0L, allocated, "Add, Set, Remove, read, compare, copy and hash must not allocate.");
    }

    private static void RunHotPaths(Utf8StringStore store, Utf8StringHandle h, string text, byte[] utf8, char[] copy)
    {
        Assert.IsTrue(store.Contains(h));
        Assert.AreEqual(utf8.Length, store.GetUtf8(h).Length);
        Assert.IsTrue(store.TryGetUtf8(h, out _));
        Assert.IsTrue(store.Equals(h, text.AsSpan()));
        Assert.IsTrue(store.Equals(h, utf8.AsSpan()));
        Assert.IsTrue(store.EqualsIgnoreAsciiCase(h, text.AsSpan()));
        Assert.IsTrue(store.EqualsIgnoreAsciiCase(h, utf8.AsSpan()));
        Assert.IsTrue(store.TryCopyTo(h, copy, out _));
        Assert.AreEqual(text.Length, store.GetCharCount(h));
        _ = store.GetHashCode(h);
        _ = store.GetHashCodeIgnoreAsciiCase(h);
    }

    [TestMethod]
    public void HundredThousandDomains_UseFewObjects()
    {
        var store = new Utf8StringStore();
        long before = GC.GetAllocatedBytesForCurrentThread();
        var handles = new Utf8StringHandle[100_000];
        Span<char> name = stackalloc char[64];
        for (int i = 0; i < handles.Length; i++)
        {
            Assert.IsTrue(i.TryFormat(name, out int n));
            ".blocked-example.com".CopyTo(name[n..]);
            handles[i] = store.Add(name[..(n + 20)]);
        }
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        Assert.AreEqual(1, store.ChunkCount, "100K domains fit in one 8 MiB chunk.");
        // One chunk (8 MiB) and a slot table that doubled up to 131072 entries of 16 bytes (about 4 MiB in total),
        // plus the handle array of the test. No per-string objects.
        Assert.IsLessThan(8L * 1024 * 1024 + 6L * 1024 * 1024, allocated, $"Allocated {allocated} bytes.");
        Assert.AreEqual("99999.blocked-example.com", store.GetString(handles[^1]));
        Assert.IsTrue(store.Equals(handles[12345], "12345.blocked-example.com"));
        store.Validate();
    }

    // ---- Compaction ----

    [TestMethod]
    public void Compact_ReclaimsDeadBytes_AndKeepsHandles()
    {
        const int chunk = 32;
        var store = new Utf8StringStore(chunk);
        var shadow = new Dictionary<Utf8StringHandle, string>();
        for (int i = 0; i < 200; i++)
        {
            string s = "value-" + i;
            shadow[store.Add(s)] = s;
        }
        long allocatedFull = store.AllocatedBytes;
        foreach (Utf8StringHandle h in shadow.Keys.Where((_, i) => i % 3 != 0).ToList())
        {
            Assert.IsTrue(store.Remove(h));
            shadow.Remove(h);
        }
        Assert.IsGreaterThan(0L, store.DeadBytes);
        long released = store.Compact();
        Assert.IsGreaterThan(0L, released);
        Assert.AreEqual(0L, store.DeadBytes);
        Assert.IsLessThan(allocatedFull, store.AllocatedBytes);
        AssertCompactBound(store, maxValueBytes: 9);
        AssertShadow(store, shadow);
    }

    [TestMethod]
    public void Compact_Threshold_LeavesLightlyFragmentedChunks()
    {
        var store = new Utf8StringStore(10);
        var a = Enumerable.Range(0, 10).Select(i => store.Add(((char)('a' + i)).ToString())).ToList(); // chunk 0, full
        var b = Enumerable.Range(0, 10).Select(i => store.Add(((char)('A' + i)).ToString())).ToList(); // chunk 1, full
        store.Remove(a[0]); // 10% dead
        for (int i = 0; i < 6; i++) store.Remove(b[i]); // 60% dead
        long allocated = store.AllocatedBytes;

        store.Compact(0.5);
        Assert.AreEqual(1L, store.DeadBytes, "Only the chunk at 60% was compacted.");
        Assert.AreEqual(allocated, store.AllocatedBytes, "One source chunk released, one new chunk allocated.");
        for (int i = 1; i < 10; i++) AssertValue(store, a[i], ((char)('a' + i)).ToString());
        for (int i = 6; i < 10; i++) AssertValue(store, b[i], ((char)('A' + i)).ToString());
        store.Validate();

        store.Compact(1.0);
        Assert.AreEqual(1L, store.DeadBytes, "1.0 releases only empty chunks.");
        store.Compact(0.0);
        Assert.AreEqual(0L, store.DeadBytes);
        Assert.AreEqual(2, store.ChunkCount);
        Assert.AreEqual(13L, store.LiveBytes);
        store.Validate();
    }

    [TestMethod]
    [DataRow(-0.1)]
    [DataRow(1.1)]
    [DataRow(double.NaN)]
    public void Compact_RejectsBadThreshold(double threshold)
    {
        var store = new Utf8StringStore(16);
        Assert.Throws<ArgumentOutOfRangeException>(() => store.Compact(threshold));
    }

    [TestMethod]
    public void Compact_EmptyStore_And_NoDeadBytes_IsNoOp()
    {
        var store = new Utf8StringStore(16);
        Assert.AreEqual(0L, store.Compact());
        Utf8StringHandle h = store.Add("abc");
        Assert.AreEqual(0L, store.Compact());
        Assert.AreEqual(1, store.ChunkCount);
        // Appends continue in the same chunk after a no-op compaction.
        Utf8StringHandle h2 = store.Add("def");
        Assert.AreEqual(1, store.ChunkCount);
        AssertValue(store, h, "abc");
        AssertValue(store, h2, "def");
        store.Validate();
    }

    [TestMethod]
    public void Compact_OldSpanKeepsOldBytes()
    {
        var store = new Utf8StringStore(16);
        Utf8StringHandle keep = store.Add("keep-me");
        Utf8StringHandle drop = store.Add("drop");
        ReadOnlySpan<byte> before = store.GetUtf8(keep);
        store.Remove(drop);
        store.Compact();
        Utf8StringHandle filler = store.Add("ZZZZZZZZZ");
        Assert.IsTrue(before.SequenceEqual("keep-me"u8), "A span read before compaction is not overwritten.");
        Assert.IsTrue(store.GetUtf8(keep).SequenceEqual("keep-me"u8));
        AssertValue(store, filler, "ZZZZZZZZZ");
    }

    [TestMethod]
    public void Compact_Repeated_IsStable()
    {
        var store = new Utf8StringStore(64);
        var shadow = new Dictionary<Utf8StringHandle, string>();
        for (int i = 0; i < 500; i++) shadow[store.Add("n" + i * 7919)] = "n" + i * 7919;
        foreach (Utf8StringHandle h in shadow.Keys.Where((_, i) => i % 2 == 0).ToList())
        {
            store.Remove(h);
            shadow.Remove(h);
        }
        store.Compact();
        long allocated = store.AllocatedBytes;
        for (int i = 0; i < 10; i++)
        {
            Assert.AreEqual(0L, store.Compact());
            Assert.AreEqual(allocated, store.AllocatedBytes);
        }
        AssertShadow(store, shadow);
    }

    // ---- Clear, TrimExcess, enumeration ----

    [TestMethod]
    public void Clear_ReleasesEverything_AndInvalidatesHandles()
    {
        var store = new Utf8StringStore(16);
        var handles = Enumerable.Range(0, 50).Select(i => store.Add("c" + i)).ToList();
        handles.Add(store.Add(new string('L', 40)));
        store.Clear();
        Assert.AreEqual(0, store.Count);
        Assert.AreEqual(0, store.ChunkCount);
        Assert.AreEqual(0L, store.AllocatedBytes);
        Assert.AreEqual(0L, store.LiveBytes);
        store.Validate();
        var fresh = Enumerable.Range(0, 51).Select(i => store.Add("f" + i)).ToList();
        foreach (Utf8StringHandle h in handles) Assert.IsFalse(store.Contains(h));
        for (int i = 0; i < fresh.Count; i++) AssertValue(store, fresh[i], "f" + i);
        store.Validate();
    }

    [TestMethod]
    public void TrimExcess_ShrinksSlotTable_AndKeepsOldHandlesStale()
    {
        var store = new Utf8StringStore(64);
        var handles = Enumerable.Range(0, 1000).Select(i => store.Add("t" + i)).ToList();
        for (int i = 10; i < 1000; i++) store.Remove(handles[i]);
        store.Remove(handles[3]);
        store.TrimExcess();
        Assert.AreEqual(10, store.SlotCapacity);
        store.Validate();
        for (int i = 0; i < 10; i++)
        {
            if (i == 3) Assert.IsFalse(store.Contains(handles[i]));
            else AssertValue(store, handles[i], "t" + i);
        }

        var again = Enumerable.Range(0, 1000).Select(i => store.Add("u" + i)).ToList();
        foreach (Utf8StringHandle old in handles.Skip(10)) Assert.IsFalse(store.Contains(old), "A trimmed slot must not revive an old handle.");
        Assert.IsFalse(store.Contains(handles[3]));
        for (int i = 0; i < again.Count; i++) AssertValue(store, again[i], "u" + i);
        store.Validate();

        store.Clear();
        store.TrimExcess();
        Assert.AreEqual(0, store.SlotCapacity);
        foreach (Utf8StringHandle old in handles.Concat(again)) Assert.IsFalse(store.Contains(old));
        Utf8StringHandle n = store.Add("new");
        foreach (Utf8StringHandle old in handles.Concat(again)) Assert.AreNotEqual(old, n);
        store.Validate();
    }

    [TestMethod]
    public void Enumerator_YieldsLiveHandles_AndDetectsChanges()
    {
        var store = new Utf8StringStore(16);
        var handles = Enumerable.Range(0, 30).Select(i => store.Add("e" + i)).ToList();
        for (int i = 0; i < 30; i += 3) store.Remove(handles[i]);
        var expected = handles.Where((_, i) => i % 3 != 0).ToHashSet();
        var actual = new List<Utf8StringHandle>();
        foreach (Utf8StringHandle h in store) actual.Add(h);
        Assert.HasCount(expected.Count, actual);
        Assert.IsTrue(expected.SetEquals(actual));
        Assert.AreEqual(expected.Count, store.Count()); // IEnumerable<T> path

        Assert.Throws<InvalidOperationException>(() => { foreach (Utf8StringHandle h in store) store.Add("x"); });
        Assert.Throws<InvalidOperationException>(() => { foreach (Utf8StringHandle h in store) store.Remove(h); });
        Assert.Throws<InvalidOperationException>(() => { foreach (Utf8StringHandle h in store) store.Compact(); });
    }

    // ---- Randomized stress against a shadow list ----

    [TestMethod]
    [DataRow(1, 16, 20_000)]
    [DataRow(2, 64, 20_000)]
    [DataRow(3, 1, 5_000)]
    [DataRow(4, 7, 20_000)]
    [DataRow(5, 256, 30_000)]
    [DataRow(6, 4096, 12_000)]
    [DataRow(7, 33, 20_000)]
    [DataRow(8, 128, 20_000)]
    [DataRow(9, 3, 10_000)]
    [DataRow(10, 1000, 25_000)]
    public void Stress_RandomOperations_MatchShadow(int seed, int chunkSize, int operations)
    {
        var rng = new Random(seed);
        var store = new Utf8StringStore(chunkSize);
        var shadow = new Shadow();
        var stale = new List<Utf8StringHandle>();
        string ctx = $"seed {seed}, chunk {chunkSize}";

        // Three phases: growth, churn, shrink. Each phase biases the add/remove mix.
        for (int op = 0; op < operations; op++)
        {
            int phase = op * 3 / operations;
            int addWeight = phase switch { 0 => 70, 1 => 45, _ => 20 };
            int roll = rng.Next(100);
            string where = $"{ctx}, op {op}";

            if (roll < addWeight || shadow.Count == 0)
            {
                string s = RandomText(rng, chunkSize);
                Utf8StringHandle h = rng.Next(2) == 0 ? store.Add(s.AsSpan()) : store.Add(Encoding.UTF8.GetBytes(s).AsSpan());
                Assert.IsFalse(h.IsDefault, where);
                Assert.IsFalse(shadow.Contains(h), $"{where}: handle reused while live.");
                shadow.Add(h, s);
            }
            else if (roll < addWeight + 22)
            {
                Utf8StringHandle h = shadow.RandomHandle(rng);
                Assert.IsTrue(store.Remove(h), where);
                Assert.IsFalse(store.Remove(h), where);
                shadow.Remove(h);
                if (stale.Count < 2000) stale.Add(h);
                else stale[rng.Next(stale.Count)] = h;
            }
            else if (roll < addWeight + 22 + 6)
            {
                Utf8StringHandle h = shadow.RandomHandle(rng);
                string s = RandomText(rng, chunkSize);
                if (rng.Next(2) == 0) store.Set(h, s.AsSpan());
                else store.Set(h, Encoding.UTF8.GetBytes(s).AsSpan());
                shadow.Set(h, s);
            }
            else if (roll < addWeight + 22 + 6 + 1)
            {
                double threshold = rng.Next(4) switch { 0 => 0.0, 1 => 1.0, _ => rng.NextDouble() };
                long deadBefore = store.DeadBytes;
                long released = store.Compact(threshold);
                Assert.IsGreaterThanOrEqualTo(0L, released, where);
                Assert.AreEqual(deadBefore - store.DeadBytes, released, $"{where}: return value differs from the dead bytes reclaimed.");
                if (threshold == 0.0)
                {
                    Assert.AreEqual(0L, store.DeadBytes, $"{where}: full compaction left dead bytes.");
                    AssertCompactBound(store, shadow.MaxNormalBytes(chunkSize), where);
                }
            }
            else
            {
                // Read checks on random live and stale handles.
                for (int k = 0; k < 3 && shadow.Count > 0; k++)
                {
                    Utf8StringHandle h = shadow.RandomHandle(rng);
                    AssertValue(store, h, shadow[h], where);
                }
                if (stale.Count > 0)
                {
                    Utf8StringHandle old = stale[rng.Next(stale.Count)];
                    Assert.IsFalse(store.Contains(old), $"{where}: stale handle {old} resolved.");
                }
            }

            Assert.AreEqual(shadow.Count, store.Count, where);
            Assert.AreEqual(shadow.Bytes, store.LiveBytes, where);
            if (op % 997 == 0) FullCheck(store, shadow, stale, where);
        }

        FullCheck(store, shadow, stale, ctx + ", end of run");
        store.Compact();
        FullCheck(store, shadow, stale, ctx + ", after final compaction");
        Assert.AreEqual(0L, store.DeadBytes, ctx);
        AssertCompactBound(store, shadow.MaxNormalBytes(chunkSize), ctx);

        // Remove everything: all memory goes back.
        foreach (Utf8StringHandle h in shadow.Handles.ToList())
        {
            Assert.IsTrue(store.Remove(h), ctx);
            shadow.Remove(h);
        }
        Assert.AreEqual(0, store.Count, ctx);
        Assert.AreEqual(0L, store.LiveBytes, ctx);
        store.Compact();
        Assert.AreEqual(0, store.ChunkCount, ctx);
        Assert.AreEqual(0L, store.AllocatedBytes, ctx);
        store.Validate();
        store.TrimExcess();
        Assert.AreEqual(0, store.SlotCapacity, ctx);
        foreach (Utf8StringHandle old in stale) Assert.IsFalse(store.Contains(old), ctx);
    }

    [TestMethod]
    [DataRow(11)]
    [DataRow(12)]
    [DataRow(13)]
    public void Stress_CompactAfterEveryOperation(int seed)
    {
        var rng = new Random(seed);
        const int chunk = 24;
        var store = new Utf8StringStore(chunk);
        var shadow = new Shadow();
        for (int op = 0; op < 3000; op++)
        {
            string where = $"seed {seed}, op {op}";
            int roll = rng.Next(10);
            if (roll < 5 || shadow.Count == 0)
            {
                string s = RandomText(rng, chunk);
                shadow.Add(store.Add(s), s);
            }
            else if (roll < 8)
            {
                Utf8StringHandle h = shadow.RandomHandle(rng);
                store.Remove(h);
                shadow.Remove(h);
            }
            else
            {
                Utf8StringHandle h = shadow.RandomHandle(rng);
                string s = RandomText(rng, chunk);
                store.Set(h, s);
                shadow.Set(h, s);
            }
            store.Compact(rng.NextDouble() < 0.5 ? 0.0 : rng.NextDouble());
            store.Validate();
            if (op % 50 == 0) AssertShadow(store, shadow, where);
        }
        store.Compact();
        AssertShadow(store, shadow, $"seed {seed}, end");
        AssertCompactBound(store, shadow.MaxNormalBytes(chunk), $"seed {seed}");
    }

    [TestMethod]
    public void Stress_TrimAndClearInterleaved()
    {
        var rng = new Random(99);
        var store = new Utf8StringStore(40);
        var shadow = new Shadow();
        var everIssued = new HashSet<Utf8StringHandle>();
        for (int round = 0; round < 40; round++)
        {
            int adds = rng.Next(1, 400);
            for (int i = 0; i < adds; i++)
            {
                string s = RandomText(rng, 40);
                Utf8StringHandle h = store.Add(s);
                Assert.IsTrue(everIssued.Add(h), $"round {round}: handle {h} issued twice.");
                shadow.Add(h, s);
            }
            int removes = rng.Next(shadow.Count + 1);
            for (int i = 0; i < removes; i++)
            {
                Utf8StringHandle h = shadow.RandomHandle(rng);
                store.Remove(h);
                shadow.Remove(h);
            }
            switch (rng.Next(4))
            {
                case 0: store.TrimExcess(); break;
                case 1: store.Compact(); break;
                case 2 when rng.Next(4) == 0:
                    store.Clear();
                    shadow.Clear();
                    break;
            }
            AssertShadow(store, shadow, $"round {round}");
            foreach (Utf8StringHandle h in everIssued)
                Assert.AreEqual(shadow.Contains(h), store.Contains(h), $"round {round}: handle {h}.");
        }
    }

    // ---- Helpers ----

    private sealed class Shadow
    {
        private readonly Dictionary<Utf8StringHandle, (string Value, int Index)> _map = new();
        private readonly List<Utf8StringHandle> _list = new();

        public int Count => _list.Count;
        public long Bytes { get; private set; }
        public IEnumerable<Utf8StringHandle> Handles => _list;
        public IEnumerable<KeyValuePair<Utf8StringHandle, string>> Pairs => _map.Select(p => KeyValuePair.Create(p.Key, p.Value.Value));
        public string this[Utf8StringHandle h] => _map[h].Value;
        public bool Contains(Utf8StringHandle h) => _map.ContainsKey(h);

        public void Add(Utf8StringHandle h, string s)
        {
            _map.Add(h, (s, _list.Count));
            _list.Add(h);
            Bytes += Encoding.UTF8.GetByteCount(s);
        }

        public void Set(Utf8StringHandle h, string s)
        {
            (string old, int index) = _map[h];
            Bytes += Encoding.UTF8.GetByteCount(s) - Encoding.UTF8.GetByteCount(old);
            _map[h] = (s, index);
        }

        public void Remove(Utf8StringHandle h)
        {
            (string old, int index) = _map[h];
            _map.Remove(h);
            Utf8StringHandle last = _list[^1];
            _list[index] = last;
            _list.RemoveAt(_list.Count - 1);
            if (last != h) _map[last] = (_map[last].Value, index);
            Bytes -= Encoding.UTF8.GetByteCount(old);
        }

        public void Clear()
        {
            _map.Clear();
            _list.Clear();
            Bytes = 0;
        }

        public Utf8StringHandle RandomHandle(Random rng) => _list[rng.Next(_list.Count)];

        /// <summary>The largest value that lives in a normal chunk.</summary>
        public int MaxNormalBytes(int chunkSize)
        {
            int max = 1;
            foreach (var p in _map.Values)
            {
                int n = Encoding.UTF8.GetByteCount(p.Value);
                if (n <= chunkSize) max = Math.Max(max, n);
            }
            return max;
        }
    }

    private static readonly string[] s_pieces =
    [
        "a", "b", "z", "A", "Z", "0", "9", ".", "-", "_", "@", "`", "[", "{", " ", // ASCII, including 0x20-bit neighbours
        "å", "ø", "æ", "é", "ß", "Ω", // 2 bytes
        "€", "日", "本", "語", "�", "﻿", // 3 bytes
        "😀", "𝄞", "🇳🇴", // 4 bytes, surrogate pairs
    ];

    private static string RandomText(Random rng, int chunkSize)
    {
        int byteTarget = rng.Next(12) switch
        {
            0 => 0,
            1 => 1,
            2 => Math.Max(0, chunkSize - 1),
            3 => chunkSize,
            4 => chunkSize + 1,
            5 => rng.Next(chunkSize * 3 + 2),
            6 => rng.Next(Math.Max(1, chunkSize / 2)),
            _ => rng.Next(1, Math.Max(2, Math.Min(chunkSize, 40))),
        };
        // ASCII-only text hits an exact byte length; mixed text hits it within 3 bytes.
        bool asciiOnly = rng.Next(3) == 0;
        var sb = new StringBuilder();
        int bytes = 0;
        while (bytes < byteTarget)
        {
            string piece = asciiOnly ? ((char)rng.Next(0x20, 0x7F)).ToString() : s_pieces[rng.Next(s_pieces.Length)];
            int n = Encoding.UTF8.GetByteCount(piece);
            if (bytes + n > byteTarget && bytes > 0) break;
            sb.Append(piece);
            bytes += n;
        }
        return sb.ToString();
    }

    private static void FullCheck(Utf8StringStore store, Shadow shadow, List<Utf8StringHandle> stale, string where)
    {
        AssertShadow(store, shadow, where);
        foreach (Utf8StringHandle old in stale)
        {
            Assert.IsFalse(store.Contains(old), $"{where}: stale handle {old} resolved.");
            Assert.IsFalse(store.TryGetUtf8(old, out _), where);
        }
    }

    private static void AssertShadow(Utf8StringStore store, Dictionary<Utf8StringHandle, string> shadow, string where = "")
    {
        var s = new Shadow();
        foreach (var p in shadow) s.Add(p.Key, p.Value);
        AssertShadow(store, s, where);
    }

    private static void AssertShadow(Utf8StringStore store, Shadow shadow, string where = "")
    {
        store.Validate();
        Assert.AreEqual(shadow.Count, store.Count, where);
        Assert.AreEqual(shadow.Bytes, store.LiveBytes, where);
        foreach (var p in shadow.Pairs) AssertValue(store, p.Key, p.Value, where);
        var enumerated = new HashSet<Utf8StringHandle>();
        foreach (Utf8StringHandle h in store) Assert.IsTrue(enumerated.Add(h), $"{where}: handle {h} enumerated twice.");
        Assert.HasCount(shadow.Count, enumerated, where);
        foreach (Utf8StringHandle h in enumerated) Assert.IsTrue(shadow.Contains(h), $"{where}: unknown handle {h} enumerated.");
        Assert.IsGreaterThanOrEqualTo(store.DeadBytes, store.AllocatedBytes - store.LiveBytes, where);
    }

    /// <summary>
    /// After a full compaction every normal chunk except one is filled up to less than one value from its end,
    /// so the normal chunks hold at most live / (chunk - maxValue + 1) + 1 chunks. Dedicated chunks hold exactly one value.
    /// </summary>
    private static void AssertCompactBound(Utf8StringStore store, int maxValueBytes, string where = "")
    {
        Assert.AreEqual(0L, store.DeadBytes, where);
        long dedicatedBytes = 0;
        int dedicated = 0;
        long normalLive = 0;
        foreach (Utf8StringHandle h in store)
        {
            int n = store.GetByteLength(h);
            if (n > store.ChunkSize)
            {
                dedicatedBytes += n;
                dedicated++;
            }
            else normalLive += n;
        }
        int normalChunks = store.ChunkCount - dedicated;
        long perChunkMin = store.ChunkSize - Math.Min(maxValueBytes, store.ChunkSize) + 1;
        long bound = (normalLive + perChunkMin - 1) / perChunkMin + 1;
        Assert.IsLessThanOrEqualTo(bound, (long)normalChunks, $"{where}: {normalChunks} normal chunks for {normalLive} live bytes (bound {bound}).");
        Assert.AreEqual(dedicatedBytes + (long)normalChunks * store.ChunkSize, store.AllocatedBytes, where);
    }

    private static void AssertValue(Utf8StringStore store, Utf8StringHandle h, string expected, string where = "")
    {
        Assert.IsTrue(store.Contains(h), $"{where}: handle {h} is missing.");
        byte[] utf8 = Encoding.UTF8.GetBytes(expected);
        Assert.IsTrue(store.GetUtf8(h).SequenceEqual(utf8), $"{where}: bytes differ for '{expected}', got '{Encoding.UTF8.GetString(store.GetUtf8(h))}'.");
        Assert.IsTrue(store.TryGetUtf8(h, out ReadOnlySpan<byte> span) && span.SequenceEqual(utf8), where);
        Assert.AreEqual(expected, store.GetString(h), where);
        Assert.IsTrue(store.Equals(h, expected.AsSpan()), where);
        Assert.IsTrue(store.Equals(h, utf8.AsSpan()), where);
        Assert.IsTrue(store.EqualsIgnoreAsciiCase(h, expected.AsSpan()), where);
        Assert.IsTrue(store.EqualsIgnoreAsciiCase(h, utf8.AsSpan()), where);
        Assert.AreEqual(utf8.Length, store.GetByteLength(h), where);
        Assert.AreEqual(expected.Length, store.GetCharCount(h), where);
        Assert.AreEqual(Utf8StringStore.HashIgnoreAsciiCase(utf8), store.GetHashCodeIgnoreAsciiCase(h), where);
    }

    private static void AssertRejected(Utf8StringStore store, Utf8StringHandle h)
    {
        Assert.Throws<ArgumentException>(() => store.GetUtf8(h));
        Assert.Throws<ArgumentException>(() => store.GetString(h));
        Assert.Throws<ArgumentException>(() => store.GetByteLength(h));
        Assert.Throws<ArgumentException>(() => store.GetCharCount(h));
        Assert.Throws<ArgumentException>(() => store.Equals(h, "x"));
        Assert.Throws<ArgumentException>(() => store.Equals(h, "x"u8));
        Assert.Throws<ArgumentException>(() => store.EqualsIgnoreAsciiCase(h, "x"));
        Assert.Throws<ArgumentException>(() => store.GetHashCode(h));
        Assert.Throws<ArgumentException>(() => store.TryCopyTo(h, new char[8], out _));
        Assert.Throws<ArgumentException>(() => store.Set(h, "x"));
    }
}
