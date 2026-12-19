namespace Tedd.DNS.Modules.Tests;

/// <summary>The contract of <see cref="IDnsCacheStore"/> for the modules that have a shared cache store.</summary>
public abstract partial class IoModuleContractTests
{
    /// <summary>The module as a cache store; ends the test as inconclusive for a module without one.</summary>
    private async Task<(IDnsIoModule Module, IDnsCacheStore Cache)> OpenCacheAsync()
    {
        IDnsIoModule module = await OpenAsync();
        if (module is not IDnsCacheStore cache)
        {
            Assert.Inconclusive($"The storage module '{ModuleName}' has no shared cache store.");
            throw new InvalidOperationException();
        }
        return (module, cache);
    }

    private static readonly byte[] DefaultResponse = [0x00, 0x01, 0x02];

    private static byte[] Key(string text) => System.Text.Encoding.UTF8.GetBytes(text);

    private static DnsCacheRow Row(string cache, byte[] key, long storedAt, byte[]? response = null) =>
        new(cache, key, storedAt, storedAt + 60_000, response ?? DefaultResponse);

    [TestMethod]
    public async Task Cache_UpsertsOneRowPerKey_AndReadsTheDelta()
    {
        (IDnsIoModule module, IDnsCacheStore cache) = await OpenCacheAsync();
        Assert.AreEqual(0L, await cache.WriteCacheAsync([], Cancellation));
        Assert.IsEmpty(await cache.ReadCacheAsync(0, Cancellation));

        byte[] keyA = [0x03, (byte)'m', (byte)'c', (byte)'r', 0x00, 0x00, 0x01, 0x00, 0x01, 0x04];
        byte[] keyB = [0x03, (byte)'M', (byte)'c', (byte)'r', 0x00, 0x00, 0x01, 0x00, 0x01, 0x04];
        long first = 0;
        // Binary keys that differ only in a single byte (including 0x00 octets) are distinct keys.
        await AssertChangesOnlyAsync(module, DnsSyncTokens.Cache, async () =>
            first = await cache.WriteCacheAsync([Row("forward", keyA, 1000), Row("forward", keyB, 1000)], Cancellation));
        Assert.IsGreaterThan(0L, first);
        Assert.AreEqual(first, await TokenAsync(module, DnsSyncTokens.Cache));

        // The same key again (also twice in one call: the last row wins) and the same key in another cache.
        byte[] oldResponse = [0x10, 0x20];
        byte[] newResponse = [0x04, 0x10, 0x41];
        long second = await cache.WriteCacheAsync([Row("forward", keyA, 2000, oldResponse), Row("forward", keyA, 3000, newResponse), Row("root", keyA, 1500)], Cancellation);
        Assert.IsGreaterThan(first, second);

        IReadOnlyList<DnsCacheRow> all = await cache.ReadCacheAsync(0, Cancellation);
        Assert.HasCount(3, all);
        CollectionAssert.AreEqual(all.Select(r => r.Version).Order().ToArray(), all.Select(r => r.Version).ToArray(), "The rows are not in version order.");
        DnsCacheRow replaced = all.Single(r => r.Cache == "forward" && r.Key.AsSpan().SequenceEqual(keyA));
        Assert.AreEqual(3000L, replaced.StoredAt);
        Assert.AreEqual(63_000L, replaced.ExpiresAt);
        CollectionAssert.AreEqual(newResponse, replaced.Response);
        Assert.AreEqual(second, replaced.Version);
        Assert.AreEqual(first, all.Single(r => r.Key.AsSpan().SequenceEqual(keyB)).Version);

        IReadOnlyList<DnsCacheRow> delta = await cache.ReadCacheAsync(first, Cancellation);
        CollectionAssert.AreEquivalent(new[] { ("forward", Convert.ToHexString(keyA)), ("root", Convert.ToHexString(keyA)) }, delta.Select(r => (r.Cache, Convert.ToHexString(r.Key))).ToArray());
        Assert.IsEmpty(await cache.ReadCacheAsync(second, Cancellation));
    }

    [TestMethod]
    public async Task Cache_DeletesAndPurges_WithoutATokenChange()
    {
        (IDnsIoModule module, IDnsCacheStore cache) = await OpenCacheAsync();
        await cache.WriteCacheAsync([Row("forward", Key("a"), 1000), Row("forward", Key("b"), 1000), Row("forward", Key("c"), 5000), Row("root", Key("a"), 1000), Row("root", Key("b"), 9000)], Cancellation);

        await AssertChangesNothingAsync(module, async () =>
        {
            Assert.AreEqual(1, await cache.DeleteCacheAsync("forward", [Key("a"), Key("a"), Key("missing")], Cancellation));
            Assert.AreEqual(0, await cache.DeleteCacheAsync("forward", [], Cancellation));
            // Expired before 62 000: forward b and root a (60 000 after 1000).
            Assert.AreEqual(2L, await cache.PurgeCacheAsync(62_000, Cancellation));
        });
        CollectionAssert.AreEquivalent(new[] { ("forward", "c"), ("root", "b") }, (await cache.ReadCacheAsync(0, Cancellation)).Select(r => (r.Cache, System.Text.Encoding.UTF8.GetString(r.Key))).ToArray());

        Assert.AreEqual(1, await cache.DeleteCacheAsync("forward", (IReadOnlyCollection<byte[]>?)null, Cancellation));
        Assert.AreEqual(("root", "b"), (await cache.ReadCacheAsync(0, Cancellation)).Select(r => (r.Cache, System.Text.Encoding.UTF8.GetString(r.Key))).Single());
        await ThrowsArgumentAsync(() => cache.DeleteCacheAsync("bad name", (IReadOnlyCollection<byte[]>?)null, Cancellation));
        await ThrowsArgumentAsync(() => cache.WriteCacheAsync([Row("bad name", Key("k"), 1)], Cancellation));
        await ThrowsArgumentAsync(() => cache.WriteCacheAsync([Row("forward", [], 1)], Cancellation));
    }

    [TestMethod]
    public async Task Cache_WritesALargeBatch()
    {
        (_, IDnsCacheStore cache) = await OpenCacheAsync();
        byte[] response = new byte[1200];
        for (int i = 0; i < response.Length; i++) response[i] = (byte)(i & 0xFF);
        DnsCacheRow[] rows = [.. Enumerable.Range(0, 3000).Select(i =>
        {
            byte[] key = new byte[260];
            BitConverter.TryWriteBytes(key, i);
            return Row("forward", key, i, response);
        })];
        long version = await cache.WriteCacheAsync(rows, Cancellation);
        IReadOnlyList<DnsCacheRow> read = await cache.ReadCacheAsync(0, Cancellation);
        Assert.HasCount(3000, read);
        Assert.IsTrue(read.All(r => r.Version == version && r.Response.AsSpan().SequenceEqual(response)));
    }

    [TestMethod]
    public async Task Cache_ReadInParts_GivesEachRowOnce()
    {
        (_, IDnsCacheStore cache) = await OpenCacheAsync();
        // Writes of different sizes, so that a part of a module with a page limit can end inside a version.
        int total = 0;
        foreach (int size in new[] { 7_000, 6_000, 12_000, 1 })
        {
            await cache.WriteCacheAsync([.. Enumerable.Range(total, size).Select(i => Row("forward", BitConverter.GetBytes(i), i))], Cancellation);
            total += size;
        }
        var seen = new HashSet<int>();
        long after = 0;
        while (true)
        {
            IReadOnlyList<DnsCacheRow> part = await cache.ReadCacheAsync(after, Cancellation);
            if (part.Count == 0) break;
            foreach (DnsCacheRow row in part)
            {
                int id = BitConverter.ToInt32(row.Key);
                Assert.IsTrue(seen.Add(id), $"The row {id} was read twice.");
            }
            after = part[^1].Version;
        }
        Assert.HasCount(total, seen);
    }

    [TestMethod]
    public async Task Cache_WritersOnOneStore_KeepOneRowPerKey_InVersionOrder()
    {
        (_, IDnsCacheStore first) = await OpenCacheAsync();
        (_, IDnsCacheStore second) = await OpenCacheAsync();
        // Two servers that cache the same answers write the same keys at the same time.
        byte[][] keys = [.. Enumerable.Range(0, 20).Select(i => Key("key" + i))];
        async Task WriteAsync(IDnsCacheStore store, int writer)
        {
            for (int round = 0; round < 10; round++)
                await store.WriteCacheAsync([.. keys.Select(k => Row("forward", k, round * 10 + writer))], Cancellation);
        }
        await Task.WhenAll(WriteAsync(first, 1), WriteAsync(second, 2));

        IReadOnlyList<DnsCacheRow> rows = await first.ReadCacheAsync(0, Cancellation);
        Assert.HasCount(keys.Length, rows);
        // Each key has the row of the last write: all rows of one write have one version.
        Assert.AreEqual(1, rows.Select(r => r.Version).Distinct().Count());
        Assert.AreEqual(rows[0].Version, (await second.ReadCacheAsync(0, Cancellation))[0].Version);
    }

    [TestMethod]
    public async Task QueryLog_AppendSlicedMemory_PersistsExactSlice()
    {
        IDnsIoModule module = await OpenAsync();
        byte[] rented = new byte[4096];
        for (int i = 0; i < rented.Length; i++) rented[i] = (byte)((i * 31 + 7) & 0xFF);

        ReadOnlyMemory<byte> sliceZeroOffset = rented.AsMemory(0, 123);
        ReadOnlyMemory<byte> sliceNonZeroOffset = rented.AsMemory(17, 234);
        await module.AppendQueryLogAsync(1_000, 1, sliceZeroOffset, Cancellation);
        await module.AppendQueryLogAsync(2_000, 2, sliceNonZeroOffset, Cancellation);

        List<QueryLogBatch> batches = [];
        await foreach (QueryLogBatch batch in module.ReadQueryLogAsync(0, Cancellation))
            batches.Add(batch);

        Assert.HasCount(2, batches);
        Assert.AreEqual(123, batches[0].Data.Length);
        CollectionAssert.AreEqual(sliceZeroOffset.ToArray(), batches[0].Data.ToArray());
        Assert.AreEqual(234, batches[1].Data.Length);
        CollectionAssert.AreEqual(sliceNonZeroOffset.ToArray(), batches[1].Data.ToArray());
    }

    [TestMethod]
    public async Task Cache_ReadStreaming_GivesEachRowOnceAcrossPages()
    {
        (_, IDnsCacheStore cache) = await OpenCacheAsync();
        int total = 0;
        foreach (int size in new[] { 7_000, 6_000, 12_000, 1 })
        {
            await cache.WriteCacheAsync([.. Enumerable.Range(total, size).Select(i => Row("forward", BitConverter.GetBytes(i), i))], Cancellation);
            total += size;
        }

        var seen = new HashSet<int>();
        long after = 0;
        while (true)
        {
            long maxVersion = after;
            int delivered = await cache.ReadCacheAsync(after, seen, (set, cacheName, key, storedAt, expiresAt, response, version) =>
            {
                Assert.AreEqual("forward", cacheName);
                int id = BitConverter.ToInt32(key);
                Assert.AreEqual((long)id, storedAt);
                Assert.AreEqual((long)id + 60_000, expiresAt);
                Assert.IsTrue(response.SequenceEqual(DefaultResponse));
                Assert.IsTrue(set.Add(id), $"The row {id} was streamed twice.");
                if (version > maxVersion) maxVersion = version;
            }, Cancellation);
            if (delivered == 0) break;
            Assert.IsGreaterThan(after, maxVersion);
            after = maxVersion;
        }
        Assert.HasCount(total, seen);
    }

    private sealed class TestWriteBatch(DnsCacheRow[] rows, bool keysAreUnique) : IDnsCacheWriteBatch
    {
        public int Count => rows.Length;
        public bool KeysAreUnique => keysAreUnique;
        public DnsCacheWriteRow GetRow(int index)
        {
            DnsCacheRow r = rows[index];
            return new DnsCacheWriteRow(r.Cache, r.Key, r.StoredAt, r.ExpiresAt, r.Response);
        }
    }

    private sealed class TestKeyBatch(byte[][] keys, bool keysAreUnique) : IDnsCacheKeyBatch
    {
        public int Count => keys.Length;
        public bool KeysAreUnique => keysAreUnique;
        public ReadOnlySpan<byte> GetKey(int index) => keys[index];
    }

    [TestMethod]
    public async Task Cache_ZeroCopyBatchWriteAndDelete_RoundTripsAcrossChunks()
    {
        (IDnsIoModule module, IDnsCacheStore cache) = await OpenCacheAsync();
        // 600 rows spans multiple SQL chunks (SQLite maxRows = 199), exercising DbCommand/DbParameter
        // reuse and pooled binary buffer reuse/growth across varying key & response sizes.
        const int count = 600;
        var rows = new DnsCacheRow[count];
        for (int i = 0; i < count; i++)
        {
            string cacheName = (i & 1) == 0 ? "forward" : "root";
            byte[] key = new byte[8 + (i % 64)];
            BitConverter.TryWriteBytes(key, i);
            for (int b = 4; b < key.Length; b++) key[b] = (byte)((i + b) & 0xFF);
            byte[] resp = new byte[16 + (i % 512)];
            for (int b = 0; b < resp.Length; b++) resp[b] = (byte)((i * 7 + b) & 0xFF);
            rows[i] = new DnsCacheRow(cacheName, key, 10_000 + (i / 10), 70_000 + (i / 10), resp);
        }

        long version = await cache.WriteCacheAsync(new TestWriteBatch(rows, keysAreUnique: true), Cancellation);
        Assert.IsGreaterThan(0L, version);

        IReadOnlyList<DnsCacheRow> read = await cache.ReadCacheAsync(0, Cancellation);
        Assert.HasCount(count, read);
        var byKey = read.ToDictionary(r => (r.Cache, BitConverter.ToInt32(r.Key)));
        for (int i = 0; i < count; i++)
        {
            DnsCacheRow expected = rows[i];
            DnsCacheRow actual = byKey[(expected.Cache, i)];
            Assert.AreEqual(version, actual.Version);
            Assert.AreEqual(expected.StoredAt, actual.StoredAt);
            Assert.AreEqual(expected.ExpiresAt, actual.ExpiresAt);
            CollectionAssert.AreEqual(expected.Key, actual.Key);
            CollectionAssert.AreEqual(expected.Response, actual.Response);
        }

        // Delete all 300 "forward" keys via zero-copy batch delete without changing the sync token.
        byte[][] forwardKeys = [.. rows.Where(r => r.Cache == "forward").Select(r => r.Key)];
        await AssertChangesNothingAsync(module, async () =>
        {
            int deleted = await cache.DeleteCacheBatchAsync("forward", new TestKeyBatch(forwardKeys, keysAreUnique: true), Cancellation);
            Assert.AreEqual(forwardKeys.Length, deleted);
        });

        IReadOnlyList<DnsCacheRow> remaining = await cache.ReadCacheAsync(0, Cancellation);
        Assert.HasCount(count - forwardKeys.Length, remaining);
        Assert.IsTrue(remaining.All(r => r.Cache == "root"));
    }
}
