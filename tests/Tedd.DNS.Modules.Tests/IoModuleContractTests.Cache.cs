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

    private static DnsCacheRow Row(string cache, string key, long storedAt, string response = "AAEC") =>
        new(cache, key, storedAt, storedAt + 60_000, response);

    [TestMethod]
    public async Task Cache_UpsertsOneRowPerKey_AndReadsTheDelta()
    {
        (IDnsIoModule module, IDnsCacheStore cache) = await OpenCacheAsync();
        Assert.AreEqual(0L, await cache.WriteCacheAsync([], Cancellation));
        Assert.IsEmpty(await cache.ReadCacheAsync(0, Cancellation));

        long first = 0;
        // Base64 keys differ only in case: they are different keys.
        await AssertChangesOnlyAsync(module, DnsSyncTokens.Cache, async () =>
            first = await cache.WriteCacheAsync([Row("forward", "aB+/=", 1000), Row("forward", "Ab+/=", 1000)], Cancellation));
        Assert.IsGreaterThan(0L, first);
        Assert.AreEqual(first, await TokenAsync(module, DnsSyncTokens.Cache));

        // The same key again (also twice in one call: the last row wins) and the same key in another cache.
        long second = await cache.WriteCacheAsync([Row("forward", "aB+/=", 2000, "old"), Row("forward", "aB+/=", 3000, "BBBB"), Row("root", "aB+/=", 1500)], Cancellation);
        Assert.IsGreaterThan(first, second);

        IReadOnlyList<DnsCacheRow> all = await cache.ReadCacheAsync(0, Cancellation);
        Assert.HasCount(3, all);
        CollectionAssert.AreEqual(all.Select(r => r.Version).Order().ToArray(), all.Select(r => r.Version).ToArray(), "The rows are not in version order.");
        DnsCacheRow replaced = all.Single(r => r.Cache == "forward" && r.Key == "aB+/=");
        Assert.AreEqual(3000L, replaced.StoredAt);
        Assert.AreEqual(63_000L, replaced.ExpiresAt);
        Assert.AreEqual("BBBB", replaced.Response);
        Assert.AreEqual(second, replaced.Version);
        Assert.AreEqual(first, all.Single(r => r.Key == "Ab+/=").Version);

        IReadOnlyList<DnsCacheRow> delta = await cache.ReadCacheAsync(first, Cancellation);
        CollectionAssert.AreEquivalent(new[] { ("forward", "aB+/="), ("root", "aB+/=") }, delta.Select(r => (r.Cache, r.Key)).ToArray());
        Assert.IsEmpty(await cache.ReadCacheAsync(second, Cancellation));
    }

    [TestMethod]
    public async Task Cache_DeletesAndPurges_WithoutATokenChange()
    {
        (IDnsIoModule module, IDnsCacheStore cache) = await OpenCacheAsync();
        await cache.WriteCacheAsync([Row("forward", "a", 1000), Row("forward", "b", 1000), Row("forward", "c", 5000), Row("root", "a", 1000), Row("root", "b", 9000)], Cancellation);

        await AssertChangesNothingAsync(module, async () =>
        {
            Assert.AreEqual(1, await cache.DeleteCacheAsync("forward", ["a", "a", "missing"], Cancellation));
            Assert.AreEqual(0, await cache.DeleteCacheAsync("forward", [], Cancellation));
            // Expired before 62 000: forward b and root a (60 000 after 1000).
            Assert.AreEqual(2L, await cache.PurgeCacheAsync(62_000, Cancellation));
        });
        CollectionAssert.AreEquivalent(new[] { ("forward", "c"), ("root", "b") }, (await cache.ReadCacheAsync(0, Cancellation)).Select(r => (r.Cache, r.Key)).ToArray());

        Assert.AreEqual(1, await cache.DeleteCacheAsync("forward", null, Cancellation));
        Assert.AreEqual(("root", "b"), (await cache.ReadCacheAsync(0, Cancellation)).Select(r => (r.Cache, r.Key)).Single());
        await ThrowsArgumentAsync(() => cache.DeleteCacheAsync("bad name", null, Cancellation));
        await ThrowsArgumentAsync(() => cache.WriteCacheAsync([Row("bad name", "k", 1)], Cancellation));
        await ThrowsArgumentAsync(() => cache.WriteCacheAsync([Row("forward", "", 1)], Cancellation));
    }

    [TestMethod]
    public async Task Cache_WritesALargeBatch()
    {
        (_, IDnsCacheStore cache) = await OpenCacheAsync();
        string response = Convert.ToBase64String(new byte[1200]);
        DnsCacheRow[] rows = [.. Enumerable.Range(0, 3000).Select(i => Row("forward", Convert.ToBase64String(BitConverter.GetBytes(i)) + new string('k', 300), i, response))];
        long version = await cache.WriteCacheAsync(rows, Cancellation);
        IReadOnlyList<DnsCacheRow> read = await cache.ReadCacheAsync(0, Cancellation);
        Assert.HasCount(3000, read);
        Assert.IsTrue(read.All(r => r.Version == version && r.Response == response));
    }

    [TestMethod]
    public async Task Cache_ReadInParts_GivesEachRowOnce()
    {
        (_, IDnsCacheStore cache) = await OpenCacheAsync();
        // Writes of different sizes, so that a part of a module with a page limit can end inside a version.
        int total = 0;
        foreach (int size in new[] { 7_000, 6_000, 12_000, 1 })
        {
            await cache.WriteCacheAsync([.. Enumerable.Range(total, size).Select(i => Row("forward", "k" + i, i))], Cancellation);
            total += size;
        }
        var seen = new HashSet<string>();
        long after = 0;
        while (true)
        {
            IReadOnlyList<DnsCacheRow> part = await cache.ReadCacheAsync(after, Cancellation);
            if (part.Count == 0) break;
            foreach (DnsCacheRow row in part) Assert.IsTrue(seen.Add(row.Key), $"The row {row.Key} was read twice.");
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
        string[] keys = [.. Enumerable.Range(0, 20).Select(i => "key" + i)];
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
}
