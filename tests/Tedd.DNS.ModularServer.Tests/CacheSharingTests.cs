using System.Net;
using static Tedd.DNS.ModularServer.Tests.TestHost;

namespace Tedd.DNS.ModularServer.Tests;

/// <summary>The response cache in the shared cache store: over a restart, between two servers, and after a flush.</summary>
[TestClass]
public sealed class CacheSharingTests
{
    public TestContext TestContext { get; set; } = null!;

    /// <summary>Answers each A question with 10.7.7.7 and TTL 300, and counts the requests.</summary>
    private sealed class Upstream : IAsyncDisposable
    {
        private readonly DnsServer _server;
        private int _requests;

        public Upstream()
        {
            _server = new DnsServer(new DelegateDnsHandler(request =>
            {
                Interlocked.Increment(ref _requests);
                DnsMessage response = DnsMessage.CreateResponse(request);
                if (request.Questions[0].Type == DnsRecordType.A) response.AddAnswer(IPAddress.Parse("10.7.7.7"), 300);
                return response;
            }), new DnsListenEndpoint(IPAddress.Loopback, 0, DnsListenProtocols.Udp));
            _server.Start();
        }

        public int Requests => Volatile.Read(ref _requests);
        public IPEndPoint EndPoint => _server.LocalEndPoints[0];
        public ValueTask DisposeAsync() => _server.DisposeAsync();
    }

    private static async Task<MemoryIoModule> StoreAsync(Upstream upstream)
    {
        var io = new MemoryIoModule();
        // The servers of this test are upstream servers: the default mode resolves from the root servers.
        await io.SetConfigAsync(DnsConfigKeys.Resolution, DnsConfigKeys.ResolutionForward);
        await io.SetConfigAsync(DnsConfigKeys.Upstreams, upstream.EndPoint.ToString());
        Assert.IsTrue(await ModularDnsServer.InstallDefaultScriptAsync(io));
        return io;
    }

    private static async Task<int> RowCountAsync(MemoryIoModule io) => (await io.ReadCacheAsync(0)).Count;

    [TestMethod]
    public async Task Restart_LoadsTheCache_SoTheUpstreamServerIsNotAsked()
    {
        await using var upstream = new Upstream();
        MemoryIoModule io = await StoreAsync(upstream);
        await using (ModularDnsServer server = await StartAsync(io))
        {
            Assert.IsTrue(server.IsCacheShared);
            Assert.AreEqual("10.7.7.7", AddressOf(await AskAsync(server, "a.example.org")));
            Assert.AreEqual("10.7.7.7", AddressOf(await AskAsync(server, "b.example.org")));
            // The answer did not wait for the store: nothing is written before the write delay.
            Assert.AreEqual(0, await RowCountAsync(io));
        }
        // The stop writes the pending responses.
        Assert.AreEqual(2, await RowCountAsync(io));
        Assert.AreEqual(2, upstream.Requests);

        await using ModularDnsServer restarted = await StartAsync(io);
        Assert.AreEqual(2, restarted.GetStatistics().CacheEntries);
        Assert.AreEqual("10.7.7.7", AddressOf(await AskAsync(restarted, "a.example.org")));
        Assert.AreEqual(2, upstream.Requests);
    }

    [TestMethod]
    public async Task TwoServers_ShareTheCache_WithOneRowPerAnswer()
    {
        await using var upstream = new Upstream();
        MemoryIoModule io = await StoreAsync(upstream);
        await using ModularDnsServer first = await StartAsync(io);
        await using ModularDnsServer second = await StartAsync(io);

        await AskAsync(first, "shared.example.org");
        await first.WriteSharedCacheAsync();
        long version = (await io.GetSyncTokensAsync()).Single(t => t.Name == DnsSyncTokens.Cache).Version;

        // The second server reads the delta at its poll and answers from it.
        await second.PollAsync();
        Assert.AreEqual(1, second.GetStatistics().CacheEntries);
        Assert.AreEqual("10.7.7.7", AddressOf(await AskAsync(second, "shared.example.org")));
        Assert.AreEqual(1, upstream.Requests);

        // A response from the store is not written back.
        await second.WriteSharedCacheAsync();
        Assert.AreEqual(version, (await io.GetSyncTokensAsync()).Single(t => t.Name == DnsSyncTokens.Cache).Version);

        // Both servers cache the same new answer: the store keeps one row for it.
        await AskAsync(first, "both.example.org");
        await AskAsync(second, "both.example.org");
        await first.WriteSharedCacheAsync();
        await second.WriteSharedCacheAsync();
        Assert.AreEqual(2, await RowCountAsync(io));
    }

    [TestMethod]
    public async Task Flush_DeletesTheRows_SoARestartDoesNotBringThemBack()
    {
        await using var upstream = new Upstream();
        MemoryIoModule io = await StoreAsync(upstream);
        await using (ModularDnsServer server = await StartAsync(io))
        {
            foreach (string name in new[] { "a.example.org", "b.example.org", "other.test" }) await AskAsync(server, name);
            await server.WriteSharedCacheAsync();
            Assert.AreEqual(3, await RowCountAsync(io));

            Assert.AreEqual(2, server.FlushCache(DnsNamePattern.Parse("*.example.org")));
            await server.WriteSharedCacheAsync();
            Assert.AreEqual(1, await RowCountAsync(io));
        }
        await using (ModularDnsServer server = await StartAsync(io))
        {
            Assert.AreEqual(1, server.GetStatistics().CacheEntries);
            Assert.AreEqual(1, server.FlushCache(DnsNamePattern.All));
        }
        Assert.AreEqual(0, await RowCountAsync(io));
    }

    /// <summary>Waits until the store has the number of rows, at most 10 seconds: much less than the write delay of five minutes.</summary>
    private static async Task<int> RowCountSoonAsync(MemoryIoModule io, int expected)
    {
        long end = Environment.TickCount64 + 10_000;
        int count;
        while ((count = await RowCountAsync(io)) != expected && Environment.TickCount64 < end) await Task.Delay(20);
        return count;
    }

    [TestMethod]
    public async Task Flush_WritesToTheStoreAtOnce_NotAfterTheWriteDelay()
    {
        await using var upstream = new Upstream();
        MemoryIoModule io = await StoreAsync(upstream);
        await using ModularDnsServer server = await StartAsync(io);
        Assert.AreEqual(TimeSpan.FromMinutes(5), server.SharedCacheWriteInterval);
        foreach (string name in new[] { "a.example.org", "b.example.org", "other.test" }) await AskAsync(server, name);
        await server.WriteSharedCacheAsync();
        Assert.AreEqual(3, await RowCountAsync(io));

        Assert.AreEqual(2, server.FlushCache(DnsNamePattern.Parse("*.example.org")));
        Assert.AreEqual(1, await RowCountSoonAsync(io, 1), "The writer deletes the rows of a pattern without a wait.");

        Assert.AreEqual(1, server.FlushCache(DnsNamePattern.All));
        Assert.AreEqual(0, await RowCountSoonAsync(io, 0), "The writer deletes all rows without a wait.");
    }

    [TestMethod]
    public async Task ANewWriteDelay_StartsWithAWrite()
    {
        await using var upstream = new Upstream();
        MemoryIoModule io = await StoreAsync(upstream);
        await using ModularDnsServer server = await StartAsync(io);
        await AskAsync(server, "a.example.org");
        Assert.AreEqual(0, await RowCountAsync(io));

        await io.SetConfigAsync(DnsConfigKeys.CacheShareWriteSeconds, "3600");
        await server.PollAsync();
        Assert.AreEqual(1, await RowCountSoonAsync(io, 1), "The writer does not finish the wait of the old delay first.");
    }

    [TestMethod]
    public async Task NewUpstreamServers_DeleteTheRowsOfTheOldCache()
    {
        await using var upstream = new Upstream();
        await using var other = new Upstream();
        MemoryIoModule io = await StoreAsync(upstream);
        await using ModularDnsServer server = await StartAsync(io);
        await AskAsync(server, "a.example.org");
        await server.WriteSharedCacheAsync();
        Assert.AreEqual(1, await RowCountAsync(io));

        await io.SetConfigAsync(DnsConfigKeys.Upstreams, other.EndPoint.ToString());
        await server.PollAsync();
        await server.WriteSharedCacheAsync();
        Assert.AreEqual(0, await RowCountAsync(io));
    }

    [TestMethod]
    public async Task ShareOff_KeepsTheCacheInMemoryOnly()
    {
        await using var upstream = new Upstream();
        MemoryIoModule io = await StoreAsync(upstream);
        await io.SetConfigAsync(DnsConfigKeys.CacheShare, "false");
        await using ModularDnsServer server = await StartAsync(io);
        Assert.IsFalse(server.IsCacheShared);
        await AskAsync(server, "a.example.org");
        await server.WriteSharedCacheAsync();
        Assert.AreEqual(0, await RowCountAsync(io));
        Assert.AreEqual(1, server.GetStatistics().CacheEntries);
    }

    [TestMethod]
    public async Task AFailingStore_DoesNotStopTheServer_AndAFailedWriteIsRepeated()
    {
        await using var upstream = new Upstream();
        MemoryIoModule memory = await StoreAsync(upstream);
        var io = new FailingCacheIo(memory) { FailReads = true, WriteFailures = 1 };
        await using ModularDnsServer server = await StartAsync(io);
        Assert.IsTrue(server.IsCacheShared);
        Assert.AreEqual("10.7.7.7", AddressOf(await AskAsync(server, "a.example.org")));
        Assert.AreEqual("10.7.7.7", AddressOf(await AskAsync(server, "a.example.org")));
        Assert.AreEqual(1, upstream.Requests);

        await Assert.ThrowsAsync<IOException>(() => server.WriteSharedCacheAsync());
        Assert.AreEqual(0, await RowCountAsync(memory));
        await server.WriteSharedCacheAsync();
        Assert.AreEqual(1, await RowCountAsync(memory));
    }

    private static (byte[] Query, byte[] Response) BuildAnswer(string name, string ip, uint ttl = 300)
    {
        DnsMessage query = DnsMessage.CreateQuery(name, DnsRecordType.A);
        DnsMessage response = DnsMessage.CreateResponse(query);
        response.AddAnswer(IPAddress.Parse(ip), ttl);
        return (query.ToArray(), response.ToArray());
    }

    private static string FirstAddress(byte[] wireResponse)
    {
        Assert.IsTrue(DnsMessage.TryParse(wireResponse, out DnsMessage? msg));
        return msg.Answers.Select(r => r.Data).OfType<ARecordData>().Single().Address.ToString();
    }

    private sealed class StubClient : IDnsClient
    {
        public ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    [TestMethod]
    public async Task Pending_DeduplicatesUpdatedKeyAcrossFailedWrites()
    {
        var memory = new MemoryIoModule();
        var io = new FailingCacheIo(memory) { WriteFailures = 1 };
        await using var cache = new CachingDnsClient(new StubClient());
        await using var sharing = new CacheSharing(io, Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance, () => TimeSpan.FromHours(1));
        sharing.Attach(CacheSharing.Forward, cache);

        (byte[] q1, byte[] r1) = BuildAnswer("dup.example.org", "10.1.1.1");
        cache.Store(q1, r1);
        await Assert.ThrowsAsync<IOException>(() => sharing.WriteAsync(CancellationToken.None));
        Assert.AreEqual(0, await RowCountAsync(memory));

        (byte[] q2, byte[] r2) = BuildAnswer("dup.example.org", "10.2.2.2");
        cache.Store(q2, r2);
        await sharing.WriteAsync(CancellationToken.None);

        IReadOnlyList<DnsCacheRow> rows = await memory.ReadCacheAsync(0);
        Assert.HasCount(1, rows);
        Assert.AreEqual(CacheSharing.Forward, rows[0].Cache);
        Assert.AreEqual("10.2.2.2", FirstAddress(rows[0].Response));
    }

    [TestMethod]
    public async Task Pending_RemovesSpecificKeysOnPatternFlushAfterFailedWrite()
    {
        var memory = new MemoryIoModule();
        var io = new FailingCacheIo(memory) { WriteFailures = 1 };
        await using var cache = new CachingDnsClient(new StubClient());
        await using var sharing = new CacheSharing(io, Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance, () => TimeSpan.FromHours(1));
        sharing.Attach(CacheSharing.Forward, cache);

        foreach (string name in new[] { "a.example.org", "b.example.org", "keep.test" })
        {
            (byte[] q, byte[] r) = BuildAnswer(name, "10.7.7.7");
            cache.Store(q, r);
        }

        await Assert.ThrowsAsync<IOException>(() => sharing.WriteAsync(CancellationToken.None));
        Assert.AreEqual(2, sharing.Remove(CacheSharing.Forward, cache, DnsNamePattern.Parse("*.example.org")));

        await sharing.WriteAsync(CancellationToken.None);
        IReadOnlyList<DnsCacheRow> rows = await memory.ReadCacheAsync(0);
        Assert.HasCount(1, rows);
        Assert.IsTrue(DnsMessage.TryParse(rows[0].Response, out DnsMessage? msg));
        Assert.AreEqual("keep.test", msg.Questions[0].Name.ToString(false));
    }

    [TestMethod]
    public async Task Pending_RemovesOnlyFlushedCacheOnFullFlushAfterFailedWrite()
    {
        var memory = new MemoryIoModule();
        var io = new FailingCacheIo(memory) { WriteFailures = 1 };
        await using var forward = new CachingDnsClient(new StubClient());
        await using var root = new CachingDnsClient(new StubClient());
        await using var sharing = new CacheSharing(io, Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance, () => TimeSpan.FromHours(1));
        sharing.Attach(CacheSharing.Forward, forward);
        sharing.Attach(CacheSharing.Root, root);

        (byte[] q1, byte[] r1) = BuildAnswer("fwd.example.org", "10.1.1.1");
        (byte[] q2, byte[] r2) = BuildAnswer("root.example.org", "10.2.2.2");
        forward.Store(q1, r1);
        root.Store(q2, r2);

        await Assert.ThrowsAsync<IOException>(() => sharing.WriteAsync(CancellationToken.None));
        Assert.AreEqual(1, sharing.Remove(CacheSharing.Forward, forward, DnsNamePattern.All));

        await sharing.WriteAsync(CancellationToken.None);
        IReadOnlyList<DnsCacheRow> rows = await memory.ReadCacheAsync(0);
        Assert.HasCount(1, rows);
        Assert.AreEqual(CacheSharing.Root, rows[0].Cache);
        Assert.AreEqual("10.2.2.2", FirstAddress(rows[0].Response));
    }

    [TestMethod]
    public async Task Pending_SameKeyInDifferentCaches_AreKeptSeparate()
    {
        var memory = new MemoryIoModule();
        var io = new FailingCacheIo(memory) { WriteFailures = 1 };
        await using var forward = new CachingDnsClient(new StubClient());
        await using var root = new CachingDnsClient(new StubClient());
        await using var sharing = new CacheSharing(io, Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance, () => TimeSpan.FromHours(1));
        sharing.Attach(CacheSharing.Forward, forward);
        sharing.Attach(CacheSharing.Root, root);

        (byte[] q1, byte[] r1) = BuildAnswer("same.example.org", "10.1.1.1");
        (byte[] q2, byte[] r2) = BuildAnswer("same.example.org", "10.2.2.2");
        forward.Store(q1, r1);
        root.Store(q2, r2);

        await Assert.ThrowsAsync<IOException>(() => sharing.WriteAsync(CancellationToken.None));
        await sharing.WriteAsync(CancellationToken.None);

        IReadOnlyList<DnsCacheRow> rows = await memory.ReadCacheAsync(0);
        Assert.HasCount(2, rows);
        Assert.AreEqual("10.1.1.1", FirstAddress(rows.Single(r => r.Cache == CacheSharing.Forward).Response));
        Assert.AreEqual("10.2.2.2", FirstAddress(rows.Single(r => r.Cache == CacheSharing.Root).Response));
    }

    [TestMethod]
    public async Task Pending_ManyEntriesAcrossFailedWrites_AllWrittenAndCleared()
    {
        var memory = new MemoryIoModule();
        var io = new FailingCacheIo(memory) { WriteFailures = 2 };
        await using var cache = new CachingDnsClient(new StubClient());
        await using var sharing = new CacheSharing(io, Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance, () => TimeSpan.FromHours(1));
        sharing.Attach(CacheSharing.Forward, cache);

        for (int i = 0; i < 1_000; i++)
        {
            (byte[] q, byte[] r) = BuildAnswer($"h{i}.batch1.example", "10.3.3.3");
            cache.Store(q, r);
        }
        await Assert.ThrowsAsync<IOException>(() => sharing.WriteAsync(CancellationToken.None));

        for (int i = 0; i < 1_000; i++)
        {
            (byte[] q, byte[] r) = BuildAnswer($"h{i}.batch2.example", "10.4.4.4");
            cache.Store(q, r);
        }
        await Assert.ThrowsAsync<IOException>(() => sharing.WriteAsync(CancellationToken.None));

        await sharing.WriteAsync(CancellationToken.None);
        IReadOnlyList<DnsCacheRow> rows = await memory.ReadCacheAsync(0);
        Assert.HasCount(2_000, rows);
        Assert.AreEqual(2_000, sharing.Written);

        // Second write should have nothing pending.
        await sharing.WriteAsync(CancellationToken.None);
        Assert.AreEqual(2_000, sharing.Written);
    }

    [TestMethod]
    public async Task Pending_LargeFlush_WritesInBoundedBatches_AndResumesAfterPartialFailure()
    {
        var memory = new MemoryIoModule();
        var io = new FailingCacheIo(memory);
        await using var cache = new CachingDnsClient(new StubClient());
        await using var sharing = new CacheSharing(io, Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance, () => TimeSpan.FromHours(1));
        sharing.Attach(CacheSharing.Forward, cache);

        const int total = 5_000;
        for (int i = 0; i < total; i++)
        {
            (byte[] q, byte[] r) = BuildAnswer($"h{i}.chunked.example", "10.5.5.5");
            cache.Store(q, r);
        }

        // Fail on the second WriteCacheAsync batch so batch 1 commits and remaining batches stay pending.
        io.FailOnWriteCall = 2;
        await Assert.ThrowsAsync<IOException>(() => sharing.WriteAsync(CancellationToken.None));
        Assert.IsGreaterThan(1, io.WriteBatchSizes.Count, "Expected large flush to be split into bounded batches.");
        int firstBatchCount = io.WriteBatchSizes[0];
        Assert.IsLessThan(total, firstBatchCount);
        Assert.AreEqual(firstBatchCount, await RowCountAsync(memory));
        Assert.AreEqual(firstBatchCount, sharing.Written);

        // Retry finishes the remaining entries without duplicating batch 1.
        io.FailOnWriteCall = 0;
        await sharing.WriteAsync(CancellationToken.None);
        IReadOnlyList<DnsCacheRow> rows = await memory.ReadCacheAsync(0);
        Assert.HasCount(total, rows);
        Assert.AreEqual(total, sharing.Written);
        Assert.IsTrue(io.WriteBatchSizes.All(s => s <= 2_000), $"All batches must be bounded: [{string.Join(", ", io.WriteBatchSizes)}]");

        // Nothing left pending.
        int callsBefore = io.WriteBatchSizes.Count;
        await sharing.WriteAsync(CancellationToken.None);
        Assert.HasCount(callsBefore, io.WriteBatchSizes);
    }

    [TestMethod]
    public async Task WildcardFlush_ManyKeys_DeletesInBoundedBatches_AndResumesAfterFailure()
    {
        var memory = new MemoryIoModule();
        var io = new FailingCacheIo(memory);
        await using var cache = new CachingDnsClient(new StubClient());
        await using var sharing = new CacheSharing(io, Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance, () => TimeSpan.FromHours(1));
        sharing.Attach(CacheSharing.Forward, cache);

        const int flushCount = 3_500;
        const int keepCount = 100;
        for (int i = 0; i < flushCount; i++)
        {
            (byte[] q, byte[] r) = BuildAnswer($"h{i}.flush.example", "10.6.6.6");
            cache.Store(q, r);
        }
        for (int i = 0; i < keepCount; i++)
        {
            (byte[] q, byte[] r) = BuildAnswer($"k{i}.keep.example", "10.6.6.7");
            cache.Store(q, r);
        }
        await sharing.WriteAsync(CancellationToken.None);
        Assert.AreEqual(flushCount + keepCount, await RowCountAsync(memory));

        Assert.AreEqual(flushCount, sharing.Remove(CacheSharing.Forward, cache, DnsNamePattern.Parse("*.flush.example")));

        io.FailOnDeleteCall = 2;
        await Assert.ThrowsAsync<IOException>(() => sharing.WriteAsync(CancellationToken.None));
        Assert.IsGreaterThan(1, io.DeleteBatchSizes.Count, "Expected large wildcard delete to be split into bounded batches.");
        Assert.IsTrue(io.DeleteBatchSizes.All(s => s <= 2_000), $"All delete batches must be bounded: [{string.Join(", ", io.DeleteBatchSizes)}]");

        io.FailOnDeleteCall = 0;
        await sharing.WriteAsync(CancellationToken.None);
        Assert.AreEqual(keepCount, await RowCountAsync(memory));
    }

    [TestMethod]
    public async Task Pending_InterleavedUpsertsAndMultiBatchDrain_WritesAllEntriesOnce()
    {
        var memory = new MemoryIoModule();
        var io = new FailingCacheIo(memory);
        await using var cache = new CachingDnsClient(new StubClient());
        await using var sharing = new CacheSharing(io, Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance, () => TimeSpan.FromHours(1));
        sharing.Attach(CacheSharing.Forward, cache);

        for (int i = 0; i < 4_500; i++)
        {
            (byte[] q, byte[] r) = BuildAnswer($"a{i}.wrap.example", "10.8.8.1");
            cache.Store(q, r);
        }

        // Fail on batch 2 so cursor advances past batch 1.
        io.FailOnWriteCall = 2;
        await Assert.ThrowsAsync<IOException>(() => sharing.WriteAsync(CancellationToken.None));

        // Add more entries while partially drained, then resume.
        for (int i = 0; i < 1_500; i++)
        {
            (byte[] q, byte[] r) = BuildAnswer($"b{i}.wrap.example", "10.8.8.2");
            cache.Store(q, r);
        }

        io.FailOnWriteCall = 0;
        await sharing.WriteAsync(CancellationToken.None);

        IReadOnlyList<DnsCacheRow> rows = await memory.ReadCacheAsync(0);
        Assert.HasCount(6_000, rows);
        Assert.AreEqual(6_000, sharing.Written);
    }

    /// <summary>A store whose cache store fails on request; everything else goes to the memory module.</summary>
    internal sealed class FailingCacheIo(MemoryIoModule inner) : IDnsIoModule, IDnsCacheStore
    {
        public bool FailReads;
        /// <summary>The number of the next reads of the configuration that fail.</summary>
        public int ConfigReadFailures;
        /// <summary>The argument of each purge of the query log.</summary>
        public List<long> LogPurges { get; } = [];
        public int WriteFailures;
        public int FailOnWriteCall;
        public int FailOnDeleteCall;
        private int _writeCalls;
        private int _deleteCalls;
        public List<int> WriteBatchSizes { get; } = [];
        public List<int> DeleteBatchSizes { get; } = [];

        public string Name => "failing";
        public ValueTask InitializeAsync(string configuration, CancellationToken cancellationToken = default) => inner.InitializeAsync(configuration, cancellationToken);
        public ValueTask<IReadOnlyDictionary<string, string>> GetConfigAsync(CancellationToken cancellationToken = default) =>
            ConfigReadFailures > 0 && ConfigReadFailures-- > 0 ? throw new IOException("The store is not available (test).") : inner.GetConfigAsync(cancellationToken);
        public ValueTask SetConfigAsync(string key, string? value, CancellationToken cancellationToken = default) => inner.SetConfigAsync(key, value, cancellationToken);
        public ValueTask<IReadOnlyList<DnsScriptSource>> GetScriptsAsync(CancellationToken cancellationToken = default) => inner.GetScriptsAsync(cancellationToken);
        public ValueTask SaveScriptAsync(DnsScriptSource script, CancellationToken cancellationToken = default) => inner.SaveScriptAsync(script, cancellationToken);
        public ValueTask<bool> DeleteScriptAsync(string name, CancellationToken cancellationToken = default) => inner.DeleteScriptAsync(name, cancellationToken);
        public ValueTask<IReadOnlyList<string>> GetKeyValueStoresAsync(CancellationToken cancellationToken = default) => inner.GetKeyValueStoresAsync(cancellationToken);
        public ValueTask<IReadOnlyList<KeyValueEntry>> GetKeyValuesAsync(string store, CancellationToken cancellationToken = default) => inner.GetKeyValuesAsync(store, cancellationToken);
        public ValueTask<string?> GetValueAsync(string store, string key, CancellationToken cancellationToken = default) => inner.GetValueAsync(store, key, cancellationToken);
        public ValueTask SetValueAsync(string store, string key, string value, CancellationToken cancellationToken = default) => inner.SetValueAsync(store, key, value, cancellationToken);
        public ValueTask SetValuesAsync(string store, IEnumerable<KeyValuePair<string, string>> values, bool replaceStore = false, CancellationToken cancellationToken = default) => inner.SetValuesAsync(store, values, replaceStore, cancellationToken);
        public ValueTask<bool> DeleteValueAsync(string store, string key, CancellationToken cancellationToken = default) => inner.DeleteValueAsync(store, key, cancellationToken);
        public ValueTask<bool> CompareAndSetValueAsync(string store, string key, string? expected, string? value, CancellationToken cancellationToken = default) => inner.CompareAndSetValueAsync(store, key, expected, value, cancellationToken);
        public ValueTask DeleteKeyValueStoreAsync(string store, CancellationToken cancellationToken = default) => inner.DeleteKeyValueStoreAsync(store, cancellationToken);
        public ValueTask<IReadOnlyList<string>> GetListStoresAsync(CancellationToken cancellationToken = default) => inner.GetListStoresAsync(cancellationToken);
        public ValueTask<IReadOnlyList<ListEntry>> GetListAsync(string store, CancellationToken cancellationToken = default) => inner.GetListAsync(store, cancellationToken);
        public ValueTask<long> GetListCountAsync(string store, CancellationToken cancellationToken = default) => inner.GetListCountAsync(store, cancellationToken);
        public ValueTask AddListValuesAsync(string store, IEnumerable<string> values, CancellationToken cancellationToken = default) => inner.AddListValuesAsync(store, values, cancellationToken);
        public ValueTask<int> RemoveListValuesAsync(string store, IEnumerable<string> values, CancellationToken cancellationToken = default) => inner.RemoveListValuesAsync(store, values, cancellationToken);
        public ValueTask<ListChange> ChangeListValuesAsync(string store, IEnumerable<string> remove, IEnumerable<string> add, CancellationToken cancellationToken = default) => inner.ChangeListValuesAsync(store, remove, add, cancellationToken);
        public ValueTask ReplaceListAsync(string store, IEnumerable<string> values, CancellationToken cancellationToken = default) => inner.ReplaceListAsync(store, values, cancellationToken);
        public ValueTask DeleteListAsync(string store, CancellationToken cancellationToken = default) => inner.DeleteListAsync(store, cancellationToken);
        public ValueTask<IReadOnlyList<SyncToken>> GetSyncTokensAsync(CancellationToken cancellationToken = default) => inner.GetSyncTokensAsync(cancellationToken);
        public ValueTask<long> TouchSyncTokenAsync(string name, CancellationToken cancellationToken = default) => inner.TouchSyncTokenAsync(name, cancellationToken);
        public ValueTask AppendQueryLogAsync(long writtenAt, int recordCount, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) => inner.AppendQueryLogAsync(writtenAt, recordCount, data, cancellationToken);
        public IAsyncEnumerable<QueryLogBatch> ReadQueryLogAsync(long writtenAfter, CancellationToken cancellationToken = default) => inner.ReadQueryLogAsync(writtenAfter, cancellationToken);
        public ValueTask<long> PurgeQueryLogAsync(long writtenBefore, CancellationToken cancellationToken = default)
        {
            lock (LogPurges) LogPurges.Add(writtenBefore);
            return inner.PurgeQueryLogAsync(writtenBefore, cancellationToken);
        }
        public ValueTask DisposeAsync() => inner.DisposeAsync();

        public ValueTask<long> WriteCacheAsync(IReadOnlyList<DnsCacheRow> rows, CancellationToken cancellationToken = default)
        {
            int call = Interlocked.Increment(ref _writeCalls);
            WriteBatchSizes.Add(rows.Count);
            if (FailOnWriteCall > 0 && call == FailOnWriteCall) throw new IOException("The cache store failed on batch.");
            return Interlocked.Decrement(ref WriteFailures) >= 0 ? throw new IOException("The cache store failed.") : inner.WriteCacheAsync(rows, cancellationToken);
        }
        public ValueTask<IReadOnlyList<DnsCacheRow>> ReadCacheAsync(long afterVersion, CancellationToken cancellationToken = default) =>
            FailReads ? throw new IOException("The cache store failed.") : inner.ReadCacheAsync(afterVersion, cancellationToken);
        public ValueTask<int> DeleteCacheAsync(string cache, IReadOnlyCollection<byte[]>? keys, CancellationToken cancellationToken = default)
        {
            int call = Interlocked.Increment(ref _deleteCalls);
            if (keys is not null) DeleteBatchSizes.Add(keys.Count);
            if (FailOnDeleteCall > 0 && call == FailOnDeleteCall) throw new IOException("The cache store failed on delete batch.");
            return inner.DeleteCacheAsync(cache, keys, cancellationToken);
        }
        public ValueTask<long> PurgeCacheAsync(long expiredBefore, CancellationToken cancellationToken = default) => inner.PurgeCacheAsync(expiredBefore, cancellationToken);
    }
}
