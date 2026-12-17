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

    /// <summary>A store whose cache store fails on request; everything else goes to the memory module.</summary>
    private sealed class FailingCacheIo(MemoryIoModule inner) : IDnsIoModule, IDnsCacheStore
    {
        public bool FailReads;
        public int WriteFailures;

        public string Name => "failing";
        public ValueTask InitializeAsync(string configuration, CancellationToken cancellationToken = default) => inner.InitializeAsync(configuration, cancellationToken);
        public ValueTask<IReadOnlyDictionary<string, string>> GetConfigAsync(CancellationToken cancellationToken = default) => inner.GetConfigAsync(cancellationToken);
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
        public ValueTask<long> PurgeQueryLogAsync(long writtenBefore, CancellationToken cancellationToken = default) => inner.PurgeQueryLogAsync(writtenBefore, cancellationToken);
        public ValueTask DisposeAsync() => inner.DisposeAsync();

        public ValueTask<long> WriteCacheAsync(IReadOnlyList<DnsCacheRow> rows, CancellationToken cancellationToken = default) =>
            Interlocked.Decrement(ref WriteFailures) >= 0 ? throw new IOException("The cache store failed.") : inner.WriteCacheAsync(rows, cancellationToken);
        public ValueTask<IReadOnlyList<DnsCacheRow>> ReadCacheAsync(long afterVersion, CancellationToken cancellationToken = default) =>
            FailReads ? throw new IOException("The cache store failed.") : inner.ReadCacheAsync(afterVersion, cancellationToken);
        public ValueTask<int> DeleteCacheAsync(string cache, IReadOnlyCollection<byte[]>? keys, CancellationToken cancellationToken = default) => inner.DeleteCacheAsync(cache, keys, cancellationToken);
        public ValueTask<long> PurgeCacheAsync(long expiredBefore, CancellationToken cancellationToken = default) => inner.PurgeCacheAsync(expiredBefore, cancellationToken);
    }
}
