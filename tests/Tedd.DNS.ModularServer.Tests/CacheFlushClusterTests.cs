using System.Net;
using Microsoft.Extensions.Logging.Abstractions;
using static Tedd.DNS.ModularServer.Tests.TestHost;

namespace Tedd.DNS.ModularServer.Tests;

/// <summary>
/// A flush request in the store (<see cref="DnsConfigKeys.CacheFlush"/>): each server of a cluster handles it at its next
/// poll, no request is lost, and a removed answer does not come back from the shared cache store.
/// </summary>
[TestClass]
public sealed class CacheFlushClusterTests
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

    private sealed class StubClient : IDnsClient
    {
        public ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private static async Task<MemoryIoModule> StoreAsync(Upstream upstream)
    {
        var io = new MemoryIoModule();
        await io.SetConfigAsync(DnsConfigKeys.Resolution, DnsConfigKeys.ResolutionForward);
        await io.SetConfigAsync(DnsConfigKeys.Upstreams, upstream.EndPoint.ToString());
        Assert.IsTrue(await ModularDnsServer.InstallDefaultScriptAsync(io));
        return io;
    }

    private static async Task FillAsync(ModularDnsServer server, params string[] names)
    {
        foreach (string name in names) Assert.AreEqual("10.7.7.7", AddressOf(await AskAsync(server, name)));
    }

    private static void Store(CachingDnsClient cache, string name)
    {
        DnsMessage query = DnsMessage.CreateQuery(name, DnsRecordType.A);
        DnsMessage response = DnsMessage.CreateResponse(query);
        response.AddAnswer(IPAddress.Parse("10.7.7.7"), 300);
        cache.Store(query.ToArray(), response.ToArray());
    }

    private static async Task<string[]> RowNamesAsync(MemoryIoModule io) =>
        [.. (await io.ReadCacheAsync(0)).Select(row => DnsMessage.Parse(row.Response).Questions[0].Name.ToString(false)).Order(StringComparer.Ordinal)];

    private async Task<string[]> RowNamesSoonAsync(MemoryIoModule io, int count)
    {
        for (int i = 0; i < 500 && (await io.ReadCacheAsync(0)).Count != count; i++) await Task.Delay(10, TestContext.CancellationToken);
        return await RowNamesAsync(io);
    }

    private static long Now => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

    /// <summary>Writes rows to the store as a server that stops after the write.</summary>
    private async Task WriteRowsAsync(MemoryIoModule io, string cacheName, params string[] names)
    {
        await using var cache = new CachingDnsClient(new StubClient());
        await using var sharing = new CacheSharing(io, NullLogger.Instance, () => TimeSpan.FromHours(1));
        sharing.Attach(cacheName, cache);
        foreach (string name in names) Store(cache, name);
        await sharing.WriteAsync(TestContext.CancellationToken);
    }

    [TestMethod]
    public void Request_HasANumberATimeAndAPattern_AndAnEarlierFormIsNotARequest()
    {
        var request = new DnsCacheFlushRequest(3, 1_800_000_000_123, DnsNamePattern.Parse("*.example.org"));
        Assert.AreEqual("3.1800000000123 *.example.org", request.ToConfigValue());
        Assert.IsTrue(DnsCacheFlushRequest.TryParse(request.ToConfigValue(), out DnsCacheFlushRequest read));
        Assert.AreEqual(3, read.Sequence);
        Assert.AreEqual(1_800_000_000_123, read.UnixMilliseconds);
        Assert.AreEqual("*.example.org", read.Pattern.Text);
        Assert.IsTrue(DnsCacheFlushRequest.TryParse("12.5 *", out read));
        Assert.IsTrue(read.Pattern.MatchesAll);

        // A server of an earlier version reads the text after the first space as the pattern: the new value has it there.
        string value = request.ToConfigValue();
        Assert.AreEqual("*.example.org", value[(value.IndexOf(' ') + 1)..]);

        foreach (string? notARequest in new[] { null, "", "7f3a9c0d2b1e4f5a8c6d7e8f9a0b1c2d *.example.org", "old *", "3 *", "3.x *", ".5 *", "3.5", "-3.5 *" })
            Assert.IsFalse(DnsCacheFlushRequest.TryParse(notARequest, out _), notARequest);
    }

    [TestMethod]
    public async Task Write_GivesTheNextNumber_FromTheValueInTheStore()
    {
        var io = new MemoryIoModule();
        long before = Now;
        DnsCacheFlushRequest first = await DnsCacheFlushRequest.WriteAsync(io, DnsNamePattern.Parse("a.example.org"), TestContext.CancellationToken);
        Assert.AreEqual(1, first.Sequence);
        Assert.IsGreaterThanOrEqualTo(before, first.UnixMilliseconds);
        Assert.AreEqual(first.ToConfigValue(), (await io.GetConfigAsync(TestContext.CancellationToken))[DnsConfigKeys.CacheFlush]);
        Assert.AreEqual(2, (await DnsCacheFlushRequest.WriteAsync(io, DnsNamePattern.All, TestContext.CancellationToken)).Sequence);

        // Another server made requests since: the number comes from the store.
        await io.SetConfigAsync(DnsConfigKeys.CacheFlush, "41.1800000000000 *");
        Assert.AreEqual(42, (await DnsCacheFlushRequest.WriteAsync(io, DnsNamePattern.All, TestContext.CancellationToken)).Sequence);

        // After a request in the form of an earlier version, the numbers start at 1.
        await io.SetConfigAsync(DnsConfigKeys.CacheFlush, "7f3a9c0d2b1e4f5a8c6d7e8f9a0b1c2d *");
        Assert.AreEqual(1, (await DnsCacheFlushRequest.WriteAsync(io, DnsNamePattern.All, TestContext.CancellationToken)).Sequence);
    }

    [TestMethod]
    public async Task EachServer_RemovesTheAnswersOfARequest_AtItsNextPoll_WithNoQuestion()
    {
        await using var upstream = new Upstream();
        MemoryIoModule io = await StoreAsync(upstream);
        await using ModularDnsServer first = await StartAsync(io);
        await using ModularDnsServer second = await StartAsync(io);
        await FillAsync(first, "a.example.org", "other.test");
        await FillAsync(second, "a.example.org", "b.example.org", "other.test");

        await DnsCacheFlushRequest.WriteAsync(io, DnsNamePattern.Parse("*.example.org"), TestContext.CancellationToken);
        Assert.AreEqual(3, second.GetStatistics().CacheEntries, "The second server did not look at the store yet.");
        await first.PollAsync(TestContext.CancellationToken);
        await second.PollAsync(TestContext.CancellationToken);
        Assert.AreEqual(1, first.GetStatistics().CacheEntries);
        Assert.AreEqual(1, second.GetStatistics().CacheEntries);

        // The next request has the next number: the servers remove its names only.
        await FillAsync(second, "a.example.org", "b.example.org");
        await DnsCacheFlushRequest.WriteAsync(io, DnsNamePattern.Parse("b.example.org"), TestContext.CancellationToken);
        await second.PollAsync(TestContext.CancellationToken);
        Assert.AreEqual(2, second.GetStatistics().CacheEntries);

        // A poll with no new request removes nothing.
        await io.SetConfigAsync(DnsConfigKeys.Unhandled, "servfail");
        await second.PollAsync(TestContext.CancellationToken);
        Assert.AreEqual(2, second.GetStatistics().CacheEntries);
    }

    [TestMethod]
    public async Task TwoRequestsBetweenTwoPolls_RemoveAllAnswers_BecauseTheServerSeesOnlyTheSecond()
    {
        await using var upstream = new Upstream();
        MemoryIoModule io = await StoreAsync(upstream);
        await using ModularDnsServer server = await StartAsync(io);
        await FillAsync(server, "a.example.org", "b.example.net", "other.test");

        await DnsCacheFlushRequest.WriteAsync(io, DnsNamePattern.Parse("a.example.org"), TestContext.CancellationToken);
        await DnsCacheFlushRequest.WriteAsync(io, DnsNamePattern.Parse("b.example.net"), TestContext.CancellationToken);
        await server.PollAsync(TestContext.CancellationToken);
        // The names of the first request are not in the store. To remove only b.example.net keeps a.example.org, which
        // the administrator asked to remove.
        Assert.AreEqual(0, server.GetStatistics().CacheEntries);

        // The numbers are in step again: the next request removes its names only.
        await FillAsync(server, "a.example.org", "b.example.net", "other.test");
        await DnsCacheFlushRequest.WriteAsync(io, DnsNamePattern.Parse("other.test"), TestContext.CancellationToken);
        await server.PollAsync(TestContext.CancellationToken);
        Assert.AreEqual(2, server.GetStatistics().CacheEntries);
    }

    [TestMethod]
    public async Task ARequestWithTheNumberOfTheRequestBefore_RemovesAllAnswers()
    {
        await using var upstream = new Upstream();
        MemoryIoModule io = await StoreAsync(upstream);
        await using ModularDnsServer server = await StartAsync(io);
        await FillAsync(server, "a.example.org", "b.example.net", "other.test");

        // Two processes made a request in the same instant and read the same number. This server saw the first one.
        await io.SetConfigAsync(DnsConfigKeys.CacheFlush, new DnsCacheFlushRequest(1, Now, DnsNamePattern.Parse("a.example.org")).ToConfigValue());
        await server.PollAsync(TestContext.CancellationToken);
        Assert.AreEqual(2, server.GetStatistics().CacheEntries);
        await io.SetConfigAsync(DnsConfigKeys.CacheFlush, new DnsCacheFlushRequest(1, Now + 1, DnsNamePattern.Parse("zzz.example.net")).ToConfigValue());
        await server.PollAsync(TestContext.CancellationToken);
        Assert.AreEqual(0, server.GetStatistics().CacheEntries);
    }

    [TestMethod]
    public async Task ARequestInTheFormOfAnEarlierVersion_RemovesItsNames()
    {
        await using var upstream = new Upstream();
        MemoryIoModule io = await StoreAsync(upstream);
        await using ModularDnsServer server = await StartAsync(io);
        await FillAsync(server, "a.example.org", "other.test");
        await io.SetConfigAsync(DnsConfigKeys.CacheFlush, "7f3a9c0d2b1e4f5a8c6d7e8f9a0b1c2d a.example.org");
        await server.PollAsync(TestContext.CancellationToken);
        Assert.AreEqual(1, server.GetStatistics().CacheEntries);

        // The first request in the new form after it has the number 1, and removes its names only.
        await FillAsync(server, "a.example.org");
        await DnsCacheFlushRequest.WriteAsync(io, DnsNamePattern.Parse("other.test"), TestContext.CancellationToken);
        await server.PollAsync(TestContext.CancellationToken);
        Assert.AreEqual(1, server.GetStatistics().CacheEntries);
    }

    [TestMethod]
    public async Task ARemovedAnswer_DoesNotComeBack_FromAServerThatWritesItAfterTheRequest()
    {
        await using var upstream = new Upstream();
        MemoryIoModule io = await StoreAsync(upstream);
        await using ModularDnsServer first = await StartAsync(io);
        await using ModularDnsServer second = await StartAsync(io);
        // The second server has the answer in memory and did not write it to the store yet.
        await FillAsync(second, "wrong.example.org", "keep.test");
        await Task.Delay(20, TestContext.CancellationToken);

        await DnsCacheFlushRequest.WriteAsync(io, DnsNamePattern.Parse("wrong.example.org"), TestContext.CancellationToken);
        await first.PollAsync(TestContext.CancellationToken);
        Assert.AreEqual(0, first.GetStatistics().CacheEntries);
        // The first server deleted the rows of the request (none at this time) before the next line.
        await first.WriteSharedCacheAsync(TestContext.CancellationToken);

        // The second server writes before it looks at the store: the removed answer is in the store again.
        await second.WriteSharedCacheAsync(TestContext.CancellationToken);
        CollectionAssert.AreEqual(new[] { "keep.test", "wrong.example.org" }, await RowNamesAsync(io));
        await first.PollAsync(TestContext.CancellationToken);
        Assert.AreEqual(1, first.GetStatistics().CacheEntries, "The first server reads keep.test, and not the answer from before the request.");
        int requests = upstream.Requests;
        await FillAsync(first, "keep.test");
        Assert.AreEqual(requests, upstream.Requests);
        await FillAsync(first, "wrong.example.org");
        Assert.AreEqual(requests + 1, upstream.Requests, "The first server asks the upstream server again.");

        // The second server reads the request: its answer and the row leave. The new answer of the first server stays.
        await second.PollAsync(TestContext.CancellationToken);
        await second.WriteSharedCacheAsync(TestContext.CancellationToken);
        CollectionAssert.AreEqual(new[] { "keep.test" }, await RowNamesSoonAsync(io, 1));
        await first.WriteSharedCacheAsync(TestContext.CancellationToken);
        CollectionAssert.AreEqual(new[] { "keep.test", "wrong.example.org" }, await RowNamesSoonAsync(io, 2));
        long storedAt = (await io.ReadCacheAsync(0)).Single(row => DnsMessage.Parse(row.Response).Questions[0].Name.ToString(false) == "wrong.example.org").StoredAt;
        Assert.IsTrue(DnsCacheFlushRequest.TryParse((await io.GetConfigAsync(TestContext.CancellationToken))[DnsConfigKeys.CacheFlush], out DnsCacheFlushRequest request));
        Assert.IsGreaterThanOrEqualTo(request.UnixMilliseconds, storedAt, "The row is the answer from after the request.");
    }

    [TestMethod]
    public async Task AServerThatStarts_DoesNotReadAnswersFromBeforeTheLastRequest()
    {
        await using var upstream = new Upstream();
        MemoryIoModule io = await StoreAsync(upstream);
        await using ModularDnsServer running = await StartAsync(io);
        await FillAsync(running, "wrong.example.org", "keep.test");
        await running.WriteSharedCacheAsync(TestContext.CancellationToken);
        await Task.Delay(20, TestContext.CancellationToken);

        // The request is in the store, and the running server did not look at the store yet: its rows are there.
        await DnsCacheFlushRequest.WriteAsync(io, DnsNamePattern.Parse("wrong.example.org"), TestContext.CancellationToken);
        await using ModularDnsServer started = await StartAsync(io);
        Assert.AreEqual(1, started.GetStatistics().CacheEntries);
        int requests = upstream.Requests;
        await FillAsync(started, "keep.test");
        Assert.AreEqual(requests, upstream.Requests);
    }

    [TestMethod]
    public async Task ARequest_DeletesTheRowsThatNoServerHasInMemory()
    {
        var io = new MemoryIoModule();
        // Another server wrote the rows, and its answers left its memory (a full cache), or it does not run.
        await WriteRowsAsync(io, CacheSharing.Forward, "a.example.org", "b.example.org", "keep.test");
        await WriteRowsAsync(io, CacheSharing.Root, "a.example.org", "b.example.org", "keep.test");
        Assert.HasCount(6, await io.ReadCacheAsync(0));
        await Task.Delay(20, TestContext.CancellationToken);
        long requestTime = Now;
        await Task.Delay(20, TestContext.CancellationToken);
        await WriteRowsAsync(io, CacheSharing.Forward, "new.example.org");

        await using var cache = new CachingDnsClient(new StubClient());
        await using var sharing = new CacheSharing(io, NullLogger.Instance, () => TimeSpan.FromHours(1));
        sharing.Attach(CacheSharing.Forward, cache);
        Assert.AreEqual(0, sharing.Remove(CacheSharing.Forward, cache, DnsNamePattern.Parse("*.example.org")), "This server has none of the answers in memory.");
        sharing.AddFloor(DnsNamePattern.Parse("*.example.org"), requestTime, deleteRows: true);
        await sharing.WriteAsync(TestContext.CancellationToken);

        // Both caches lose the rows from before the request. The answer from after the request stays.
        CollectionAssert.AreEqual(new[] { "keep.test", "keep.test", "new.example.org" }, await RowNamesAsync(io));
        Assert.AreEqual(2, await sharing.ReadAsync(TestContext.CancellationToken));
        Assert.AreEqual(2, cache.Count);
    }

    [TestMethod]
    public async Task ARead_RefusesTheRowsOfARequest_ThatWereStoredBeforeIt()
    {
        var io = new MemoryIoModule();
        await using var cache = new CachingDnsClient(new StubClient());
        await using var sharing = new CacheSharing(io, NullLogger.Instance, () => TimeSpan.FromHours(1));
        sharing.Attach(CacheSharing.Forward, cache);

        await using var other = new CachingDnsClient(new StubClient());
        await using var otherSharing = new CacheSharing(io, NullLogger.Instance, () => TimeSpan.FromHours(1));
        otherSharing.Attach(CacheSharing.Forward, other);
        Store(other, "wrong.example.org");
        Store(other, "keep.test");
        await Task.Delay(20, TestContext.CancellationToken);
        long requestTime = Now;
        sharing.AddFloor(DnsNamePattern.Parse("*.example.org"), requestTime, deleteRows: false);
        // A second request for the same names with an earlier time does not lower the floor.
        sharing.AddFloor(DnsNamePattern.Parse("*.example.org"), requestTime - 60_000, deleteRows: false);

        await otherSharing.WriteAsync(TestContext.CancellationToken);
        Assert.AreEqual(1, await sharing.ReadAsync(TestContext.CancellationToken));
        Assert.AreEqual(1, cache.Count);

        await Task.Delay(20, TestContext.CancellationToken);
        Store(other, "wrong.example.org");
        await otherSharing.WriteAsync(TestContext.CancellationToken);
        Assert.AreEqual(1, await sharing.ReadAsync(TestContext.CancellationToken), "The answer from after the request is read.");
        Assert.AreEqual(2, cache.Count);
    }

    [TestMethod]
    public async Task RequestWrite_FromManyThreadsAtTheSameTime_DoesNotThrow()
    {
        var io = new MemoryIoModule();
        await using var sharing = new CacheSharing(io, NullLogger.Instance, () => TimeSpan.FromHours(1));
        for (int round = 0; round < 200; round++)
        {
            using var start = new Barrier(8);
            Task[] callers = [.. Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
            {
                start.SignalAndWait(TestContext.CancellationToken);
                sharing.RequestWrite();
            }, TestContext.CancellationToken))];
            await Task.WhenAll(callers);
            // The writer does not run in this test: a write here takes the signal for the next round.
            sharing.TakeSignalForTest();
        }
    }
}
