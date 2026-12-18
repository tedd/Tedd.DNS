using Tedd.DNS.Network.Tests.Infrastructure;

namespace Tedd.DNS.Network.Tests;

/// <summary>The grace period (serve stale), quick reply, and the refresh of aged entries of <see cref="CachingDnsClient"/>.</summary>
[TestClass]
public sealed class CacheStaleTests
{
    public TestContext TestContext { get; set; } = null!;

    /// <summary>A clock that moves only when a test moves it.</summary>
    private sealed class ManualClock : TimeProvider
    {
        private long _milliseconds = 1_000_000;
        public override long TimestampFrequency => 1000;
        public override long GetTimestamp() => Interlocked.Read(ref _milliseconds);
        public void Advance(TimeSpan time) => Interlocked.Add(ref _milliseconds, (long)time.TotalMilliseconds);
    }

    /// <summary>An upstream server that answers A questions with 192.0.2.x, where x counts the calls.</summary>
    private sealed class FakeUpstream : IDnsClient
    {
        public enum Mode { Answer, Throw, ServerFailure }

        private int _calls;
        public Mode Behaviour = Mode.Answer;
        public uint Ttl = 60;
        /// <summary>When set, a call waits for it: a test sees that the caller does not wait for the upstream server.</summary>
        public TaskCompletionSource? Gate;
        public int Calls => Volatile.Read(ref _calls);

        public async ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
        {
            int call = Interlocked.Increment(ref _calls);
            if (Gate is { } gate) await gate.Task.WaitAsync(cancellationToken);
            switch (Behaviour)
            {
                case Mode.Throw:
                    throw new DnsTimeoutException("fake");
                case Mode.ServerFailure:
                    return DnsResponses.WriteEmpty(query.Span, responseBuffer.Span, DnsResponseCode.ServerFailure);
                default:
                    byte[] address = [192, 0, 2, (byte)call];
                    return DnsResponses.WriteAddresses(query.Span, responseBuffer.Span, address, 4, Ttl);
            }
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private static async Task<DnsMessage> QueryAsync(IDnsClient client, ushort id = 1)
    {
        byte[] query = TestNet.BuildQuery("stale.test", DnsRecordType.A, id);
        byte[] buffer = new byte[DnsMessage.MaxLength];
        int length = await client.QueryAsync(query, buffer);
        return DnsMessage.Parse(buffer.AsSpan(0, length));
    }

    private static int LastOctet(DnsMessage message) => ((ARecordData)message.Answers[0].Data).Address.GetAddressBytes()[^1];

    private async Task WaitForAsync(Func<bool> condition)
    {
        for (int i = 0; i < 500 && !condition(); i++) await Task.Delay(10, TestContext.CancellationToken);
        Assert.IsTrue(condition(), "The condition did not become true in time.");
    }

    [TestMethod]
    public async Task WithoutGrace_AnExpiredEntryIsRemoved_AndAFailureIsAnError()
    {
        var clock = new ManualClock();
        var upstream = new FakeUpstream();
        await using var cache = new CachingDnsClient(upstream, new DnsCacheOptions(), true, clock);

        await QueryAsync(cache);
        clock.Advance(TimeSpan.FromSeconds(61));
        upstream.Behaviour = FakeUpstream.Mode.Throw;

        await Assert.ThrowsExactlyAsync<DnsTimeoutException>(() => QueryAsync(cache));
        Assert.AreEqual(0, cache.Count);
    }

    [TestMethod]
    public async Task WithinGrace_AnExpiredEntryGoesUpstreamFirst()
    {
        var clock = new ManualClock();
        var upstream = new FakeUpstream();
        await using var cache = new CachingDnsClient(upstream, new DnsCacheOptions { StaleSeconds = 86_400 }, true, clock);

        Assert.AreEqual(1, LastOctet(await QueryAsync(cache)));
        clock.Advance(TimeSpan.FromSeconds(61));

        DnsMessage second = await QueryAsync(cache);
        Assert.AreEqual(2, LastOctet(second));
        Assert.AreEqual(2, upstream.Calls);
        Assert.AreEqual(0, cache.StaleHits);
    }

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public async Task WithinGrace_AnUpstreamFailureGetsTheStaleAnswer(bool timeout)
    {
        var clock = new ManualClock();
        var upstream = new FakeUpstream();
        await using var cache = new CachingDnsClient(upstream, new DnsCacheOptions { StaleSeconds = 86_400 }, true, clock);

        await QueryAsync(cache);
        clock.Advance(TimeSpan.FromHours(23));
        upstream.Behaviour = timeout ? FakeUpstream.Mode.Throw : FakeUpstream.Mode.ServerFailure;

        DnsMessage stale = await QueryAsync(cache, id: 77);
        Assert.AreEqual(77, stale.Id);
        Assert.AreEqual(DnsResponseCode.NoError, stale.ResponseCode);
        Assert.AreEqual(1, LastOctet(stale));
        Assert.AreEqual(30u, stale.Answers[0].Ttl);
        Assert.AreEqual(1, cache.StaleHits);
        Assert.AreEqual(2, upstream.Calls);
    }

    [TestMethod]
    public async Task AfterGrace_TheEntryIsGone()
    {
        var clock = new ManualClock();
        var upstream = new FakeUpstream();
        await using var cache = new CachingDnsClient(upstream, new DnsCacheOptions { StaleSeconds = 10 }, true, clock);

        await QueryAsync(cache);
        clock.Advance(TimeSpan.FromSeconds(71));
        upstream.Behaviour = FakeUpstream.Mode.Throw;

        await Assert.ThrowsExactlyAsync<DnsTimeoutException>(() => QueryAsync(cache));
        Assert.AreEqual(0, cache.Count);
    }

    [TestMethod]
    public async Task Cleanup_RemovesEntriesPastTheirGrace_AndKeepsTheOthers()
    {
        var clock = new ManualClock();
        var upstream = new FakeUpstream();
        await using var cache = new CachingDnsClient(upstream, new DnsCacheOptions { StaleSeconds = 10, CleanupSeconds = 1 }, true, clock);

        await QueryAsync(cache);
        clock.Advance(TimeSpan.FromSeconds(65));
        cache.RemoveExpired();
        Assert.AreEqual(1, cache.Count, "Expired, but within the grace period.");
        clock.Advance(TimeSpan.FromSeconds(10));
        cache.RemoveExpired();
        Assert.AreEqual(0, cache.Count);
    }

    [TestMethod]
    public async Task QuickReply_AnswersAnExpiredEntryAtOnce_AndRefreshesInTheBackground()
    {
        var clock = new ManualClock();
        var upstream = new FakeUpstream();
        await using var cache = new CachingDnsClient(upstream, new DnsCacheOptions { QuickReplyStaleSeconds = 3_600 }, true, clock);

        await QueryAsync(cache);
        clock.Advance(TimeSpan.FromSeconds(120));
        upstream.Gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        // The upstream server does not answer before the gate opens, so a quick reply cannot have waited for it.
        DnsMessage quick = await QueryAsync(cache).WaitAsync(TimeSpan.FromSeconds(5), TestContext.CancellationToken);
        Assert.AreEqual(1, LastOctet(quick));
        Assert.AreEqual(30u, quick.Answers[0].Ttl);
        // A second request while the refresh runs starts no second refresh.
        Assert.AreEqual(1, LastOctet(await QueryAsync(cache)));
        await WaitForAsync(() => upstream.Calls == 2);

        upstream.Gate.SetResult();
        await WaitForAsync(() => cache.Refreshes == 1);
        Assert.AreEqual(2, upstream.Calls);
        DnsMessage refreshed = await QueryAsync(cache);
        Assert.AreEqual(2, LastOctet(refreshed));
        Assert.AreEqual(60u, refreshed.Answers[0].Ttl);
    }

    [TestMethod]
    public async Task QuickReply_OutsideItsWindow_GoesUpstreamFirst()
    {
        var clock = new ManualClock();
        var upstream = new FakeUpstream();
        await using var cache = new CachingDnsClient(upstream, new DnsCacheOptions { QuickReplyStaleSeconds = 60, StaleSeconds = 86_400 }, true, clock);

        await QueryAsync(cache);
        clock.Advance(TimeSpan.FromSeconds(60 + 61));

        Assert.AreEqual(2, LastOctet(await QueryAsync(cache)));
        Assert.AreEqual(0, cache.Refreshes);
    }

    [TestMethod]
    public async Task RefreshAge_AnAgedEntryIsAnsweredAndRefreshed_BeforeItExpires()
    {
        var clock = new ManualClock();
        var upstream = new FakeUpstream { Ttl = 3_600 };
        await using var cache = new CachingDnsClient(upstream, new DnsCacheOptions { RefreshAgeSeconds = 600 }, true, clock);

        await QueryAsync(cache);
        clock.Advance(TimeSpan.FromSeconds(300));
        await QueryAsync(cache);
        Assert.AreEqual(1, upstream.Calls, "Younger than the refresh age: no refresh.");

        clock.Advance(TimeSpan.FromSeconds(400));
        DnsMessage aged = await QueryAsync(cache);
        Assert.AreEqual(1, LastOctet(aged));
        Assert.AreEqual(3_600u - 700, aged.Answers[0].Ttl);
        await WaitForAsync(() => cache.Refreshes == 1);
        Assert.AreEqual(2, LastOctet(await QueryAsync(cache)));
    }

    [TestMethod]
    public async Task Prefetch_AnEntryInTheLastPartOfItsTtl_IsAnsweredAndRefreshed()
    {
        var clock = new ManualClock();
        var upstream = new FakeUpstream { Ttl = 300 };
        await using var cache = new CachingDnsClient(upstream, new DnsCacheOptions { PrefetchPercent = 10 }, true, clock);

        await QueryAsync(cache);
        clock.Advance(TimeSpan.FromSeconds(260));
        await QueryAsync(cache);
        Assert.AreEqual(1, upstream.Calls, "40 of 300 seconds left: more than 10 %, no prefetch.");

        clock.Advance(TimeSpan.FromSeconds(15));
        DnsMessage late = await QueryAsync(cache);
        Assert.AreEqual(1, LastOctet(late), "25 of 300 seconds left: the cached answer, and a refresh in the background.");
        Assert.AreEqual(25u, late.Answers[0].Ttl);
        await WaitForAsync(() => cache.Refreshes == 1);
        Assert.AreEqual(2, LastOctet(await QueryAsync(cache)));
        Assert.AreEqual(2, upstream.Calls);
    }

    [TestMethod]
    public async Task WithoutPrefetch_AnEntryNearExpiryIsNotRefreshed()
    {
        var clock = new ManualClock();
        var upstream = new FakeUpstream { Ttl = 300 };
        await using var cache = new CachingDnsClient(upstream, new DnsCacheOptions(), true, clock);

        await QueryAsync(cache);
        clock.Advance(TimeSpan.FromSeconds(295));
        Assert.AreEqual(1, LastOctet(await QueryAsync(cache)));
        await Task.Delay(50);
        Assert.AreEqual(1, upstream.Calls);
        Assert.AreEqual(0, cache.Refreshes);
    }

    [TestMethod]
    public async Task AFailedRefresh_KeepsTheEntry_AndWaitsBeforeTheNextTry()
    {
        var clock = new ManualClock();
        var upstream = new FakeUpstream();
        await using var cache = new CachingDnsClient(upstream, new DnsCacheOptions { QuickReplyStaleSeconds = 3_600 }, true, clock);

        await QueryAsync(cache);
        clock.Advance(TimeSpan.FromSeconds(120));
        upstream.Behaviour = FakeUpstream.Mode.Throw;

        Assert.AreEqual(1, LastOctet(await QueryAsync(cache)));
        await WaitForAsync(() => cache.RefreshFailures == 1 && cache.ActiveRefreshes == 0);
        Assert.AreEqual(1, LastOctet(await QueryAsync(cache)));
        Assert.AreEqual(2, upstream.Calls, "No new refresh within the retry delay.");

        clock.Advance(TimeSpan.FromSeconds(31));
        upstream.Behaviour = FakeUpstream.Mode.Answer;
        await QueryAsync(cache);
        await WaitForAsync(() => cache.Refreshes == 1);
    }

    [TestMethod]
    public async Task ARefreshThatIsNotStored_DoesNotLockTheEntry()
    {
        var clock = new ManualClock();
        var upstream = new FakeUpstream();
        await using var cache = new CachingDnsClient(upstream, new DnsCacheOptions { QuickReplyStaleSeconds = 86_400 }, true, clock);

        await QueryAsync(cache);
        clock.Advance(TimeSpan.FromSeconds(120));
        upstream.Ttl = 0;

        await QueryAsync(cache);
        await WaitForAsync(() => cache.Refreshes == 1 && cache.ActiveRefreshes == 0);
        Assert.AreEqual(1, LastOctet(await QueryAsync(cache)), "The TTL 0 answer is not stored.");
        Assert.AreEqual(2, upstream.Calls);

        clock.Advance(TimeSpan.FromSeconds(31));
        upstream.Ttl = 60;
        await QueryAsync(cache);
        await WaitForAsync(() => cache.Refreshes == 2);
        Assert.AreEqual(3, upstream.Calls);
    }

    [TestMethod]
    public async Task OptionChanges_ApplyToTheNextLookup()
    {
        var clock = new ManualClock();
        var upstream = new FakeUpstream();
        var options = new DnsCacheOptions { StaleSeconds = 86_400 };
        await using var cache = new CachingDnsClient(upstream, options, true, clock);

        await QueryAsync(cache);
        clock.Advance(TimeSpan.FromSeconds(120));
        options.QuickReplyStaleSeconds = 3_600;

        Assert.AreEqual(1, LastOctet(await QueryAsync(cache)));
        await WaitForAsync(() => cache.Refreshes == 1);
    }

    [TestMethod]
    public async Task AStaleAnswer_KeepsAShorterTtl()
    {
        var clock = new ManualClock();
        var upstream = new FakeUpstream { Ttl = 10 };
        await using var cache = new CachingDnsClient(upstream, new DnsCacheOptions { StaleSeconds = 100 }, true, clock);

        await QueryAsync(cache);
        clock.Advance(TimeSpan.FromSeconds(20));
        upstream.Behaviour = FakeUpstream.Mode.Throw;

        byte[] query = TestNet.BuildQuery("stale.test", DnsRecordType.A, 1);
        byte[] buffer = new byte[DnsMessage.MaxLength];
        int length = cache.TryGetStale(query, buffer);
        Assert.IsGreaterThan(0, length);
        Assert.AreEqual(10u, DnsMessage.Parse(buffer.AsSpan(0, length)).Answers[0].Ttl);
        Assert.AreEqual(0, cache.TryGetCached(query, buffer), "A normal lookup does not give a stale answer without quick reply.");
    }
}
