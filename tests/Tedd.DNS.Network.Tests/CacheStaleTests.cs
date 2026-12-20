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
    public async Task KeepFresh_APopularEntryNearExpiry_IsRefreshedWithoutARequest_AndTheNextAnswerCountsAsSaved()
    {
        var clock = new ManualClock();
        var upstream = new FakeUpstream { Ttl = 300 };
        var metrics = new DnsTrafficMetrics();
        await using var cache = new CachingDnsClient(upstream, new DnsCacheOptions { KeepFreshCount = 10 }, true, clock) { Metrics = metrics };

        await QueryAsync(cache);
        await QueryAsync(cache);
        await QueryAsync(cache);
        clock.Advance(TimeSpan.FromSeconds(200));
        Assert.AreEqual(0, cache.RefreshPopular(), "100 seconds left: more than one minute.");

        clock.Advance(TimeSpan.FromSeconds(75));
        Assert.AreEqual(1, cache.RefreshPopular(), "25 seconds left: in the last minute.");
        await WaitForAsync(() => cache.Refreshes == 1);
        Assert.AreEqual(2, upstream.Calls);

        // Before the old answer's expiry, the new answer saves nothing; after it, the first answer is a request saved.
        Assert.AreEqual(2, LastOctet(await QueryAsync(cache)));
        clock.Advance(TimeSpan.FromSeconds(30));
        Assert.AreEqual(2, LastOctet(await QueryAsync(cache)));
        Assert.AreEqual(2, LastOctet(await QueryAsync(cache)));
        Assert.AreEqual(2, upstream.Calls);
        DnsTrafficInterval interval = metrics.TakeInterval();
        Assert.AreEqual(1, interval.Refreshes.KeepFresh);
        Assert.AreEqual(1, interval.Saved.KeepFresh);
        Assert.AreEqual(0, interval.Saved.Ahead + interval.Saved.Grace);
    }

    [TestMethod]
    public async Task KeepFresh_AnEntryAskedForOnce_IsNotPopular_AndOnlyTheTopCountIsKept()
    {
        var clock = new ManualClock();
        var upstream = new FakeUpstream { Ttl = 300 };
        await using var cache = new CachingDnsClient(upstream, new DnsCacheOptions { KeepFreshCount = 1 }, true, clock);

        await QueryAsync(cache); // stored, no answer from the cache yet
        clock.Advance(TimeSpan.FromSeconds(280));
        Assert.AreEqual(0, cache.RefreshPopular(), "An entry that the cache never answered is not popular.");

        await using var off = new CachingDnsClient(upstream, new DnsCacheOptions(), true, clock);
        await QueryAsync(off);
        await QueryAsync(off);
        await QueryAsync(off);
        clock.Advance(TimeSpan.FromSeconds(290));
        Assert.AreEqual(0, off.RefreshPopular(), "Off by default.");
    }

    [TestMethod]
    public async Task KeepFresh_ARefreshIsNotAUse_SoAnEntryWithoutRequestsLeavesTheMostUsedSet()
    {
        var clock = new ManualClock();
        var upstream = new FakeUpstream { Ttl = 300 };
        await using var cache = new CachingDnsClient(upstream, new DnsCacheOptions { KeepFreshCount = 10 }, true, clock);

        // One question to the upstream server, then four answers from the cache: four uses.
        for (int i = 0; i < 5; i++) await QueryAsync(cache);
        Assert.AreEqual(1, upstream.Calls);

        // No request comes after this. A refresh adds nothing to the use count and halves it: 4, 2, 1.
        clock.Advance(TimeSpan.FromSeconds(275));
        Assert.AreEqual(1, cache.RefreshPopular(), "Four uses: among the most used.");
        await WaitForAsync(() => cache.Refreshes == 1);

        clock.Advance(TimeSpan.FromSeconds(275));
        Assert.AreEqual(1, cache.RefreshPopular(), "Two uses after the first refresh: still among the most used.");
        await WaitForAsync(() => cache.Refreshes == 2);

        clock.Advance(TimeSpan.FromSeconds(275));
        Assert.AreEqual(0, cache.RefreshPopular(), "One use after the second refresh: the two refreshes were not uses.");
        Assert.AreEqual(3, upstream.Calls, "The first question and two refreshes.");

        // An answer to a request is a use: the entry is among the most used again.
        await QueryAsync(cache);
        Assert.AreEqual(3, upstream.Calls, "The answer came from the cache.");
        Assert.AreEqual(1, cache.RefreshPopular());
        await WaitForAsync(() => cache.Refreshes == 3);
    }

    [TestMethod]
    public async Task KeepFresh_RefreshesTheEntryOfAnEdnsQuery_UnderTheSameKey()
    {
        var clock = new ManualClock();
        var upstream = new FakeUpstream { Ttl = 300 };
        await using var cache = new CachingDnsClient(upstream, new DnsCacheOptions { KeepFreshCount = 10 }, true, clock);
        // A query with an OPT record and the DO bit: the key has the EDNS and DO flags.
        byte[] plain = TestNet.BuildQuery("stale.test", DnsRecordType.A, 1);
        byte[] query = [.. plain, 0, 0, (byte)DnsRecordType.OPT, 0x04, 0xD0, 0, 0, 0x80, 0, 0, 0];
        query[11] = 1;
        byte[] buffer = new byte[DnsMessage.MaxLength];
        for (int i = 0; i < 3; i++) await cache.QueryAsync(query, buffer);
        clock.Advance(TimeSpan.FromSeconds(280));
        Assert.AreEqual(1, cache.RefreshPopular());
        await WaitForAsync(() => cache.Refreshes == 1);
        int length = await cache.QueryAsync(query, buffer);
        Assert.AreEqual(2, LastOctet(DnsMessage.Parse(buffer.AsSpan(0, length))), "The refresh replaced the entry of the EDNS query.");
        Assert.AreEqual(2, upstream.Calls);
    }

    [TestMethod]
    public async Task RefreshAhead_TheFirstAnswerAfterTheOldExpiry_CountsAsSaved()
    {
        var clock = new ManualClock();
        var upstream = new FakeUpstream { Ttl = 300 };
        var metrics = new DnsTrafficMetrics();
        await using var cache = new CachingDnsClient(upstream, new DnsCacheOptions { RefreshAgeSeconds = 200 }, true, clock) { Metrics = metrics };

        await QueryAsync(cache);
        clock.Advance(TimeSpan.FromSeconds(250));
        Assert.AreEqual(1, LastOctet(await QueryAsync(cache)));
        await WaitForAsync(() => cache.Refreshes == 1);
        clock.Advance(TimeSpan.FromSeconds(60)); // the first answer expired at 300 s; the refreshed one lives to 550 s
        Assert.AreEqual(2, LastOctet(await QueryAsync(cache)));
        DnsTrafficInterval interval = metrics.TakeInterval();
        Assert.AreEqual(1, interval.Refreshes.Ahead);
        Assert.AreEqual(1, interval.Saved.Ahead);
    }

    [TestMethod]
    public async Task GraceCache_AnAnswerAfterExpiry_CountsAsSaved()
    {
        var clock = new ManualClock();
        var upstream = new FakeUpstream { Ttl = 60 };
        var metrics = new DnsTrafficMetrics();
        await using var cache = new CachingDnsClient(upstream, new DnsCacheOptions { StaleSeconds = 3_600, QuickReplyStaleSeconds = 3_600 }, true, clock) { Metrics = metrics };

        await QueryAsync(cache);
        clock.Advance(TimeSpan.FromSeconds(90));
        Assert.AreEqual(1, LastOctet(await QueryAsync(cache)));
        await WaitForAsync(() => cache.Refreshes == 1);
        DnsTrafficInterval interval = metrics.TakeInterval();
        Assert.AreEqual(1, interval.Refreshes.Grace);
        Assert.AreEqual(1, interval.Saved.Grace);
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
