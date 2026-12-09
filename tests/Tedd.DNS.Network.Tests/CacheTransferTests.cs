using Tedd.DNS.Network.Tests.Infrastructure;

namespace Tedd.DNS.Network.Tests;

/// <summary>The transfer of cached responses between instances of <see cref="CachingDnsClient"/>: change tracking and import.</summary>
[TestClass]
public sealed class CacheTransferTests
{
    /// <summary>
    /// A wall clock shared by all servers and a monotonic clock with its own origin for each process: a new process
    /// (a restart) has another monotonic origin, but the same wall clock.
    /// </summary>
    private sealed class World
    {
        public long UnixMilliseconds = 1_800_000_000_000;
        public void Advance(TimeSpan time) => UnixMilliseconds += (long)time.TotalMilliseconds;
    }

    private sealed class ProcessClock(World world, long origin) : TimeProvider
    {
        public override long TimestampFrequency => 1000;
        public override long GetTimestamp() => world.UnixMilliseconds - origin;
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromUnixTimeMilliseconds(world.UnixMilliseconds);
    }

    /// <summary>Answers each A question with 192.0.2.x, where x counts the calls, and TTL 60.</summary>
    private sealed class Upstream : IDnsClient
    {
        private int _calls;
        public bool Fail;
        public int Calls => Volatile.Read(ref _calls);

        public ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
        {
            int call = Interlocked.Increment(ref _calls);
            if (Fail) throw new DnsTimeoutException("fake");
            return ValueTask.FromResult(DnsResponses.WriteAddresses(query.Span, responseBuffer.Span, [192, 0, 2, (byte)call], 4, 60));
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private static async Task<DnsMessage> QueryAsync(IDnsClient client, string name = "transfer.test")
    {
        byte[] query = TestNet.BuildQuery(name, DnsRecordType.A, 7);
        byte[] buffer = new byte[DnsMessage.MaxLength];
        int length = await client.QueryAsync(query, buffer);
        return DnsMessage.Parse(buffer.AsSpan(0, length));
    }

    private static List<DnsCachedResponse> Take(CachingDnsClient cache)
    {
        var changes = new List<DnsCachedResponse>();
        cache.TakeChanges(changes);
        return changes;
    }

    [TestMethod]
    public async Task TakeChanges_GivesEachStoredResponseOnce_OnlyWhenTracked()
    {
        var world = new World();
        await using var cache = new CachingDnsClient(new Upstream(), new DnsCacheOptions(), true, new ProcessClock(world, 5_000));
        await QueryAsync(cache, "untracked.test");
        Assert.IsEmpty(Take(cache));

        cache.TrackChanges = true;
        await QueryAsync(cache, "a.test");
        await QueryAsync(cache, "b.test");
        await QueryAsync(cache, "a.test");
        List<DnsCachedResponse> changes = Take(cache);
        Assert.HasCount(2, changes);
        Assert.IsTrue(changes.All(c => c.StoredAt == world.UnixMilliseconds && c.ExpiresAt == world.UnixMilliseconds + 60_000));
        Assert.IsEmpty(Take(cache));

        // A removed response is not given.
        world.Advance(TimeSpan.FromSeconds(61));
        await QueryAsync(cache, "c.test");
        cache.Remove(DnsNamePattern.Parse("c.test"));
        Assert.IsEmpty(Take(cache));
    }

    [TestMethod]
    public async Task Import_InAnotherProcess_KeepsTheAge_AndIsNotTracked()
    {
        var world = new World();
        var first = new Upstream();
        await using var source = new CachingDnsClient(first, new DnsCacheOptions(), true, new ProcessClock(world, 1_000)) { TrackChanges = true };
        await QueryAsync(source);
        DnsCachedResponse response = Take(source).Single();

        // A restart 20 seconds later: another monotonic origin.
        world.Advance(TimeSpan.FromSeconds(20));
        var second = new Upstream();
        await using var target = new CachingDnsClient(second, new DnsCacheOptions(), true, new ProcessClock(world, 987_654_321)) { TrackChanges = true };
        Assert.IsTrue(target.Import(response));
        Assert.IsFalse(target.Import(response), "The same response was added twice.");
        Assert.IsEmpty(Take(target), "An imported response was tracked as a change.");

        DnsMessage answer = await QueryAsync(target);
        Assert.AreEqual(0, second.Calls);
        Assert.AreEqual(1, ((ARecordData)answer.Answers[0].Data).Address.GetAddressBytes()[^1]);
        Assert.AreEqual(40u, answer.Answers[0].Ttl);

        // After expiry the target asks its upstream server again.
        world.Advance(TimeSpan.FromSeconds(41));
        await QueryAsync(target);
        Assert.AreEqual(1, second.Calls);
    }

    [TestMethod]
    public async Task Import_RefusesOlderResponses_AndResponsesPastTheGracePeriod()
    {
        var world = new World();
        var options = new DnsCacheOptions { StaleSeconds = 3_600 };
        await using var source = new CachingDnsClient(new Upstream(), options, true, new ProcessClock(world, 0)) { TrackChanges = true };
        await QueryAsync(source);
        DnsCachedResponse older = Take(source).Single();
        world.Advance(TimeSpan.FromSeconds(10));
        source.Remove(DnsNamePattern.All);
        await QueryAsync(source);
        DnsCachedResponse newer = Take(source).Single();

        var upstream = new Upstream { Fail = true };
        await using var target = new CachingDnsClient(upstream, options, true, new ProcessClock(world, 42));
        Assert.IsTrue(target.Import(newer));
        Assert.IsFalse(target.Import(older), "An older response replaced a newer one.");

        // Expired during the downtime but in the grace period: only a stale answer after an upstream failure.
        world.Advance(TimeSpan.FromMinutes(30));
        await using var restarted = new CachingDnsClient(upstream, options, true, new ProcessClock(world, 7));
        Assert.IsTrue(restarted.Import(newer));
        DnsMessage stale = await QueryAsync(restarted);
        Assert.AreEqual(30u, stale.Answers[0].Ttl);
        Assert.AreEqual(1, restarted.StaleHits);

        world.Advance(TimeSpan.FromMinutes(31));
        await using var late = new CachingDnsClient(upstream, options, true, new ProcessClock(world, 7));
        Assert.IsFalse(late.Import(newer), "A response past its grace period was added.");
        Assert.IsFalse(late.Import(newer with { Response = [1, 2] }));
    }
}
