using Tedd.DNS.Network.Tests.Infrastructure;

namespace Tedd.DNS.Network.Tests;

/// <summary>
/// <see cref="CachingDnsClient.Trim"/>: a lower limit of the options applies at once, without a later response, and the
/// memory of the removed entries is given back.
/// </summary>
[TestClass]
public sealed class CacheTrimTests
{
    /// <summary>A clock that moves only when a test moves it.</summary>
    private sealed class ManualClock : TimeProvider
    {
        private long _milliseconds = 1_000_000;
        public override long TimestampFrequency => 1000;
        public override long GetTimestamp() => Interlocked.Read(ref _milliseconds);
        public void Advance(TimeSpan time) => Interlocked.Add(ref _milliseconds, (long)time.TotalMilliseconds);
    }

    /// <summary>Answers each A question with 192.0.2.7 and TTL 60, and counts the calls.</summary>
    private sealed class Upstream : IDnsClient
    {
        private int _calls;
        public int Calls => Volatile.Read(ref _calls);

        public ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _calls);
            return ValueTask.FromResult(DnsResponses.WriteAddresses(query.Span, responseBuffer.Span, [192, 0, 2, 7], 4, 60));
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private static string Name(int index) => $"host{index}.trim.test";

    private static async Task FillAsync(CachingDnsClient cache, int count)
    {
        byte[] buffer = new byte[DnsMessage.MaxLength];
        for (int i = 0; i < count; i++) await cache.QueryAsync(TestNet.BuildQuery(Name(i), DnsRecordType.A, 7), buffer);
    }

    private static bool IsCached(CachingDnsClient cache, int index)
    {
        byte[] buffer = new byte[DnsMessage.MaxLength];
        return cache.TryGetCached(TestNet.BuildQuery(Name(index), DnsRecordType.A, 9), buffer) > 0;
    }

    [TestMethod]
    public async Task ALowerEntryLimit_AppliesOnlyWithTrim_AndTrimGivesTheMemoryBack()
    {
        const int Entries = 60_000, Limit = 3_000;
        var upstream = new Upstream();
        var options = new DnsCacheOptions { MaxEntries = Entries };
        await using var cache = new CachingDnsClient(upstream, options, true, new ManualClock());
        await FillAsync(cache, Entries);
        Assert.AreEqual(Entries, cache.Count);
        long tablesBefore = cache.HashTableCapacity, bytesBefore = cache.AllocatedBytes;

        options.MaxEntries = Limit;
        Assert.AreEqual(Entries, cache.Count, "A lower limit alone removes nothing: no response is stored.");

        Assert.IsTrue(cache.Trim());
        // Each shard keeps its share, rounded down: at most one entry less for each of the 64 or fewer shards.
        Assert.IsLessThanOrEqualTo(Limit, cache.Count);
        Assert.IsGreaterThanOrEqualTo(Limit - 64, cache.Count);
        Assert.IsLessThan(tablesBefore / 8, cache.HashTableCapacity, "The hash tables are smaller.");
        // The allocated bytes are whole chunks, and each shard in use keeps one chunk: the other chunks are released.
        Assert.IsLessThan(bytesBefore, cache.AllocatedBytes, "The chunks without entries are released.");

        // The entries that stay are from all of the names, not from one part, and they still answer.
        int cached = 0, calls = upstream.Calls;
        int[] parts = new int[6];
        for (int i = 0; i < Entries; i++)
        {
            if (!IsCached(cache, i)) continue;
            cached++;
            parts[i / (Entries / parts.Length)]++;
        }
        Assert.AreEqual(cache.Count, cached, "Each entry that the cache counts answers after the tables and chunks changed.");
        Assert.AreEqual(calls, upstream.Calls);
        foreach (int part in parts) Assert.IsGreaterThan(Limit / parts.Length / 2, part, "Each part of the names keeps a share.");

        // The cache works as before: new responses are stored, and a second call has nothing to do.
        await FillAsync(cache, 10);
        Assert.IsTrue(cache.Trim());
        Assert.IsLessThanOrEqualTo(Limit, cache.Count);
    }

    [TestMethod]
    public async Task AShorterGracePeriod_AppliesOnlyWithTrim()
    {
        var clock = new ManualClock();
        var options = new DnsCacheOptions { StaleSeconds = 3 * 86_400, QuickReplyStaleSeconds = 3 * 86_400 };
        await using var cache = new CachingDnsClient(new Upstream(), options, true, clock);
        await FillAsync(cache, 500);
        clock.Advance(TimeSpan.FromHours(2));
        Assert.AreEqual(500, cache.Count, "Expired for two hours, inside the grace period of three days.");

        options.StaleSeconds = 3_600;
        options.QuickReplyStaleSeconds = 3_600;
        Assert.AreEqual(500, cache.Count, "A shorter grace period alone removes nothing.");

        Assert.IsTrue(cache.Trim());
        Assert.AreEqual(0, cache.Count, "All entries are past the grace period of one hour.");
        Assert.AreEqual(0, cache.HashTableCapacity);
        Assert.AreEqual(0, cache.AllocatedBytes);
    }

    [TestMethod]
    public async Task Trim_RemovesExpiredEntriesBeforeFreshEntries()
    {
        var clock = new ManualClock();
        var options = new DnsCacheOptions { MaxEntries = 10_000, StaleSeconds = 86_400 };
        var upstream = new Upstream();
        await using var cache = new CachingDnsClient(upstream, options, true, clock);
        await FillAsync(cache, 2_000);                 // host0 to host1999: expired after the next line
        clock.Advance(TimeSpan.FromSeconds(120));
        byte[] buffer = new byte[DnsMessage.MaxLength];
        for (int i = 2_000; i < 3_000; i++) await cache.QueryAsync(TestNet.BuildQuery(Name(i), DnsRecordType.A, 7), buffer);
        Assert.AreEqual(3_000, cache.Count);

        // Room for all fresh entries and a part of the expired entries: no fresh entry leaves, except where a shard
        // has more fresh entries than its share.
        options.MaxEntries = 2_000;
        Assert.IsTrue(cache.Trim());
        int fresh = 0;
        for (int i = 2_000; i < 3_000; i++) if (IsCached(cache, i)) fresh++;
        Assert.IsGreaterThanOrEqualTo(990, fresh, "The expired entries leave first.");
        Assert.IsLessThanOrEqualTo(2_000, cache.Count);
    }

    [TestMethod]
    public async Task Trim_WithLimitsThatAllEntriesMeet_RemovesNothing()
    {
        var options = new DnsCacheOptions { MaxEntries = 10_000 };
        var upstream = new Upstream();
        await using var cache = new CachingDnsClient(upstream, options, true, new ManualClock());
        await FillAsync(cache, 1_000);
        Assert.IsTrue(cache.Trim());
        Assert.AreEqual(1_000, cache.Count);
        for (int i = 0; i < 1_000; i++) Assert.IsTrue(IsCached(cache, i));
        Assert.AreEqual(1_000, upstream.Calls);
    }

    [TestMethod]
    public async Task Trim_WhileRequestsRun_LosesNoEntryThatFits()
    {
        var options = new DnsCacheOptions { MaxEntries = 50_000 };
        await using var cache = new CachingDnsClient(new Upstream(), options, true, null);
        await FillAsync(cache, 5_000);
        using var stop = new CancellationTokenSource();
        Task[] readers = [.. Enumerable.Range(0, 4).Select(worker => Task.Run(() =>
        {
            byte[] buffer = new byte[DnsMessage.MaxLength];
            int misses = 0;
            for (int i = worker; !stop.IsCancellationRequested; i = (i + 7) % 5_000)
                if (cache.TryGetCached(TestNet.BuildQuery(Name(i), DnsRecordType.A, 9), buffer) <= 0) misses++;
            return misses;
        }))];
        for (int round = 0; round < 50; round++)
        {
            cache.Trim();
            await FillAsync(cache, 50);
        }
        await stop.CancelAsync();
        foreach (Task<int> reader in readers.Cast<Task<int>>()) Assert.AreEqual(0, await reader, "No entry is missing while the tables and chunks change.");
        Assert.AreEqual(5_000, cache.Count);
    }

    [TestMethod]
    public async Task KeyMatches_ComparesTheQuestionNameOfAKey()
    {
        await using var cache = new CachingDnsClient(new Upstream(), new DnsCacheOptions(), true, new ManualClock()) { TrackChanges = true };
        byte[] buffer = new byte[DnsMessage.MaxLength];
        foreach (string name in new[] { "a.example.org", "deep.b.example.org", "other.test" })
            await cache.QueryAsync(TestNet.BuildQuery(name, DnsRecordType.A, 7), buffer);
        var keys = new List<DnsCachedResponse>();
        cache.TakeChanges(keys);
        Assert.HasCount(3, keys);

        DnsNamePattern pattern = DnsNamePattern.Parse("*.example.org");
        Assert.AreEqual(2, keys.Count(entry => CachingDnsClient.KeyMatches(entry.Key, pattern)));
        Assert.AreEqual(3, keys.Count(entry => CachingDnsClient.KeyMatches(entry.Key, DnsNamePattern.All)));
        Assert.AreEqual(1, keys.Count(entry => CachingDnsClient.KeyMatches(entry.Key, DnsNamePattern.Parse("other.test"))));
        Assert.IsFalse(CachingDnsClient.KeyMatches([1, 2], pattern), "A text that is not a key matches no name.");
    }
}
