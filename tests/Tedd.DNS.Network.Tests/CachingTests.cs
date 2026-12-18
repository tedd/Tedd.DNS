using System.Net;
using Tedd.DNS.Network.Tests.Infrastructure;

namespace Tedd.DNS.Network.Tests;

[TestClass]
public sealed class CachingTests
{
    public TestContext TestContext { get; set; } = null!;

    /// <summary>Sends a query with a chosen identifier through the buffer interface and parses the response.</summary>
    private static async Task<DnsMessage> QueryAsync(IDnsClient client, string name, DnsRecordType type, ushort id,
        bool edns = true, bool dnssecOk = false, bool recursionDesired = true)
    {
        byte[] query = TestNet.BuildQuery(name, type, id, edns, dnssecOk: dnssecOk);
        if (!recursionDesired) query[2] &= 0xFE;
        byte[] buffer = new byte[DnsMessage.MaxLength];
        int length = await client.QueryAsync(query, buffer);
        return DnsMessage.Parse(buffer.AsSpan(0, length));
    }

    private static CachingDnsClient CreateCache(TestServer server, DnsCacheOptions? options = null, Action<DnsClientOptions>? configure = null)
        => new(server.CreateClient(configure), options);

    private sealed class DisposeProbe : IDnsClient
    {
        public bool Disposed { get; private set; }

        public ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
            => throw new DnsClientException("Not used.");

        public ValueTask DisposeAsync()
        {
            Disposed = true;
            return ValueTask.CompletedTask;
        }
    }

    [TestMethod]
    public async Task SecondQuery_IsAHit_AndDoesNotReachTheServer()
    {
        await using TestServer server = TestServer.Start();
        await using CachingDnsClient cache = CreateCache(server);

        DnsMessage first = await QueryAsync(cache, "host.test", DnsRecordType.A, 1);
        Assert.AreEqual(0, cache.Hits);
        Assert.AreEqual(1, cache.Misses);
        DnsMessage second = await QueryAsync(cache, "host.test", DnsRecordType.A, 2);
        DnsMessage third = await QueryAsync(cache, "host.test", DnsRecordType.A, 3);

        TestNet.AssertHostAnswer(first);
        TestNet.AssertHostAnswer(second);
        TestNet.AssertHostAnswer(third);
        Assert.AreEqual(2, cache.Hits);
        Assert.AreEqual(1, cache.Misses);
        Assert.AreEqual(1, cache.Count);
        Assert.AreEqual(1, server.Zone.Calls);
    }

    [TestMethod]
    public async Task Hit_HasTheIdentifierAndRecursionBitOfTheNewQuery()
    {
        await using TestServer server = TestServer.Start();
        await using CachingDnsClient cache = CreateCache(server);

        DnsMessage first = await QueryAsync(cache, "host.test", DnsRecordType.A, 0x1111);
        DnsMessage second = await QueryAsync(cache, "host.test", DnsRecordType.A, 0x2222);
        DnsMessage third = await QueryAsync(cache, "host.test", DnsRecordType.A, 0x3333, recursionDesired: false);
        DnsMessage fourth = await QueryAsync(cache, "host.test", DnsRecordType.A, 0x4444);

        Assert.AreEqual((ushort)0x1111, first.Id);
        Assert.AreEqual((ushort)0x2222, second.Id);
        Assert.AreEqual((ushort)0x3333, third.Id);
        Assert.AreEqual((ushort)0x4444, fourth.Id);
        Assert.IsTrue(second.RecursionDesired);
        Assert.IsFalse(third.RecursionDesired);
        Assert.IsTrue(fourth.RecursionDesired);
        Assert.IsTrue(second.IsResponse);
        Assert.AreEqual(3, cache.Hits);
    }

    [TestMethod]
    public async Task Hit_FromManyThreads_GivesEveryCallerItsOwnIdentifier()
    {
        await using TestServer server = TestServer.Start();
        await using CachingDnsClient cache = CreateCache(server);
        await QueryAsync(cache, "host.test", DnsRecordType.A, 0);

        await Parallel.ForEachAsync(Enumerable.Range(1, 2000), new ParallelOptions { MaxDegreeOfParallelism = 16 }, async (i, _) =>
        {
            DnsMessage response = await QueryAsync(cache, "host.test", DnsRecordType.A, (ushort)i);
            Assert.AreEqual((ushort)i, response.Id);
            Assert.AreEqual(IPAddress.Parse(TestZone.HostAddress), TestNet.SingleAddress(response));
        });

        Assert.AreEqual(2000, cache.Hits);
        Assert.AreEqual(1, server.Zone.Calls);
    }

    [TestMethod]
    public async Task Hit_LowersEveryTtlByTheAgeOfTheEntry()
    {
        await using TestServer server = TestServer.Start();
        await using CachingDnsClient cache = CreateCache(server);

        DnsMessage first = await QueryAsync(cache, "ttl.test", DnsRecordType.A, 1);
        await Task.Delay(1200, TestContext.CancellationToken);
        DnsMessage second = await QueryAsync(cache, "ttl.test", DnsRecordType.A, 2);
        await Task.Delay(1100, TestContext.CancellationToken);
        DnsMessage third = await QueryAsync(cache, "ttl.test", DnsRecordType.A, 3);

        Assert.AreEqual(TestZone.TtlRecordTtl, first.Answers.Single().Ttl);
        uint secondTtl = second.Answers.Single().Ttl, thirdTtl = third.Answers.Single().Ttl;
        TestContext.WriteLine($"TTL: {TestZone.TtlRecordTtl} at the start, {secondTtl} after 1.2 s, {thirdTtl} after 2.3 s.");
        // The age counts whole seconds. The lower bounds allow for a slow machine.
        Assert.IsInRange(TestZone.TtlRecordTtl - 10, TestZone.TtlRecordTtl - 1, secondTtl);
        Assert.IsInRange(TestZone.TtlRecordTtl - 20, secondTtl - 1, thirdTtl);
        // The OPT record is not a cache record: its TTL field holds flags and stays as it is.
        Assert.IsNotNull(third.Edns);
        Assert.AreEqual(DnsEdns.DefaultUdpPayloadSize, third.Edns.UdpPayloadSize);
        Assert.AreEqual(2, cache.Hits);
        Assert.AreEqual(1, server.Zone.Calls);
    }

    [TestMethod]
    public async Task ExpiredEntry_IsFetchedAgain()
    {
        await using TestServer server = TestServer.Start();
        await using CachingDnsClient cache = CreateCache(server, new DnsCacheOptions { MaxTtl = 1 });

        await QueryAsync(cache, "host.test", DnsRecordType.A, 1);
        await QueryAsync(cache, "host.test", DnsRecordType.A, 2);
        Assert.AreEqual(1, cache.Hits);
        await Task.Delay(1300, TestContext.CancellationToken);
        DnsMessage afterExpiry = await QueryAsync(cache, "host.test", DnsRecordType.A, 3);

        TestNet.AssertHostAnswer(afterExpiry);
        Assert.AreEqual(TestZone.DefaultTtl, afterExpiry.Answers.Single().Ttl);
        Assert.AreEqual(1, cache.Hits);
        Assert.AreEqual(2, cache.Misses);
        Assert.AreEqual(2, server.Zone.Calls);
    }

    [TestMethod]
    public async Task NameError_IsCachedWithItsSoaRecord()
    {
        await using TestServer server = TestServer.Start();
        await using CachingDnsClient cache = CreateCache(server);

        DnsMessage first = await QueryAsync(cache, "missing.test", DnsRecordType.A, 1);
        DnsMessage second = await QueryAsync(cache, "missing.test", DnsRecordType.A, 2);

        Assert.AreEqual(DnsResponseCode.NameError, first.ResponseCode);
        Assert.AreEqual(DnsResponseCode.NameError, second.ResponseCode);
        Assert.AreEqual((ushort)2, second.Id);
        Assert.AreEqual(DnsRecordType.SOA, second.Authorities.Single().Type);
        Assert.AreEqual(1, cache.Hits);
        Assert.AreEqual(1, server.Zone.Calls);
    }

    [TestMethod]
    public async Task NoDataResponse_IsCached()
    {
        await using TestServer server = TestServer.Start();
        await using CachingDnsClient cache = CreateCache(server);

        DnsMessage first = await QueryAsync(cache, "host.test", DnsRecordType.SRV, 1);
        DnsMessage second = await QueryAsync(cache, "host.test", DnsRecordType.SRV, 2);

        Assert.AreEqual(DnsResponseCode.NoError, first.ResponseCode);
        Assert.IsEmpty(first.Answers);
        Assert.AreEqual(DnsResponseCode.NoError, second.ResponseCode);
        Assert.IsEmpty(second.Answers);
        Assert.AreEqual(1, cache.Hits);
        Assert.AreEqual(1, server.Zone.Calls);
    }

    [TestMethod]
    public async Task NegativeEntry_ExpiresAfterMaxNegativeTtl()
    {
        await using TestServer server = TestServer.Start();
        await using CachingDnsClient cache = CreateCache(server, new DnsCacheOptions { MaxNegativeTtl = 1 });

        await QueryAsync(cache, "missing.test", DnsRecordType.A, 1);
        await QueryAsync(cache, "missing.test", DnsRecordType.A, 2);
        Assert.AreEqual(1, cache.Hits);
        await Task.Delay(1300, TestContext.CancellationToken);
        await QueryAsync(cache, "missing.test", DnsRecordType.A, 3);

        Assert.AreEqual(1, cache.Hits);
        Assert.AreEqual(2, cache.Misses);
        Assert.AreEqual(2, server.Zone.Calls);
    }

    [TestMethod]
    public async Task NegativeResponseWithoutSoa_UsesDefaultNegativeTtl()
    {
        long calls = 0;
        var handler = new DelegateDnsHandler(request =>
        {
            Interlocked.Increment(ref calls);
            return DnsMessage.CreateResponse(request, DnsResponseCode.NameError);
        });
        await using TestServer server = TestServer.Start(handler);
        await using CachingDnsClient cache = CreateCache(server, new DnsCacheOptions { DefaultNegativeTtl = 1 });

        await QueryAsync(cache, "nothing.example", DnsRecordType.A, 1);
        await QueryAsync(cache, "nothing.example", DnsRecordType.A, 2);
        Assert.AreEqual(1, cache.Hits);
        await Task.Delay(1300, TestContext.CancellationToken);
        await QueryAsync(cache, "nothing.example", DnsRecordType.A, 3);

        Assert.AreEqual(1, cache.Hits);
        Assert.AreEqual(2, Interlocked.Read(ref calls));
    }

    [TestMethod]
    public async Task ZeroTtlAnswer_IsNotCached_UnlessMinTtlRaisesIt()
    {
        var handler = new DelegateDnsHandler(request => DnsMessage.CreateResponse(request).AddAnswer(IPAddress.Parse("192.0.2.77"), ttl: 0));
        await using TestServer server = TestServer.Start(handler);
        await using CachingDnsClient plain = CreateCache(server);
        await using CachingDnsClient withMinimum = CreateCache(server, new DnsCacheOptions { MinTtl = 30 });

        await QueryAsync(plain, "zero.example", DnsRecordType.A, 1);
        await QueryAsync(plain, "zero.example", DnsRecordType.A, 2);
        await QueryAsync(withMinimum, "zero.example", DnsRecordType.A, 3);
        await QueryAsync(withMinimum, "zero.example", DnsRecordType.A, 4);

        Assert.AreEqual(0, plain.Hits);
        Assert.AreEqual(0, plain.Count);
        Assert.AreEqual(1, withMinimum.Hits);
        Assert.AreEqual(1, withMinimum.Count);
    }

    [TestMethod]
    public async Task Remove_RemovesAllTypesOfOneName()
    {
        await using TestServer server = TestServer.Start();
        await using CachingDnsClient cache = CreateCache(server);
        await QueryAsync(cache, "host.test", DnsRecordType.A, 1);
        await QueryAsync(cache, "host.test", DnsRecordType.AAAA, 2);
        await QueryAsync(cache, "host.test", DnsRecordType.MX, 3);
        await QueryAsync(cache, "ttl.test", DnsRecordType.A, 4);
        Assert.AreEqual(4, cache.Count);

        // The name is matched without regard to case.
        cache.Remove(DnsName.Parse("HOST.Test"));

        Assert.AreEqual(1, cache.Count);
        await QueryAsync(cache, "ttl.test", DnsRecordType.A, 5);
        Assert.AreEqual(1, cache.Hits);
        await QueryAsync(cache, "host.test", DnsRecordType.A, 6);
        Assert.AreEqual(1, cache.Hits);
        Assert.AreEqual(5, cache.Misses);
        Assert.AreEqual(4, server.Zone.CallsFor("host.test"));
    }

    [TestMethod]
    public async Task Remove_UnknownName_ChangesNothing()
    {
        await using TestServer server = TestServer.Start();
        await using CachingDnsClient cache = CreateCache(server);
        await QueryAsync(cache, "host.test", DnsRecordType.A, 1);

        cache.Remove(DnsName.Parse("st.test"));
        cache.Remove(DnsName.Parse("other.host.test"));

        Assert.AreEqual(1, cache.Count);
    }

    [TestMethod]
    public async Task Clear_RemovesAllEntries()
    {
        await using TestServer server = TestServer.Start();
        await using CachingDnsClient cache = CreateCache(server);
        await QueryAsync(cache, "host.test", DnsRecordType.A, 1);
        await QueryAsync(cache, "ttl.test", DnsRecordType.A, 2);
        await QueryAsync(cache, "missing.test", DnsRecordType.A, 3);
        Assert.AreEqual(3, cache.Count);

        cache.Clear();

        Assert.AreEqual(0, cache.Count);
        await QueryAsync(cache, "host.test", DnsRecordType.A, 4);
        Assert.AreEqual(0, cache.Hits);
        Assert.AreEqual(4, cache.Misses);
        Assert.AreEqual(1, cache.Count);
    }

    [TestMethod]
    public async Task Key_SeparatesTypeEdnsAndDnssecBit_AndIgnoresCase()
    {
        await using TestServer server = TestServer.Start();
        await using CachingDnsClient cache = CreateCache(server);

        DnsMessage withEdns = await QueryAsync(cache, "host.test", DnsRecordType.A, 1);
        DnsMessage withoutEdns = await QueryAsync(cache, "host.test", DnsRecordType.A, 2, edns: false);
        DnsMessage withDnssec = await QueryAsync(cache, "host.test", DnsRecordType.A, 3, dnssecOk: true);
        await QueryAsync(cache, "host.test", DnsRecordType.AAAA, 4);
        Assert.AreEqual(0, cache.Hits);
        Assert.AreEqual(4, cache.Count);

        DnsMessage upperCase = await QueryAsync(cache, "HOST.TEST", DnsRecordType.A, 5);
        DnsMessage withoutEdnsAgain = await QueryAsync(cache, "host.test", DnsRecordType.A, 6, edns: false);

        Assert.IsNotNull(withEdns.Edns);
        Assert.IsNull(withoutEdns.Edns);
        Assert.IsTrue(withDnssec.Edns?.DnssecOk);
        // A query without EDNS(0) never gets a cached response that has an OPT record.
        Assert.IsNull(withoutEdnsAgain.Edns);
        TestNet.AssertHostAnswer(upperCase);
        Assert.AreEqual(2, cache.Hits);
        Assert.AreEqual(4, cache.Count);
    }

    [TestMethod]
    public async Task TruncatedResponse_IsNotCached()
    {
        await using TestServer server = TestServer.Start();
        await using CachingDnsClient cache = CreateCache(server, configure: o => o.TcpFallback = false);

        DnsMessage first = await QueryAsync(cache, "big.test", DnsRecordType.TXT, 1);
        await QueryAsync(cache, "big.test", DnsRecordType.TXT, 2);

        Assert.IsTrue(first.IsTruncated);
        Assert.AreEqual(0, cache.Count);
        Assert.AreEqual(0, cache.Hits);
        Assert.AreEqual(2, cache.Misses);
    }

    [TestMethod]
    public async Task ServerFailure_IsNotCached()
    {
        await using TestServer server = TestServer.Start();
        await using CachingDnsClient cache = CreateCache(server);

        DnsMessage first = await QueryAsync(cache, "throw.test", DnsRecordType.A, 1);
        await QueryAsync(cache, "throw.test", DnsRecordType.A, 2);

        Assert.AreEqual(DnsResponseCode.ServerFailure, first.ResponseCode);
        Assert.AreEqual(0, cache.Count);
        Assert.AreEqual(2, server.Zone.CallsFor("throw.test"));
    }

    [TestMethod]
    public async Task MaxEntries_LimitsTheCacheSize()
    {
        await using TestServer server = TestServer.Start(new FastHandler());
        await using CachingDnsClient cache = CreateCache(server, new DnsCacheOptions { MaxEntries = 10 });

        for (int i = 0; i < 50; i++)
        {
            DnsMessage response = await QueryAsync(cache, $"q{i}.cache.test", DnsRecordType.A, (ushort)i);
            Assert.AreEqual(FastHandler.AddressFor(i), TestNet.SingleAddress(response));
            Assert.IsLessThanOrEqualTo(10, cache.Count);
        }

        Assert.IsGreaterThan(0, cache.Count);
        // The newest entry is still present.
        await QueryAsync(cache, "q49.cache.test", DnsRecordType.A, 100);
        Assert.AreEqual(1, cache.Hits);
    }

    [TestMethod]
    public void StoreAndTryGetCached_WorkWithoutAnInnerQuery()
    {
        var cache = new CachingDnsClient(new DisposeProbe());
        byte[] query = TestNet.BuildQuery("direct.example", DnsRecordType.A, 0x0A0A);
        DnsMessage response = DnsMessage.CreateResponse(DnsMessage.Parse(query)).AddAnswer(IPAddress.Parse("192.0.2.99"), ttl: 120);
        byte[] buffer = new byte[512];

        Assert.AreEqual(0, cache.TryGetCached(query, buffer));
        cache.Store(query, response.ToArray());
        byte[] secondQuery = TestNet.BuildQuery("direct.example", DnsRecordType.A, 0x0B0B);
        int length = cache.TryGetCached(secondQuery, buffer);

        Assert.IsGreaterThan(0, length);
        DnsMessage cached = DnsMessage.Parse(buffer.AsSpan(0, length));
        Assert.AreEqual((ushort)0x0B0B, cached.Id);
        Assert.AreEqual(IPAddress.Parse("192.0.2.99"), TestNet.SingleAddress(cached));
        // A destination that cannot hold the entry is a miss.
        Assert.AreEqual(0, cache.TryGetCached(secondQuery, new byte[20]));
        // A lookup that gives an answer is a hit; TryGetCached does not ask the inner client, so it is never a miss.
        Assert.AreEqual(1, cache.Hits);
        Assert.AreEqual(0, cache.Misses);
    }

    [TestMethod]
    public async Task Dispose_DisposesTheInnerClientOnlyWhenOwned()
    {
        var owned = new DisposeProbe();
        var shared = new DisposeProbe();

        await new CachingDnsClient(owned).DisposeAsync();
        await new CachingDnsClient(shared, ownsInner: false).DisposeAsync();

        Assert.IsTrue(owned.Disposed);
        Assert.IsFalse(shared.Disposed);
    }

    [TestMethod]
    public async Task InnerFailure_IsNotCached_AndPropagates()
    {
        using var silent = new BlackHole();
        var options = new DnsClientOptions { Timeout = TimeSpan.FromMilliseconds(100), Attempts = 1 };
        options.Servers.Add(new DnsServerAddress(silent.EndPoint));
        await using var cache = new CachingDnsClient(new DnsClient(options));

        await Assert.ThrowsExactlyAsync<DnsTimeoutException>(async () => await QueryAsync(cache, "host.test", DnsRecordType.A, 1));

        Assert.AreEqual(0, cache.Count);
        Assert.AreEqual(1, cache.Misses);
    }

    [TestMethod]
    public async Task TakeChanges_TrimsExcessChangeListCapacityAfterBurst()
    {
        await using var cache = new CachingDnsClient(new DisposeProbe(), new DnsCacheOptions { MaxEntries = 10_000 });
        cache.TrackChanges = true;

        for (int i = 0; i < 4_000; i++)
        {
            byte[] query = TestNet.BuildQuery($"burst{i}.changes.test", DnsRecordType.A, (ushort)i);
            DnsMessage response = DnsMessage.CreateResponse(DnsMessage.Parse(query)).AddAnswer(IPAddress.Parse("192.0.2.5"), ttl: 300);
            cache.Store(query, response.ToArray());
        }

        int delivered = cache.TakeChanges(0, static (_, _, _, _, _) => { });
        Assert.AreEqual(4_000, delivered);

        // Inspect Shard.Changes capacities to ensure large transient buffers are trimmed after drain.
        object[] shards = (object[])typeof(CachingDnsClient).GetField("_shards", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!.GetValue(cache)!;
        System.Reflection.FieldInfo changesField = shards[0].GetType().GetField("Changes")!;
        int totalCapacity = 0;
        foreach (object shard in shards)
        {
            if (changesField.GetValue(shard) is List<ChunkHandle> list)
                totalCapacity += list.Capacity;
        }
        Assert.AreEqual(0, totalCapacity, "Expected Shard.Changes backing arrays to be trimmed after TakeChanges.");
    }
}
