using System.Buffers;
using System.Collections.Concurrent;
using System.Net;
using Tedd.DNS.Network.Tests.Infrastructure;

namespace Tedd.DNS.ModularServer.Tests;

[TestClass]
public sealed class CacheAndResolverConcurrencyTests
{
    private sealed class SyntheticUpstream : IDnsClient
    {
        private readonly uint _ttl;
        private readonly int _recordCount;
        private int _queries;

        public SyntheticUpstream(uint ttl = 60, int recordCount = 1)
        {
            _ttl = ttl;
            _recordCount = recordCount;
        }

        public int Queries => Volatile.Read(ref _queries);
        public volatile bool Fail;

        public ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _queries);
            if (Fail) throw new DnsClientException("Synthetic upstream failure.");
            DnsMessage req = DnsMessage.Parse(query.Span);
            DnsQuestion q = req.Questions[0];
            DnsMessage resp = DnsMessage.CreateResponse(req, DnsResponseCode.NoError);
            resp.RecursionAvailable = true;
            if (q.Name.ToString().StartsWith("nx-", StringComparison.OrdinalIgnoreCase))
            {
                resp.ResponseCode = DnsResponseCode.NameError;
                resp.Authorities.Add(DnsRecord.Parse("example.com. 120 IN SOA ns1.example.com. hostmaster.example.com. 1 3600 600 86400 120"));
            }
            else
            {
                for (int i = 0; i < _recordCount; i++)
                {
                    var ip = new IPAddress([(byte)10, (byte)((q.Name.WireLength + i) & 0xFF), (byte)((i * 7) & 0xFF), (byte)(1 + (i % 250))]);
                    resp.Answers.Add(new DnsRecord(q.Name, _ttl, new ARecordData(ip)));
                }
            }
            return ValueTask.FromResult(resp.Write(responseBuffer.Span));
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class ManualTimeProvider : TimeProvider
    {
        private long _ticks = TimeSpan.FromDays(10).Ticks;
        private DateTimeOffset _utc = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => Interlocked.Read(ref _ticks);
        public override DateTimeOffset GetUtcNow() => _utc;

        public void Advance(TimeSpan delta)
        {
            Interlocked.Add(ref _ticks, delta.Ticks);
            _utc = _utc.Add(delta);
        }
    }

    private static byte[] MakeQuery(string name, DnsRecordType type = DnsRecordType.A, bool edns = true, bool dnssecOk = false, ushort id = 0x1234)
    {
        DnsMessage msg = DnsMessage.CreateQuery(name, type, edns: edns, dnssecOk: dnssecOk);
        msg.Id = id;
        return msg.ToArray();
    }

    // =========================================================================
    // CachingDnsClient — Unit Tests
    // =========================================================================

    [TestMethod]
    public async Task CachingDnsClient_TtlAging_InlineAndOverflowRecords()
    {
        var clock = new ManualTimeProvider();
        foreach (int recordCount in new[] { 1, 4, 8 })
        {
            var upstream = new SyntheticUpstream(ttl: 120, recordCount: recordCount);
            await using var cache = new CachingDnsClient(upstream, new DnsCacheOptions { MaxEntries = 1000 }, ownsInner: true, clock);

            byte[] query = MakeQuery($"r{recordCount}.example.com", id: 0x4321);
            byte[] buf = new byte[4096];

            int len1 = await cache.QueryAsync(query, buf);
            Assert.IsGreaterThan(0, len1);
            Assert.AreEqual(1, upstream.Queries);

            clock.Advance(TimeSpan.FromSeconds(45));
            byte[] query2 = MakeQuery($"r{recordCount}.example.com", id: 0xBEEF);
            int len2 = await cache.QueryAsync(query2, buf);
            Assert.AreEqual(1, upstream.Queries, $"Expected cache hit for recordCount={recordCount}");

            DnsMessage parsed = DnsMessage.Parse(buf.AsSpan(0, len2));
            Assert.AreEqual((ushort)0xBEEF, parsed.Id);
            Assert.HasCount(recordCount, parsed.Answers);
            foreach (DnsRecord r in parsed.Answers)
                Assert.AreEqual(75u, r.Ttl, $"Expected aged TTL 75 for recordCount={recordCount}");
        }
    }

    [TestMethod]
    public async Task CachingDnsClient_StaleAndQuickReplyAndRefreshPopular()
    {
        var clock = new ManualTimeProvider();
        var upstream = new SyntheticUpstream(ttl: 60);
        var opts = new DnsCacheOptions
        {
            MaxEntries = 1000,
            StaleSeconds = 300,
            QuickReplyStaleSeconds = 60,
            StaleTtl = 15,
            KeepFreshCount = 5,
        };
        await using var cache = new CachingDnsClient(upstream, opts, ownsInner: true, clock);

        byte[] query = MakeQuery("popular.example.com");
        byte[] buf = new byte[4096];

        // Seed and hit 3 times so Uses >= KeepFreshMinimumUses (2)
        await cache.QueryAsync(query, buf);
        await cache.QueryAsync(query, buf);
        await cache.QueryAsync(query, buf);
        Assert.AreEqual(1, upstream.Queries);

        // Move into keep-fresh window (15 seconds left < 60s window)
        clock.Advance(TimeSpan.FromSeconds(45));
        int started = cache.RefreshPopular();
        Assert.AreEqual(1, started);

        // Wait briefly for background refresh to complete
        for (int i = 0; i < 50 && cache.Refreshes < 1; i++)
            await Task.Delay(10);
        Assert.AreEqual(1, cache.Refreshes);

        // Advance past expiry (60s) into stale grace period, with upstream failing
        clock.Advance(TimeSpan.FromSeconds(100));
        upstream.Fail = true;
        int staleLen = await cache.QueryAsync(query, buf);
        Assert.IsGreaterThan(0, staleLen);
        DnsMessage stale = DnsMessage.Parse(buf.AsSpan(0, staleLen));
        Assert.AreEqual(15u, stale.Answers[0].Ttl);
    }

    [TestMethod]
    public async Task CachingDnsClient_ImportTakeChangesRemoveAndClear()
    {
        var clock = new ManualTimeProvider();
        var upstream = new SyntheticUpstream(ttl: 120);
        await using var cache1 = new CachingDnsClient(upstream, new DnsCacheOptions { MaxEntries = 1000 }, ownsInner: false, clock) { TrackChanges = true };
        await using var cache2 = new CachingDnsClient(upstream, new DnsCacheOptions { MaxEntries = 1000 }, ownsInner: false, clock);

        byte[] buf = new byte[4096];
        await cache1.QueryAsync(MakeQuery("a.one.test"), buf);
        await cache1.QueryAsync(MakeQuery("b.one.test"), buf);
        await cache1.QueryAsync(MakeQuery("c.two.test"), buf);
        Assert.AreEqual(3, cache1.Count);

        var changes = new List<DnsCachedResponse>();
        int taken = cache1.TakeChanges(changes);
        Assert.AreEqual(3, taken);
        Assert.AreEqual(0, cache1.TakeChanges(changes));

        foreach (DnsCachedResponse item in changes)
            Assert.IsTrue(cache2.Import(item));
        Assert.AreEqual(3, cache2.Count);

        int removedPattern = cache2.Remove(DnsNamePattern.Parse("*.one.test"));
        Assert.AreEqual(2, removedPattern);
        Assert.AreEqual(1, cache2.Count);

        cache1.Remove(DnsName.Parse("a.one.test"));
        Assert.AreEqual(2, cache1.Count);

        cache1.Clear();
        Assert.AreEqual(0, cache1.Count);
        Assert.AreEqual(0, cache1.TryGetCached(MakeQuery("b.one.test"), buf));
    }

    // =========================================================================
    // CachingDnsClient — Multi-Threaded Concurrency Test
    // =========================================================================

    [TestMethod]
    public async Task CachingDnsClient_MultiThreaded_ReadWriteEvictRemoveRefreshClear()
    {
        var upstream = new SyntheticUpstream(ttl: 30, recordCount: 2);
        var opts = new DnsCacheOptions
        {
            MaxEntries = 2_000,
            StaleSeconds = 30,
            QuickReplyStaleSeconds = 10,
            RefreshAgeSeconds = 5,
            KeepFreshCount = 20,
            CleanupSeconds = 1,
        };
        await using var cache = new CachingDnsClient(upstream, opts, ownsInner: true) { TrackChanges = true };

        // Pre-build 4,000 queries so MaxEntries (2,000) forces constant eviction & compaction
        const int domainCount = 4_000;
        byte[][] queries = new byte[domainCount][];
        for (int i = 0; i < domainCount; i++)
            queries[i] = MakeQuery($"host{i}.zone{i % 50}.example.test", id: (ushort)(i + 1));

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        var errors = new ConcurrentQueue<Exception>();

        Task[] workers = new Task[8];
        for (int w = 0; w < workers.Length; w++)
        {
            int workerId = w;
            workers[w] = Task.Run(async () =>
            {
                var rng = new Random(1000 + workerId);
                byte[] buf = new byte[4096];
                try
                {
                    while (!cts.IsCancellationRequested)
                    {
                        int idx = rng.Next(domainCount);
                        byte[] q = queries[idx];
                        int len = await cache.QueryAsync(q, buf, CancellationToken.None);
                        if (len < DnsHeader.Size)
                            throw new InvalidOperationException($"Short response: {len}");
                        // Verify wire ID matches query ID
                        if (buf[0] != q[0] || buf[1] != q[1])
                            throw new InvalidOperationException("Response ID mismatch!");
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    errors.Enqueue(ex);
                }
            });
        }

        // Maintenance thread: RefreshPopular, Remove, TakeChanges, and periodic Clear
        Task maint = Task.Run(async () =>
        {
            var changes = new List<DnsCachedResponse>();
            int tick = 0;
            try
            {
                while (!cts.IsCancellationRequested)
                {
                    tick++;
                    cache.RefreshPopular();
                    cache.Remove(DnsName.Parse($"host{tick % 100}.zone{tick % 50}.example.test"));
                    if (tick % 5 == 0)
                        cache.Remove(DnsNamePattern.Parse($"*.zone{tick % 50}.example.test"));
                    if (tick % 3 == 0)
                    {
                        changes.Clear();
                        cache.TakeChanges(changes);
                    }
                    if (tick % 20 == 0)
                        cache.Clear();
                    await Task.Delay(25, cts.Token);
                }
            }
            catch (OperationCanceledException) { }
            catch (Exception ex) { errors.Enqueue(ex); }
        });

        await Task.WhenAll([.. workers, maint]);
        Assert.IsTrue(errors.IsEmpty, $"Concurrent errors: {string.Join("; ", errors.Take(3))}");
        Assert.IsGreaterThan(0L, cache.Hits + cache.Misses);

        // Wait for any in-flight background refreshes to complete before final Clear
        for (int i = 0; i < 100 && cache.ActiveRefreshes > 0; i++)
            await Task.Delay(10);
        cache.Clear();
        Assert.AreEqual(0, cache.Count);
    }

    // =========================================================================
    // RecursiveDnsClient — Step Cache Isolation & Multi-Threaded Test
    // =========================================================================

    [TestMethod]
    public async Task RecursiveDnsClient_ParentAndChildZone_StepCacheIsolation()
    {
        var root = new FakeZone(".")
            .Add("test. 3600 IN NS ns.test.")
            .Add("ns.test. 3600 IN A 192.0.2.2");
        var tld = new FakeZone("test.")
            .Add("test. 3600 IN NS ns.test.")
            .Add("example.test. 3600 IN NS ns.example.test.")
            .Add("ns.example.test. 3600 IN A 192.0.2.3");
        var leaf = new FakeZone("example.test.")
            .Add("example.test. 3600 IN NS ns.example.test.")
            .Add("www.example.test. 3600 IN A 198.51.100.42");

        var authorities = new FakeAuthorities()
            .Serve("192.0.2.1", root)
            .Serve("192.0.2.2", tld)
            .Serve("192.0.2.3", leaf);

        var options = new RecursiveDnsClientOptions
        {
            TransportFactory = authorities.CreateTransport,
            StepCache = new DnsCacheOptions { MaxEntries = 10_000 },
        };
        options.RootServers.Add(new IPEndPoint(IPAddress.Parse("192.0.2.1"), 53));

        await using var resolver = new RecursiveDnsClient(options);

        // 1. Resolve www.example.test (caches referrals & authoritative answers across root, test, example.test)
        DnsMessage r1 = await resolver.QueryAsync("www.example.test", DnsRecordType.A);
        Assert.AreEqual(DnsResponseCode.NoError, r1.ResponseCode);
        Assert.AreEqual("198.51.100.42", ((ARecordData)r1.Answers[0].Data).Address.ToString());

        // 2. Ask specifically for NS of example.test — must get authoritative NS, not collide with parent referral
        DnsMessage r2 = await resolver.QueryAsync("example.test", DnsRecordType.NS);
        Assert.AreEqual(DnsResponseCode.NoError, r2.ResponseCode);
        Assert.IsNotEmpty(r2.Answers);
        Assert.AreEqual(DnsRecordType.NS, r2.Answers[0].Type);

        // 3. StepCacheCount and ZoneCount are populated
        Assert.IsGreaterThanOrEqualTo(3, resolver.ZoneCount);
        Assert.IsGreaterThan(0, resolver.StepCacheCount);

        // 4. Remove(pattern) removes matching zone and its cached steps
        int removed = resolver.Remove(DnsNamePattern.Parse("*.example.test"));
        Assert.IsGreaterThan(0, removed);

        // 5. Clear() empties step caches and zones (except root)
        resolver.Clear();
        Assert.AreEqual(1, resolver.ZoneCount);
        Assert.AreEqual(0, resolver.StepCacheCount);
    }

    [TestMethod]
    public async Task RecursiveDnsClient_MultiThreaded_ZeroNetworkResolution()
    {
        var root = new FakeZone(".")
            .Add("stress. 3600 IN NS ns.stress.")
            .Add("ns.stress. 3600 IN A 192.0.2.2");
        var tld = new FakeZone("stress.")
            .Add("stress. 3600 IN NS ns.stress.");

        var authorities = new FakeAuthorities().Serve("192.0.2.1", root);

        const int zoneCount = 40;
        for (int z = 0; z < zoneCount; z++)
        {
            string ip = $"192.0.2.{10 + z}";
            tld.Add($"z{z}.stress. 3600 IN NS ns.z{z}.stress.")
               .Add($"ns.z{z}.stress. 3600 IN A {ip}");
            var child = new FakeZone($"z{z}.stress.")
                .Add($"z{z}.stress. 3600 IN NS ns.z{z}.stress.");
            for (int h = 0; h < 10; h++)
                child.Add($"h{h}.z{z}.stress. 300 IN A 10.0.{z}.{h + 1}");
            authorities.Serve(ip, child);
        }
        authorities.Serve("192.0.2.2", tld);

        var options = new RecursiveDnsClientOptions
        {
            TransportFactory = authorities.CreateTransport,
            StepCache = new DnsCacheOptions { MaxEntries = 5_000 },
            MaxZones = 30, // Force TrimZones under concurrency
        };
        options.RootServers.Add(new IPEndPoint(IPAddress.Parse("192.0.2.1"), 53));

        await using var resolver = new RecursiveDnsClient(options);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        var errors = new ConcurrentQueue<Exception>();

        Task[] workers = new Task[8];
        for (int w = 0; w < workers.Length; w++)
        {
            int workerId = w;
            workers[w] = Task.Run(async () =>
            {
                var rng = new Random(2000 + workerId);
                try
                {
                    while (!cts.IsCancellationRequested)
                    {
                        int z = rng.Next(zoneCount);
                        int h = rng.Next(10);
                        DnsMessage resp = await resolver.QueryAsync($"h{h}.z{z}.stress", DnsRecordType.A);
                        if (resp.ResponseCode != DnsResponseCode.NoError || resp.Answers.Count != 1)
                            throw new InvalidOperationException($"Unexpected response for h{h}.z{z}.stress: {resp.ResponseCode}");
                        string expected = $"10.0.{z}.{h + 1}";
                        string actual = ((ARecordData)resp.Answers[0].Data).Address.ToString();
                        if (actual != expected)
                            throw new InvalidOperationException($"IP mismatch: expected {expected}, got {actual}");
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    errors.Enqueue(ex);
                }
            });
        }

        Task flusher = Task.Run(async () =>
        {
            int tick = 0;
            try
            {
                while (!cts.IsCancellationRequested)
                {
                    tick++;
                    if (tick % 4 == 0) resolver.Remove(DnsNamePattern.Parse($"*.z{tick % zoneCount}.stress"));
                    await Task.Delay(50, cts.Token);
                }
            }
            catch (OperationCanceledException) { }
            catch (Exception ex) { errors.Enqueue(ex); }
        });

        await Task.WhenAll([.. workers, flusher]);
        Assert.IsTrue(errors.IsEmpty, $"Concurrent resolver errors: {string.Join("; ", errors.Take(3))}");
        Assert.IsGreaterThan(0L, resolver.Requests);
    }

    // =========================================================================
    // DnsEmergencyCache — Delegations, Answers & Multi-Threaded Test
    // =========================================================================

    [TestMethod]
    public void DnsEmergencyCache_DelegationsAndAnswers_MultiThreaded()
    {
        var opts = new DnsEmergencyOptions { Enabled = true, Level = DnsEmergencyOptions.AllLevels };
        var cache = new DnsEmergencyCache(opts);

        // Unit verification of levels & TryFindDelegation
        cache.StoreDelegation(
            DnsName.Parse("com"),
            DnsName.Root,
            [DnsName.Parse("a.gtld-servers.net")],
            [new IPEndPoint(IPAddress.Parse("192.5.6.30"), 53)]);
        cache.StoreDelegation(
            DnsName.Parse("example.com"),
            DnsName.Parse("com"),
            [DnsName.Parse("ns1.example.com"), DnsName.Parse("ns2.example.com")],
            [new IPEndPoint(IPAddress.Parse("198.51.100.1"), 53), new IPEndPoint(IPAddress.Parse("2001:db8::1"), 53)]);

        Assert.AreEqual(2, cache.DelegationCount);
        Assert.IsTrue(cache.TryFindDelegation(DnsName.Parse("www.example.com"), DnsName.Root, out DnsName foundZone, out DnsEmergencyDelegation? del));
        Assert.AreEqual(DnsName.Parse("example.com"), foundZone);
        Assert.AreEqual(2, del.Depth);
        Assert.HasCount(2, del.NameServers);
        Assert.HasCount(2, del.Addresses);

        // Restrict to Level 1 and ApplyOptions -> example.com (depth 2) must be pruned
        opts.Level = 1;
        cache.ApplyOptions();
        Assert.AreEqual(1, cache.DelegationCount);
        Assert.IsFalse(cache.TryGetDelegation(DnsName.Parse("example.com"), out _));
        Assert.IsTrue(cache.TryGetDelegation(DnsName.Parse("com"), out _));

        // Re-enable AllLevels for multi-threaded stress
        opts.Level = DnsEmergencyOptions.AllLevels;
        var errors = new ConcurrentQueue<Exception>();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));

        Task[] workers = new Task[8];
        for (int w = 0; w < workers.Length; w++)
        {
            int workerId = w;
            workers[w] = Task.Run(() =>
            {
                var rng = new Random(3000 + workerId);
                byte[] respBuf = new byte[4096];
                try
                {
                    while (!cts.IsCancellationRequested)
                    {
                        int id = rng.Next(200);
                        DnsName zone = DnsName.Parse($"z{id}.example.com");
                        DnsName parent = DnsName.Parse("example.com");
                        byte partition = (byte)(1 + (id % 3));

                        if (rng.Next(2) == 0)
                        {
                            cache.StoreDelegation(
                                zone,
                                parent,
                                [DnsName.Parse($"ns1.z{id}.example.com")],
                                [new IPEndPoint(IPAddress.Parse($"10.1.{id % 250}.1"), 53)]);
                        }
                        else if (cache.TryFindDelegation(DnsName.Parse($"www.z{id}.example.com"), DnsName.Root, out DnsName fz, out DnsEmergencyDelegation? fd))
                        {
                            if (fd.Addresses.Length == 0 || fd.NameServers.Length == 0)
                                throw new InvalidOperationException($"Empty delegation returned for {fz}");
                        }

                        byte[] q = MakeQuery($"host{id}.example.com", id: (ushort)(id + 1));
                        DnsMessage msg = DnsMessage.CreateResponse(DnsMessage.Parse(q), DnsResponseCode.NoError);
                        msg.Answers.Add(new DnsRecord(DnsName.Parse($"host{id}.example.com"), 300, new ARecordData(IPAddress.Parse($"10.2.{id % 250}.1"))));
                        byte[] ans = msg.ToArray();
                        cache.StoreAnswer(partition, q, ans);
                        int len = cache.TryGetAnswer(partition, q, respBuf);
                        if (len > 0)
                        {
                            DnsMessage got = DnsMessage.Parse(respBuf.AsSpan(0, len));
                            if (got.Id != (ushort)(id + 1) || got.Answers[0].Ttl > DnsEmergencyCache.AnswerTtl)
                                throw new InvalidOperationException("Corrupt emergency answer.");
                        }
                    }
                }
                catch (Exception ex)
                {
                    errors.Enqueue(ex);
                }
            });
        }

        Task.WaitAll(workers);
        Assert.IsTrue(errors.IsEmpty, $"EmergencyCache errors: {string.Join("; ", errors.Take(3))}");
        cache.Clear();
        Assert.AreEqual(0, cache.DelegationCount);
        Assert.AreEqual(0, cache.AnswerCount);
    }

    // =========================================================================
    // DnssecValidator — Key Cache & Multi-Threaded Test
    // =========================================================================

    [TestMethod]
    public async Task DnssecValidator_MultiThreaded_SignedZones()
    {
        using var rootKey = DnssecSigningKey.Generate(DnssecAlgorithm.EcdsaP256Sha256, keySigningKey: true);
        using var tldKey = DnssecSigningKey.Generate(DnssecAlgorithm.EcdsaP256Sha256, keySigningKey: true);
        using var leafKey = DnssecSigningKey.Generate(DnssecAlgorithm.EcdsaP256Sha256, keySigningKey: true);

        var leaf = new FakeZone("secure.test.", leafKey)
            .Add("secure.test. 3600 IN NS ns.secure.test.")
            .Add("www.secure.test. 3600 IN A 203.0.113.7");
        var tld = new FakeZone("test.", tldKey)
            .Add("test. 3600 IN NS ns.test.")
            .Add("secure.test. 3600 IN NS ns.secure.test.")
            .Add("ns.secure.test. 3600 IN A 192.0.2.3")
            .AddDs(leaf);
        var root = new FakeZone(".", rootKey)
            .Add("test. 3600 IN NS ns.test.")
            .Add("ns.test. 3600 IN A 192.0.2.2")
            .AddDs(tld);

        var authorities = new FakeAuthorities()
            .Serve("192.0.2.1", root)
            .Serve("192.0.2.2", tld)
            .Serve("192.0.2.3", leaf);

        var options = new RecursiveDnsClientOptions
        {
            TransportFactory = authorities.CreateTransport,
            StepCache = new DnsCacheOptions { MaxEntries = 1000 },
        };
        options.RootServers.Add(new IPEndPoint(IPAddress.Parse("192.0.2.1"), 53));

        await using var resolver = new RecursiveDnsClient(options);
        DsRecordData rootAnchor = Dnssec.CreateDs(DnsName.Root, rootKey.PublicKey);
        var validator = new DnssecValidator(resolver, [rootAnchor]);

        var errors = new ConcurrentQueue<Exception>();
        Task[] workers = Enumerable.Range(0, 8).Select(_ => Task.Run(async () =>
        {
            try
            {
                for (int i = 0; i < 20; i++)
                {
                    DnssecResult result = await validator.QueryAsync("www.secure.test", DnsRecordType.A);
                    if (result.Status != DnssecStatus.Secure)
                        throw new InvalidOperationException($"Expected Secure, got {result.Status}: {result.Reason}");
                }
            }
            catch (Exception ex) { errors.Enqueue(ex); }
        })).ToArray();

        await Task.WhenAll(workers);
        Assert.IsTrue(errors.IsEmpty, $"DNSSEC errors: {string.Join("; ", errors.Take(3))}");
        Assert.AreEqual(3, validator.CachedKeyCount);
        validator.ClearCache();
        Assert.AreEqual(0, validator.CachedKeyCount);
    }
}
