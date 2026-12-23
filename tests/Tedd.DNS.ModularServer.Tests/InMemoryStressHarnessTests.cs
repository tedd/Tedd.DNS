using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Runtime.CompilerServices;
using Tedd.DNS.Network.Tests.Infrastructure;

namespace Tedd.DNS.ModularServer.Tests;

/// <summary>
/// Zero-network multi-threaded stress tests for <see cref="CachingDnsClient"/>, <see cref="RecursiveDnsClient"/>,
/// <see cref="DnsEmergencyCache"/>, and <see cref="ModularDnsServer"/>.
/// <para>
/// Runs for 2 seconds by default so it executes quickly in normal test runs. For extended performance forensics
/// (e.g. a 10-minute soak with dotnet-counters / dotnet-trace / dotMemory), set environment variables:
/// <c>TEDD_DNS_STRESS_SECONDS=600</c>, <c>TEDD_DNS_STRESS_THREADS=16</c>,
/// <c>TEDD_DNS_STRESS_MAX_ENTRIES=200000</c>, <c>TEDD_DNS_STRESS_DOMAINS=400000</c>.
/// </para>
/// </summary>
[TestClass]
[DoNotParallelize] // Loads each processor: tests with a time limit fail beside it.
public sealed class InMemoryStressHarnessTests
{
    public TestContext TestContext { get; set; } = null!;

    private static int GetEnvInt(string name, int defaultValue, int min = 1)
    {
        string? raw = Environment.GetEnvironmentVariable(name);
        return int.TryParse(raw, out int value) && value >= min ? value : defaultValue;
    }

    /// <summary>
    /// Ultra-fast zero-allocation in-memory upstream <see cref="IDnsClient"/> that turns any standard single-question
    /// query into a valid wire-format A response without parsing into <see cref="DnsMessage"/> objects.
    /// Keeps CPU pressure focused on the cache, locking, and memory stores rather than DNS parsing.
    /// </summary>
    private sealed class ZeroAllocWireUpstream(uint ttl = 60) : IDnsClient
    {
        private readonly uint _ttlBe = BitConverter.IsLittleEndian ? BinaryPrimitives.ReverseEndianness(ttl) : ttl;
        private long _queries;

        public long Queries => Interlocked.Read(ref _queries);

        public ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _queries);
            ReadOnlySpan<byte> q = query.Span;
            Span<byte> r = responseBuffer.Span;

            // Find end of QNAME + QTYPE + QCLASS (standard 1-question query).
            int pos = DnsHeader.Size;
            while (pos < q.Length && q[pos] != 0)
                pos += 1 + q[pos];
            int questionEnd = pos + 1 + 4; // root 0 + QTYPE(2) + QCLASS(2)
            if (questionEnd > q.Length || questionEnd + 16 > r.Length)
                return ValueTask.FromResult(0);

            q[..questionEnd].CopyTo(r);
            // Set QR=1, RA=1, RCODE=0, ANCOUNT=1, NSCOUNT=0, ARCOUNT=0.
            r[2] = (byte)(r[2] | 0x80);
            r[3] = (byte)((r[3] & 0x70) | 0x80);
            r[6] = 0; r[7] = 1;
            r[8] = 0; r[9] = 0;
            r[10] = 0; r[11] = 0;

            // Append compressed pointer answer: 0xC0 0x0C, TYPE=A(1), CLASS=IN(1), TTL, RDLEN=4, IPv4(10.0.x.y).
            int a = questionEnd;
            r[a] = 0xC0; r[a + 1] = 0x0C;
            r[a + 2] = 0; r[a + 3] = 1;
            r[a + 4] = 0; r[a + 5] = 1;
            Unsafe.WriteUnaligned(ref r[a + 6], _ttlBe);
            r[a + 10] = 0; r[a + 11] = 4;
            r[a + 12] = 10; r[a + 13] = 0; r[a + 14] = (byte)(questionEnd & 0xFF); r[a + 15] = r[1];

            return ValueTask.FromResult(a + 16);
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private static byte[][] BuildQueryCorpus(int count, int zones = 100)
    {
        var corpus = new byte[count][];
        for (int i = 0; i < count; i++)
        {
            DnsMessage q = DnsMessage.CreateQuery($"h{i}.z{i % zones}.stress.test", DnsRecordType.A, edns: false);
            q.Id = (ushort)(i + 1);
            corpus[i] = q.ToArray();
        }
        return corpus;
    }

    [TestMethod]
    public async Task Stress_CachingClientAndEmergency_ZeroNetwork()
    {
        int durationSec = GetEnvInt("TEDD_DNS_STRESS_SECONDS", 2);
        int threads = GetEnvInt("TEDD_DNS_STRESS_THREADS", Math.Clamp(Environment.ProcessorCount, 4, 16));
        int maxEntries = GetEnvInt("TEDD_DNS_STRESS_MAX_ENTRIES", 10_000);
        int domainCount = GetEnvInt("TEDD_DNS_STRESS_DOMAINS", 20_000);
        int hotCount = Math.Max(1, Math.Min(maxEntries / 2, domainCount / 5));

        byte[][] corpus = BuildQueryCorpus(domainCount);
        var upstream = new ZeroAllocWireUpstream(ttl: 30);
        var emergency = new DnsEmergencyCache(new DnsEmergencyOptions { Enabled = true, Level = DnsEmergencyOptions.AllLevels });
        var emergencyClient = new EmergencyDnsClient(upstream, emergency, partition: 1, ownsInner: false);
        var cacheOptions = new DnsCacheOptions
        {
            MaxEntries = maxEntries,
            StaleSeconds = 60,
            QuickReplyStaleSeconds = 15,
            RefreshAgeSeconds = 10,
            KeepFreshCount = 100,
            CleanupSeconds = 2,
        };
        await using var cache = new CachingDnsClient(emergencyClient, cacheOptions, ownsInner: false);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(durationSec));
        var errors = new ConcurrentQueue<Exception>();
        long totalOps = 0;

        int gen0Start = GC.CollectionCount(0);
        int gen1Start = GC.CollectionCount(1);
        int gen2Start = GC.CollectionCount(2);
        long allocStart = GC.GetTotalAllocatedBytes(precise: false);
        var sw = Stopwatch.StartNew();

        Task[] workers = new Task[threads];
        for (int w = 0; w < threads; w++)
        {
            int workerId = w;
            workers[w] = Task.Run(async () =>
            {
                var rng = new Random(10_000 + workerId);
                byte[] buf = new byte[512];
                long localOps = 0;
                try
                {
                    while (!cts.IsCancellationRequested)
                    {
                        // 80% hot-set lookups (cache hits), 20% cold churn (misses + evictions + compaction).
                        int idx = rng.Next(5) < 4 ? rng.Next(hotCount) : rng.Next(domainCount);
                        byte[] q = corpus[idx];
                        int len = await cache.QueryAsync(q, buf, CancellationToken.None).ConfigureAwait(false);
                        if (len < DnsHeader.Size || buf[0] != q[0] || buf[1] != q[1])
                            throw new InvalidOperationException($"Invalid response len={len} for idx={idx}");
                        localOps++;
                        if ((localOps & 0xFFF) == 0) Interlocked.Add(ref totalOps, 4096);
                    }
                    Interlocked.Add(ref totalOps, localOps & 0xFFF);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    errors.Enqueue(ex);
                }
            });
        }

        // Periodic maintenance + live forensics reporter
        Task reporter = Task.Run(async () =>
        {
            int reportIntervalMs = durationSec >= 30 ? 10_000 : 1_000;
            int tick = 0;
            try
            {
                while (!cts.IsCancellationRequested)
                {
                    await Task.Delay(reportIntervalMs, cts.Token).ConfigureAwait(false);
                    tick++;
                    cache.RefreshPopular();
                    if (tick % 5 == 0) cache.Remove(DnsNamePattern.Parse($"*.z{tick % 100}.stress.test"));

                    double secs = Math.Max(0.001, sw.Elapsed.TotalSeconds);
                    long ops = Volatile.Read(ref totalOps);
                    long allocBytes = GC.GetTotalAllocatedBytes(precise: false) - allocStart;
                    TestContext.WriteLine(
                        $"[CacheStress {secs:F1}s] ops={ops:N0} ({ops / secs:N0}/s) hits={cache.Hits:N0} misses={cache.Misses:N0} " +
                        $"entries={cache.Count:N0} emergAns={emergency.AnswerCount:N0} " +
                        $"GC={GC.CollectionCount(0) - gen0Start}/{GC.CollectionCount(1) - gen1Start}/{GC.CollectionCount(2) - gen2Start} " +
                        $"alloc={allocBytes / (1024.0 * 1024.0):F1}MB ({(ops > 0 ? (double)allocBytes / ops : 0):F1} B/op) " +
                        $"heap={GC.GetTotalMemory(false) / (1024.0 * 1024.0):F1}MB");
                }
            }
            catch (OperationCanceledException) { }
            catch (Exception ex) { errors.Enqueue(ex); }
        });

        await Task.WhenAll([.. workers, reporter]);
        Assert.IsTrue(errors.IsEmpty, $"Stress errors: {string.Join("; ", errors.Take(3))}");
        Assert.IsGreaterThan(0L, totalOps);
    }

    [TestMethod]
    public async Task Stress_ModularDnsServer_FullPipeline_ZeroNetwork()
    {
        int durationSec = GetEnvInt("TEDD_DNS_STRESS_SECONDS", 2);
        int threads = GetEnvInt("TEDD_DNS_STRESS_THREADS", Math.Clamp(Environment.ProcessorCount, 4, 16));

        // Build an in-memory synthetic DNS tree (root -> stress -> 30 child zones) with zero network sockets.
        var root = new FakeZone(".")
            .Add("stress. 3600 IN NS ns.stress.")
            .Add("ns.stress. 3600 IN A 192.0.2.2");
        var tld = new FakeZone("stress.")
            .Add("stress. 3600 IN NS ns.stress.");
        var authorities = new FakeAuthorities().Serve("192.0.2.1", root);

        const int zoneCount = 30;
        const int hostsPerZone = 20;
        for (int z = 0; z < zoneCount; z++)
        {
            string ip = $"192.0.2.{10 + z}";
            tld.Add($"z{z}.stress. 3600 IN NS ns.z{z}.stress.")
               .Add($"ns.z{z}.stress. 3600 IN A {ip}");
            var child = new FakeZone($"z{z}.stress.")
                .Add($"z{z}.stress. 3600 IN NS ns.z{z}.stress.");
            for (int h = 0; h < hostsPerZone; h++)
                child.Add($"h{h}.z{z}.stress. 300 IN A 10.10.{z}.{h + 1}");
            authorities.Serve(ip, child);
        }
        authorities.Serve("192.0.2.2", tld);

        var io = new MemoryIoModule();
        await io.SetConfigAsync(DnsConfigKeys.Resolution, DnsConfigKeys.ResolutionRecursive);
        await io.SetConfigAsync(DnsConfigKeys.RootServers, "192.0.2.1");
        await io.SetConfigAsync(DnsConfigKeys.CacheMaxEntries, "50000");
        await io.SetConfigAsync(DnsConfigKeys.EmergencyEnabled, "true");
        await io.SetConfigAsync(DnsConfigKeys.EmergencyLevel, DnsConfigKeys.EmergencyLevelAll);
        await io.SetConfigAsync(DnsConfigKeys.LogEnabled, "false");
        await ModularDnsServer.InstallDefaultScriptAsync(io);

        var serverOptions = new ModularDnsServerOptions
        {
            StartListeners = false,
            RecursionTransportFactory = authorities.CreateTransport,
        };
        await using var server = new ModularDnsServer(io, serverOptions);
        await server.StartAsync();

        // Pre-build wire queries for every host in the synthetic tree
        byte[][] corpus = new byte[zoneCount * hostsPerZone][];
        for (int z = 0; z < zoneCount; z++)
            for (int h = 0; h < hostsPerZone; h++)
            {
                int i = z * hostsPerZone + h;
                DnsMessage q = DnsMessage.CreateQuery($"h{h}.z{z}.stress", DnsRecordType.A, edns: false);
                q.Id = (ushort)(i + 1);
                corpus[i] = q.ToArray();
            }

        var remote = new NetEndPoint(NetAddress.Parse("127.0.0.1"), 54321);
        var local = new NetEndPoint(NetAddress.Parse("127.0.0.1"), 53);
        DnsRequestContext context = DnsRequestContext.Create(remote, local, DnsTransportProtocol.Udp);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(durationSec));
        var errors = new ConcurrentQueue<Exception>();
        long totalOps = 0;
        var sw = Stopwatch.StartNew();

        Task[] workers = new Task[threads];
        for (int w = 0; w < threads; w++)
        {
            int workerId = w;
            workers[w] = Task.Run(async () =>
            {
                var rng = new Random(20_000 + workerId);
                byte[] reqBuf = new byte[512];
                byte[] respBuf = new byte[4096];
                long localOps = 0;
                try
                {
                    while (!cts.IsCancellationRequested)
                    {
                        byte[] q = corpus[rng.Next(corpus.Length)];
                        q.CopyTo(reqBuf, 0);
                        int len = await server.HandleAsync(context, reqBuf.AsMemory(0, q.Length), respBuf, CancellationToken.None).ConfigureAwait(false);
                        if (len < DnsHeader.Size || respBuf[0] != q[0] || respBuf[1] != q[1])
                            throw new InvalidOperationException($"Invalid server response len={len}");
                        localOps++;
                        if ((localOps & 0x3FF) == 0) Interlocked.Add(ref totalOps, 1024);
                    }
                    Interlocked.Add(ref totalOps, localOps & 0x3FF);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    errors.Enqueue(ex);
                }
            });
        }

        await Task.WhenAll(workers);
        ModularServerStatistics stats = server.GetStatistics();
        double secs = Math.Max(0.001, sw.Elapsed.TotalSeconds);
        TestContext.WriteLine(
            $"[ServerStress {secs:F1}s] ops={totalOps:N0} ({totalOps / secs:N0}/s) " +
            $"cacheEntries={stats.CacheEntries:N0} hits={stats.CacheHits:N0} misses={stats.CacheMisses:N0} " +
            $"zones={stats.RecursionZones:N0} stepCache={stats.StepCacheEntries:N0} " +
            $"emergDel={server.Emergency.DelegationCount:N0} emergAns={server.Emergency.AnswerCount:N0}");

        Assert.IsTrue(errors.IsEmpty, $"Server stress errors: {string.Join("; ", errors.Take(3))}");
        Assert.IsGreaterThan(0L, totalOps);
        Assert.AreEqual(0L, stats.ScriptErrors);
    }
}
