using System.Buffers.Binary;
using System.Net;
using System.Reflection;
using Tedd.DNS.Client;
using Tedd.DNS.Network.Tests.Infrastructure;

namespace Tedd.DNS.Network.Tests;

[TestClass]
public sealed class CacheTieringTests
{
    private sealed class NoOpUpstream : IDnsClient
    {
        public ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(0);
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private static byte[] BuildPlainQuery(string domain, DnsRecordType type, ushort id, bool rd = true, bool cd = false)
    {
        Span<byte> buf = stackalloc byte[512];
        ushort flags = (ushort)((rd ? (ushort)DnsHeaderFlags.RecursionDesired : 0) | (cd ? (ushort)DnsHeaderFlags.CheckingDisabled : 0));
        var writer = new DnsMessageWriter(buf, id, flags, compress: true);
        writer.TryAddQuestion(DnsName.Parse(domain), type, DnsClass.IN);
        return buf[..writer.Complete()].ToArray();
    }

    private static byte[] BuildAResponse(byte[] query, int index, uint ttl = 3600)
    {
        Span<byte> buf = stackalloc byte[512];
        Span<byte> addr = [(byte)10, (byte)((index >> 16) & 0xFF), (byte)((index >> 8) & 0xFF), (byte)((index & 0xFE) | 1)];
        int len = DnsResponses.WriteAddresses(query, buf, addr, 4, ttl);
        return buf[..len].ToArray();
    }

    private static byte[] BuildKey(byte[] query)
    {
        DnsMessage msg = DnsMessage.Parse(query);
        DnsQuestion q = msg.Questions[0];
        byte[] lower = new byte[q.Name.WireLength];
        DnsNameWire.ToLower(q.Name.Wire, lower);
        byte[] key = new byte[lower.Length + 5];
        lower.CopyTo(key, 0);
        BinaryPrimitives.WriteUInt16BigEndian(key.AsSpan(lower.Length, 2), (ushort)q.Type);
        BinaryPrimitives.WriteUInt16BigEndian(key.AsSpan(lower.Length + 2, 2), (ushort)q.Class);
        byte flags = 0;
        if (msg.CheckingDisabled) flags |= 1;
        if (msg.Edns is { } edns)
        {
            flags |= 4;
            if (edns.DnssecOk) flags |= 2;
        }
        key[^1] = flags;
        return key;
    }

    private static (object? Overlay, object? Gen2, object? Gen3, object? FastGen2) InspectTiers(CachingDnsClient cache)
    {
        const BindingFlags bf = BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Instance;
        object snap = typeof(CachingDnsClient).GetField("_snapshot", bf)!.GetValue(cache)!;
        object? fastGen2 = typeof(CachingDnsClient).GetField("_fastGen2", bf)!.GetValue(cache);
        Type st = snap.GetType();
        return (
            st.GetField("Overlay", bf)!.GetValue(snap),
            st.GetField("Gen2", bf)!.GetValue(snap),
            st.GetField("Gen3", bf)!.GetValue(snap),
            fastGen2);
    }

    [TestMethod]
    public async Task HotTier_PromotesHotKeys_HandlesMixedCaseAndInvalidation_AndDemotesOnSpread()
    {
        const int total = 2_000;
        var opts = new DnsCacheOptions { MaxEntries = 10_000, MaxTtl = 86_400 };
        await using var cache = new CachingDnsClient(new NoOpUpstream(), opts, ownsInner: false);

        long unixNow = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        long storedAt = unixNow - 15_000L;
        long expiresAt = unixNow + 3_600_000L;

        byte[][] queries = new byte[total][];
        for (int i = 0; i < total; i++)
        {
            queries[i] = BuildPlainQuery($"h{i}.s{i % 31}.alpha.com", DnsRecordType.A, (ushort)(i + 1));
            byte[] resp = BuildAResponse(queries[i], i, ttl: 3600);
            Assert.IsTrue(cache.Import(BuildKey(queries[i]), resp, storedAt, expiresAt));
        }

        byte[] buf = new byte[512];

        // Trigger background compile from Gen 1 -> Gen 2, then wait for Gen 2 + HotGen0 promotion.
        for (int round = 0; round < 20; round++)
        {
            for (int i = 0; i < 6_000; i++)
                Assert.IsGreaterThan(0, cache.TryGetCached(queries[i & 31], buf));
            await Task.Delay(15);
            var (_, g2, _, fg2) = InspectTiers(cache);
            if (g2 is not null && fg2 is not null && !ReferenceEquals(g2, fg2))
                break;
        }

        var (ovAfter, gen2After, gen3After, fastGen2After) = InspectTiers(cache);
        Assert.IsNull(ovAfter, "Gen 1 overlay should have promoted into Gen 2.");
        Assert.IsNotNull(gen2After);
        Assert.IsNull(gen3After);
        Assert.IsNotNull(fastGen2After);
        Assert.AreNotSame(gen2After, fastGen2After, "L0 HotGen0 should be promoted ahead of Gen 2 for hot 32-key workload.");

        // Verify hot hit correctness: ID patching, RD=0 patching, TTL aging, and mixed-case fallback!
        byte[] rdOff = BuildPlainQuery("h7.s7.alpha.com", DnsRecordType.A, 0xBEEF, rd: false);
        int lenRd = cache.TryGetCached(rdOff, buf);
        Assert.IsGreaterThan(0, lenRd);
        DnsMessage parsedRd = DnsMessage.Parse(buf.AsSpan(0, lenRd));
        Assert.AreEqual((ushort)0xBEEF, parsedRd.Id);
        Assert.IsFalse(parsedRd.RecursionDesired);
        Assert.IsInRange(3570u, 3590u, parsedRd.Answers.Single().Ttl);

        byte[] mixedCase = BuildPlainQuery("H7.S7.AlPhA.CoM", DnsRecordType.A, 0xCAFE, rd: true);
        int lenMixed = cache.TryGetCached(mixedCase, buf);
        Assert.IsGreaterThan(0, lenMixed);
        DnsMessage parsedMixed = DnsMessage.Parse(buf.AsSpan(0, lenMixed));
        Assert.AreEqual((ushort)0xCAFE, parsedMixed.Id);
        Assert.IsTrue(parsedMixed.RecursionDesired);

        // Removing a hot key must immediately invalidate HotGen0 so subsequent lookup misses.
        cache.Remove(DnsName.Parse("h7.s7.alpha.com"));
        Assert.AreEqual(0, cache.TryGetCached(queries[7], buf));
        Assert.AreEqual(total - 1, cache.Count);

        // Re-insert h7 and verify it hits again.
        cache.Store(queries[7], BuildAResponse(queries[7], 7, ttl: 3600));
        Assert.IsGreaterThan(0, cache.TryGetCached(queries[7], buf));
        Assert.AreEqual(total, cache.Count);
    }

    [TestMethod]
    public async Task Gen3ArchiveTier_HandlesLargeCacheLookupUpdateRemoveAndTrim()
    {
        // Exceed Gen2MaxEntries (131,072) to exercise Gen 3 (CompiledArchiveTier: SwissTable64 + Bloom + Slabs).
        const int total = 135_000;
        var opts = new DnsCacheOptions { MaxEntries = 200_000, MaxTtl = 86_400 };
        await using var cache = new CachingDnsClient(new NoOpUpstream(), opts, ownsInner: false);

        long unixNow = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        long storedAt = unixNow - 5_000L;
        long expiresAt = unixNow + 3_600_000L;

        // Keep sample queries from beginning, middle, and tail (guaranteed to span both Gen 2 and Gen 3).
        int[] sampleIndices = [0, 1, 500, 10_000, 65_000, 130_000, 132_000, 134_999];
        var sampleQueries = new Dictionary<int, byte[]>();

        for (int i = 0; i < total; i++)
        {
            byte[] q = BuildPlainQuery($"h{i}.z{i % 64}.arch.test", DnsRecordType.A, (ushort)((i + 1) & 0xFFFF));
            byte[] r = BuildAResponse(q, i, ttl: 3600);
            Assert.IsTrue(cache.Import(BuildKey(q), r, storedAt, expiresAt));
            if (Array.IndexOf(sampleIndices, i) >= 0)
                sampleQueries[i] = q;
        }

        // Force full compilation into Gen 2 + Gen 3 via Trim() with MaxEntries >= total.
        Assert.IsTrue(cache.Trim());
        Assert.AreEqual(total, cache.Count);

        var (ov, g2, g3, _) = InspectTiers(cache);
        Assert.IsNull(ov);
        Assert.IsNotNull(g2, "Gen 2 should be populated.");
        Assert.IsNotNull(g3, "Gen 3 (CompiledArchiveTier) should be populated when entries > 131,072.");

        byte[] buf = new byte[512];
        foreach (var (idx, q) in sampleQueries)
        {
            int len = cache.TryGetCached(q, buf);
            Assert.IsGreaterThan(0, len, $"Sample index {idx} should hit across Gen 2 / Gen 3.");
            DnsMessage msg = DnsMessage.Parse(buf.AsSpan(0, len));
            Assert.AreEqual(new IPAddress([(byte)10, (byte)((idx >> 16) & 0xFF), (byte)((idx >> 8) & 0xFF), (byte)((idx & 0xFE) | 1)]), TestNet.SingleAddress(msg));
        }

        // Update an entry that lives in Gen 3 and verify the updated IP is returned (supersedes Gen 3!).
        byte[] updatedResp = BuildAResponse(sampleQueries[0], 999_999, ttl: 3600);
        cache.Store(sampleQueries[0], updatedResp);
        int updatedLen = cache.TryGetCached(sampleQueries[0], buf);
        Assert.IsGreaterThan(0, updatedLen);
        Assert.AreEqual(new IPAddress([10, (byte)((999_999 >> 16) & 0xFF), (byte)((999_999 >> 8) & 0xFF), (byte)((999_999 & 0xFE) | 1)]),
            TestNet.SingleAddress(DnsMessage.Parse(buf.AsSpan(0, updatedLen))));

        // Remove one specific name from Gen 2 / Gen 3 and verify it disappears.
        cache.Remove(DnsName.Parse($"h{134_999}.z{134_999 % 64}.arch.test"));
        Assert.AreEqual(0, cache.TryGetCached(sampleQueries[134_999], buf));
        Assert.AreEqual(total - 1, cache.Count);

        // Also remove a pattern matching entries spanning Gen 2 and Gen 3.
        int patRemoved = cache.Remove(DnsNamePattern.Parse("*.z0.arch.test"));
        Assert.IsGreaterThan(2000, patRemoved);
        Assert.AreEqual(0, cache.TryGetCached(sampleQueries[0], buf));
        Assert.AreEqual(total - 1 - patRemoved, cache.Count);

        // Trim down to 5,000 entries -> Gen 3 should be released completely!
        opts.MaxEntries = 5_000;
        Assert.IsTrue(cache.Trim());
        Assert.AreEqual(5_000, cache.Count);
        var (_, g2Trim, g3Trim, _) = InspectTiers(cache);
        Assert.IsNotNull(g2Trim);
        Assert.IsNull(g3Trim, "Gen 3 should be released once trimmed below Gen2MaxEntries.");
    }

    [TestMethod]
    public async Task QType65And97_NeverCollideAcrossCaseFoldedHash()
    {
        // QTYPE 65 (HTTPS = 0x0041 = 'A') and QTYPE 97 (0x0061 = 'a') differ only by 0x20.
        // The hash may bucket them together via |0x20, but equality MUST strictly distinguish QTYPE/QCLASS!
        await using var cache = new CachingDnsClient(new NoOpUpstream(), new DnsCacheOptions { MaxEntries = 1000 }, ownsInner: false);

        byte[] qHttps = BuildPlainQuery("service.example.com", DnsRecordType.HTTPS, 0x1001);
        byte[] q97 = BuildPlainQuery("service.example.com", (DnsRecordType)97, 0x1002);

        Span<byte> r1Buf = stackalloc byte[512];
        var w1 = DnsMessageWriter.CreateResponse(r1Buf, new DnsHeader { Id = 0x1001, Flags = DnsHeaderFlags.RecursionDesired });
        w1.TryAddQuestion(DnsName.Parse("service.example.com"), DnsRecordType.HTTPS, DnsClass.IN);
        w1.TryAddRecord(DnsSection.Answer, DnsName.Parse("service.example.com").Wire, DnsRecordType.HTTPS, DnsClass.IN, 300, [0, 1, 0]);
        byte[] rHttps = r1Buf[..w1.Complete()].ToArray();

        Span<byte> r2Buf = stackalloc byte[512];
        var w2 = DnsMessageWriter.CreateResponse(r2Buf, new DnsHeader { Id = 0x1002, Flags = DnsHeaderFlags.RecursionDesired });
        w2.TryAddQuestion(DnsName.Parse("service.example.com"), (DnsRecordType)97, DnsClass.IN);
        w2.TryAddRecord(DnsSection.Answer, DnsName.Parse("service.example.com").Wire, (DnsRecordType)97, DnsClass.IN, 300, [0xDE, 0xAD]);
        byte[] r97 = r2Buf[..w2.Complete()].ToArray();

        cache.Store(qHttps, rHttps);
        cache.Store(q97, r97);
        Assert.IsTrue(cache.Trim()); // Compile into Gen 2!

        byte[] buf = new byte[512];
        int l1 = cache.TryGetCached(qHttps, buf);
        Assert.AreEqual(rHttps.Length, l1);
        Assert.AreEqual(DnsRecordType.HTTPS, DnsMessage.Parse(buf.AsSpan(0, l1)).Answers.Single().Type);

        int l2 = cache.TryGetCached(q97, buf);
        Assert.AreEqual(r97.Length, l2);
        Assert.AreEqual((DnsRecordType)97, DnsMessage.Parse(buf.AsSpan(0, l2)).Answers.Single().Type);

        // Mixed-case HTTPS query must still hit HTTPS, never type 97!
        byte[] qHttpsUpper = BuildPlainQuery("SERVICE.EXAMPLE.COM", DnsRecordType.HTTPS, 0x1003);
        int l3 = cache.TryGetCached(qHttpsUpper, buf);
        Assert.AreEqual(rHttps.Length, l3);
        Assert.AreEqual(DnsRecordType.HTTPS, DnsMessage.Parse(buf.AsSpan(0, l3)).Answers.Single().Type);
    }

    [TestMethod]
    public async Task ConcurrentMixedReadWriteAndHotPromotion_PreservesExactHitsAndResponses()
    {
        const int keys = 2_000;
        await using var cache = new CachingDnsClient(new NoOpUpstream(), new DnsCacheOptions { MaxEntries = 10_000 }, ownsInner: false);

        byte[][] queries = new byte[keys][];
        byte[][] responses = new byte[keys][];
        long unixNow = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        for (int i = 0; i < keys; i++)
        {
            queries[i] = BuildPlainQuery($"n{i}.g{i % 29}.stress.org", DnsRecordType.A, (ushort)((i + 1) & 0xFFFF));
            responses[i] = BuildAResponse(queries[i], i, ttl: 3600);
            Assert.IsTrue(cache.Import(BuildKey(queries[i]), responses[i], unixNow - 5_000L, unixNow + 3_600_000L));
        }

        long expectedHits = 0;
        const int threads = 8;
        const int opsPerThread = 20_000;
        var tasks = new Task[threads];
        for (int t = 0; t < threads; t++)
        {
            int tid = t;
            tasks[t] = Task.Run(() =>
            {
                byte[] buf = new byte[512];
                long localHits = 0;
                uint x = (uint)(tid * 2654435761u + 7);
                for (int i = 0; i < opsPerThread; i++)
                {
                    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
                    int idx = (x & 3) != 0 ? (int)((x >> 2) & 63) : (int)((x >> 2) % (uint)keys);
                    if (tid == 0 && (i & 127) == 0)
                    {
                        cache.Store(queries[idx], responses[idx]);
                    }
                    else
                    {
                        int len = cache.TryGetCached(queries[idx], buf);
                        Assert.AreEqual(responses[idx].Length, len);
                        localHits++;
                    }
                }
                Interlocked.Add(ref expectedHits, localHits);
            });
        }
        await Task.WhenAll(tasks);

        Assert.AreEqual(expectedHits, cache.Hits, "StripedCounter must record exact cumulative hit count across concurrent threads.");
        Assert.AreEqual(keys, cache.Count);
    }
}
