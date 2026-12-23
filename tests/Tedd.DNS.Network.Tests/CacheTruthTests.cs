using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text;

namespace Tedd.DNS.Network.Tests;

/// <summary>
/// Exhaustive ground-truth correctness, differential oracle, boundary, adversarial wire,
/// multi-tier, dynamic mutation, and linearizability tests for <see cref="CachingDnsClient"/>.
/// </summary>
[TestClass]
[DoNotParallelize] // Compares cache states that change with the clock.
public sealed class CacheTruthTests
{
    public TestContext TestContext { get; set; } = null!;

    // =========================================================================
    // Test Infrastructure & Independent Oracle Helpers
    // =========================================================================

    private sealed class ManualClock : TimeProvider
    {
        private long _milliseconds = 10_000_000;
        private DateTimeOffset _utc = new(2026, 6, 1, 12, 0, 0, TimeSpan.Zero);

        public override long TimestampFrequency => 1000;
        public override long GetTimestamp() => Interlocked.Read(ref _milliseconds);
        public override DateTimeOffset GetUtcNow() => _utc.AddMilliseconds(Interlocked.Read(ref _milliseconds) - 10_000_000);

        public void AdvanceMs(long ms) => Interlocked.Add(ref _milliseconds, ms);
        public void Advance(TimeSpan ts) => AdvanceMs((long)ts.TotalMilliseconds);
    }

    private sealed class RecordingUpstream : IDnsClient
    {
        private int _calls;
        public int Calls => Volatile.Read(ref _calls);
        public ConcurrentQueue<byte[]> Queries { get; } = new();
        public uint ResponseTtl { get; set; } = 3600;
        public byte LastOctetBase { get; set; } = 200;

        public ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
        {
            int c = Interlocked.Increment(ref _calls);
            Queries.Enqueue(query.ToArray());
            Span<byte> addr = [10, 99, (byte)((c >> 8) & 0xFF), (byte)((LastOctetBase + c) & 0xFF)];
            int len = DnsResponses.WriteAddresses(query.Span, responseBuffer.Span, addr, 4, ResponseTtl);
            return ValueTask.FromResult(len);
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class NoOpUpstream : IDnsClient
    {
        public ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(0);
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private static (object? Overlay, object? Gen2, object? Gen3, object? FastGen2, object? FastGen2WithMetrics) InspectTiers(CachingDnsClient cache)
    {
        const BindingFlags bf = BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Instance;
        object snap = typeof(CachingDnsClient).GetField("_snapshot", bf)!.GetValue(cache)!;
        object? fastGen2 = typeof(CachingDnsClient).GetField("_fastGen2", bf)!.GetValue(cache);
        object? fastGen2WithMetrics = typeof(CachingDnsClient).GetField("_fastGen2WithMetrics", bf)!.GetValue(cache);
        Type st = snap.GetType();
        return (
            st.GetField("Overlay", bf)!.GetValue(snap),
            st.GetField("Gen2", bf)!.GetValue(snap),
            st.GetField("Gen3", bf)!.GetValue(snap),
            fastGen2,
            fastGen2WithMetrics);
    }

    private static byte[] BuildQuery(
        string domain,
        DnsRecordType type = DnsRecordType.A,
        ushort id = 0x1234,
        bool rd = true,
        bool cd = false,
        bool edns = false,
        bool dnssecOk = false,
        DnsClass qclass = DnsClass.IN)
    {
        Span<byte> buf = stackalloc byte[512];
        ushort flags = (ushort)((rd ? (ushort)DnsHeaderFlags.RecursionDesired : 0)
            | (cd ? (ushort)DnsHeaderFlags.CheckingDisabled : 0));
        var writer = new DnsMessageWriter(buf, id, flags, compress: true);
        writer.TryAddQuestion(DnsName.Parse(domain), type, qclass);
        if (edns)
            writer.TryAddOpt(DnsEdns.DefaultUdpPayloadSize, dnssecOk: dnssecOk);
        return buf[..writer.Complete()].ToArray();
    }

    private static byte[] BuildRawWireQuery(
        byte[] wireName,
        ushort qtype,
        ushort qclass,
        ushort id = 0x1234,
        bool rd = true,
        bool cd = false,
        bool edns = false,
        bool dnssecOk = false,
        byte[]? extraOptRdata = null,
        byte[]? trailingGarbage = null)
    {
        int optLen = edns ? 11 + (extraOptRdata?.Length ?? 0) : 0;
        int trailLen = trailingGarbage?.Length ?? 0;
        byte[] pkt = new byte[12 + wireName.Length + 4 + optLen + trailLen];
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(0, 2), id);
        pkt[2] = (byte)(rd ? 0x01 : 0x00);
        pkt[3] = (byte)(cd ? 0x10 : 0x00);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(4, 2), 1); // QDCOUNT
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(10, 2), (ushort)(edns ? 1 : 0)); // ARCOUNT
        wireName.CopyTo(pkt, 12);
        int pos = 12 + wireName.Length;
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(pos, 2), qtype);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(pos + 2, 2), qclass);
        pos += 4;
        if (edns)
        {
            pkt[pos] = 0; // root owner
            BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(pos + 1, 2), (ushort)DnsRecordType.OPT);
            BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(pos + 3, 2), 1232);
            pkt[pos + 7] = (byte)(dnssecOk ? 0x80 : 0x00);
            ushort rdLen = (ushort)(extraOptRdata?.Length ?? 0);
            BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(pos + 9, 2), rdLen);
            if (extraOptRdata is { Length: > 0 })
                extraOptRdata.CopyTo(pkt, pos + 11);
            pos += optLen;
        }
        if (trailingGarbage is { Length: > 0 })
            trailingGarbage.CopyTo(pkt, pos);
        return pkt;
    }

    private static byte[] BuildRawWireResponse(
        byte[] wireName,
        ushort qtype,
        ushort qclass,
        byte[] rdata,
        uint ttl,
        ushort id = 0x1234,
        bool rd = true,
        bool cd = false,
        bool aa = false,
        bool ra = true,
        bool ad = false,
        DnsResponseCode rcode = DnsResponseCode.NoError,
        bool edns = false,
        bool dnssecOk = false,
        int answerCount = 1,
        uint[]? perAnswerTtls = null)
    {
        int optLen = edns ? 11 : 0;
        int rrLen = 2 + 2 + 2 + 4 + 2 + rdata.Length; // 2-byte pointer 0xC0 0x0C + TYPE + CLASS + TTL + RDLEN + RDATA
        byte[] pkt = new byte[12 + wireName.Length + 4 + answerCount * rrLen + optLen];
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(0, 2), id);
        pkt[2] = (byte)(0x80 | (aa ? 0x04 : 0) | (rd ? 0x01 : 0));
        pkt[3] = (byte)((ra ? 0x80 : 0) | (ad ? 0x20 : 0) | (cd ? 0x10 : 0) | ((byte)rcode & 0x0F));
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(4, 2), 1); // QDCOUNT
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(6, 2), (ushort)answerCount);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(10, 2), (ushort)(edns ? 1 : 0));
        wireName.CopyTo(pkt, 12);
        int pos = 12 + wireName.Length;
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(pos, 2), qtype);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(pos + 2, 2), qclass);
        pos += 4;
        for (int i = 0; i < answerCount; i++)
        {
            pkt[pos] = 0xC0;
            pkt[pos + 1] = 0x0C;
            BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(pos + 2, 2), qtype);
            BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(pos + 4, 2), qclass);
            uint recordTtl = perAnswerTtls is not null ? perAnswerTtls[i] : ttl;
            BinaryPrimitives.WriteUInt32BigEndian(pkt.AsSpan(pos + 6, 4), recordTtl);
            BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(pos + 10, 2), (ushort)rdata.Length);
            rdata.CopyTo(pkt, pos + 12);
            // Make each answer slightly distinct if 4-byte IPv4
            if (rdata.Length == 4 && i > 0)
                pkt[pos + 12 + 3] = (byte)((rdata[3] + i) & 0xFF);
            pos += rrLen;
        }
        if (edns)
        {
            pkt[pos] = 0;
            BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(pos + 1, 2), (ushort)DnsRecordType.OPT);
            BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(pos + 3, 2), 4096);
            pkt[pos + 5] = 0; // ext RCODE
            pkt[pos + 6] = 0; // version
            pkt[pos + 7] = (byte)(dnssecOk ? 0x80 : 0x00);
            pkt[pos + 8] = 0;
            BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(pos + 9, 2), 0);
        }
        return pkt;
    }

    private static byte[] BuildAResponse(byte[] query, byte a, byte b, byte c, byte d, uint ttl = 3600)
    {
        Span<byte> buf = stackalloc byte[512];
        Span<byte> addr = [a, b, c, d];
        int len = DnsResponses.WriteAddresses(query, buf, addr, 4, ttl);
        return buf[..len].ToArray();
    }

    /// <summary>Independent ground-truth wire cache key builder matching RFC DNS semantics (NOT calling CachingDnsClient.TryBuildKey).</summary>
    private static bool TryBuildOracleKey(ReadOnlySpan<byte> query, out byte[] key)
    {
        key = [];
        if (query.Length < 17) return false;
        if ((query[2] & 0xF8) != 0) return false; // must be QR=0, OpCode=0
        if (BinaryPrimitives.ReadUInt16BigEndian(query.Slice(4, 2)) != 1) return false; // QDCOUNT == 1

        int pos = 12;
        var nameBytes = new List<byte>(64);
        while (true)
        {
            if (pos >= query.Length) return false;
            byte len = query[pos];
            if (len == 0)
            {
                if (nameBytes.Count >= 255) return false;
                nameBytes.Add(0);
                pos++;
                break;
            }
            if (len > 63) return false;
            if (pos + 1 + len >= query.Length || nameBytes.Count + 1 + len >= 255) return false;
            nameBytes.Add(len);
            for (int i = 1; i <= len; i++)
            {
                byte ch = query[pos + i];
                if (ch is >= (byte)'A' and <= (byte)'Z') ch = (byte)(ch + 32);
                nameBytes.Add(ch);
            }
            pos += 1 + len;
        }
        if (pos + 4 > query.Length) return false;

        byte[] result = new byte[nameBytes.Count + 5];
        nameBytes.CopyTo(result, 0);
        query.Slice(pos, 4).CopyTo(result.AsSpan(nameBytes.Count, 4));
        pos += 4;

        byte flags = (byte)((query[3] & 0x10) != 0 ? 1 : 0);
        ushort an = BinaryPrimitives.ReadUInt16BigEndian(query.Slice(6, 2));
        ushort ns = BinaryPrimitives.ReadUInt16BigEndian(query.Slice(8, 2));
        ushort ar = BinaryPrimitives.ReadUInt16BigEndian(query.Slice(10, 2));
        if (ar > 0)
        {
            // Skip AN + NS records, then scan AR for OPT.
            int rrPos = pos;
            bool ok = true;
            for (int i = 0; i < an + ns && ok; i++)
                ok = SkipWireRecord(query, ref rrPos, out _, out _, out _);
            for (int i = 0; i < ar && ok; i++)
            {
                ok = SkipWireRecord(query, ref rrPos, out ushort rtype, out uint rttl, out _);
                if (ok && rtype == (ushort)DnsRecordType.OPT)
                {
                    flags |= 4;
                    if ((rttl & 0x0000_8000u) != 0) flags |= 2;
                    break;
                }
            }
        }
        result[^1] = flags;
        key = result;
        return true;
    }

    private static bool SkipWireRecord(ReadOnlySpan<byte> msg, ref int pos, out ushort rtype, out uint rttl, out int ttlOffset)
    {
        rtype = 0;
        rttl = 0;
        ttlOffset = -1;
        // Skip name (may be compressed)
        while (true)
        {
            if (pos >= msg.Length) return false;
            byte b = msg[pos];
            if (b == 0) { pos++; break; }
            if ((b & 0xC0) == 0xC0) { if (pos + 2 > msg.Length) return false; pos += 2; break; }
            if (b > 63) return false;
            pos += 1 + b;
        }
        if (pos + 10 > msg.Length) return false;
        rtype = BinaryPrimitives.ReadUInt16BigEndian(msg.Slice(pos, 2));
        ttlOffset = pos + 4;
        rttl = BinaryPrimitives.ReadUInt32BigEndian(msg.Slice(pos + 4, 4));
        ushort rdLen = BinaryPrimitives.ReadUInt16BigEndian(msg.Slice(pos + 8, 2));
        pos += 10 + rdLen;
        return pos <= msg.Length;
    }

    /// <summary>Independent ground-truth wire response transformer (patches ID, RD, and ages/caps every non-OPT TTL).</summary>
    private static byte[] TransformOracleResponse(byte[] storedResp, ReadOnlySpan<byte> query, uint? staleCap, uint ageSeconds)
    {
        byte[] expected = storedResp.ToArray();
        expected[0] = query[0];
        expected[1] = query[1];
        expected[2] = (byte)((expected[2] & 0xFE) | (query[2] & 0x01));

        // Walk questions and records independently to patch every non-OPT TTL.
        if (expected.Length < 12) return expected;
        ushort qd = BinaryPrimitives.ReadUInt16BigEndian(expected.AsSpan(4, 2));
        ushort an = BinaryPrimitives.ReadUInt16BigEndian(expected.AsSpan(6, 2));
        ushort ns = BinaryPrimitives.ReadUInt16BigEndian(expected.AsSpan(8, 2));
        ushort ar = BinaryPrimitives.ReadUInt16BigEndian(expected.AsSpan(10, 2));
        int pos = 12;
        for (int i = 0; i < qd; i++)
        {
            while (pos < expected.Length)
            {
                byte b = expected[pos];
                if (b == 0) { pos++; break; }
                if ((b & 0xC0) == 0xC0) { pos += 2; break; }
                pos += 1 + b;
            }
            pos += 4;
        }
        int totalRr = an + ns + ar;
        for (int i = 0; i < totalRr; i++)
        {
            if (!SkipWireRecord(expected, ref pos, out ushort rtype, out uint rttl, out int ttlOff)) break;
            if (rtype == (ushort)DnsRecordType.OPT) continue;
            uint newTtl = staleCap is uint cap
                ? Math.Min(rttl, cap)
                : (rttl > ageSeconds ? rttl - ageSeconds : 0u);
            BinaryPrimitives.WriteUInt32BigEndian(expected.AsSpan(ttlOff, 4), newTtl);
        }
        return expected;
    }

    /// <summary>Calls TryGetCached into a canary-surrounded exact-size slice and asserts ZERO out-of-bounds writes.</summary>
    private static int TryGetWithCanaries(CachingDnsClient cache, ReadOnlySpan<byte> query, int bufferLen, out byte[] output)
    {
        const int guard = 32;
        const byte canary = 0xA5;
        byte[] raw = new byte[guard + bufferLen + guard];
        raw.AsSpan().Fill(canary);

        Span<byte> slice = raw.AsSpan(guard, bufferLen);
        int written = cache.TryGetCached(query, slice);

        for (int i = 0; i < guard; i++)
            Assert.AreEqual(canary, raw[i], $"Canary corrupted BEFORE buffer at offset -{guard - i}!");
        for (int i = guard + written; i < raw.Length; i++)
            Assert.AreEqual(canary, raw[i], $"Canary corrupted AFTER written bytes ({written}) at offset +{i - guard - written}!");

        output = slice[..written].ToArray();
        return written;
    }

    /// <summary>Builds a valid lowercase DNS domain string whose wire length is EXACTLY <paramref name="wireLen"/> bytes (valid for 1 or 3..255).</summary>
    private static string BuildDomainOfExactWireLength(int wireLen, int seed = 0)
    {
        if (wireLen == 1) return ".";
        if (wireLen < 3 || wireLen > 255) throw new ArgumentOutOfRangeException(nameof(wireLen));

        // Each label of length L uses L + 1 wire bytes; root terminator adds 1 byte -> sum(L_i + 1) = wireLen - 1.
        int budget = wireLen - 1;
        var labels = new List<string>();
        int labelIdx = 0;
        while (budget > 0)
        {
            // Keep final label at least 2 bytes (1 char + length byte) so we never get stuck with budget == 1!
            int maxChunk = Math.Min(64, budget);
            int chunk;
            if (budget <= 64)
            {
                chunk = budget;
            }
            else if (budget - 64 == 1)
            {
                chunk = 63; // leaves budget 2 (1-char label)
            }
            else
            {
                chunk = Math.Min(64, Math.Max(4, Math.Min(maxChunk, budget - 2)));
            }
            int charCount = chunk - 1;
            var sb = new StringBuilder(charCount);
            int remSeed = Math.Abs(seed);
            for (int c = 0; c < charCount; c++)
            {
                int v = labelIdx == 0 && c < 4
                    ? (remSeed % 26)
                    : ((seed + labelIdx * 7 + c * 3) & 0x7FFF_FFFF) % 26;
                if (labelIdx == 0 && c < 4) remSeed /= 26;
                sb.Append((char)('a' + v));
            }
            labels.Add(sb.ToString());
            budget -= chunk;
            labelIdx++;
        }

        string domain = string.Join('.', labels);
        Assert.AreEqual(wireLen, DnsName.Parse(domain).WireLength, $"Domain '{domain}' wire length mismatch.");
        return domain;
    }

    private static string FlipCase(string s, bool allUpper)
    {
        char[] chars = s.ToCharArray();
        for (int i = 0; i < chars.Length; i++)
        {
            if (allUpper) chars[i] = char.ToUpperInvariant(chars[i]);
            else if ((i & 1) == 0) chars[i] = char.ToUpperInvariant(chars[i]);
            else chars[i] = char.ToLowerInvariant(chars[i]);
        }
        return new string(chars);
    }

    private static async Task PromoteHotGen0Async(CachingDnsClient cache, byte[][] hotQueries)
    {
        byte[] buf = new byte[512];
        for (int round = 0; round < 30; round++)
        {
            for (int i = 0; i < 6_000; i++)
            {
                int len = cache.TryGetCached(hotQueries[i % hotQueries.Length], buf);
                Assert.IsGreaterThan(0, len, "Hot query must hit while promoting HotGen0.");
            }
            await Task.Delay(15);
            var (_, g2, _, fg2, fg2m) = InspectTiers(cache);
            object? activeFast = fg2 ?? fg2m;
            if (g2 is not null && activeFast is not null && !ReferenceEquals(g2, activeFast))
                return;
        }
        var (ov, gen2, gen3, fast2, fast2m) = InspectTiers(cache);
        Assert.Fail($"HotGen0 did not promote in time (Overlay={ov is not null}, Gen2={gen2 is not null}, Gen3={gen3 is not null}, FastGen2==Gen2:{ReferenceEquals(fast2, gen2)}, FastGen2M==Gen2:{ReferenceEquals(fast2m, gen2)}).");
    }

    // =========================================================================
    // CATEGORY 1: Differential Oracle Fuzzing (ManualClock & SystemClock)
    // =========================================================================

    private sealed class OracleEntry
    {
        public required byte[] Key;
        public required byte[] Response;
        public required long StoredAtMs;
        public required long ExpiresAtMs;
        public required bool TrackedChange;
    }

    [TestMethod]
    public async Task DifferentialOracle_ManualClock_RandomOperationsMatchGroundTruthByteForByte()
    {
        var clock = new ManualClock();
        var opts = new DnsCacheOptions
        {
            MaxEntries = 5_000,
            MaxTtl = 86_400,
            StaleSeconds = 120,
            QuickReplyStaleSeconds = 0,
            StaleTtl = 25,
            CleanupSeconds = 600,
        };
        await using var cache = new CachingDnsClient(new NoOpUpstream(), opts, ownsInner: false, clock);
        cache.TrackChanges = true;

        var oracle = new Dictionary<string, OracleEntry>(StringComparer.Ordinal);
        var rng = new Random(0x5EED_CAFE);
        long expectedHits = 0;

        // Build a diverse pool of 140 domains spanning short, leaf-eligible (12..28B), long (88B, 89B, 150B), subdomains.
        string[] domains = new string[140];
        for (int i = 0; i < 40; i++) domains[i] = $"h{i}.z{i % 7}.alpha.test";
        for (int i = 40; i < 80; i++) domains[i] = $"n{i}.sub{i % 5}.beta.example";
        for (int i = 80; i < 110; i++) domains[i] = BuildDomainOfExactWireLength(12 + (i - 80) % 22, seed: i);
        for (int i = 110; i < 140; i++) domains[i] = BuildDomainOfExactWireLength(80 + (i - 110) * 3, seed: i);

        DnsRecordType[] types = [DnsRecordType.A, DnsRecordType.AAAA, DnsRecordType.TXT, DnsRecordType.HTTPS, DnsRecordType.SRV];

        for (int step = 0; step < 3_000; step++)
        {
            int op = rng.Next(100);
            string domain = domains[rng.Next(domains.Length)];
            DnsRecordType rtype = types[rng.Next(types.Length)];
            bool cd = (rng.Next(4) == 0);
            bool edns = (rng.Next(3) == 0);
            bool doBit = edns && (rng.Next(2) == 0);
            bool rd = (rng.Next(2) == 0);
            ushort qid = (ushort)rng.Next(1, 65536);

            if (op < 28)
            {
                // STORE
                byte[] query = BuildQuery(domain, rtype, qid, rd: rd, cd: cd, edns: edns, dnssecOk: doBit);
                uint ttl = (uint)rng.Next(10, 600);
                int ansCount = rng.Next(0, 5);
                bool nonCanonical = (rng.Next(6) == 0);
                byte[] respWireName = nonCanonical
                    ? DnsName.Parse(FlipCase(domain, allUpper: true)).Wire.ToArray()
                    : DnsName.Parse(domain).Wire.ToArray();
                byte[] rdata = rtype == DnsRecordType.AAAA
                    ? [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (byte)(step >> 8), (byte)step]
                    : [(byte)10, (byte)(step >> 8), (byte)(step & 0xFF), (byte)(rng.Next(1, 250))];
                uint[]? perTtls = null;
                if (ansCount > 1)
                {
                    perTtls = new uint[ansCount];
                    perTtls[0] = ttl;
                    for (int k = 1; k < ansCount; k++) perTtls[k] = ttl + (uint)(k * 15);
                }
                byte[] resp = BuildRawWireResponse(respWireName, (ushort)rtype, (ushort)DnsClass.IN, rdata, ttl,
                    id: qid, rd: rd, cd: cd, aa: (step & 1) == 0, ad: (step & 2) == 0,
                    edns: edns, dnssecOk: doBit, answerCount: ansCount, perAnswerTtls: perTtls);

                long now = clock.GetTimestamp();
                cache.Store(query, resp);

                Assert.IsTrue(TryBuildOracleKey(query, out byte[] key));
                string hex = Convert.ToHexString(key);
                // Compute effective TTL matching Store rules (negative = answerCount == 0 & no SOA -> DefaultNegativeTtl=30).
                uint effTtl = ansCount == 0 ? opts.DefaultNegativeTtl : Math.Min(ttl, opts.MaxTtl);
                oracle[hex] = new OracleEntry
                {
                    Key = key,
                    Response = resp,
                    StoredAtMs = now,
                    ExpiresAtMs = now + effTtl * 1000L,
                    TrackedChange = true,
                };
            }
            else if (op < 36)
            {
                // IMPORT (test older/same rejected and newer accepted)
                byte[] query = BuildQuery(domain, rtype, qid, rd: rd, cd: cd, edns: edns, dnssecOk: doBit);
                Assert.IsTrue(TryBuildOracleKey(query, out byte[] key));
                string hex = Convert.ToHexString(key);
                long unixNow = clock.GetUtcNow().ToUnixTimeMilliseconds();
                long storedOffset = rng.Next(-20_000, 5_000); // negative = past, positive = future (clamped to now)
                long ttlMs = rng.Next(5_000, 180_000);
                long storedUnix = unixNow + storedOffset;
                long expiresUnix = storedUnix + ttlMs;
                byte[] resp = BuildRawWireResponse(DnsName.Parse(domain).Wire.ToArray(), (ushort)rtype, (ushort)DnsClass.IN,
                    [10, 55, (byte)(step >> 8), (byte)step], (uint)(ttlMs / 1000), id: qid, edns: edns, dnssecOk: doBit);

                long now = clock.GetTimestamp();
                long effStoredAt = now - Math.Max(0, unixNow - storedUnix);
                long effExpiresAt = now + Math.Clamp(expiresUnix - unixNow, -(long.MaxValue / 4), (long)opts.MaxTtl * 1000);
                bool pastRetention = now >= effExpiresAt && (now - effExpiresAt >= cache.RetentionMilliseconds);
                bool hasSameOrNewer = oracle.TryGetValue(hex, out OracleEntry? existing) && existing.StoredAtMs >= effStoredAt;
                bool expectedAccepted = !pastRetention && !hasSameOrNewer;

                bool imported = cache.Import(key, resp, storedUnix, expiresUnix);
                Assert.AreEqual(expectedAccepted, imported, $"Import decision mismatch at step {step}.");
                if (imported)
                {
                    oracle[hex] = new OracleEntry
                    {
                        Key = key,
                        Response = resp,
                        StoredAtMs = effStoredAt,
                        ExpiresAtMs = effExpiresAt,
                        TrackedChange = false, // Import is NOT recorded by TakeChanges!
                    };
                }
            }
            else if (op < 74)
            {
                // TRYGETCACHED (with lowercase, UPPERCASE, or mixed-case + canary guard!)
                int casing = rng.Next(3);
                string qDomain = casing == 0 ? domain : FlipCase(domain, allUpper: casing == 1);
                byte[] query = BuildQuery(qDomain, rtype, qid, rd: rd, cd: cd, edns: edns, dnssecOk: doBit);
                Assert.IsTrue(TryBuildOracleKey(query, out byte[] key));
                string hex = Convert.ToHexString(key);
                long now = clock.GetTimestamp();

                if (oracle.TryGetValue(hex, out OracleEntry? entry))
                {
                    if (now >= entry.ExpiresAtMs)
                    {
                        int got = TryGetWithCanaries(cache, query, 1024, out _);
                        Assert.AreEqual(0, got, $"Expired entry must miss on TryGetCached (step {step}).");
                        if (now - entry.ExpiresAtMs >= cache.RetentionMilliseconds)
                            oracle.Remove(hex);
                    }
                    else
                    {
                        // Occasionally test undersized buffer (respLen - 1) -> must return 0 and write 0 bytes!
                        if (rng.Next(8) == 0)
                        {
                            int small = TryGetWithCanaries(cache, query, entry.Response.Length - 1, out _);
                            Assert.AreEqual(0, small, $"Undersized buffer must return 0 (step {step}).");
                        }

                        int bufLen = (rng.Next(2) == 0) ? entry.Response.Length : entry.Response.Length + 64;
                        int got = TryGetWithCanaries(cache, query, bufLen, out byte[] actual);
                        Assert.AreEqual(entry.Response.Length, got, $"Hit length mismatch at step {step}.");
                        expectedHits++;

                        long elapsedMs = now - entry.StoredAtMs;
                        uint ageSec = elapsedMs <= 0 ? 0u : (uint)(elapsedMs / 1000L);
                        byte[] expected = TransformOracleResponse(entry.Response, query, staleCap: null, ageSeconds: ageSec);
                        CollectionAssert.AreEqual(expected, actual, $"Byte-for-byte response mismatch at step {step} (domain={qDomain}, type={rtype}, edns={edns}, cd={cd}, do={doBit}).");
                    }
                }
                else
                {
                    int got = TryGetWithCanaries(cache, query, 512, out _);
                    Assert.AreEqual(0, got, $"Absent key must miss (step {step}).");
                }
            }
            else if (op < 82)
            {
                // TRYGETSTALE
                byte[] query = BuildQuery(FlipCase(domain, allUpper: rng.Next(2) == 0), rtype, qid, rd: rd, cd: cd, edns: edns, dnssecOk: doBit);
                Assert.IsTrue(TryBuildOracleKey(query, out byte[] key));
                string hex = Convert.ToHexString(key);
                long now = clock.GetTimestamp();
                byte[] buf = new byte[1024];
                int got = cache.TryGetStale(query, buf);

                if (oracle.TryGetValue(hex, out OracleEntry? entry))
                {
                    if (now < entry.ExpiresAtMs)
                    {
                        Assert.AreEqual(entry.Response.Length, got);
                        long elapsedMs = now - entry.StoredAtMs;
                        uint ageSec = elapsedMs <= 0 ? 0u : (uint)(elapsedMs / 1000L);
                        byte[] expected = TransformOracleResponse(entry.Response, query, staleCap: null, ageSeconds: ageSec);
                        CollectionAssert.AreEqual(expected, buf[..got], $"TryGetStale fresh mismatch at step {step}.");
                    }
                    else if (now - entry.ExpiresAtMs < opts.StaleSeconds * 1000L)
                    {
                        Assert.AreEqual(entry.Response.Length, got);
                        byte[] expected = TransformOracleResponse(entry.Response, query, staleCap: opts.StaleTtl, ageSeconds: 0);
                        CollectionAssert.AreEqual(expected, buf[..got], $"TryGetStale stale mismatch at step {step}.");
                    }
                    else
                    {
                        Assert.AreEqual(0, got);
                        oracle.Remove(hex);
                    }
                }
                else
                {
                    Assert.AreEqual(0, got);
                }
            }
            else if (op < 87)
            {
                // REMOVE BY NAME (case-insensitive)
                DnsName name = DnsName.Parse(FlipCase(domain, allUpper: true));
                byte[] lowerWire = new byte[name.WireLength];
                DnsNameWire.ToLower(name.Wire, lowerWire);
                cache.Remove(name);

                var toRemove = oracle.Where(kv => kv.Value.Key.Length - 5 == lowerWire.Length
                    && kv.Value.Key.AsSpan(0, lowerWire.Length).SequenceEqual(lowerWire)).Select(kv => kv.Key).ToList();
                foreach (string k in toRemove) oracle.Remove(k);
            }
            else if (op < 90)
            {
                // REMOVE BY PATTERN + verify exact removed keys
                string patText = rng.Next(2) == 0 ? "*.z0.alpha.test" : "*.sub1.beta.example";
                var pat = DnsNamePattern.Parse(patText);
                var removedKeys = new List<byte[]>();
                int removed = cache.Remove(pat, removedKeys);

                var oracleMatches = oracle.Where(kv => CachingDnsClient.KeyMatches(kv.Value.Key, pat)).Select(kv => kv.Key).ToList();
                Assert.AreEqual(oracleMatches.Count, removed, $"Pattern remove count mismatch at step {step}.");
                var actualSet = removedKeys.Select(Convert.ToHexString).ToHashSet(StringComparer.Ordinal);
                Assert.IsTrue(actualSet.SetEquals(oracleMatches), $"Pattern removed key set mismatch at step {step}.");
                foreach (string k in oracleMatches) oracle.Remove(k);
            }
            else if (op < 94)
            {
                // ADVANCE CLOCK (mix sub-second, whole second, and expiry jumps)
                long ms = rng.Next(4) switch
                {
                    0 => 450,
                    1 => 1_000,
                    2 => 15_000,
                    _ => 75_000,
                };
                clock.AdvanceMs(ms);
            }
            else if (op < 97)
            {
                // TRIM (forces Gen 2 compilation + removes entries past retention!)
                long now = clock.GetTimestamp();
                long retention = cache.RetentionMilliseconds;
                foreach (string k in oracle.Where(kv => now - kv.Value.ExpiresAtMs >= retention).Select(kv => kv.Key).ToList())
                    oracle.Remove(k);

                Assert.IsTrue(cache.Trim());
                Assert.AreEqual(oracle.Count, cache.Count, $"Count mismatch after Trim at step {step}.");
            }
            else if (op < 99)
            {
                // TAKECHANGES
                var changes = new List<DnsCachedResponse>();
                int n = cache.TakeChanges(changes);
                var expectedTracked = oracle.Values.Where(v => v.TrackedChange).ToDictionary(v => Convert.ToHexString(v.Key), StringComparer.Ordinal);
                Assert.AreEqual(expectedTracked.Count, n, $"TakeChanges count mismatch at step {step}.");
                foreach (DnsCachedResponse ch in changes)
                {
                    string h = Convert.ToHexString(ch.Key);
                    Assert.IsTrue(expectedTracked.Remove(h), $"Unexpected key in TakeChanges at step {step}.");
                    CollectionAssert.AreEqual(oracle[h].Response, ch.Response, $"TakeChanges response mismatch at step {step}.");
                }
                Assert.IsEmpty(expectedTracked);
                foreach (OracleEntry v in oracle.Values) v.TrackedChange = false;
            }
            else
            {
                // REMOVEEXPIRED (and once halfway through, CLEAR)
                if (step == 1500)
                {
                    cache.Clear();
                    oracle.Clear();
                    Assert.AreEqual(0, cache.Count);
                }
                else
                {
                    long now = clock.GetTimestamp();
                    long retention = cache.RetentionMilliseconds;
                    foreach (string k in oracle.Where(kv => now - kv.Value.ExpiresAtMs >= retention).Select(kv => kv.Key).ToList())
                        oracle.Remove(k);
                    cache.RemoveExpired();
                    Assert.AreEqual(oracle.Count, cache.Count, $"Count mismatch after RemoveExpired at step {step}.");
                }
            }
        }

        // Final full sweep verification across all remaining entries in oracle!
        cache.RemoveExpired();
        long finalNow = clock.GetTimestamp();
        foreach (string k in oracle.Where(kv => finalNow - kv.Value.ExpiresAtMs >= cache.RetentionMilliseconds).Select(kv => kv.Key).ToList())
            oracle.Remove(k);
        Assert.AreEqual(oracle.Count, cache.Count, "Final cache.Count must exactly equal oracle.Count.");
        Assert.AreEqual(expectedHits, cache.Hits, "Final cache.Hits must exactly equal oracle hits.");
    }

    [TestMethod]
    public async Task DifferentialOracle_SystemClock_FastGen2AndHotGen0_MatchesGroundTruthByteForByte()
    {
        // Exercises _useSystemClock == true -> _fastGen2 leaf path & L0 HotGen0 promotion!
        const int total = 2_048;
        await using var cache = new CachingDnsClient(new NoOpUpstream(), new DnsCacheOptions { MaxEntries = 10_000, MaxTtl = 86_400 }, ownsInner: false);

        long unixNow = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        long storedAt = unixNow - 20_000L;
        long expiresAt = unixNow + 3_600_000L;

        byte[][] queries = new byte[total][];
        byte[][] responses = new byte[total][];
        for (int i = 0; i < total; i++)
        {
            string domain = (i % 16) switch
            {
                0 => BuildDomainOfExactWireLength(12, i),  // exact lower edge of leaf path (qLen=28)
                1 => BuildDomainOfExactWireLength(28, i),  // exact upper edge of leaf path (qLen=44)
                2 => BuildDomainOfExactWireLength(9, i),   // below leaf path (qLen=25)
                3 => BuildDomainOfExactWireLength(45, i),  // above leaf path (qLen=61)
                _ => $"k{i:D4}.s{i % 37}.leaf.test",       // leaf-eligible (qLen=36)
            };
            bool edns = (i % 11) == 0;
            bool cd = (i % 13) == 0;
            bool doBit = edns && (i % 2 == 0);
            queries[i] = BuildQuery(domain, DnsRecordType.A, (ushort)((i + 1) & 0xFFFF), rd: true, cd: cd, edns: edns, dnssecOk: doBit);
            responses[i] = BuildRawWireResponse(
                DnsName.Parse(domain).Wire.ToArray(), (ushort)DnsRecordType.A, (ushort)DnsClass.IN,
                [10, (byte)((i >> 8) & 0xFF), (byte)(i & 0xFF), 42], ttl: 3600,
                id: (ushort)((i + 1) & 0xFFFF), cd: cd, edns: edns, dnssecOk: doBit, answerCount: (i % 17 == 0) ? 3 : 1);
            Assert.IsTrue(TryBuildOracleKey(queries[i], out byte[] key));
            Assert.IsTrue(cache.Import(key, responses[i], storedAt, expiresAt));
        }

        Assert.IsTrue(cache.Trim()); // Compile into steady-state Gen 2!

        // Pick 32 leaf-eligible plain queries to promote into L0 HotGen0.
        byte[][] hotQueries = Enumerable.Range(0, total)
            .Where(i => queries[i].Length is >= 28 and <= 44 && (i % 11) != 0 && (i % 17) != 0)
            .Take(32)
            .Select(i => queries[i])
            .ToArray();
        await PromoteHotGen0Async(cache, hotQueries);

        long hitsBefore = cache.Hits;
        long expectedDelta = 0;
        var rng = new Random(unchecked((int)0xBEEF_1234));

        // Verify ALL 2,048 entries + mixed-case + RD=0/1 + random IDs while HotGen0 is live!
        for (int i = 0; i < total; i++)
        {
            byte[] q = queries[i].ToArray();
            ushort newId = (ushort)rng.Next(1, 65536);
            bool newRd = (i & 1) == 0;
            BinaryPrimitives.WriteUInt16BigEndian(q.AsSpan(0, 2), newId);
            q[2] = (byte)((q[2] & 0xFE) | (newRd ? 1 : 0));

            // Flip case on every 3rd query to exercise exact->case-folded fallback from HotGen0 & Gen2!
            if (i % 3 == 0)
            {
                int pos = 12;
                while (q[pos] != 0)
                {
                    int len = q[pos++];
                    for (int k = 0; k < len; k++, pos++)
                        if (q[pos] is >= (byte)'a' and <= (byte)'z') q[pos] = (byte)(q[pos] - 32);
                }
            }

            int got = TryGetWithCanaries(cache, q, responses[i].Length, out byte[] actual);
            Assert.AreEqual(responses[i].Length, got, $"Entry {i} (qLen={q.Length}) must hit accurately while HotGen0 is active.");
            expectedDelta++;

            // Verify ID, RD, and non-TTL bytes match 100% identically, and TTLs aged ~20s.
            Assert.AreEqual(newId, BinaryPrimitives.ReadUInt16BigEndian(actual.AsSpan(0, 2)));
            Assert.AreEqual(newRd, (actual[2] & 1) != 0);
            DnsMessage parsed = DnsMessage.Parse(actual);
            foreach (DnsRecord ans in parsed.Answers)
                Assert.IsInRange(3560u, 3590u, ans.Ttl, $"Aged TTL out of range for entry {i}.");
            var ip = ((ARecordData)parsed.Answers[0].Data).Address.GetAddressBytes();
            Assert.AreEqual(10, ip[0]);
            Assert.AreEqual((byte)((i >> 8) & 0xFF), ip[1]);
            Assert.AreEqual((byte)(i & 0xFF), ip[2]);
            Assert.AreEqual(42, ip[3]);
        }

        Assert.AreEqual(hitsBefore + expectedDelta, cache.Hits, "Hits must be exact across HotGen0, Gen2 fallback, and mixed-case fallback.");
    }

    // =========================================================================
    // CATEGORY 2: Exhaustive Wire Length, Slot Boundary, & Buffer Canary Sweep
    // =========================================================================

    [TestMethod]
    public async Task ExhaustiveQNameLengthBoundaries_1To255Bytes_AcrossGen1Gen2AndHotGen0()
    {
        // Every critical boundary across HashQuestionAndFlags (<8, 8..15, 16..32, >32),
        // HasEmbeddedZero8To32 (8, 9..15, 16, 17..32), leaf TryGetCached (nameLen 12..28),
        // MaxInlineOverflowKeyLen (keyLen 88 -> nameLen 83 vs keyLen 89 -> nameLen 84), and RFC max 255B!
        int[] nameLengths = [1, 3, 5, 7, 8, 9, 10, 11, 12, 13, 15, 16, 17, 18, 24, 27, 28, 29, 31, 32, 33, 47, 48, 49, 63, 64, 65, 82, 83, 84, 88, 89, 127, 128, 200, 253, 255];

        await using var cache = new CachingDnsClient(new NoOpUpstream(), new DnsCacheOptions { MaxEntries = 10_000 }, ownsInner: false);

        var items = new List<(int WireLen, string Domain, byte[] Query, byte[] Resp)>(nameLengths.Length);
        for (int i = 0; i < nameLengths.Length; i++)
        {
            int wl = nameLengths[i];
            string domain = BuildDomainOfExactWireLength(wl, seed: i + 17);
            byte[] q = BuildQuery(domain, DnsRecordType.A, (ushort)(0x100 + i));
            byte[] r = BuildAResponse(q, 10, 1, (byte)wl, (byte)(i + 1), ttl: 3600);
            cache.Store(q, r);
            items.Add((wl, domain, q, r));
        }

        void VerifyAll(string phase)
        {
            foreach (var (wl, domain, q, r) in items)
            {
                // 1. Exact lowercase query with exact-fit canary buffer
                int gotLower = TryGetWithCanaries(cache, q, r.Length, out byte[] actualLower);
                Assert.AreEqual(r.Length, gotLower, $"[{phase}] Lowercase miss for nameLen={wl}.");
                Assert.AreEqual(r[^1], actualLower[^1], $"[{phase}] Wrong IP last octet for nameLen={wl}.");

                // 2. UPPERCASE and alternating case (skip root '.' which has no letters)
                if (wl > 1)
                {
                    byte[] qUpper = BuildQuery(FlipCase(domain, allUpper: true), DnsRecordType.A, 0x7777, rd: false);
                    int gotUpper = TryGetWithCanaries(cache, qUpper, r.Length, out byte[] actualUpper);
                    Assert.AreEqual(r.Length, gotUpper, $"[{phase}] UPPERCASE miss for nameLen={wl}.");
                    Assert.AreEqual((ushort)0x7777, BinaryPrimitives.ReadUInt16BigEndian(actualUpper.AsSpan(0, 2)));
                    Assert.AreEqual(0, actualUpper[2] & 1, $"[{phase}] RD=0 not patched for nameLen={wl}.");

                    byte[] qMixed = BuildQuery(FlipCase(domain, allUpper: false), DnsRecordType.A, 0x8888, rd: true);
                    int gotMixed = TryGetWithCanaries(cache, qMixed, r.Length, out byte[] actualMixed);
                    Assert.AreEqual(r.Length, gotMixed, $"[{phase}] Mixed-case miss for nameLen={wl}.");
                    Assert.AreEqual(r[^1], actualMixed[^1]);

                    // 3. Same-length 1-byte mutations at start, middle, and last char MUST MISS (proves 100% byte coverage!)
                    int[] flipOffsets = [13, 12 + wl / 2, 12 + wl - 2];
                    foreach (int off in flipOffsets)
                    {
                        byte[] mutated = q.ToArray();
                        // Only mutate label data bytes (not label-length octets!)
                        if (mutated[off] is >= (byte)'a' and <= (byte)'z')
                        {
                            mutated[off] = mutated[off] == (byte)'z' ? (byte)'a' : (byte)(mutated[off] + 1);
                            int gotMut = TryGetWithCanaries(cache, mutated, 512, out _);
                            Assert.AreEqual(0, gotMut, $"[{phase}] 1-byte mutation at offset {off} for nameLen={wl} falsely matched!");
                        }
                    }
                }
            }
        }

        // Phase 1: Gen 1 (ActiveTier)
        VerifyAll("Gen1");

        // Phase 2: Gen 2 (CompiledInlineTier: covers inline, overflow inline-key <=88B, overflow slab-key >=89B)
        Assert.IsTrue(cache.Trim());
        VerifyAll("Gen2");

        // Phase 3: Active HotGen0 (add 1,500 filler keys so HotGen0 compiles, promote leaf-eligible boundary items!)
        long unixNow = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        for (int f = 0; f < 1_500; f++)
        {
            byte[] fq = BuildQuery($"fill{f}.grp{f % 19}.pad.test", DnsRecordType.A, (ushort)(f + 1));
            byte[] fr = BuildAResponse(fq, 10, 88, (byte)(f >> 8), (byte)f, ttl: 3600);
            Assert.IsTrue(TryBuildOracleKey(fq, out byte[] fk));
            Assert.IsTrue(cache.Import(fk, fr, unixNow - 5_000, unixNow + 3_600_000));
        }
        Assert.IsTrue(cache.Trim());

        byte[][] hotLeafBoundaries = items.Where(x => x.WireLen is >= 12 and <= 28).Select(x => x.Query).ToArray();
        await PromoteHotGen0Async(cache, hotLeafBoundaries);
        VerifyAll("HotGen0");
    }

    [TestMethod]
    public async Task ExhaustiveResponseLengthBoundaries_12To3500Bytes_CopyPathsAndCanaryGuards()
    {
        // Covers every CopyInlineResponse branch and slot-spill edge:
        // 12 (scalar <16), 17..31 (Vector128), 32..64 (Vector256 FastCopy32To64Bit),
        // 65..92 (canonical inline >64 Vector128 loop, exact 92B max!), 93+ (OverflowSlab spill!)
        int[] targetLengths = [12, 17, 20, 31, 32, 33, 47, 48, 49, 63, 64, 65, 66, 79, 80, 91, 92, 93, 94, 96, 127, 128, 256, 512, 1500, 3500];

        await using var cache = new CachingDnsClient(new NoOpUpstream(), new DnsCacheOptions { MaxEntries = 10_000 }, ownsInner: false);
        long unixNow = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

        var cases = new List<(int Len, byte[] Query, byte[] Resp)>(targetLengths.Length);
        for (int i = 0; i < targetLengths.Length; i++)
        {
            int targetLen = targetLengths[i];
            byte[] q;
            byte[] resp;
            if (targetLen == 12)
            {
                // Header-only 12-byte response via Import (tests CopyInlineResponseEdge < 16 scalar copy)
                q = BuildQuery("len12.copy.test", DnsRecordType.A, 0x0100);
                resp = new byte[12];
                resp[2] = 0x81; // QR=1, RD=1
                resp[3] = 0x80; // RA=1
            }
            else if (targetLen == 17)
            {
                // Root query '.' + empty NOERROR response = 12 + 1 + 4 = 17 bytes exactly
                q = BuildQuery(".", DnsRecordType.A, 0x0101);
                resp = BuildRawWireResponse([0], (ushort)DnsRecordType.A, (ushort)DnsClass.IN, [], ttl: 3600, id: 0x0101, answerCount: 0);
            }
            else if (targetLen < 31)
            {
                // Empty response of exact length targetLen = 12 + nameLen + 4 => nameLen = targetLen - 16
                string dom = BuildDomainOfExactWireLength(targetLen - 16, seed: i + 5);
                q = BuildQuery(dom, DnsRecordType.A, (ushort)(0x0100 + i));
                resp = BuildRawWireResponse(DnsName.Parse(dom).Wire.ToArray(), (ushort)DnsRecordType.A, (ushort)DnsClass.IN, [], ttl: 3600, id: (ushort)(0x0100 + i), answerCount: 0);
            }
            else
            {
                // Response with 1 TXT/custom RR of exact length:
                // 12 (hdr) + nameLen + 4 (QTYPE/QCLASS) + 12 (RR hdr w/ ptr) + rdataLen = targetLen
                // Use nameLen = 15 (qLen = 31 -> eligible for leaf TryGetCached & HotGen0 when 32..64!)
                int nameLen = targetLen <= 31 ? 3 : 15;
                int rdataLen = targetLen - (12 + nameLen + 4 + 12);
                if (rdataLen < 0)
                {
                    // Empty response for small targetLen=31
                    string dom = BuildDomainOfExactWireLength(targetLen - 16, seed: i + 5);
                    q = BuildQuery(dom, DnsRecordType.TXT, (ushort)(0x0100 + i));
                    resp = BuildRawWireResponse(DnsName.Parse(dom).Wire.ToArray(), (ushort)DnsRecordType.TXT, (ushort)DnsClass.IN, [], ttl: 3600, id: (ushort)(0x0100 + i), answerCount: 0);
                }
                else
                {
                    string dom = BuildDomainOfExactWireLength(nameLen, seed: i + 41);
                    q = BuildQuery(dom, DnsRecordType.TXT, (ushort)(0x0100 + i));
                    byte[] rdata = new byte[rdataLen];
                    for (int k = 0; k < rdataLen; k++) rdata[k] = (byte)(0x21 + ((i * 13 + k) % 90));
                    resp = BuildRawWireResponse(DnsName.Parse(dom).Wire.ToArray(), (ushort)DnsRecordType.TXT, (ushort)DnsClass.IN, rdata, ttl: 3600, id: (ushort)(0x0100 + i), answerCount: 1);
                }
            }
            Assert.AreEqual(targetLen, resp.Length, $"Constructed response length must be exact ({targetLen}).");
            Assert.IsTrue(TryBuildOracleKey(q, out byte[] key));
            Assert.IsTrue(cache.Import(key, resp, unixNow - 2_000, unixNow + 3_600_000));
            cases.Add((targetLen, q, resp));
        }

        void VerifyCases(string phase)
        {
            foreach (var (len, q, resp) in cases)
            {
                // Exact-fit canary buffer -> must succeed with ZERO out-of-bounds writes!
                int got = TryGetWithCanaries(cache, q, len, out byte[] actual);
                Assert.AreEqual(len, got, $"[{phase}] Exact-fit lookup failed for respLen={len}.");
                // Verify 100% of bytes match oracle for some valid elapsed age (1..15s since import)!
                bool matchedAnyValidAge = false;
                for (uint age = 0; age <= 15; age++)
                {
                    byte[] expected = TransformOracleResponse(resp, q, staleCap: null, ageSeconds: age);
                    if (expected.AsSpan().SequenceEqual(actual))
                    {
                        matchedAnyValidAge = true;
                        break;
                    }
                }
                Assert.IsTrue(matchedAnyValidAge, $"[{phase}] Response bytes did not match oracle for any valid age (0..15s) at respLen={len}.");

                // Undersized buffer (len - 1, and 0) -> must return 0 and write ZERO bytes!
                Assert.AreEqual(0, TryGetWithCanaries(cache, q, len - 1, out _), $"[{phase}] len-1 buffer must miss for respLen={len}.");
                Assert.AreEqual(0, TryGetWithCanaries(cache, q, 0, out _), $"[{phase}] 0-byte buffer must miss for respLen={len}.");
            }
        }

        VerifyCases("Gen1");
        Assert.IsTrue(cache.Trim());
        VerifyCases("Gen2");

        // Promote HotGen0 on the 32..64B cases (with 1,500 fillers) and re-verify exact-fit + undersized canary safety!
        for (int f = 0; f < 1_500; f++)
        {
            byte[] fq = BuildQuery($"cf{f}.b{f % 17}.copy.test", DnsRecordType.A, (ushort)(f + 1));
            byte[] fr = BuildAResponse(fq, 10, 77, (byte)(f >> 8), (byte)f, ttl: 3600);
            Assert.IsTrue(TryBuildOracleKey(fq, out byte[] fk));
            Assert.IsTrue(cache.Import(fk, fr, unixNow - 2_000, unixNow + 3_600_000));
        }
        Assert.IsTrue(cache.Trim());

        byte[][] hot32To64 = cases.Where(c => c.Len is >= 32 and <= 64 && c.Query.Length is >= 28 and <= 44).Select(c => c.Query).ToArray();
        await PromoteHotGen0Async(cache, hot32To64);
        VerifyCases("HotGen0");
    }

    // =========================================================================
    // CATEGORY 3: TTL Count Boundaries & Exact TTL Aging / Clamping Arithmetic
    // =========================================================================

    [TestMethod]
    public async Task TtlCountBoundaries_0_1_2_3_4_16_40Records_AgeAccuratelyAcrossAllTiers()
    {
        // Tests 0 TTL (ttlPair==0), 1 TTL (off0), 2 TTL (off0+off1), 3 TTL (MultiTtlBit inline!),
        // 4 TTL (MultiTtlBit overflow), 16 TTL, and 40 TTL (exceeds stackalloc ushort[32] -> heapOffsets!)
        int[] recordCounts = [0, 1, 2, 3, 4, 16, 40];

        var clock = new ManualClock();
        await using var cache = new CachingDnsClient(new NoOpUpstream(), new DnsCacheOptions { MaxEntries = 10_000, MaxTtl = 86_400 }, ownsInner: false, clock);

        var items = new List<(int Count, byte[] Query, uint[] OrigTtls)>();
        for (int i = 0; i < recordCounts.Length; i++)
        {
            int count = recordCounts[i];
            // Use short name "t3.a" (6B) for count==3 so respLen = 12+6+4+3*16 = 70B (+ 8B multi-ttl hdr = 78 <= 96 -> inline MultiTtlBit!)
            string dom = count == 3 ? "t3.a" : $"ttl{count}.multi.test";
            byte[] q = BuildQuery(dom, DnsRecordType.A, (ushort)(0x300 + i));
            uint[] ttls = new uint[count];
            for (int r = 0; r < count; r++) ttls[r] = 500u + (uint)(r * 10);
            byte[] resp = BuildRawWireResponse(DnsName.Parse(dom).Wire.ToArray(), (ushort)DnsRecordType.A, (ushort)DnsClass.IN,
                [10, 20, (byte)count, 1], ttl: 500, id: (ushort)(0x300 + i), answerCount: count, perAnswerTtls: count > 0 ? ttls : null);
            cache.Store(q, resp);
            items.Add((count, q, ttls));
        }

        void AssertAgedTtls(string phase, uint expectedAge)
        {
            foreach (var (count, q, origTtls) in items)
            {
                int got = TryGetWithCanaries(cache, q, 2048, out byte[] actual);
                Assert.IsGreaterThan(0, got, $"[{phase}] Miss for ttlCount={count}.");
                DnsMessage msg = DnsMessage.Parse(actual);
                Assert.HasCount(count, msg.Answers, $"[{phase}] Wrong answer count for ttlCount={count}.");
                for (int r = 0; r < count; r++)
                {
                    uint want = origTtls[r] > expectedAge ? origTtls[r] - expectedAge : 0u;
                    Assert.AreEqual(want, msg.Answers[r].Ttl, $"[{phase}] Record {r}/{count} TTL mismatch.");
                }
            }
        }

        // Gen 1 at age 0 and age 17s
        AssertAgedTtls("Gen1-0s", 0);
        clock.Advance(TimeSpan.FromSeconds(17));
        AssertAgedTtls("Gen1-17s", 17);

        // Compile to Gen 2 and check at age 17s and 25s
        Assert.IsTrue(cache.Trim());
        AssertAgedTtls("Gen2-17s", 17);
        clock.Advance(TimeSpan.FromSeconds(8));
        AssertAgedTtls("Gen2-25s", 25);

        // Also test 0, 1, 2 TTLs on SystemClock + active HotGen0 (branchless AgeSingleTtlFromSrcBranchless)!
        await using var sysCache = new CachingDnsClient(new NoOpUpstream(), new DnsCacheOptions { MaxEntries = 10_000, MaxTtl = 86_400 }, ownsInner: false);
        long unixNow = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        long storedAt = unixNow - 12_000L;
        long expiresAt = unixNow + 3_600_000L;

        byte[][] hotTtlQueries = new byte[3][];
        for (int c = 0; c <= 2; c++)
        {
            string dom = $"hot{c}.ttlpair.test"; // nameLen = 18 (leaf-eligible!)
            hotTtlQueries[c] = BuildQuery(dom, DnsRecordType.A, (ushort)(0x400 + c));
            uint[] ttls = c == 0 ? [] : c == 1 ? [1000u] : [1000u, 2000u];
            byte[] resp = BuildRawWireResponse(DnsName.Parse(dom).Wire.ToArray(), (ushort)DnsRecordType.A, (ushort)DnsClass.IN,
                [10, 30, (byte)c, 1], ttl: 1000, id: (ushort)(0x400 + c), answerCount: c, perAnswerTtls: c > 0 ? ttls : null);
            Assert.IsTrue(TryBuildOracleKey(hotTtlQueries[c], out byte[] k));
            Assert.IsTrue(sysCache.Import(k, resp, storedAt, expiresAt));
        }
        for (int f = 0; f < 1_500; f++)
        {
            byte[] fq = BuildQuery($"tf{f}.z{f % 13}.ttl.test", DnsRecordType.A, (ushort)(f + 1));
            byte[] fr = BuildAResponse(fq, 10, 31, (byte)(f >> 8), (byte)f, ttl: 3600);
            Assert.IsTrue(TryBuildOracleKey(fq, out byte[] fk));
            Assert.IsTrue(sysCache.Import(fk, fr, storedAt, expiresAt));
        }
        Assert.IsTrue(sysCache.Trim());
        await PromoteHotGen0Async(sysCache, hotTtlQueries);

        for (int c = 0; c <= 2; c++)
        {
            int got = TryGetWithCanaries(sysCache, hotTtlQueries[c], 512, out byte[] actual);
            Assert.IsGreaterThan(0, got);
            DnsMessage msg = DnsMessage.Parse(actual);
            Assert.HasCount(c, msg.Answers);
            if (c >= 1) Assert.IsInRange(975u, 990u, msg.Answers[0].Ttl);
            if (c == 2) Assert.IsInRange(1975u, 1990u, msg.Answers[1].Ttl);
        }
    }

    [TestMethod]
    public async Task TtlAgingEdgeCases_SubSecond_ClampingToZero_HighBitUint_OptUntouched_ZeroTtlRejected()
    {
        var clock = new ManualClock();
        var opts = new DnsCacheOptions { MaxEntries = 1000, MaxTtl = uint.MaxValue, StaleSeconds = 120, StaleTtl = 19 };
        await using var cache = new CachingDnsClient(new NoOpUpstream(), opts, ownsInner: false, clock);

        // 1. Multi-record clamping (rec0 TTL=50 < age=120 -> MUST clamp to 0, NEVER underflow to uint.MaxValue!)
        //    and high-bit uint TTL (0x8000_0100u = 2,147,483,904 -> MUST NOT sign-extend negative!)
        byte[] qClamp = BuildQuery("clamp.edge.test", DnsRecordType.A, 0x501, edns: true, dnssecOk: true);
        byte[] rClamp = BuildRawWireResponse(DnsName.Parse("clamp.edge.test").Wire.ToArray(),
            (ushort)DnsRecordType.A, (ushort)DnsClass.IN, [10, 40, 0, 1], ttl: 50,
            id: 0x501, edns: true, dnssecOk: true, answerCount: 2, perAnswerTtls: [50u, 0x8000_0100u]);
        Assert.IsTrue(TryBuildOracleKey(qClamp, out byte[] kClamp));
        long unixNow = clock.GetUtcNow().ToUnixTimeMilliseconds();
        // Import with expiry at +300s even though rec0 TTL is 50s -> forces rec0 < ageSeconds at 120s!
        Assert.IsTrue(cache.Import(kClamp, rClamp, unixNow, unixNow + 300_000));
        Assert.IsTrue(cache.Trim()); // Gen 2

        // Sub-second boundary: 0ms, 500ms, 999ms MUST NOT age TTL!
        clock.AdvanceMs(999);
        int g999 = TryGetWithCanaries(cache, qClamp, 512, out byte[] b999);
        Assert.AreEqual(rClamp.Length, g999);
        DnsMessage m999 = DnsMessage.Parse(b999);
        Assert.AreEqual(50u, m999.Answers[0].Ttl, "At 999ms TTL must not decrement.");
        Assert.AreEqual(0x8000_0100u, m999.Answers[1].Ttl, "At 999ms high-bit TTL must not decrement.");
        Assert.IsNotNull(m999.Edns);
        Assert.IsTrue(m999.Edns.DnssecOk, "OPT DO flag must stay intact.");
        Assert.AreEqual((ushort)4096, m999.Edns.UdpPayloadSize);

        // Exact 1000ms -> ageSeconds == 1!
        clock.AdvanceMs(1);
        int g1000 = TryGetWithCanaries(cache, qClamp, 512, out byte[] b1000);
        DnsMessage m1000 = DnsMessage.Parse(b1000);
        Assert.AreEqual(49u, m1000.Answers[0].Ttl, "At 1000ms TTL must decrement by exactly 1.");
        Assert.AreEqual(0x8000_00FFu, m1000.Answers[1].Ttl, "High-bit unsigned TTL must decrement accurately without signed underflow.");

        // 1999ms -> still ageSeconds == 1!
        clock.AdvanceMs(999);
        int g1999 = TryGetWithCanaries(cache, qClamp, 512, out byte[] b1999);
        DnsMessage m1999 = DnsMessage.Parse(b1999);
        Assert.AreEqual(49u, m1999.Answers[0].Ttl, "At 1999ms floor(1999/1000) == 1.");

        // Advance to 120s total -> rec0 MUST clamp to 0 (not underflow!), rec1 = 0x8000_0100u - 120u, OPT untouched!
        clock.AdvanceMs(118_001);
        int g120 = TryGetWithCanaries(cache, qClamp, 512, out byte[] b120);
        DnsMessage m120 = DnsMessage.Parse(b120);
        Assert.AreEqual(0u, m120.Answers[0].Ttl, "TTL < ageSeconds MUST clamp to 0, never underflow.");
        Assert.AreEqual(0x8000_0100u - 120u, m120.Answers[1].Ttl);
        Assert.IsNotNull(m120.Edns);
        Assert.IsTrue(m120.Edns.DnssecOk, "OPT TTL/flags must NEVER be modified by aging.");

        // Advance past expiry (305s total -> inside StaleSeconds=120 grace) -> TryGetStale caps record TTLs to 19, OPT untouched!
        clock.Advance(TimeSpan.FromSeconds(185));
        byte[] staleBuf = new byte[512];
        int gStale = cache.TryGetStale(qClamp, staleBuf);
        Assert.AreEqual(rClamp.Length, gStale);
        DnsMessage mStale = DnsMessage.Parse(staleBuf.AsSpan(0, gStale));
        Assert.AreEqual(19u, mStale.Answers[0].Ttl);
        Assert.AreEqual(19u, mStale.Answers[1].Ttl);
        Assert.IsNotNull(mStale.Edns);
        Assert.IsTrue(mStale.Edns.DnssecOk, "OPT TTL/flags must NEVER be modified by stale TTL capping.");

        // 2. Also test branchless clamping on SystemClock leaf fast path (plain 2-record response where rec0 TTL < ageSeconds!)
        await using var sysCache = new CachingDnsClient(new NoOpUpstream(), new DnsCacheOptions { MaxEntries = 1000, MaxTtl = 86_400 }, ownsInner: false);
        long sysNow = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        byte[] qLeafClamp = BuildQuery("lclamp.edge.test", DnsRecordType.A, 0x502); // nameLen=18 -> leaf path!
        byte[] rLeafClamp = BuildRawWireResponse(DnsName.Parse("lclamp.edge.test").Wire.ToArray(),
            (ushort)DnsRecordType.A, (ushort)DnsClass.IN, [10, 41, 0, 1], ttl: 5,
            id: 0x502, answerCount: 2, perAnswerTtls: [5u, 0x8000_0200u]); // respLen = 12+18+4+32 = 66... wait use shorter name so respLen <= 64!
        byte[] qLeafClamp64 = BuildQuery("lc.edge.test", DnsRecordType.A, 0x503); // nameLen=14, respLen = 12+14+4+32 = 62 <= 64 -> FastCopy32To64Bit!
        byte[] rLeafClamp64 = BuildRawWireResponse(DnsName.Parse("lc.edge.test").Wire.ToArray(),
            (ushort)DnsRecordType.A, (ushort)DnsClass.IN, [10, 41, 0, 2], ttl: 5,
            id: 0x503, answerCount: 2, perAnswerTtls: [5u, 0x8000_0200u]);
        Assert.IsTrue(rLeafClamp64.Length <= 64 && qLeafClamp64.Length >= 28);
        Assert.IsTrue(TryBuildOracleKey(qLeafClamp64, out byte[] kLeafClamp64));
        Assert.IsTrue(sysCache.Import(kLeafClamp64, rLeafClamp64, sysNow - 20_000, sysNow + 3_600_000));
        Assert.IsTrue(sysCache.Trim());

        int gotLeafClamp = TryGetWithCanaries(sysCache, qLeafClamp64, 64, out byte[] bLeafClamp);
        Assert.AreEqual(rLeafClamp64.Length, gotLeafClamp);
        DnsMessage mLeafClamp = DnsMessage.Parse(bLeafClamp);
        Assert.AreEqual(0u, mLeafClamp.Answers[0].Ttl, "Leaf branchless aging must clamp TTL < ageSeconds to 0!");
        Assert.IsInRange(0x8000_0200u - 30u, 0x8000_0200u - 15u, mLeafClamp.Answers[1].Ttl, "Leaf branchless aging must preserve high-bit uint TTL!");

        // 3. Uncacheable responses rejected by Store: TTL=0, TC=1, SERVFAIL, REFUSED, FORMERR
        int countBefore = cache.Count;
        byte[] qRej = BuildQuery("reject.edge.test", DnsRecordType.A, 0x510);
        cache.Store(qRej, BuildAResponse(qRej, 1, 2, 3, 4, ttl: 0));
        Assert.AreEqual(countBefore, cache.Count, "TTL=0 must not be cached when MinTtl=0.");

        byte[] rTrunc = BuildAResponse(qRej, 1, 2, 3, 4, ttl: 300);
        rTrunc[2] |= 0x02; // TC=1
        cache.Store(qRej, rTrunc);
        Assert.AreEqual(countBefore, cache.Count, "Truncated TC=1 response must not be cached.");

        foreach (DnsResponseCode badCode in new[] { DnsResponseCode.ServerFailure, DnsResponseCode.Refused, DnsResponseCode.FormatError, DnsResponseCode.NotImplemented })
        {
            byte[] rBad = BuildRawWireResponse(DnsName.Parse("reject.edge.test").Wire.ToArray(),
                (ushort)DnsRecordType.A, (ushort)DnsClass.IN, [1, 2, 3, 4], ttl: 300, rcode: badCode);
            cache.Store(qRej, rBad);
            Assert.AreEqual(countBefore, cache.Count, $"RCODE {badCode} must not be cached.");
        }
    }

    // =========================================================================
    // CATEGORY 4: Bitwise Key Isolation & RFC 4343 Non-Letter 0x20 Traps
    // =========================================================================

    [TestMethod]
    public async Task AllSixFlagCombinations_CD_EDNS_DO_StrictlyIsolatedAcrossAllTiers()
    {
        // All 6 valid combinations for the EXACT SAME leaf-eligible domain!
        (bool Cd, bool Edns, bool Do, byte IpLast)[] combos =
        [
            (false, false, false, 1), // flags = 0
            (true,  false, false, 2), // flags = 1
            (false, true,  false, 3), // flags = 4
            (true,  true,  false, 4), // flags = 5
            (false, true,  true,  5), // flags = 6
            (true,  true,  true,  6), // flags = 7
        ];

        const string domain = "iso.flags.example"; // nameLen=19, qLen=35 (plain) -> leaf path!
        await using var cache = new CachingDnsClient(new NoOpUpstream(), new DnsCacheOptions { MaxEntries = 10_000 }, ownsInner: false);

        byte[][] queries = new byte[combos.Length][];
        for (int i = 0; i < combos.Length; i++)
        {
            var c = combos[i];
            queries[i] = BuildQuery(domain, DnsRecordType.A, (ushort)(0x600 + i), cd: c.Cd, edns: c.Edns, dnssecOk: c.Do);
            byte[] resp = BuildRawWireResponse(DnsName.Parse(domain).Wire.ToArray(), (ushort)DnsRecordType.A, (ushort)DnsClass.IN,
                [10, 60, 0, c.IpLast], ttl: 3600, id: (ushort)(0x600 + i), cd: c.Cd, edns: c.Edns, dnssecOk: c.Do);
            cache.Store(queries[i], resp);
        }
        Assert.AreEqual(6, cache.Count);

        void VerifyAllSix(string phase)
        {
            for (int i = 0; i < combos.Length; i++)
            {
                var c = combos[i];
                foreach (bool upper in new[] { false, true })
                {
                    byte[] q = BuildQuery(upper ? domain.ToUpperInvariant() : domain, DnsRecordType.A, (ushort)(0x700 + i), cd: c.Cd, edns: c.Edns, dnssecOk: c.Do);
                    int got = TryGetWithCanaries(cache, q, 512, out byte[] actual);
                    Assert.IsGreaterThan(0, got, $"[{phase}] Missing combo {i} (upper={upper}).");
                    DnsMessage msg = DnsMessage.Parse(actual);
                    byte ipLast = ((ARecordData)msg.Answers[0].Data).Address.GetAddressBytes()[3];
                    Assert.AreEqual(c.IpLast, ipLast, $"[{phase}] Cross-flag contamination for combo {i} (CD={c.Cd},EDNS={c.Edns},DO={c.Do},upper={upper})!");
                    Assert.AreEqual(c.Edns, msg.Edns is not null, $"[{phase}] EDNS presence mismatch for combo {i}.");
                    if (c.Edns) Assert.AreEqual(c.Do, msg.Edns!.DnssecOk, $"[{phase}] DO flag mismatch for combo {i}.");
                }
            }
        }

        VerifyAllSix("Gen1");
        Assert.IsTrue(cache.Trim());
        VerifyAllSix("Gen2");

        // Promote HotGen0 on the 2 plain variants + 1,500 fillers, then re-verify all 6!
        long unixNow = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        for (int f = 0; f < 1_500; f++)
        {
            byte[] fq = BuildQuery($"fl{f}.z{f % 11}.iso.test", DnsRecordType.A, (ushort)(f + 1));
            byte[] fr = BuildAResponse(fq, 10, 61, (byte)(f >> 8), (byte)f, ttl: 3600);
            Assert.IsTrue(TryBuildOracleKey(fq, out byte[] fk));
            Assert.IsTrue(cache.Import(fk, fr, unixNow - 3_000, unixNow + 3_600_000));
        }
        Assert.IsTrue(cache.Trim());
        await PromoteHotGen0Async(cache, [queries[0], queries[1]]);
        VerifyAllSix("HotGen0");

        // Removing the domain must remove ALL 6 flag variants!
        cache.Remove(DnsName.Parse(domain.ToUpperInvariant()));
        Assert.AreEqual(1_500, cache.Count);
        for (int i = 0; i < combos.Length; i++)
            Assert.AreEqual(0, TryGetWithCanaries(cache, queries[i], 512, out _));
    }

    [TestMethod]
    public async Task QTypeAndQClass_Bit0x20Pairs_NeverCollideAcrossHashOrSimdCompare()
    {
        // Every pair below hashes into the EXACT SAME CRC32 bucket via | 0x20!
        (ushort T1, ushort C1, ushort T2, ushort C2)[] pairs =
        [
            (1,  1, 33, 1),   // A (1) vs SRV (33)
            (2,  1, 34, 1),   // NS (2) vs 34
            (16, 1, 48, 1),   // TXT (16) vs DNSKEY (48)
            (28, 1, 60, 1),   // AAAA (28) vs CDNSKEY (60)
            (65, 1, 97, 1),   // HTTPS (65='A') vs 97='a'
            (90, 1, 122, 1),  // 90='Z' vs 122='z'
            (15, 1, 15, 33),  // QCLASS IN (1) vs 33 (MX)
            (15, 3, 15, 35),  // QCLASS CH (3) vs 35 (MX)
        ];

        await using var cache = new CachingDnsClient(new NoOpUpstream(), new DnsCacheOptions { MaxEntries = 10_000 }, ownsInner: false);

        // Part A: Store ONLY T1/C1 (verify T2/C2 strictly misses!), then store BOTH (verify zero cross-hit!)
        byte[] wireName = DnsName.Parse("trap0x20.dns.test").Wire.ToArray(); // nameLen=19 -> leaf path!
        byte[] wireNameUpper = DnsName.Parse("TRAP0X20.DNS.TEST").Wire.ToArray();

        for (int i = 0; i < pairs.Length; i++)
        {
            var p = pairs[i];
            byte[] q1 = BuildRawWireQuery(wireName, p.T1, p.C1, (ushort)(0x800 + i));
            byte[] r1 = BuildRawWireResponse(wireName, p.T1, p.C1, [0xAA, (byte)i, (byte)p.T1, (byte)p.C1], ttl: 3600);
            cache.Store(q1, r1);
        }
        Assert.IsTrue(cache.Trim());

        for (int i = 0; i < pairs.Length; i++)
        {
            var p = pairs[i];
            byte[] q2Lower = BuildRawWireQuery(wireName, p.T2, p.C2, 0x850);
            byte[] q2Upper = BuildRawWireQuery(wireNameUpper, p.T2, p.C2, 0x851);
            Assert.AreEqual(0, TryGetWithCanaries(cache, q2Lower, 512, out _), $"Absent pair partner ({p.T2}/{p.C2}) falsely hit ({p.T1}/{p.C1})!");
            Assert.AreEqual(0, TryGetWithCanaries(cache, q2Upper, 512, out _), $"Absent uppercase partner ({p.T2}/{p.C2}) falsely hit ({p.T1}/{p.C1})!");
        }

        // Part B: Now store ALL T2/C2 partners too, add 1,500 fillers, promote HotGen0 ONLY on T1/C1,
        // and verify BOTH T1/C1 (in HotGen0) AND T2/C2 (in Gen2, colliding hash with HotGen0!) return exact distinct answers!
        for (int i = 0; i < pairs.Length; i++)
        {
            var p = pairs[i];
            byte[] q2 = BuildRawWireQuery(wireName, p.T2, p.C2, (ushort)(0x900 + i));
            byte[] r2 = BuildRawWireResponse(wireName, p.T2, p.C2, [0xBB, (byte)i, (byte)p.T2, (byte)p.C2], ttl: 3600);
            cache.Store(q2, r2);
        }
        long unixNow = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        for (int f = 0; f < 1_500; f++)
        {
            byte[] fq = BuildQuery($"qt{f}.z{f % 17}.trap.test", DnsRecordType.A, (ushort)(f + 1));
            byte[] fr = BuildAResponse(fq, 10, 70, (byte)(f >> 8), (byte)f, ttl: 3600);
            Assert.IsTrue(TryBuildOracleKey(fq, out byte[] fk));
            Assert.IsTrue(cache.Import(fk, fr, unixNow - 2_000, unixNow + 3_600_000));
        }
        Assert.IsTrue(cache.Trim());

        // Because T2 was stored AFTER the first Trim(), T2 sits ahead of T1 in Gen 2's probe chains.
        // Promote HotGen0 on T2 first, verify BOTH T2 (in HotGen0) and T1 (colliding hash in Gen 2) return distinct answers!
        byte[][] hotT2 = pairs.Select((p, i) => BuildRawWireQuery(wireName, p.T2, p.C2, (ushort)(0x900 + i))).ToArray();
        await PromoteHotGen0Async(cache, hotT2);

        void VerifyBothPartners(string direction)
        {
            for (int i = 0; i < pairs.Length; i++)
            {
                var p = pairs[i];
                foreach (byte[] wn in new[] { wireName, wireNameUpper })
                {
                    byte[] q1 = BuildRawWireQuery(wn, p.T1, p.C1, 0xA01);
                    int g1 = TryGetWithCanaries(cache, q1, 512, out byte[] a1);
                    Assert.IsGreaterThan(0, g1, $"[{direction}] T1/C1 ({p.T1}/{p.C1}) missed!");
                    Assert.AreEqual(0xAA, a1[^4], $"[{direction}] T1/C1 ({p.T1}/{p.C1}) got T2/C2 data!");
                    Assert.AreEqual((byte)p.T1, a1[^2]);

                    byte[] q2 = BuildRawWireQuery(wn, p.T2, p.C2, 0xA02);
                    int g2 = TryGetWithCanaries(cache, q2, 512, out byte[] a2);
                    Assert.IsGreaterThan(0, g2, $"[{direction}] T2/C2 ({p.T2}/{p.C2}) missed!");
                    Assert.AreEqual(0xBB, a2[^4], $"[{direction}] T2/C2 ({p.T2}/{p.C2}) got T1/C1 data!");
                    Assert.AreEqual((byte)p.T2, a2[^2]);
                }
            }
        }

        VerifyBothPartners("T2-in-HotGen0");

        // Now re-store T1 so T1 precedes T2 in Gen 2, promote HotGen0 on T1, and verify the reverse direction too!
        for (int i = 0; i < pairs.Length; i++)
        {
            var p = pairs[i];
            byte[] q1 = BuildRawWireQuery(wireName, p.T1, p.C1, (ushort)(0x800 + i));
            byte[] r1 = BuildRawWireResponse(wireName, p.T1, p.C1, [0xAA, (byte)i, (byte)p.T1, (byte)p.C1], ttl: 3600);
            cache.Store(q1, r1);
        }
        Assert.IsTrue(cache.Trim());
        byte[][] hotT1 = pairs.Select((p, i) => BuildRawWireQuery(wireName, p.T1, p.C1, (ushort)(0x800 + i))).ToArray();
        await PromoteHotGen0Async(cache, hotT1);
        VerifyBothPartners("T1-in-HotGen0");
    }

    [TestMethod]
    public async Task Rfc4343_NonLetterBytesDifferingBy0x20_NeverCaseFold()
    {
        // RFC 4343: ONLY ASCII 0x41..0x5A ('A'..'Z') <-> 0x61..0x7A ('a'..'z') case-fold.
        // Non-letter byte pairs differing by 0x20 MUST stay distinct across ALL compare paths:
        //   - leaf TryGetCached (12..28B name)
        //   - EqualsQuestionFolded (8..32B name SWAR)
        //   - EqualsQNameFoldedSlow (SSE2 >=16B FoldAscii128 + scalar <16B)
        //   - EqualsOverflowQuestion (overflow slab)
        (byte B1, byte B2, string Label)[] nonLetterPairs =
        [
            (0x40, 0x60, "at-vs-backtick"),      // '@' vs '`' (boundary right below 'A'/'a'!)
            (0x5B, 0x7B, "lbracket-vs-lbrace"),  // '[' vs '{' (boundary right above 'Z'/'z'!)
            (0x5C, 0x7C, "bslash-vs-pipe"),      // '\' vs '|'
            (0x5F, 0x7F, "underscore-vs-del"),   // '_' vs DEL
            (0x10, 0x30, "ctrl-vs-zero"),        // 0x10 vs '0'
            (0xC1, 0xE1, "latin1-Aacute"),       // high-bit non-ASCII bytes differing by 0x20
        ];

        // Test at 3 QNAME lengths: 7B (scalar <8), 18B (leaf + HotGen0 + SWAR), 40B (SSE2 loop >32)!
        int[] labelLens = [5, 16, 38]; // wire name = [len, bytes..., 0] => wireLen = labelLen + 2

        await using var cache = new CachingDnsClient(new NoOpUpstream(), new DnsCacheOptions { MaxEntries = 10_000 }, ownsInner: false);

        var hotPromoList = new List<byte[]>();
        var testCases = new List<(string Desc, byte[] Q1, byte[] Q2, byte Tag1, byte Tag2)>();

        int idx = 0;
        foreach (int labelLen in labelLens)
        {
            foreach (var (b1, b2, desc) in nonLetterPairs)
            {
                idx++;
                byte[] wn1 = new byte[labelLen + 2];
                byte[] wn2 = new byte[labelLen + 2];
                wn1[0] = (byte)labelLen;
                wn2[0] = (byte)labelLen;
                for (int k = 0; k < labelLen; k++)
                {
                    byte fill = (byte)('a' + ((idx + k) % 26));
                    wn1[1 + k] = fill;
                    wn2[1 + k] = fill;
                }
                // Place the special non-letter byte in the middle of the label!
                int pos = 1 + labelLen / 2;
                wn1[pos] = b1;
                wn2[pos] = b2;
                wn1[^1] = 0;
                wn2[^1] = 0;

                byte[] q1 = BuildRawWireQuery(wn1, (ushort)DnsRecordType.A, (ushort)DnsClass.IN, (ushort)(0xB00 + idx));
                byte[] q2 = BuildRawWireQuery(wn2, (ushort)DnsRecordType.A, (ushort)DnsClass.IN, (ushort)(0xC00 + idx));
                byte[] r1 = BuildRawWireResponse(wn1, (ushort)DnsRecordType.A, (ushort)DnsClass.IN, [10, 1, (byte)idx, 0x11], ttl: 3600);
                byte[] r2 = BuildRawWireResponse(wn2, (ushort)DnsRecordType.A, (ushort)DnsClass.IN, [10, 2, (byte)idx, 0x22], ttl: 3600);

                // First store ONLY q1 -> verify q2 misses even in Gen 1!
                cache.Store(q1, r1);
                Assert.AreEqual(0, TryGetWithCanaries(cache, q2, 512, out _), $"Gen1: {desc} (len={labelLen}) falsely folded 0x{b2:X2} to 0x{b1:X2}!");

                // Then store q2 too!
                cache.Store(q2, r2);
                testCases.Add(($"{desc}-len{labelLen}", q1, q2, 0x11, 0x22));
                if (labelLen == 16) hotPromoList.Add(q1);
            }

            // Also verify TRUE ASCII boundary letters 'A' (0x41) <-> 'a' (0x61) and 'Z' (0x5A) <-> 'z' (0x7A) ALWAYS fold!
            byte[] wnLower = new byte[labelLen + 2];
            byte[] wnUpper = new byte[labelLen + 2];
            wnLower[0] = (byte)labelLen;
            wnUpper[0] = (byte)labelLen;
            for (int k = 0; k < labelLen; k++)
            {
                wnLower[1 + k] = (k & 1) == 0 ? (byte)'a' : (byte)'z';
                wnUpper[1 + k] = (k & 1) == 0 ? (byte)'A' : (byte)'Z';
            }
            byte[] qAZLower = BuildRawWireQuery(wnLower, (ushort)DnsRecordType.A, (ushort)DnsClass.IN, 0xD01);
            byte[] qAZUpper = BuildRawWireQuery(wnUpper, (ushort)DnsRecordType.A, (ushort)DnsClass.IN, 0xD02);
            byte[] rAZ = BuildRawWireResponse(wnLower, (ushort)DnsRecordType.A, (ushort)DnsClass.IN, [10, 9, (byte)labelLen, 0x99], ttl: 3600);
            cache.Store(qAZLower, rAZ);
            int gotAZ = TryGetWithCanaries(cache, qAZUpper, 512, out byte[] actualAZ);
            Assert.AreEqual(rAZ.Length, gotAZ, $"'A'/'Z' <-> 'a'/'z' must fold for len={labelLen}.");
            Assert.AreEqual(0x99, actualAZ[^1]);
        }

        // Compile to Gen 2, add fillers, promote HotGen0 on the 18B Q1 keys, and re-verify ALL pairs!
        long unixNow = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        for (int f = 0; f < 1_500; f++)
        {
            byte[] fq = BuildQuery($"nl{f}.z{f % 17}.rfc.test", DnsRecordType.A, (ushort)(f + 1));
            byte[] fr = BuildAResponse(fq, 10, 75, (byte)(f >> 8), (byte)f, ttl: 3600);
            Assert.IsTrue(TryBuildOracleKey(fq, out byte[] fk));
            Assert.IsTrue(cache.Import(fk, fr, unixNow - 2_000, unixNow + 3_600_000));
        }
        Assert.IsTrue(cache.Trim());
        await PromoteHotGen0Async(cache, hotPromoList.ToArray());

        foreach (var (desc, q1, q2, tag1, tag2) in testCases)
        {
            int g1 = TryGetWithCanaries(cache, q1, 512, out byte[] a1);
            Assert.IsGreaterThan(0, g1, $"HotGen0/Gen2: {desc} Q1 missed!");
            Assert.AreEqual(tag1, a1[^1], $"HotGen0/Gen2: {desc} Q1 returned Q2's data!");

            int g2 = TryGetWithCanaries(cache, q2, 512, out byte[] a2);
            Assert.IsGreaterThan(0, g2, $"HotGen0/Gen2: {desc} Q2 missed!");
            Assert.AreEqual(tag2, a2[^1], $"HotGen0/Gen2: {desc} Q2 returned Q1's data!");

            // Also uppercase ASCII letters inside Q2 while keeping non-letter byte B2 intact -> must STILL hit Q2, never Q1!
            byte[] q2Mixed = q2.ToArray();
            int len = q2Mixed[12];
            for (int k = 0; k < len; k++)
                if (q2Mixed[13 + k] is >= (byte)'a' and <= (byte)'z') q2Mixed[13 + k] = (byte)(q2Mixed[13 + k] - 32);
            int g2m = TryGetWithCanaries(cache, q2Mixed, 512, out byte[] a2m);
            Assert.IsGreaterThan(0, g2m, $"HotGen0/Gen2: {desc} uppercase-mixed Q2 missed!");
            Assert.AreEqual(tag2, a2m[^1], $"HotGen0/Gen2: {desc} uppercase-mixed Q2 collided with Q1!");
        }
    }

    // =========================================================================
    // CATEGORY 5: Adversarial / Malformed Wire, Trailing Bytes, Non-Canonical & Header Integrity
    // =========================================================================

    [TestMethod]
    public async Task MalformedAndNonStandardQueries_NeverCrashAndAlwaysMiss()
    {
        await using var cache = new CachingDnsClient(new NoOpUpstream(), new DnsCacheOptions { MaxEntries = 10_000 }, ownsInner: false);

        // Seed 1,500 valid entries and promote HotGen0 so malformed inputs hit the hottest leaf path too!
        long unixNow = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        byte[][] hotQ = new byte[32][];
        for (int i = 0; i < 1_500; i++)
        {
            byte[] q = BuildQuery($"valid{i}.z{i % 19}.sec.test", DnsRecordType.A, (ushort)(i + 1));
            byte[] r = BuildAResponse(q, 10, 90, (byte)(i >> 8), (byte)i, ttl: 3600);
            Assert.IsTrue(TryBuildOracleKey(q, out byte[] k));
            Assert.IsTrue(cache.Import(k, r, unixNow - 1_000, unixNow + 3_600_000));
            if (i < 32) hotQ[i] = q;
        }
        Assert.IsTrue(cache.Trim());
        await PromoteHotGen0Async(cache, hotQ);

        var malformed = new List<(string Name, byte[] Packet)>
        {
            ("empty", []),
            ("1-byte", [0x01]),
            ("11-bytes", new byte[11]),
            ("12-byte-hdr-only", new byte[12]),
            ("16-bytes-no-qclass", new byte[16]),
        };

        // QR=1 (response as query) at leaf length (34B)
        byte[] qr1 = hotQ[0].ToArray();
        qr1[2] |= 0x80;
        malformed.Add(("QR=1", qr1));

        // OpCode 1..15 at leaf length
        for (int opcode = 1; opcode <= 15; opcode++)
        {
            byte[] opPkt = hotQ[0].ToArray();
            opPkt[2] = (byte)((opPkt[2] & 0x87) | (opcode << 3));
            malformed.Add(($"OpCode={opcode}", opPkt));
        }

        // QD=0, QD=2
        byte[] qd0 = hotQ[0].ToArray(); qd0[5] = 0;
        byte[] qd2 = hotQ[0].ToArray(); qd2[5] = 2;
        malformed.Add(("QD=0", qd0));
        malformed.Add(("QD=2", qd2));

        // Compression pointer in question (at leaf length 34B and short length 20B)
        byte[] ptrLeaf = new byte[34]; ptrLeaf[5] = 1; ptrLeaf[12] = 0xC0; ptrLeaf[13] = 0x0C;
        byte[] ptrShort = new byte[20]; ptrShort[5] = 1; ptrShort[12] = 0xC0; ptrShort[13] = 0x0C;
        malformed.Add(("ptr-in-question-leaf", ptrLeaf));
        malformed.Add(("ptr-in-question-short", ptrShort));

        // Invalid label lengths (> 63): 64, 65 ('A'), 97 ('a'), 128, 191, 255
        foreach (byte badLen in new byte[] { 64, 65, 97, 128, 191, 255 })
        {
            byte[] bad = new byte[34];
            bad[5] = 1;
            bad[12] = badLen;
            bad[29] = 0;
            malformed.Add(($"bad-label-{badLen}", bad));
        }

        // Truncated label (label length 30 in a 34-byte packet)
        byte[] truncLabel = new byte[34]; truncLabel[5] = 1; truncLabel[12] = 30;
        malformed.Add(("truncated-label", truncLabel));

        // Missing root terminator (all non-zero bytes in leaf length 34B)
        byte[] noRoot = new byte[34]; noRoot[5] = 1; noRoot.AsSpan(12).Fill((byte)'x');
        malformed.Add(("no-root-zero", noRoot));

        // QNAME > 255 bytes (260 bytes of valid-looking labels)
        byte[] tooLong = new byte[12 + 260 + 4];
        tooLong[5] = 1;
        int lp = 12;
        for (int c = 0; c < 4; c++) { tooLong[lp++] = 63; tooLong.AsSpan(lp, 63).Fill((byte)'a'); lp += 63; }
        tooLong[lp++] = 2; tooLong[lp++] = (byte)'b'; tooLong[lp++] = (byte)'c'; tooLong[lp] = 0;
        malformed.Add(("qname-over-255", tooLong));

        // Truncated EDNS OPT (AR=1 but only 5 extra bytes)
        byte[] truncOpt = new byte[hotQ[0].Length + 5];
        hotQ[0].CopyTo(truncOpt, 0);
        truncOpt[11] = 1;
        // Note: TryBuildKey ignores invalid OPT and treats it as plain query, so use an uncached name for miss check!
        byte[] uncached = BuildQuery("absent999.sec.test", DnsRecordType.A, 0xE01);
        byte[] truncOptAbsent = new byte[uncached.Length + 5];
        uncached.CopyTo(truncOptAbsent, 0);
        truncOptAbsent[11] = 1;
        malformed.Add(("truncated-opt-absent", truncOptAbsent));

        int countBefore = cache.Count;
        long hitsBefore = cache.Hits;
        byte[] dummyResp = BuildAResponse(hotQ[0], 1, 2, 3, 4, ttl: 300);

        foreach (var (name, pkt) in malformed)
        {
            Assert.AreEqual(0, TryGetWithCanaries(cache, pkt, 512, out _), $"Malformed '{name}' must miss and write 0 bytes.");
            Assert.AreEqual(0, cache.TryGetStale(pkt, new byte[512]), $"Malformed '{name}' must miss on TryGetStale.");
            if (name != "truncated-opt-absent")
                cache.Store(pkt, dummyResp);
        }

        Assert.AreEqual(countBefore, cache.Count, "Malformed queries must never insert into cache.");
        Assert.AreEqual(hitsBefore, cache.Hits, "Malformed queries must never increment Hits.");
    }

    [TestMethod]
    public async Task TrailingBytesAndExtraOptRecords_HasEmbeddedZeroFallback_MatchesOracle()
    {
        await using var cache = new CachingDnsClient(new NoOpUpstream(), new DnsCacheOptions { MaxEntries = 10_000 }, ownsInner: false);

        // Store entries with various name lengths (plain AND EDNS DO=0 / DO=1)
        string[] domains = ["a.co", "short.test", "hello.com", "host.example.com"];
        byte[][] plainQ = new byte[domains.Length][];
        byte[][] ednsDo0Q = new byte[domains.Length][];
        byte[][] ednsDo1Q = new byte[domains.Length][];

        for (int i = 0; i < domains.Length; i++)
        {
            plainQ[i] = BuildQuery(domains[i], DnsRecordType.A, (ushort)(0xF00 + i));
            ednsDo0Q[i] = BuildQuery(domains[i], DnsRecordType.A, (ushort)(0xF10 + i), edns: true, dnssecOk: false);
            ednsDo1Q[i] = BuildQuery(domains[i], DnsRecordType.A, (ushort)(0xF20 + i), edns: true, dnssecOk: true);
            cache.Store(plainQ[i], BuildAResponse(plainQ[i], 10, 1, (byte)i, 1, ttl: 3600));
            cache.Store(ednsDo0Q[i], BuildRawWireResponse(DnsName.Parse(domains[i]).Wire.ToArray(), (ushort)DnsRecordType.A, (ushort)DnsClass.IN, [10, 2, (byte)i, 2], 3600, edns: true, dnssecOk: false));
            cache.Store(ednsDo1Q[i], BuildRawWireResponse(DnsName.Parse(domains[i]).Wire.ToArray(), (ushort)DnsRecordType.A, (ushort)DnsClass.IN, [10, 3, (byte)i, 3], 3600, edns: true, dnssecOk: true));
        }

        // Add fillers + compile Gen 2 + promote HotGen0 so padded queries hit the leaf path first and exercise HasEmbeddedZero8To32!
        long unixNow = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        byte[][] hotFill = new byte[32][];
        for (int f = 0; f < 1_500; f++)
        {
            byte[] fq = BuildQuery($"pad{f}.z{f % 17}.trail.test", DnsRecordType.A, (ushort)(f + 1));
            byte[] fr = BuildAResponse(fq, 10, 91, (byte)(f >> 8), (byte)f, ttl: 3600);
            Assert.IsTrue(TryBuildOracleKey(fq, out byte[] fk));
            Assert.IsTrue(cache.Import(fk, fr, unixNow - 1_000, unixNow + 3_600_000));
            if (f < 32) hotFill[f] = fq;
        }
        Assert.IsTrue(cache.Trim());
        await PromoteHotGen0Async(cache, hotFill);

        for (int i = 0; i < domains.Length; i++)
        {
            byte[] wn = DnsName.Parse(domains[i]).Wire.ToArray();

            // 1. Plain queries with 1..22 trailing bytes (sweeps qLen through 28..44 leaf path & >44!)
            foreach (int padLen in new[] { 1, 2, 3, 4, 7, 8, 9, 12, 16, 22 })
            {
                byte[] trail = new byte[padLen];
                trail.AsSpan().Fill(0x42);
                // Also test trailing byte ending in 0x00 (trickiest case for nameLen-1 == 0 check!)
                foreach (bool endWithZero in new[] { false, true })
                {
                    if (endWithZero && padLen >= 5) trail[^5] = 0;
                    byte[] padded = BuildRawWireQuery(wn, (ushort)DnsRecordType.A, (ushort)DnsClass.IN, 0xFACE, trailingGarbage: trail);
                    int got = TryGetWithCanaries(cache, padded, 512, out byte[] actual);
                    Assert.IsGreaterThan(0, got, $"Padded plain query (domain={domains[i]}, padLen={padLen}, endZero={endWithZero}, totalLen={padded.Length}) missed!");
                    DnsMessage msg = DnsMessage.Parse(actual);
                    var ip = ((ARecordData)msg.Answers[0].Data).Address.GetAddressBytes();
                    Assert.AreEqual(1, ip[1], "Padded plain query returned wrong variant!");
                    Assert.AreEqual((byte)i, ip[2]);
                }
            }

            // 2. EDNS queries with non-empty OPT RDATA (e.g. 12-byte EDNS Client Subnet / Cookie option)
            byte[] optRdata = [0x00, 0x0A, 0x00, 0x08, 1, 2, 3, 4, 5, 6, 7, 8];
            byte[] qEdns0Opt = BuildRawWireQuery(wn, (ushort)DnsRecordType.A, (ushort)DnsClass.IN, 0x1111, edns: true, dnssecOk: false, extraOptRdata: optRdata);
            int g0 = TryGetWithCanaries(cache, qEdns0Opt, 512, out byte[] a0);
            Assert.IsGreaterThan(0, g0, $"EDNS DO=0 with OPT RDATA missed for {domains[i]}!");
            Assert.AreEqual(2, ((ARecordData)DnsMessage.Parse(a0).Answers[0].Data).Address.GetAddressBytes()[1]);

            byte[] qEdns1Opt = BuildRawWireQuery(wn, (ushort)DnsRecordType.A, (ushort)DnsClass.IN, 0x2222, edns: true, dnssecOk: true, extraOptRdata: optRdata);
            int g1 = TryGetWithCanaries(cache, qEdns1Opt, 512, out byte[] a1);
            Assert.IsGreaterThan(0, g1, $"EDNS DO=1 with OPT RDATA missed for {domains[i]}!");
            Assert.AreEqual(3, ((ARecordData)DnsMessage.Parse(a1).Answers[0].Data).Address.GetAddressBytes()[1]);
        }
    }

    [TestMethod]
    public async Task NonCanonicalResponses_UppercaseQuestionAnd88Vs89ByteKeyBoundary_RoundTripAcrossAllTiers()
    {
        var clock = new ManualClock();
        await using var cache = new CachingDnsClient(new NoOpUpstream(), new DnsCacheOptions { MaxEntries = 1000 }, ownsInner: false, clock);
        cache.TrackChanges = true;

        // Test 3 non-canonical responses (stored response has UPPERCASE QNAME so CanStoreCanonicalInline == false):
        //   - leaf-length (nameLen=18, keyLen=23 -> overflow w/ inline key!)
        //   - exact MaxInlineOverflowKeyLen boundary: keyLen == 88 (nameLen == 83 -> OverflowInlineKeyFlag == 1)
        //   - just above boundary: keyLen == 89 (nameLen == 84 -> OverflowInlineKeyFlag == 0, key in OverflowSlab!)
        int[] nameLens = [18, 83, 84];
        var cases = new List<(string Lower, byte[] Query, byte[] Resp)>();

        for (int i = 0; i < nameLens.Length; i++)
        {
            string lower = BuildDomainOfExactWireLength(nameLens[i], seed: 100 + i);
            string upper = lower.ToUpperInvariant();
            byte[] q = BuildQuery(lower, DnsRecordType.A, (ushort)(0x900 + i));
            // Stored response intentionally carries UPPERCASE question!
            byte[] resp = BuildRawWireResponse(DnsName.Parse(upper).Wire.ToArray(), (ushort)DnsRecordType.A, (ushort)DnsClass.IN,
                [10, 50, (byte)nameLens[i], (byte)(i + 1)], ttl: 600, id: (ushort)(0x900 + i));
            cache.Store(q, resp);
            cases.Add((lower, q, resp));
        }

        Assert.IsTrue(cache.Trim()); // Compile into Gen 2 OverflowSlab!

        clock.Advance(TimeSpan.FromSeconds(30));

        foreach (var (lower, q, origResp) in cases)
        {
            foreach (string qDom in new[] { lower, lower.ToUpperInvariant(), FlipCase(lower, allUpper: false) })
            {
                byte[] query = BuildQuery(qDom, DnsRecordType.A, 0xBEEF, rd: false);
                int got = TryGetWithCanaries(cache, query, origResp.Length, out byte[] actual);
                Assert.AreEqual(origResp.Length, got, $"Non-canonical entry missed for {qDom}.");
                byte[] expected = TransformOracleResponse(origResp, query, staleCap: null, ageSeconds: 30);
                // Byte-for-byte verifies the stored UPPERCASE QNAME inside the response was preserved untouched!
                CollectionAssert.AreEqual(expected, actual, $"Non-canonical byte-for-byte mismatch for {qDom}.");
            }
        }

        // TakeChanges must deliver all 3 exact lowercase keys and exact non-canonical responses!
        var changes = new List<DnsCachedResponse>();
        Assert.AreEqual(3, cache.TakeChanges(changes));
        Assert.HasCount(3, changes);

        // Remove by name must find and delete both inline-key (keyLen=88) and slab-key (keyLen=89) overflow entries!
        foreach (var (lower, q, _) in cases)
        {
            cache.Remove(DnsName.Parse(lower.ToUpperInvariant()));
            Assert.AreEqual(0, TryGetWithCanaries(cache, q, 512, out _));
        }
        Assert.AreEqual(0, cache.Count);
    }

    [TestMethod]
    public async Task HeaderFlagPreservation_OnlyIdAndRdMutated_AllOtherHeaderBitsUntouched()
    {
        await using var cache = new CachingDnsClient(new NoOpUpstream(), new DnsCacheOptions { MaxEntries = 10_000 }, ownsInner: false);

        (bool Aa, bool Ra, bool Ad, bool Cd, DnsResponseCode Rcode, string Dom)[] variants =
        [
            (true,  true,  true,  false, DnsResponseCode.NoError,   "hdr0.flags.test"),
            (false, false, false, false, DnsResponseCode.NoError,   "hdr1.flags.test"),
            (true,  false, true,  true,  DnsResponseCode.NoError,   "hdr2.flags.test"),
            (true,  true,  false, false, DnsResponseCode.NameError, "hdr3.flags.test"),
        ];

        byte[][] queries = new byte[variants.Length][];
        byte[][] stored = new byte[variants.Length][];
        for (int i = 0; i < variants.Length; i++)
        {
            var v = variants[i];
            queries[i] = BuildQuery(v.Dom, DnsRecordType.A, 0x0001, rd: true, cd: v.Cd);
            stored[i] = BuildRawWireResponse(DnsName.Parse(v.Dom).Wire.ToArray(), (ushort)DnsRecordType.A, (ushort)DnsClass.IN,
                [10, 80, 0, (byte)(i + 1)], ttl: 3600, id: 0x0001, rd: (i & 1) == 0,
                cd: v.Cd, aa: v.Aa, ra: v.Ra, ad: v.Ad, rcode: v.Rcode,
                answerCount: v.Rcode == DnsResponseCode.NameError ? 0 : 1);
            // Set reserved Z bit (bit 6 of byte 3) on variant 1 to prove even reserved bits are untouched!
            if (i == 1) stored[i][3] |= 0x40;
            cache.Store(queries[i], stored[i]);
        }

        // Add fillers + compile Gen 2 + promote HotGen0 on all 4 header variants!
        long unixNow = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        for (int f = 0; f < 1_500; f++)
        {
            byte[] fq = BuildQuery($"hf{f}.z{f % 17}.hdr.test", DnsRecordType.A, (ushort)(f + 1));
            byte[] fr = BuildAResponse(fq, 10, 81, (byte)(f >> 8), (byte)f, ttl: 3600);
            Assert.IsTrue(TryBuildOracleKey(fq, out byte[] fk));
            Assert.IsTrue(cache.Import(fk, fr, unixNow - 1_000, unixNow + 3_600_000));
        }
        Assert.IsTrue(cache.Trim());
        await PromoteHotGen0Async(cache, queries);

        ushort[] ids = [0x0000, 0x0001, 0x1234, 0xABCD, 0xFFFF];
        for (int i = 0; i < variants.Length; i++)
        {
            var v = variants[i];
            foreach (ushort id in ids)
            {
                foreach (bool rd in new[] { false, true })
                {
                    byte[] q = BuildQuery(v.Dom, DnsRecordType.A, id, rd: rd, cd: v.Cd);
                    int got = TryGetWithCanaries(cache, q, stored[i].Length, out byte[] actual);
                    Assert.AreEqual(stored[i].Length, got);

                    // Bytes 0..1 == query ID
                    Assert.AreEqual(id, BinaryPrimitives.ReadUInt16BigEndian(actual.AsSpan(0, 2)));
                    // Byte 2: bit 0 == query RD, bits 7..1 == stored[i][2] bits 7..1!
                    byte expectedB2 = (byte)((stored[i][2] & 0xFE) | (rd ? 1 : 0));
                    Assert.AreEqual(expectedB2, actual[2], $"Byte 2 header flags mutated for variant {i}!");
                    // Bytes 3..11 MUST be 100% bit-identical to stored[i][3..11]!
                    CollectionAssert.AreEqual(stored[i][3..12], actual[3..12], $"Header bytes 3..11 mutated for variant {i}!");
                }
            }
        }
    }

    // =========================================================================
    // CATEGORY 6: Active HotGen0 Dynamic Mutations, Expiry, Demotion, Tombstones,
    //             Partitioned Cache & StripedCounter Stress
    // =========================================================================

    [TestMethod]
    public async Task ActiveHotGen0_DynamicOptionsAndMetricsMutation_TakesEffectImmediately()
    {
        var upstream = new RecordingUpstream();
        var opts = new DnsCacheOptions { MaxEntries = 10_000, MaxTtl = 86_400 };
        await using var cache = new CachingDnsClient(upstream, opts, ownsInner: false);

        const int total = 2_000;
        long unixNow = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        byte[][] queries = new byte[total][];
        for (int i = 0; i < total; i++)
        {
            queries[i] = BuildQuery($"dyn{i}.z{i % 29}.hot.test", DnsRecordType.A, (ushort)(i + 1));
            byte[] r = BuildAResponse(queries[i], 10, 11, (byte)(i >> 8), (byte)i, ttl: 60);
            Assert.IsTrue(TryBuildOracleKey(queries[i], out byte[] k));
            // Stored 10s ago, expires in 30s (within KeepFreshWindowMilliseconds=60s AND RefreshAgeSeconds=1s!)
            Assert.IsTrue(cache.Import(k, r, unixNow - 10_000, unixNow + 30_000));
        }
        Assert.IsTrue(cache.Trim());

        byte[][] hotQ = queries[..32];
        await PromoteHotGen0Async(cache, hotQ);

        // 1. Dynamically attach Metrics while HotGen0 is active -> HotGen0 MUST remain active in _fastGen2WithMetrics
        //    and record EXACT Lookups & Hits (ZERO double-counting across HotGen0 + Gen2 fallback + mixed-case fallback!)
        var metrics = new DnsTrafficMetrics();
        cache.Metrics = metrics;
        var (_, g2WithM, _, fg2WithM, fg2mWithM) = InspectTiers(cache);
        Assert.IsNull(fg2WithM, "_fastGen2 must be null while Metrics is attached.");
        Assert.IsNotNull(fg2mWithM);
        Assert.AreNotSame(g2WithM, fg2mWithM, "HotGen0 should remain active in _fastGen2WithMetrics when Metrics is attached!");

        byte[] buf = new byte[512];
        long hitsBefore = cache.Hits;

        for (int i = 0; i < 100; i++) Assert.IsGreaterThan(0, cache.TryGetCached(hotQ[i % 32], buf)); // HotGen0 leaf hit
        for (int i = 0; i < 50; i++) Assert.IsGreaterThan(0, cache.TryGetCached(queries[500 + i], buf)); // HotGen0 miss -> Gen2 fallback hit!
        for (int i = 0; i < 30; i++) Assert.IsGreaterThan(0, cache.TryGetCached(BuildQuery($"DYN{i}.Z{i % 29}.HOT.TEST", DnsRecordType.A, (ushort)(i + 1)), buf)); // mixed-case fallback!
        for (int i = 0; i < 20; i++) Assert.AreEqual(0, cache.TryGetCached(BuildQuery($"absent{i}.hot.test", DnsRecordType.A, 1), buf)); // genuine miss

        DnsTrafficInterval iv = metrics.TakeInterval();
        Assert.AreEqual(200, iv.Lookups, "Metrics.Lookups must be exact with ZERO double-counting across HotGen0 + fallbacks.");
        Assert.AreEqual(180, iv.Hits, "Metrics.Hits must be exact with ZERO double-counting across HotGen0 + fallbacks.");
        Assert.AreEqual(hitsBefore + 180, cache.Hits, "cache.Hits must match Metrics.Hits identically.");

        // 2. Detach Metrics -> _fastGen2 immediately restores HotGen0 and further lookups must not record to detached metrics!
        cache.Metrics = null;
        var (_, g2AfterDetach, _, fg2AfterDetach, _) = InspectTiers(cache);
        Assert.AreNotSame(g2AfterDetach, fg2AfterDetach, "Detaching Metrics should restore active HotGen0 in _fastGen2!");
        Assert.IsGreaterThan(0, cache.TryGetCached(hotQ[0], buf));
        DnsTrafficInterval ivAfterDetach = metrics.TakeInterval();
        Assert.AreEqual(0, ivAfterDetach.Lookups, "Detached metrics must stop receiving lookups immediately.");

        // 3. Dynamically enable KeepFreshCount while HotGen0 is active -> hot key use counts MUST update on Gen2 and RefreshPopular MUST trigger!
        opts.KeepFreshCount = 10;
        for (int i = 0; i < 5; i++)
            Assert.IsGreaterThan(0, cache.TryGetCached(hotQ[3], buf));
        int started = cache.RefreshPopular();
        Assert.IsGreaterThanOrEqualTo(1, started, "KeepFreshCount flipped dynamically while HotGen0 was active must track uses and refresh hot key!");
        for (int w = 0; w < 200 && cache.Refreshes < 1; w++) await Task.Delay(10);
        Assert.IsGreaterThanOrEqualTo(1, cache.Refreshes);

        // 4. Dynamically enable RefreshAgeSeconds while HotGen0 is active -> next hit on 10s-old hot key MUST trigger refresh-ahead immediately!
        opts.KeepFreshCount = 0;
        Assert.IsTrue(cache.Trim());
        await PromoteHotGen0Async(cache, hotQ);
        long refreshesBefore = cache.Refreshes;
        opts.RefreshAgeSeconds = 1;
        Assert.IsGreaterThan(0, cache.TryGetCached(hotQ[5], buf));
        for (int w = 0; w < 200 && cache.Refreshes <= refreshesBefore; w++) await Task.Delay(10);
        Assert.IsGreaterThan(refreshesBefore, cache.Refreshes, "RefreshAgeSeconds flipped dynamically while HotGen0 was active must trigger background refresh!");
    }

    [TestMethod]
    public async Task ActiveHotGen0_EntryExpiresAndQuickReplyStale_RespectsExpiryImmediately()
    {
        // Part 1: Without grace, an entry expiring while resident in HotGen0 MUST miss immediately!
        {
            await using var cache = new CachingDnsClient(new NoOpUpstream(), new DnsCacheOptions { MaxEntries = 10_000 }, ownsInner: false);
            long unixNow = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            long shortExpireAt = unixNow + 1_400;
            byte[][] hotQ = new byte[32][];
            for (int i = 0; i < 1_500; i++)
            {
                byte[] q = BuildQuery($"exp{i}.z{i % 19}.time.test", DnsRecordType.A, (ushort)(i + 1));
                byte[] r = BuildAResponse(q, 10, 12, (byte)(i >> 8), (byte)i, ttl: 3600);
                Assert.IsTrue(TryBuildOracleKey(q, out byte[] k));
                long exp = i < 32 ? shortExpireAt : unixNow + 3_600_000;
                Assert.IsTrue(cache.Import(k, r, unixNow - 1_000, exp));
                if (i < 32) hotQ[i] = q;
            }
            Assert.IsTrue(cache.Trim());
            await PromoteHotGen0Async(cache, hotQ);

            // Confirm hot hit before expiry
            if (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() < shortExpireAt - 100)
                Assert.IsGreaterThan(0, TryGetWithCanaries(cache, hotQ[0], 512, out _));

            // Wait past expiry + 150ms margin for 15ms CachedSystemClock tick!
            int waitMs = (int)Math.Max(150, shortExpireAt + 150 - DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
            await Task.Delay(waitMs);

            Assert.AreEqual(0, TryGetWithCanaries(cache, hotQ[0], 512, out _), "Expired entry inside HotGen0 MUST NOT serve a fresh hit!");
        }

        // Part 2: With QuickReplyStaleSeconds > 0, expired entry in HotGen0 MUST serve stale with StaleTtl and trigger refresh!
        {
            var upstream = new RecordingUpstream { ResponseTtl = 3600 };
            var opts = new DnsCacheOptions { MaxEntries = 10_000, QuickReplyStaleSeconds = 60, StaleTtl = 17 };
            await using var cache = new CachingDnsClient(upstream, opts, ownsInner: false);

            long unixNow = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            long shortExpireAt = unixNow + 1_400;
            byte[][] hotQ = new byte[32][];
            for (int i = 0; i < 1_500; i++)
            {
                byte[] q = BuildQuery($"qrs{i}.z{i % 19}.time.test", DnsRecordType.A, (ushort)(i + 1));
                byte[] r = BuildAResponse(q, 10, 13, (byte)(i >> 8), (byte)i, ttl: 3600);
                Assert.IsTrue(TryBuildOracleKey(q, out byte[] k));
                long exp = i < 32 ? shortExpireAt : unixNow + 3_600_000;
                Assert.IsTrue(cache.Import(k, r, unixNow - 1_000, exp));
                if (i < 32) hotQ[i] = q;
            }
            Assert.IsTrue(cache.Trim());
            await PromoteHotGen0Async(cache, hotQ);

            int waitMs = (int)Math.Max(150, shortExpireAt + 150 - DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
            await Task.Delay(waitMs);

            int got = TryGetWithCanaries(cache, hotQ[0], 512, out byte[] actual);
            Assert.IsGreaterThan(0, got, "Expired entry inside HotGen0 with QuickReplyStaleSeconds must serve stale!");
            DnsMessage msg = DnsMessage.Parse(actual);
            Assert.AreEqual(17u, msg.Answers[0].Ttl, "Quick-reply stale from HotGen0 must cap TTL to StaleTtl (17).");

            for (int w = 0; w < 200 && cache.Refreshes < 1; w++) await Task.Delay(10);
            Assert.IsGreaterThanOrEqualTo(1, cache.Refreshes, "Quick-reply stale from HotGen0 must trigger background refresh!");
        }
    }

    [TestMethod]
    public async Task ActiveHotGen0_WorkloadShiftToUniformSpread_DemotesHotTier()
    {
        const int total = 3_000;
        await using var cache = new CachingDnsClient(new NoOpUpstream(), new DnsCacheOptions { MaxEntries = 10_000 }, ownsInner: false);

        long unixNow = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        byte[][] queries = new byte[total][];
        for (int i = 0; i < total; i++)
        {
            queries[i] = BuildQuery($"sh{i}.z{i % 37}.shift.test", DnsRecordType.A, (ushort)((i + 1) & 0xFFFF));
            byte[] r = BuildAResponse(queries[i], 10, 22, (byte)(i >> 8), (byte)i, ttl: 3600);
            Assert.IsTrue(TryBuildOracleKey(queries[i], out byte[] k));
            Assert.IsTrue(cache.Import(k, r, unixNow - 5_000, unixNow + 3_600_000));
        }
        Assert.IsTrue(cache.Trim());

        // 1. Promote HotGen0 on keys 0..31
        await PromoteHotGen0Async(cache, queries[..32]);
        var (_, g2Before, _, fg2Before, _) = InspectTiers(cache);
        Assert.AreNotSame(g2Before, fg2Before);

        // 2. Shift workload to uniform spread across keys 32..2999 (all L0 misses -> Gen2 fallback hits!)
        byte[] buf = new byte[512];
        long hitsBefore = cache.Hits;
        long spreadHits = 0;
        bool demoted = false;

        for (int batch = 0; batch < 60 && !demoted; batch++)
        {
            for (int j = 0; j < 4_000; j++)
            {
                int idx = 32 + ((batch * 4_000 + j) % (total - 32));
                int len = cache.TryGetCached(queries[idx], buf);
                Assert.IsGreaterThan(0, len);
                spreadHits++;
            }
            var (_, g2Now, _, fg2Now, _) = InspectTiers(cache);
            if (ReferenceEquals(g2Now, fg2Now))
                demoted = true;
        }

        Assert.IsTrue(demoted, "HotGen0 must automatically detach when workload shifts to high-miss uniform spread!");
        Assert.AreEqual(hitsBefore + spreadHits, cache.Hits, "Every lookup during demotion transition must record exact hit count!");
    }

    [TestMethod]
    public async Task HeavyTombstoningInGen1AndGen2_LinearProbeChainsNeverBreak()
    {
        // Part A: Heavy tombstoning inside Gen 1 (without compiling to Gen 2!)
        {
            await using var cache = new CachingDnsClient(new NoOpUpstream(), new DnsCacheOptions { MaxEntries = 10_000 }, ownsInner: false);
            const int n = 40; // stays inside Gen 1 (initial bucket cap = 64)
            byte[][] q = new byte[n][];
            for (int i = 0; i < n; i++)
            {
                q[i] = BuildQuery($"g1tomb{i}.chain.test", DnsRecordType.A, (ushort)(i + 1));
                cache.Store(q[i], BuildAResponse(q[i], 10, 33, 0, (byte)i, ttl: 3600));
            }
            for (int i = 0; i < n; i++)
                if (i % 4 != 0) cache.Remove(DnsName.Parse($"g1tomb{i}.chain.test"));

            Assert.AreEqual(n / 4, cache.Count);
            for (int i = 0; i < n; i++)
            {
                int got = TryGetWithCanaries(cache, q[i], 512, out byte[] actual);
                if (i % 4 == 0)
                {
                    Assert.IsGreaterThan(0, got, $"Gen1 survivor {i} lost in tombstoned probe chain!");
                    Assert.AreEqual((byte)i, actual[^1]);
                }
                else
                {
                    Assert.AreEqual(0, got, $"Gen1 deleted key {i} resurrected!");
                }
            }
        }

        // Part B: Heavy tombstoning inside Gen 2 (both BEFORE compaction at 45% dead AND AFTER auto-compaction at 75% dead!)
        {
            await using var cache = new CachingDnsClient(new NoOpUpstream(), new DnsCacheOptions { MaxEntries = 10_000 }, ownsInner: false);
            const int n = 2_000;
            byte[][] q = new byte[n][];
            long unixNow = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            for (int i = 0; i < n; i++)
            {
                q[i] = BuildQuery($"g2tomb{i}.b{i % 20}.chain.test", DnsRecordType.A, (ushort)(i + 1));
                byte[] r = BuildAResponse(q[i], 10, 34, (byte)(i >> 8), (byte)i, ttl: 3600);
                Assert.IsTrue(TryBuildOracleKey(q[i], out byte[] k));
                Assert.IsTrue(cache.Import(k, r, unixNow - 1_000, unixNow + 3_600_000));
            }
            Assert.IsTrue(cache.Trim());

            // Delete 45% (buckets b0..b8) -> stays below 50% compaction trigger, heavy tombstones in Gen 2!
            for (int b = 0; b < 9; b++)
                cache.Remove(DnsNamePattern.Parse($"*.b{b}.chain.test"));
            Assert.AreEqual(1_100, cache.Count);

            for (int i = 0; i < n; i++)
            {
                int got = TryGetWithCanaries(cache, q[i], 512, out byte[] actual);
                bool alive = (i % 20) >= 9;
                if (alive)
                {
                    Assert.AreEqual((byte)i, actual[^1], $"Gen2 tombstoned survivor {i} failed!");
                }
                else
                {
                    Assert.AreEqual(0, got, $"Gen2 deleted entry {i} still hit!");
                }
            }

            // Delete another 30% (buckets b9..b14 -> 75% total dead -> triggers CompactIfMostlyDeadUnderLock!)
            for (int b = 9; b < 15; b++)
                cache.Remove(DnsNamePattern.Parse($"*.b{b}.chain.test"));
            Assert.AreEqual(500, cache.Count);

            for (int i = 0; i < n; i++)
            {
                int got = TryGetWithCanaries(cache, q[i], 512, out byte[] actual);
                bool alive = (i % 20) >= 15;
                if (alive)
                {
                    Assert.AreEqual((byte)i, actual[^1], $"Gen2 post-compaction survivor {i} failed!");
                }
                else
                {
                    Assert.AreEqual(0, got, $"Gen2 post-compaction deleted entry {i} still hit!");
                }
            }
        }
    }

    [TestMethod]
    public async Task PartitionedCache_StrictPartitionIsolation_ExpiryStaleAndRemovePartition()
    {
        var clock = new ManualClock();
        var opts = new DnsCacheOptions { MaxEntries = 1000, StaleSeconds = 120, StaleTtl = 21 };

        // Invoke internal partitioned API via reflection
        const BindingFlags bf = BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Static | BindingFlags.Instance;
        MethodInfo createMethod = typeof(CachingDnsClient).GetMethod("CreatePartitioned", bf)!;
        MethodInfo removePartMethod = typeof(CachingDnsClient).GetMethod("RemovePartition", bf)!;

        // Open-delegate wrappers for ReadOnlySpan / Span methods
        var storePart = typeof(CachingDnsClient).GetMethod("StorePartitioned", bf)!.CreateDelegate<StorePartitionedDelegate>();
        var getPart = typeof(CachingDnsClient).GetMethod("TryGetCachedPartitioned", bf)!.CreateDelegate<TryGetPartitionedDelegate>();
        var stalePart = typeof(CachingDnsClient).GetMethod("TryGetStalePartitioned", bf)!.CreateDelegate<TryGetPartitionedDelegate>();

        await using var cache = (CachingDnsClient)createMethod.Invoke(null, [opts, clock])!;

        uint[] partitions = [0u, 1u, 2u, 0xFFFF_FFFFu];
        byte[] q = BuildQuery("shared.part.test", DnsRecordType.A, 0x1111);
        byte[] qUpper = BuildQuery("SHARED.PART.TEST", DnsRecordType.A, 0x2222, rd: false);

        for (int i = 0; i < partitions.Length; i++)
            storePart(cache, partitions[i], q, BuildAResponse(q, 10, 44, (byte)(i + 1), (byte)(i + 10), ttl: 60));

        Assert.AreEqual(4, cache.Count);

        void VerifyPartitions(string phase, uint[] alivePartitions)
        {
            byte[] buf = new byte[512];
            for (int i = 0; i < partitions.Length; i++)
            {
                bool expectedAlive = Array.IndexOf(alivePartitions, partitions[i]) >= 0;
                int got = getPart(cache, partitions[i], qUpper, buf);
                if (expectedAlive)
                {
                    Assert.IsGreaterThan(0, got, $"[{phase}] Partition {partitions[i]} missed!");
                    DnsMessage msg = DnsMessage.Parse(buf.AsSpan(0, got));
                    Assert.AreEqual((ushort)0x2222, msg.Id);
                    Assert.IsFalse(msg.RecursionDesired);
                    Assert.AreEqual((byte)(i + 10), ((ARecordData)msg.Answers[0].Data).Address.GetAddressBytes()[3]);
                }
                else
                {
                    Assert.AreEqual(0, got, $"[{phase}] Partition {partitions[i]} should miss!");
                }
            }
        }

        // Gen 1 isolation
        VerifyPartitions("Gen1", partitions);
        Assert.AreEqual(0, getPart(cache, 99u, q, new byte[512]), "Absent partition 99 must miss.");

        // Gen 2 isolation (all partitioned entries go through Gen 2 Overflow because _keyPrefixLength == 4!)
        Assert.IsTrue(cache.Trim());
        VerifyPartitions("Gen2", partitions);

        // RemovePartition(1) removes ONLY partition 1!
        int removed = (int)removePartMethod.Invoke(cache, [1u])!;
        Assert.AreEqual(1, removed);
        Assert.AreEqual(3, cache.Count);
        VerifyPartitions("AfterRemovePart1", [0u, 2u, 0xFFFF_FFFFu]);

        // Advance past expiry (65s) -> TryGetCachedPartitioned misses, TryGetStalePartitioned returns StaleTtl=21 per partition!
        clock.Advance(TimeSpan.FromSeconds(65));
        byte[] staleBuf = new byte[512];
        Assert.AreEqual(0, getPart(cache, 0u, q, staleBuf));
        int staleLen = stalePart(cache, 0xFFFF_FFFFu, qUpper, staleBuf);
        Assert.IsGreaterThan(0, staleLen);
        DnsMessage staleMsg = DnsMessage.Parse(staleBuf.AsSpan(0, staleLen));
        Assert.AreEqual(21u, staleMsg.Answers[0].Ttl);
        Assert.AreEqual((byte)13, ((ARecordData)staleMsg.Answers[0].Data).Address.GetAddressBytes()[3]);

        // Remove(DnsName) removes the domain across ALL remaining partitions!
        cache.Remove(DnsName.Parse("SHARED.PART.TEST"));
        Assert.AreEqual(0, cache.Count);
    }

    private delegate void StorePartitionedDelegate(CachingDnsClient cache, uint partition, ReadOnlySpan<byte> query, ReadOnlySpan<byte> response);
    private delegate int TryGetPartitionedDelegate(CachingDnsClient cache, uint partition, ReadOnlySpan<byte> query, Span<byte> responseBuffer);

    [TestMethod]
    public async Task StripedCounter_DeepStackRecursionAndHighThreadChurn_ExactHitsAndMetrics()
    {
        // Hammers StripedCounter (cache.Hits) and StripedCounterPair (metrics Lookups/Hits)
        // across 160 distinct OS threads (churning stack-page slots + overflow slot!)
        // AND deep stack recursion (>180 KB stack growth per thread crossing >= 3 distinct 64 KB stack pages!).
        await using var cache = new CachingDnsClient(new NoOpUpstream(), new DnsCacheOptions { MaxEntries = 1000 }, ownsInner: false);
        var metrics = new DnsTrafficMetrics();
        cache.Metrics = metrics;

        byte[] qHit = BuildQuery("stripe.counter.test", DnsRecordType.A, 0x1234); // leaf-eligible (qLen=37)
        byte[] qMiss = BuildQuery("absent.counter.test", DnsRecordType.A, 0x1235);
        cache.Store(qHit, BuildAResponse(qHit, 10, 55, 0, 1, ttl: 3600));
        Assert.IsTrue(cache.Trim());

        const int threadCount = 160;
        const int recursionDepth = 180; // 180 * 1024B = ~180 KB stack growth -> crosses >=3 64KB stack pages!
        const int hitsPerFrame = 3;
        const int missesPerFrame = 1;

        long expectedHits = (long)threadCount * recursionDepth * hitsPerFrame;
        long expectedLookups = (long)threadCount * recursionDepth * (hitsPerFrame + missesPerFrame);

        // Run in waves of 32 simultaneous dedicated OS threads so stacks overlap concurrently AND churn across waves!
        for (int wave = 0; wave < threadCount / 32; wave++)
        {
            var threads = new Thread[32];
            Exception? failure = null;
            for (int t = 0; t < 32; t++)
            {
                threads[t] = new Thread(() =>
                {
                    try
                    {
                        byte[] buf = new byte[128];
                        RecurseAndLookup(cache, qHit, qMiss, buf, recursionDepth, hitsPerFrame, missesPerFrame);
                    }
                    catch (Exception ex)
                    {
                        Volatile.Write(ref failure, ex);
                    }
                }, maxStackSize: 1024 * 1024);
                threads[t].Start();
            }
            foreach (Thread th in threads) th.Join();
            if (failure is not null) throw new AssertFailedException("Thread failed during StripedCounter stress.", failure);
        }

        DnsTrafficInterval iv = metrics.TakeInterval();
        Assert.AreEqual(expectedHits, cache.Hits, "StripedCounter (cache.Hits) lost or duplicated increments under deep-stack + thread churn!");
        Assert.AreEqual(expectedHits, iv.Hits, "StripedCounterPair (Metrics.Hits) lost or duplicated increments!");
        Assert.AreEqual(expectedLookups, iv.Lookups, "StripedCounterPair (Metrics.Lookups) lost or duplicated increments!");
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static unsafe void RecurseAndLookup(
        CachingDnsClient cache, byte[] qHit, byte[] qMiss, byte[] buf, int remaining, int hitsPerFrame, int missesPerFrame)
    {
        if (remaining <= 0) return;
        byte* pad = stackalloc byte[1024]; // Grow stack by >1 KB per frame to cross 64 KB stack-page boundaries!
        pad[0] = (byte)remaining;
        for (int i = 0; i < hitsPerFrame; i++)
            Assert.IsGreaterThan(0, cache.TryGetCached(qHit, buf));
        for (int i = 0; i < missesPerFrame; i++)
            Assert.AreEqual(0, cache.TryGetCached(qMiss, buf));
        RecurseAndLookup(cache, qHit, qMiss, buf, remaining - 1, hitsPerFrame, missesPerFrame);
        GC.KeepAlive(pad[0]);
    }

    // =========================================================================
    // CATEGORY 7: Gen 3 Archive Edge Cases & Multi-Threaded Linearizability Torture
    // =========================================================================

    [TestMethod]
    public async Task Gen3ArchiveTier_NonCanonicalLongKeysMultiTtl_TakeChangesRemoveExpiredAndRefreshPopular()
    {
        // Populate > Gen2MaxEntries (131,072) so entries spill into Gen 3 (CompiledArchiveTier: SwissTable64 + Bloom + LengthMask + Slabs).
        // Seed pools of special flavors (canonical, non-canonical, long >63B, long >88B, 0-TTL, 4-TTL, short-TTL, popular)
        // and PROVE via reflection that confirmed-in-Gen3 subjects of EVERY flavor pass all operations!
        var clock = new ManualClock();
        var upstream = new RecordingUpstream { ResponseTtl = 3600 };
        var opts = new DnsCacheOptions { MaxEntries = 200_000, MaxTtl = 86_400, KeepFreshCount = 20 };
        await using var cache = new CachingDnsClient(upstream, opts, ownsInner: false, clock);
        cache.TrackChanges = true;

        long unixNow = clock.GetUtcNow().ToUnixTimeMilliseconds();
        long storedAt = unixNow - 5_000L;
        long longExp = unixNow + 3_600_000L;
        long soonExp = unixNow + 30_000L;   // inside KeepFreshWindowMilliseconds (60s)
        long shortExp = unixNow + 2_000L;   // for RemoveExpired in Gen 3

        const int poolSize = 40;
        var canonicalPool = new List<(byte[] Q, byte[] K, byte[] R)>(poolSize);
        var nonCanonPool = new List<(byte[] Q, byte[] K, byte[] R)>(poolSize);
        var long63Pool = new List<(byte[] Q, byte[] K, byte[] R)>(poolSize);
        var long89Pool = new List<(byte[] Q, byte[] K, byte[] R)>(poolSize);
        var zeroTtlPool = new List<(byte[] Q, byte[] K, byte[] R)>(poolSize);
        var multiTtlPool = new List<(byte[] Q, byte[] K, byte[] R)>(poolSize);
        var shortExpPool = new List<(byte[] Q, byte[] K, byte[] R)>(poolSize);
        var popularPool = new List<(byte[] Q, byte[] K, byte[] R)>(poolSize);

        // Insert special pools FIRST so they reside in Gen 2 before the bulk wave pushes a slice of them into Gen 3!
        for (int i = 0; i < poolSize; i++)
        {
            // Canonical
            {
                string d = $"g3c{i}.arc.test";
                byte[] q = BuildQuery(d, DnsRecordType.A, (ushort)(i + 1));
                byte[] r = BuildAResponse(q, 10, 1, 1, (byte)(i + 1), ttl: 3600);
                Assert.IsTrue(TryBuildOracleKey(q, out byte[] k));
                Assert.IsTrue(cache.Import(k, r, storedAt, longExp));
                canonicalPool.Add((q, k, r));
            }
            // Non-canonical (UPPERCASE question inside response)
            {
                string d = $"g3nc{i}.arc.test";
                byte[] q = BuildQuery(d, DnsRecordType.A, (ushort)(i + 1));
                byte[] r = BuildRawWireResponse(DnsName.Parse(d.ToUpperInvariant()).Wire.ToArray(), (ushort)DnsRecordType.A, (ushort)DnsClass.IN, [10, 2, 2, (byte)(i + 1)], ttl: 3600);
                Assert.IsTrue(TryBuildOracleKey(q, out byte[] k));
                Assert.IsTrue(cache.Import(k, r, storedAt, longExp));
                nonCanonPool.Add((q, k, r));
            }
            // Long key > 63B (nameLen=65, keyLen=70 -> tests LengthMask bit 63 saturation!)
            {
                string d = BuildDomainOfExactWireLength(65, seed: 500 + i);
                byte[] q = BuildQuery(d, DnsRecordType.A, (ushort)(i + 1));
                byte[] r = BuildAResponse(q, 10, 3, 3, (byte)(i + 1), ttl: 3600);
                Assert.IsTrue(TryBuildOracleKey(q, out byte[] k));
                Assert.IsTrue(cache.Import(k, r, storedAt, longExp));
                long63Pool.Add((q, k, r));
            }
            // Long key > 88B (nameLen=90, keyLen=95 -> tests >88B key in Gen 3!)
            {
                string d = BuildDomainOfExactWireLength(90, seed: 700 + i);
                byte[] q = BuildQuery(d, DnsRecordType.A, (ushort)(i + 1));
                byte[] r = BuildAResponse(q, 10, 4, 4, (byte)(i + 1), ttl: 3600);
                Assert.IsTrue(TryBuildOracleKey(q, out byte[] k));
                Assert.IsTrue(cache.Import(k, r, storedAt, longExp));
                long89Pool.Add((q, k, r));
            }
            // 0-TTL (empty NOERROR)
            {
                string d = $"g3z{i}.arc.test";
                byte[] q = BuildQuery(d, DnsRecordType.A, (ushort)(i + 1));
                byte[] r = BuildRawWireResponse(DnsName.Parse(d).Wire.ToArray(), (ushort)DnsRecordType.A, (ushort)DnsClass.IN, [], ttl: 3600, answerCount: 0);
                Assert.IsTrue(TryBuildOracleKey(q, out byte[] k));
                Assert.IsTrue(cache.Import(k, r, storedAt, longExp));
                zeroTtlPool.Add((q, k, r));
            }
            // 4-TTL multi-record
            {
                string d = $"g3m{i}.arc.test";
                byte[] q = BuildQuery(d, DnsRecordType.A, (ushort)(i + 1));
                byte[] r = BuildRawWireResponse(DnsName.Parse(d).Wire.ToArray(), (ushort)DnsRecordType.A, (ushort)DnsClass.IN, [10, 6, 6, (byte)(i + 1)], ttl: 600, answerCount: 4, perAnswerTtls: [600u, 700u, 800u, 900u]);
                Assert.IsTrue(TryBuildOracleKey(q, out byte[] k));
                Assert.IsTrue(cache.Import(k, r, storedAt, longExp));
                multiTtlPool.Add((q, k, r));
            }
            // Short-expiring (2s)
            {
                string d = $"g3e{i}.arc.test";
                byte[] q = BuildQuery(d, DnsRecordType.A, (ushort)(i + 1));
                byte[] r = BuildAResponse(q, 10, 7, 7, (byte)(i + 1), ttl: 2);
                Assert.IsTrue(TryBuildOracleKey(q, out byte[] k));
                Assert.IsTrue(cache.Import(k, r, unixNow, shortExp));
                shortExpPool.Add((q, k, r));
            }
            // Popular (expiring in 30s)
            {
                string d = $"g3p{i}.arc.test";
                byte[] q = BuildQuery(d, DnsRecordType.A, (ushort)(i + 1));
                byte[] r = BuildAResponse(q, 10, 8, 8, (byte)(i + 1), ttl: 30);
                Assert.IsTrue(TryBuildOracleKey(q, out byte[] k));
                Assert.IsTrue(cache.Import(k, r, unixNow, soonExp));
                popularPool.Add((q, k, r));
            }
        }

        // Fill up to 145,000 total entries so ~14,000 entries (~10% of every hash-spread pool) spill into Gen 3!
        const int fillerCount = 145_000;
        byte[] fillerKeyBuf = new byte[64];
        byte[] fillerQueryBuf = new byte[64];
        byte[] fillerRespBuf = new byte[96];
        for (int i = 0; i < fillerCount; i++)
        {
            string d = $"f{i}.a{i & 63}.bulk.test";
            var w = new DnsMessageWriter(fillerQueryBuf, (ushort)((i + 1) & 0xFFFF), (ushort)DnsHeaderFlags.RecursionDesired, compress: true);
            w.TryAddQuestion(DnsName.Parse(d), DnsRecordType.A, DnsClass.IN);
            int qLen = w.Complete();
            ReadOnlySpan<byte> qSpan = fillerQueryBuf.AsSpan(0, qLen);
            Span<byte> ip = [10, (byte)((i >> 16) & 0xFF), (byte)((i >> 8) & 0xFF), (byte)(i & 0xFF)];
            int rLen = DnsResponses.WriteAddresses(qSpan, fillerRespBuf, ip, 4, 3600);
            // Fast canonical key = qSpan[12..qLen] + flag 0
            int qPartLen = qLen - 12;
            qSpan.Slice(12, qPartLen).CopyTo(fillerKeyBuf);
            fillerKeyBuf[qPartLen] = 0;
            Assert.IsTrue(cache.Import(fillerKeyBuf.AsSpan(0, qPartLen + 1), fillerRespBuf.AsSpan(0, rLen), storedAt, longExp));
        }

        Assert.IsTrue(cache.Trim());
        int totalExpected = fillerCount + poolSize * 8;
        Assert.AreEqual(totalExpected, cache.Count);

        var (_, gen2Obj, gen3Obj, _, _) = InspectTiers(cache);
        Assert.IsNotNull(gen2Obj);
        Assert.IsNotNull(gen3Obj, "Gen 3 (CompiledArchiveTier) must be populated.");

        // Reflection helper to PROVE which entries truly live in Gen 3 (not Gen 2)!
        const BindingFlags bf = BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static;
        MethodInfo hashWireKey = gen2Obj.GetType().Assembly.GetType("Tedd.DNS.Client.DnsCacheSimd")!.GetMethod("HashWireKey", bf)!;
        var hashKeyDel = hashWireKey.CreateDelegate<FuncHashWireKey>();
        var gen2FindDel = gen2Obj.GetType().GetMethod("TryFindSlot", bf)!.CreateDelegate<FuncGen2FindSlot>(gen2Obj);
        var gen3FindDel = gen3Obj.GetType().GetMethod("TryFind", bf)!.CreateDelegate<FuncGen3Find>(gen3Obj);

        List<(byte[] Q, byte[] K, byte[] R)> InGen3(List<(byte[] Q, byte[] K, byte[] R)> pool, string flavor)
        {
            var found = new List<(byte[] Q, byte[] K, byte[] R)>();
            foreach (var item in pool)
            {
                uint h = hashKeyDel(item.K, 0);
                if (gen2FindDel(h, item.K) < 0 && gen3FindDel(h, item.K, out _, out _))
                    found.Add(item);
            }
            Assert.IsNotEmpty(found, $"Expected at least one '{flavor}' entry to reside inside Gen 3!");
            return found;
        }

        var g3Canon = InGen3(canonicalPool, "canonical");
        var g3NonCanon = InGen3(nonCanonPool, "non-canonical");
        var g3Long63 = InGen3(long63Pool, "long>63B");
        var g3Long89 = InGen3(long89Pool, "long>88B");
        var g3Zero = InGen3(zeroTtlPool, "0-TTL");
        var g3Multi = InGen3(multiTtlPool, "4-TTL");
        var g3ShortExp = InGen3(shortExpPool, "short-expiring");
        var g3Popular = InGen3(popularPool, "popular");

        // 1. Verify exact byte-for-byte hits (including TTL aging) on confirmed-in-Gen3 subjects of ALL flavors!
        foreach (var item in g3Canon.Concat(g3NonCanon).Concat(g3Long63).Concat(g3Long89).Concat(g3Zero).Concat(g3Multi))
        {
            int got = TryGetWithCanaries(cache, item.Q, item.R.Length, out byte[] actual);
            Assert.AreEqual(item.R.Length, got, "Confirmed Gen 3 entry failed lookup!");
            byte[] expected = TransformOracleResponse(item.R, item.Q, staleCap: null, ageSeconds: 5);
            CollectionAssert.AreEqual(expected, actual, "Confirmed Gen 3 entry byte-for-byte mismatch!");
        }

        // 2. Hit a confirmed Gen 3 popular entry 5 times -> RefreshPopular MUST discover and refresh it from Gen 3!
        var popTarget = g3Popular[0];
        for (int h = 0; h < 5; h++)
            Assert.AreEqual(popTarget.R.Length, TryGetWithCanaries(cache, popTarget.Q, popTarget.R.Length, out _));
        int popStarted = cache.RefreshPopular();
        Assert.IsGreaterThanOrEqualTo(1, popStarted, "RefreshPopular must pick up popular entries residing in Gen 3!");
        for (int w = 0; w < 200 && cache.Refreshes < 1; w++) await Task.Delay(10);
        Assert.IsGreaterThanOrEqualTo(1, cache.Refreshes);

        // Drain changes from RefreshPopular, then overwrite a confirmed Gen 3 canonical entry and verify TakeChanges!
        _ = cache.TakeChanges(new List<DnsCachedResponse>());
        var updTarget = g3Canon[0];
        byte[] updResp = BuildAResponse(updTarget.Q, 10, 99, 99, 99, ttl: 3600);
        cache.Store(updTarget.Q, updResp);
        var changes = new List<DnsCachedResponse>();
        Assert.AreEqual(1, cache.TakeChanges(changes));
        CollectionAssert.AreEqual(updTarget.K, changes[0].Key);
        CollectionAssert.AreEqual(updResp, changes[0].Response);

        // 3. Advance clock past shortExp (2s -> advance 3s) and call RemoveExpired -> MUST remove ALL 40 short-expiring entries spanning Gen 2 + Gen 3!
        clock.Advance(TimeSpan.FromSeconds(3));
        cache.RemoveExpired();
        Assert.AreEqual(totalExpected - poolSize, cache.Count, "RemoveExpired must cleanly expire entries across both Gen 2 and Gen 3!");
        foreach (var expItem in g3ShortExp)
            Assert.AreEqual(0, TryGetWithCanaries(cache, expItem.Q, 512, out _), "Expired Gen 3 entry must miss after RemoveExpired!");
    }

    private delegate uint FuncHashWireKey(ReadOnlySpan<byte> key, int keyPrefixLength);
    private delegate int FuncGen2FindSlot(uint hash, ReadOnlySpan<byte> key);
    private delegate bool FuncGen3Find(uint hash, ReadOnlySpan<byte> key, out int chunkIdx, out int byteOffset);

    [TestMethod]
    public async Task MultiThreadedLinearizabilityTorture_ConcurrentReadsWritesRemovesTrimsAndHotPromotion()
    {
        // 12 concurrent threads hammering reads (hot + spread + mixed-case + EDNS), Store overwrites
        // (triggering Gen 1 self-compaction, freeze + async compile, HotGen0 invalidation),
        // Remove + re-Store, Trim, TakeChanges, and DnsTrafficMetrics.TakeInterval!
        const int totalKeys = 3_000;
        await using var cache = new CachingDnsClient(new NoOpUpstream(), new DnsCacheOptions { MaxEntries = 10_000, MaxTtl = 86_400 }, ownsInner: false);
        var metrics = new DnsTrafficMetrics();
        cache.Metrics = metrics;
        cache.TrackChanges = true;

        long unixNow = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        byte[][] queriesLower = new byte[totalKeys][];
        byte[][] queriesUpper = new byte[totalKeys][];
        string[] domains = new string[totalKeys];

        for (int i = 0; i < totalKeys; i++)
        {
            domains[i] = $"mt{i:D4}.g{i % 31}.conc.test";
            bool edns = (i % 9) == 0;
            queriesLower[i] = BuildQuery(domains[i], DnsRecordType.A, (ushort)((i + 1) & 0xFFFF), rd: true, edns: edns);
            queriesUpper[i] = BuildQuery(domains[i].ToUpperInvariant(), DnsRecordType.A, (ushort)((i + 1) & 0xFFFF), rd: false, edns: edns);
            byte[] resp = BuildRawWireResponse(DnsName.Parse(domains[i]).Wire.ToArray(), (ushort)DnsRecordType.A, (ushort)DnsClass.IN,
                [10, 1, (byte)(i >> 8), (byte)(i & 0xFF)], ttl: 3600, edns: edns);
            Assert.IsTrue(TryBuildOracleKey(queriesLower[i], out byte[] k));
            Assert.IsTrue(cache.Import(k, resp, unixNow - 5_000, unixNow + 3_600_000));
        }
        Assert.IsTrue(cache.Trim());

        long observedHits = 0;
        long observedLookups = 0;
        var cts = new CancellationTokenSource();
        var tasks = new List<Task>(12);

        // 6 Hot Readers (keys 0..63, never deleted!) + 2 Spread Readers (keys 0..2499, never deleted!)
        for (int r = 0; r < 8; r++)
        {
            int rid = r;
            bool isHot = rid < 6;
            tasks.Add(Task.Run(() =>
            {
                const int guard = 16;
                const byte canary = 0x5A;
                byte[] rawBuf = new byte[guard + 512 + guard];
                uint x = (uint)(rid * 0x9E3779B9u + 12345u);
                long localHits = 0;
                long localLookups = 0;
                byte[] qLocal = new byte[64];

                for (int op = 0; op < 15_000; op++)
                {
                    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
                    int idx = isHot ? (int)(x & 63u) : (int)(x % 2500u);
                    bool useUpper = (x & 0x100u) != 0u;
                    byte[] srcQ = useUpper ? queriesUpper[idx] : queriesLower[idx];
                    srcQ.CopyTo(qLocal, 0);
                    ushort expectedId = (ushort)((rid << 12) ^ (op & 0xFFF) ^ 0xA001);
                    bool expectedRd = (op & 1) == 0;
                    BinaryPrimitives.WriteUInt16BigEndian(qLocal.AsSpan(0, 2), expectedId);
                    qLocal[2] = (byte)((qLocal[2] & 0xFE) | (expectedRd ? 1 : 0));

                    rawBuf.AsSpan().Fill(canary);
                    int len = cache.TryGetCached(qLocal.AsSpan(0, srcQ.Length), rawBuf.AsSpan(guard, 512));
                    localLookups++;

                    // Keys 0..2499 are NEVER deleted, only overwritten -> MUST ALWAYS HIT (linearizable!)
                    Assert.IsGreaterThan(0, len, $"Reader {rid} saw transient miss on live key {idx} (op {op})!");
                    localHits++;

                    // Verify canary guard bytes
                    for (int g = 0; g < guard; g++)
                    {
                        Assert.AreEqual(canary, rawBuf[g], "Pre-buffer canary corrupted!");
                        Assert.AreEqual(canary, rawBuf[guard + len + g], "Post-buffer canary corrupted!");
                    }

                    // Parse & verify wire truth: ID, RD, QTYPE, and IP[2..3] MUST match exact key idx (no torn/cross-key reads!)
                    ReadOnlySpan<byte> respSpan = rawBuf.AsSpan(guard, len);
                    Assert.AreEqual(expectedId, BinaryPrimitives.ReadUInt16BigEndian(respSpan.Slice(0, 2)));
                    Assert.AreEqual(expectedRd, (respSpan[2] & 1) != 0);
                    DnsMessage msg = DnsMessage.Parse(respSpan);
                    Assert.AreEqual(DnsRecordType.A, msg.Questions[0].Type);
                    byte[] ip = ((ARecordData)msg.Answers[0].Data).Address.GetAddressBytes();
                    Assert.AreEqual(10, ip[0]);
                    Assert.IsGreaterThanOrEqualTo((byte)1, ip[1], "Corrupted version byte in IP!");
                    Assert.AreEqual((byte)(idx >> 8), ip[2], $"Cross-key torn read! Expected idx={idx}, got IP={ip[0]}.{ip[1]}.{ip[2]}.{ip[3]}");
                    Assert.AreEqual((byte)(idx & 0xFF), ip[3], $"Cross-key torn read! Expected idx={idx}, got IP={ip[0]}.{ip[1]}.{ip[2]}.{ip[3]}");
                }

                Interlocked.Add(ref observedHits, localHits);
                Interlocked.Add(ref observedLookups, localLookups);
            }));
        }

        // 2 Concurrent Writers overwriting keys 0..2499 with monotonic version byte (triggers Gen1 compaction + freeze + bg compile!)
        for (int w = 0; w < 2; w++)
        {
            int wid = w;
            tasks.Add(Task.Run(() =>
            {
                uint x = (uint)(wid * 0x85EBCA6Bu + 77u);
                for (int op = 0; op < 2_500; op++)
                {
                    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
                    int idx = (op & 3) == 0 ? (int)(x & 63u) : (int)(x % 2500u);
                    bool edns = (idx % 9) == 0;
                    byte version = (byte)(2 + (op % 200));
                    byte[] resp = BuildRawWireResponse(DnsName.Parse(domains[idx]).Wire.ToArray(),
                        (ushort)DnsRecordType.A, (ushort)DnsClass.IN, [10, version, (byte)(idx >> 8), (byte)(idx & 0xFF)], ttl: 3600, edns: edns);
                    cache.Store(queriesLower[idx], resp);
                }
            }));
        }

        // 1 Maintainer doing Remove + re-Store on churn slice 2500..2999, plus periodic TakeChanges & Trim!
        tasks.Add(Task.Run(() =>
        {
            var drained = new List<DnsCachedResponse>(256);
            for (int op = 0; op < 400; op++)
            {
                int idx = 2500 + (op % 500);
                cache.Remove(DnsName.Parse(domains[idx]));
                if ((op & 1) == 0)
                {
                    bool edns = (idx % 9) == 0;
                    byte[] resp = BuildRawWireResponse(DnsName.Parse(domains[idx]).Wire.ToArray(),
                        (ushort)DnsRecordType.A, (ushort)DnsClass.IN, [10, 50, (byte)(idx >> 8), (byte)(idx & 0xFF)], ttl: 3600, edns: edns);
                    cache.Store(queriesLower[idx], resp);
                }
                if (op % 40 == 0)
                {
                    drained.Clear();
                    _ = cache.TakeChanges(drained);
                }
                if (op % 80 == 0)
                {
                    _ = cache.Trim();
                }
            }
        }));

        // 1 Metrics reader continuously sampling intervals while traffic runs
        long intervalLookups = 0;
        long intervalHits = 0;
        tasks.Add(Task.Run(() =>
        {
            while (!cts.IsCancellationRequested)
            {
                DnsTrafficInterval iv = metrics.TakeInterval();
                Assert.IsLessThanOrEqualTo(iv.Lookups, iv.Hits, "Metrics interval Hits cannot exceed Lookups!");
                intervalLookups += iv.Lookups;
                intervalHits += iv.Hits;
                Thread.Sleep(5);
            }
        }));

        // Wait for all 11 worker tasks (exclude metrics poller), then stop poller & drain final interval!
        await Task.WhenAll(tasks.Take(11));
        cts.Cancel();
        await tasks[11];

        DnsTrafficInterval finalIv = metrics.TakeInterval();
        intervalLookups += finalIv.Lookups;
        intervalHits += finalIv.Hits;

        Assert.AreEqual(observedHits, cache.Hits, "Exact cumulative cache.Hits under 12-thread torture!");
        Assert.AreEqual(observedHits, intervalHits, "Exact cumulative Metrics.Hits under 12-thread torture!");
        Assert.AreEqual(observedLookups, intervalLookups, "Exact cumulative Metrics.Lookups under 12-thread torture!");

        // Verify exact cache.Count by probing EVERY ONE of the 3,000 keys!
        byte[] verifyBuf = new byte[512];
        int expectedLive = 0;
        for (int i = 0; i < totalKeys; i++)
        {
            int len = cache.TryGetCached(queriesLower[i], verifyBuf);
            if (i < 2500) Assert.IsGreaterThan(0, len, $"Live key {i} disappeared after concurrent torture!");
            if (len > 0) expectedLive++;
        }
        Assert.AreEqual(expectedLive, cache.Count, "cache.Count must EXACTLY match actual live entries after 12-thread torture!");
    }

    // =========================================================================
    // CATEGORY 8: Adversarial Collision Chains, Background Freeze Races,
    //             Eviction Priority, Negative/TTL Policy & QueryAsync E2E Truth
    // =========================================================================

    [TestMethod]
    public async Task IdenticalHash64WayCollisionChain_AcrossGen1Gen2HotGen0AndGen3()
    {
        // Construct 64 DISTINCT valid wire names that produce the EXACT SAME 32-bit CRC32 hash
        // (because HashQuestionAndFlags ORs every byte with 0x20, while equality NEVER folds non-letters!).
        // 6 independent non-letter positions (0x40/0x60, 0x5B/0x7B, 0x5C/0x7C, 0x5D/0x7D, 0x5E/0x7E, 0x5F/0x7F)
        // yield 2^6 = 64 keys with IDENTICAL hash, IDENTICAL keyLen, and IDENTICAL klf!
        byte[] baseChars = [0x40, 0x5B, 0x5C, 0x5D, 0x5E, 0x5F];

        byte[] MakeCollidingWireName(int groupId, int memberMask)
        {
            // Label length 16 -> wireName length 18 (leaf-eligible qLen = 34!)
            byte[] wn = new byte[18];
            wn[0] = 16;
            for (int bit = 0; bit < 6; bit++)
                wn[1 + bit] = (byte)(baseChars[bit] | (((memberMask >> bit) & 1) != 0 ? 0x20 : 0));
            // Encode groupId in bytes 7..16 (lowercase letters so all 64 members of the group share them!)
            wn[7] = (byte)('a' + (groupId % 26));
            wn[8] = (byte)('a' + ((groupId / 26) % 26));
            for (int k = 9; k <= 16; k++) wn[k] = (byte)('a' + ((groupId + k) % 26));
            wn[17] = 0;
            return wn;
        }

        // Part A: Gen 1 -> Gen 2 -> HotGen0 -> half-tombstoned 64-way identical-hash chain!
        {
            await using var cache = new CachingDnsClient(new NoOpUpstream(), new DnsCacheOptions { MaxEntries = 10_000 }, ownsInner: false);
            byte[][] q64 = new byte[64][];
            byte[][] wn64 = new byte[64][];
            for (int m = 0; m < 64; m++)
            {
                wn64[m] = MakeCollidingWireName(0, m);
                q64[m] = BuildRawWireQuery(wn64[m], (ushort)DnsRecordType.A, (ushort)DnsClass.IN, (ushort)(0x100 + m));
                byte[] r = BuildRawWireResponse(wn64[m], (ushort)DnsRecordType.A, (ushort)DnsClass.IN, [10, 77, 0, (byte)m], ttl: 3600);
                cache.Store(q64[m], r);
            }

            // Confirm via reflection that ALL 64 keys genuinely hash to the EXACT SAME uint32!
            const BindingFlags bf = BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Static | BindingFlags.Instance;
            var hashKeyDel = typeof(CachingDnsClient).Assembly.GetType("Tedd.DNS.Client.DnsCacheSimd")!.GetMethod("HashWireKey", bf)!.CreateDelegate<FuncHashWireKey>();
            Assert.IsTrue(TryBuildOracleKey(q64[0], out byte[] k0));
            uint sharedHash = hashKeyDel(k0, 0);
            for (int m = 1; m < 64; m++)
            {
                Assert.IsTrue(TryBuildOracleKey(q64[m], out byte[] km));
                Assert.AreEqual(sharedHash, hashKeyDel(km, 0), $"Member {m} must have identical 32-bit hash!");
            }

            void Verify64(string phase, Func<int, bool> isAlive)
            {
                for (int m = 0; m < 64; m++)
                {
                    int got = TryGetWithCanaries(cache, q64[m], 512, out byte[] actual);
                    if (isAlive(m))
                    {
                        Assert.IsGreaterThan(0, got, $"[{phase}] Colliding member {m} missed in 64-deep chain!");
                        Assert.AreEqual((byte)m, actual[^1], $"[{phase}] Colliding member {m} returned wrong IP!");
                    }
                    else
                    {
                        Assert.AreEqual(0, got, $"[{phase}] Deleted colliding member {m} falsely matched neighbor in chain!");
                    }
                }
            }

            Verify64("Gen1", _ => true);

            // Add 1,500 fillers + Trim into Gen 2 + promote HotGen0 on the first 16 members of the 64-way collision chain!
            long unixNow = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            for (int f = 0; f < 1_500; f++)
            {
                byte[] fq = BuildQuery($"cf{f}.z{f % 17}.col.test", DnsRecordType.A, (ushort)(f + 1));
                byte[] fr = BuildAResponse(fq, 10, 78, (byte)(f >> 8), (byte)f, ttl: 3600);
                Assert.IsTrue(TryBuildOracleKey(fq, out byte[] fk));
                Assert.IsTrue(cache.Import(fk, fr, unixNow - 1_000, unixNow + 3_600_000));
            }
            Assert.IsTrue(cache.Trim());
            Verify64("Gen2", _ => true);

            // Find the colliding member sitting at the head of Gen 2's probe chain (so it hits the leaf fast path),
            // and promote HotGen0 on it + 3 normal fillers -> GUARANTEES a colliding key lives inside HotGen0 while
            // all 63 sibling colliding keys live ONLY in Gen 2!
            var (_, gen2PartA, _, _, _) = InspectTiers(cache);
            var g2FindA = gen2PartA!.GetType().GetMethod("TryFindSlot", bf)!.CreateDelegate<FuncGen2FindSlot>(gen2PartA);
            int maskA = (int)gen2PartA.GetType().GetField("Mask", bf)!.GetValue(gen2PartA)!;
            int headSlot = (int)sharedHash & maskA;
            int headMember = -1;
            int minDist = int.MaxValue;
            for (int m = 0; m < 64; m++)
            {
                Assert.IsTrue(TryBuildOracleKey(q64[m], out byte[] km));
                int slot = g2FindA(sharedHash, km);
                Assert.IsGreaterThanOrEqualTo(0, slot);
                int dist = (slot - headSlot) & maskA;
                if (dist < minDist) { minDist = dist; headMember = m; }
            }
            Assert.IsGreaterThanOrEqualTo(0, headMember);

            byte[][] promoSet =
            [
                q64[headMember],
                BuildQuery("cf0.z0.col.test", DnsRecordType.A, 1),
                BuildQuery("cf1.z1.col.test", DnsRecordType.A, 2),
                BuildQuery("cf2.z2.col.test", DnsRecordType.A, 3),
            ];
            await PromoteHotGen0Async(cache, promoSet);
            Verify64("HotGen0-PartialSlice", _ => true);

            // Delete all ODD members (32 tombstones right in the middle of the 64-deep identical-hash probe chain!)
            for (int m = 1; m < 64; m += 2)
                cache.Remove(DnsName.FromWire(wn64[m]));
            Verify64("AfterHalfDeleted", m => (m & 1) == 0);
        }

        // Part B: 64-way identical-hash chain inside Gen 3 (forces 10 consecutive SwissTable64 overflow buckets with identical H2 tag!)
        {
            await using var cache = new CachingDnsClient(new NoOpUpstream(), new DnsCacheOptions { MaxEntries = 200_000 }, ownsInner: false);
            long unixNow = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            long storedAt = unixNow - 2_000;
            long expiresAt = unixNow + 3_600_000;

            const int groupCount = 24; // 24 * 64 = 1,536 colliding entries -> guaranteed multiple complete 64-way chains spill into Gen 3!
            var groups = new (byte[] Q, byte[] K, byte Member)[groupCount][];
            for (int g = 0; g < groupCount; g++)
            {
                groups[g] = new (byte[], byte[], byte)[64];
                for (int m = 0; m < 64; m++)
                {
                    byte[] wn = MakeCollidingWireName(g + 10, m);
                    byte[] q = BuildRawWireQuery(wn, (ushort)DnsRecordType.A, (ushort)DnsClass.IN, (ushort)(m + 1));
                    byte[] r = BuildRawWireResponse(wn, (ushort)DnsRecordType.A, (ushort)DnsClass.IN, [10, 79, (byte)g, (byte)m], ttl: 3600);
                    Assert.IsTrue(TryBuildOracleKey(q, out byte[] k));
                    Assert.IsTrue(cache.Import(k, r, storedAt, expiresAt));
                    groups[g][m] = (q, k, (byte)m);
                }
            }

            // Fill 145,000 entries to push ~10% of groups into Gen 3
            byte[] kBuf = new byte[64], qBuf = new byte[64], rBuf = new byte[96];
            for (int i = 0; i < 145_000; i++)
            {
                var w = new DnsMessageWriter(qBuf, (ushort)((i + 1) & 0xFFFF), (ushort)DnsHeaderFlags.RecursionDesired, compress: true);
                w.TryAddQuestion(DnsName.Parse($"c{i}.b{i & 63}.g3c.test"), DnsRecordType.A, DnsClass.IN);
                int qLen = w.Complete();
                Span<byte> ip = [10, 80, (byte)(i >> 8), (byte)i];
                int rLen = DnsResponses.WriteAddresses(qBuf.AsSpan(0, qLen), rBuf, ip, 4, 3600);
                int qPartLen = qLen - 12;
                qBuf.AsSpan(12, qPartLen).CopyTo(kBuf);
                kBuf[qPartLen] = 0;
                Assert.IsTrue(cache.Import(kBuf.AsSpan(0, qPartLen + 1), rBuf.AsSpan(0, rLen), storedAt, expiresAt));
            }
            Assert.IsTrue(cache.Trim());

            var (_, gen2Obj, gen3Obj, _, _) = InspectTiers(cache);
            Assert.IsNotNull(gen3Obj);
            const BindingFlags bf = BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static;
            var hashKeyDel = gen2Obj!.GetType().Assembly.GetType("Tedd.DNS.Client.DnsCacheSimd")!.GetMethod("HashWireKey", bf)!.CreateDelegate<FuncHashWireKey>();
            var gen3FindDel = gen3Obj.GetType().GetMethod("TryFind", bf)!.CreateDelegate<FuncGen3Find>(gen3Obj);

            int gen3CollidingVerified = 0;
            for (int g = 0; g < groupCount; g++)
            {
                int inGen3Count = 0;
                for (int m = 0; m < 64; m++)
                {
                    var item = groups[g][m];
                    uint h = hashKeyDel(item.K, 0);
                    if (gen3FindDel(h, item.K, out _, out _)) inGen3Count++;
                    int got = TryGetWithCanaries(cache, item.Q, 512, out byte[] actual);
                    Assert.IsGreaterThan(0, got, $"Gen3 64-way collision group {g} member {m} missed!");
                    Assert.AreEqual((byte)g, actual[^2]);
                    Assert.AreEqual(item.Member, actual[^1]);
                }
                if (inGen3Count >= 32) gen3CollidingVerified++;
            }
            Assert.IsGreaterThanOrEqualTo(1, gen3CollidingVerified, "Expected at least one multi-bucket (>=32 deep) identical-hash overflow chain inside Gen 3!");
        }
    }

    [TestMethod]
    public async Task BackgroundFreezePromotion_ConcurrentWritesDeletesAndReads_NeverLoseOrRevertEntries()
    {
        // Seed 10,000 entries into Gen 2 (above gen2Count >= 8,192 threshold for non-blocking Freezing background compile!),
        // then burst writes + overwrites + deletes while readers verify linearizability and zero reversion!
        const int baseCount = 10_000;
        const int burstNew = 3_500;
        await using var cache = new CachingDnsClient(new NoOpUpstream(), new DnsCacheOptions { MaxEntries = 25_000, MaxTtl = 86_400 }, ownsInner: false);

        long unixNow = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        byte[][] baseQ = new byte[baseCount][];
        for (int i = 0; i < baseCount; i++)
        {
            baseQ[i] = BuildQuery($"fz{i:D5}.b{i % 53}.freeze.test", DnsRecordType.A, (ushort)((i + 1) & 0xFFFF));
            byte[] r = BuildAResponse(baseQ[i], 10, 1, (byte)(i >> 8), (byte)(i & 0xFF), ttl: 3600);
            Assert.IsTrue(TryBuildOracleKey(baseQ[i], out byte[] k));
            Assert.IsTrue(cache.Import(k, r, unixNow - 5_000, unixNow + 3_600_000));
        }
        Assert.IsTrue(cache.Trim()); // Steady Gen 2 with 10,000 entries (>= 8,192!)
        Assert.AreEqual(baseCount, cache.Count);

        byte[][] burstQ = new byte[burstNew][];
        for (int i = 0; i < burstNew; i++)
            burstQ[i] = BuildQuery($"bn{i:D5}.b{i % 41}.burst.test", DnsRecordType.A, (ushort)((i + 1) & 0xFFFF));

        // Start 4 concurrent readers while the writer bursts new keys + overwrites base keys + deletes a slice (triggering Freezing + bg compile!)
        var stopReaders = new CancellationTokenSource();
        Task[] readers = Enumerable.Range(0, 4).Select(rid => Task.Run(() =>
        {
            byte[] buf = new byte[512];
            uint x = (uint)(rid * 97 + 13);
            while (!stopReaders.IsCancellationRequested)
            {
                x ^= x << 13; x ^= x >> 17; x ^= x << 5;
                // Read keys 1000..9999 (never deleted; 1000..1999 are overwritten from version 1 -> 2!)
                int idx = 1000 + (int)(x % 9000u);
                int len = cache.TryGetCached(baseQ[idx], buf);
                Assert.IsGreaterThan(0, len, $"Reader saw transient miss on key {idx} during Freezing/bg-compile!");
                DnsMessage msg = DnsMessage.Parse(buf.AsSpan(0, len));
                byte[] ip = ((ARecordData)msg.Answers[0].Data).Address.GetAddressBytes();
                Assert.AreEqual((byte)(idx >> 8), ip[2]);
                Assert.AreEqual((byte)(idx & 0xFF), ip[3]);
            }
        })).ToArray();

        // Burst 3,500 new keys (overflows Gen 1 -> triggers non-blocking Freezing + background compile!)
        for (int i = 0; i < burstNew; i++)
        {
            cache.Store(burstQ[i], BuildAResponse(burstQ[i], 10, 5, (byte)(i >> 8), (byte)(i & 0xFF), ttl: 3600));
            // Interleave overwrites of base keys 1000..1999 (version 1 -> 2) and deletes of base keys 0..499!
            if (i < 1_000)
                cache.Store(baseQ[1000 + i], BuildAResponse(baseQ[1000 + i], 10, 2, (byte)((1000 + i) >> 8), (byte)((1000 + i) & 0xFF), ttl: 3600));
            if (i < 500)
                cache.Remove(DnsName.Parse($"fz{i:D5}.b{i % 53}.freeze.test"));
        }

        // Wait for any in-flight background compile to complete
        await Task.Delay(150);
        stopReaders.Cancel();
        await Task.WhenAll(readers);

        int expectedTotal = baseCount - 500 + burstNew;
        Assert.AreEqual(expectedTotal, cache.Count, "Exact Count after background freeze compile with interleaved overwrites and deletes!");

        // Verify ZERO deleted keys resurrected, ZERO overwritten keys reverted to version 1, and ALL burst keys present!
        byte[] vBuf = new byte[512];
        for (int i = 0; i < 500; i++)
            Assert.AreEqual(0, cache.TryGetCached(baseQ[i], vBuf), $"Deleted key {i} resurrected after background compile!");
        for (int i = 1000; i < 2000; i++)
        {
            int len = cache.TryGetCached(baseQ[i], vBuf);
            Assert.IsGreaterThan(0, len);
            Assert.AreEqual(2, ((ARecordData)DnsMessage.Parse(vBuf.AsSpan(0, len)).Answers[0].Data).Address.GetAddressBytes()[1],
                $"Overwritten key {i} reverted to version 1 after background compile!");
        }
        for (int i = 0; i < burstNew; i++)
        {
            int len = cache.TryGetCached(burstQ[i], vBuf);
            Assert.IsGreaterThan(0, len, $"Burst key {i} lost during Freezing/bg-compile!");
            Assert.AreEqual(5, ((ARecordData)DnsMessage.Parse(vBuf.AsSpan(0, len)).Answers[0].Data).Address.GetAddressBytes()[1]);
        }
    }

    [TestMethod]
    public async Task EvictionPriorityAndCapacityShrink_PrefersExpiredThenGraceThenFresh_AndUpdatesMetrics()
    {
        var clock = new ManualClock();
        var opts = new DnsCacheOptions { MaxEntries = 300, StaleSeconds = 100, MaxTtl = 86_400 };
        var metrics = new DnsTrafficMetrics();
        await using var cache = new CachingDnsClient(new NoOpUpstream(), opts, ownsInner: false, clock) { Metrics = metrics };

        byte[][] expiredPastQ = new byte[100][];
        byte[][] expiredGraceQ = new byte[100][];
        byte[][] freshQ = new byte[100][];

        // 100 entries TTL=10s (will be past retention at t=150s)
        for (int i = 0; i < 100; i++)
        {
            expiredPastQ[i] = BuildQuery($"ep{i}.evict.test", DnsRecordType.A, (ushort)(i + 1));
            cache.Store(expiredPastQ[i], BuildAResponse(expiredPastQ[i], 10, 1, 0, (byte)i, ttl: 10));
        }
        // 100 entries TTL=100s (will be expired-in-grace at t=150s since StaleSeconds=100 -> retained until t=200s)
        for (int i = 0; i < 100; i++)
        {
            expiredGraceQ[i] = BuildQuery($"eg{i}.evict.test", DnsRecordType.A, (ushort)(i + 1));
            cache.Store(expiredGraceQ[i], BuildAResponse(expiredGraceQ[i], 10, 2, 0, (byte)i, ttl: 100));
        }
        // 100 entries TTL=600s (fresh at t=150s!)
        for (int i = 0; i < 100; i++)
        {
            freshQ[i] = BuildQuery($"fr{i}.evict.test", DnsRecordType.A, (ushort)(i + 1));
            cache.Store(freshQ[i], BuildAResponse(freshQ[i], 10, 3, 0, (byte)i, ttl: 600));
        }
        Assert.AreEqual(300, cache.Count);
        Assert.IsTrue(cache.Trim());
        long capBefore = cache.HashTableCapacity;
        long bytesBefore = cache.AllocatedBytes;
        _ = metrics.TakeInterval();

        // Advance to t=150s -> 100 past-retention, 100 in-grace, 100 fresh!
        // Lower MaxEntries to 120 and Trim -> ALL 100 fresh MUST survive, 20 in-grace survive, ALL 100 past-retention expired!
        clock.Advance(TimeSpan.FromSeconds(150));
        opts.MaxEntries = 120;
        Assert.IsTrue(cache.Trim());
        Assert.AreEqual(120, cache.Count);

        DnsTrafficInterval iv = metrics.TakeInterval();
        Assert.AreEqual(180, iv.Expired, "100 past-retention + 80 excess expired-in-grace entries must be counted as Expired.");
        Assert.AreEqual(0, iv.Evicted, "No fresh entries should be evicted while expired entries cover the budget.");

        byte[] buf = new byte[512];
        for (int i = 0; i < 100; i++)
        {
            Assert.AreEqual(0, cache.TryGetStale(expiredPastQ[i], buf), $"Past-retention entry {i} must be gone.");
            Assert.IsGreaterThan(0, cache.TryGetCached(freshQ[i], buf), $"Fresh entry {i} must NEVER be evicted before expired/grace entries!");
        }
        int graceRemaining = 0;
        for (int i = 0; i < 100; i++)
            if (cache.TryGetStale(expiredGraceQ[i], buf) > 0) graceRemaining++;
        Assert.AreEqual(20, graceRemaining, "Exactly 20 in-grace entries should fill the remaining budget after all 100 fresh entries.");

        // Shrink further to 16 -> drops the 20 remaining expired-in-grace (Expired) + 84 fresh entries (Evicted),
        // and HashTableCapacity / AllocatedBytes genuinely shrink!
        _ = metrics.TakeInterval();
        opts.MaxEntries = 16;
        Assert.IsTrue(cache.Trim());
        Assert.AreEqual(16, cache.Count);
        DnsTrafficInterval iv2 = metrics.TakeInterval();
        Assert.AreEqual(20, iv2.Expired, "Remaining 20 expired-in-grace entries dropped first.");
        Assert.AreEqual(84, iv2.Evicted, "84 fresh entries dropped to reach MaxEntries=16.");
        Assert.IsLessThan(capBefore, cache.HashTableCapacity, "HashTableCapacity must shrink after aggressive Trim.");
        Assert.IsLessThan(bytesBefore, cache.AllocatedBytes, "AllocatedBytes must shrink after aggressive Trim.");
    }

    [TestMethod]
    public async Task TtlPolicyClamping_MinTtlMaxTtlNegativeSoaAndKeyMatches_MatchRfcRules()
    {
        var clock = new ManualClock();
        var opts = new DnsCacheOptions
        {
            MaxEntries = 1000,
            MinTtl = 30,
            MaxTtl = 120,
            MaxNegativeTtl = 45,
            DefaultNegativeTtl = 15,
        };
        await using var cache = new CachingDnsClient(new NoOpUpstream(), opts, ownsInner: false, clock);
        byte[] buf = new byte[512];

        // 1. Positive TTL < MinTtl (5s) -> held for MinTtl (30s)!
        byte[] qLow = BuildQuery("lowttl.pol.test", DnsRecordType.A, 1);
        cache.Store(qLow, BuildAResponse(qLow, 10, 1, 1, 1, ttl: 5));
        // 2. Positive TTL > MaxTtl (900s) -> capped at MaxTtl (120s)!
        byte[] qHigh = BuildQuery("highttl.pol.test", DnsRecordType.A, 2);
        cache.Store(qHigh, BuildAResponse(qHigh, 10, 1, 1, 2, ttl: 900));
        // 3. Negative NXDOMAIN without SOA -> DefaultNegativeTtl (15s)!
        byte[] qNegNoSoa = BuildQuery("nosoa.pol.test", DnsRecordType.A, 3);
        cache.Store(qNegNoSoa, BuildRawWireResponse(DnsName.Parse("nosoa.pol.test").Wire.ToArray(), (ushort)DnsRecordType.A, (ushort)DnsClass.IN, [], ttl: 0, rcode: DnsResponseCode.NameError, answerCount: 0));
        // 4. Negative NXDOMAIN with SOA TTL=600 -> capped at MaxNegativeTtl (45s)!
        byte[] qNegSoa = BuildQuery("withsoa.pol.test", DnsRecordType.A, 4);
        Span<byte> soaBuf = stackalloc byte[512];
        var sw = DnsMessageWriter.CreateResponse(soaBuf, new DnsHeader { Id = 4, Flags = DnsHeaderFlags.RecursionDesired }, DnsResponseCode.NameError);
        sw.TryAddQuestion(DnsName.Parse("withsoa.pol.test"), DnsRecordType.A, DnsClass.IN);
        byte[] mname = DnsName.Parse("ns.pol.test").Wire.ToArray();
        byte[] rname = DnsName.Parse("hostmaster.pol.test").Wire.ToArray();
        byte[] soaRdata = new byte[mname.Length + rname.Length + 20];
        mname.CopyTo(soaRdata, 0);
        rname.CopyTo(soaRdata, mname.Length);
        int soff = mname.Length + rname.Length;
        BinaryPrimitives.WriteUInt32BigEndian(soaRdata.AsSpan(soff, 4), 1);
        BinaryPrimitives.WriteUInt32BigEndian(soaRdata.AsSpan(soff + 4, 4), 3600);
        BinaryPrimitives.WriteUInt32BigEndian(soaRdata.AsSpan(soff + 8, 4), 600);
        BinaryPrimitives.WriteUInt32BigEndian(soaRdata.AsSpan(soff + 12, 4), 86400);
        BinaryPrimitives.WriteUInt32BigEndian(soaRdata.AsSpan(soff + 16, 4), 300);
        sw.TryAddRecord(DnsSection.Authority, DnsName.Parse("pol.test").Wire, DnsRecordType.SOA, DnsClass.IN, 600, soaRdata);
        cache.Store(qNegSoa, soaBuf[..sw.Complete()]);

        Assert.IsTrue(cache.Trim()); // Compile into Gen 2

        // At t=14s: all 4 hit!
        clock.Advance(TimeSpan.FromSeconds(14));
        Assert.IsGreaterThan(0, cache.TryGetCached(qLow, buf));
        Assert.IsGreaterThan(0, cache.TryGetCached(qHigh, buf));
        Assert.IsGreaterThan(0, cache.TryGetCached(qNegNoSoa, buf));
        Assert.IsGreaterThan(0, cache.TryGetCached(qNegSoa, buf));

        // At t=16s: qNegNoSoa (15s) expired; other 3 hit!
        clock.Advance(TimeSpan.FromSeconds(2));
        Assert.AreEqual(0, cache.TryGetCached(qNegNoSoa, buf));
        Assert.IsGreaterThan(0, cache.TryGetCached(qLow, buf));
        Assert.IsGreaterThan(0, cache.TryGetCached(qNegSoa, buf));

        // At t=31s: qLow (MinTtl=30s) expired; qNegSoa (45s) and qHigh (120s) still hit!
        clock.Advance(TimeSpan.FromSeconds(15));
        Assert.AreEqual(0, cache.TryGetCached(qLow, buf));
        Assert.IsGreaterThan(0, cache.TryGetCached(qNegSoa, buf));
        Assert.IsGreaterThan(0, cache.TryGetCached(qHigh, buf));

        // At t=46s: qNegSoa (MaxNegativeTtl=45s) expired; qHigh (120s) still hits!
        clock.Advance(TimeSpan.FromSeconds(15));
        Assert.AreEqual(0, cache.TryGetCached(qNegSoa, buf));
        Assert.IsGreaterThan(0, cache.TryGetCached(qHigh, buf));

        // At t=121s: qHigh (MaxTtl=120s) expired!
        clock.Advance(TimeSpan.FromSeconds(75));
        Assert.AreEqual(0, cache.TryGetCached(qHigh, buf));

        // KeyMatches static oracle checks
        Assert.IsTrue(TryBuildOracleKey(BuildQuery("sub.api.example.com"), out byte[] sampleKey));
        Assert.IsTrue(CachingDnsClient.KeyMatches(sampleKey, DnsNamePattern.Parse("*")));
        Assert.IsTrue(CachingDnsClient.KeyMatches(sampleKey, DnsNamePattern.Parse("*.example.com")));
        Assert.IsTrue(CachingDnsClient.KeyMatches(sampleKey, DnsNamePattern.Parse("sub.api.example.com")));
        Assert.IsFalse(CachingDnsClient.KeyMatches(sampleKey, DnsNamePattern.Parse("*.other.com")));
        Assert.IsFalse(CachingDnsClient.KeyMatches([1, 2, 3], DnsNamePattern.Parse("*.example.com")));
    }

    [TestMethod]
    public async Task QueryAsync_Gen2RefreshAheadFailureBackoff_SavedMetricsAndServeStale_EndToEnd()
    {
        var clock = new ManualClock();
        int mode = 0; // 0 = answer, 1 = throw, 2 = servfail
        int calls = 0;
        var upstream = new DelegateClient((query, respBuf) =>
        {
            int c = Interlocked.Increment(ref calls);
            if (Volatile.Read(ref mode) == 1) throw new DnsTimeoutException("simulated timeout");
            if (Volatile.Read(ref mode) == 2) return DnsResponses.WriteEmpty(query.Span, respBuf.Span, DnsResponseCode.ServerFailure);
            Span<byte> ip = [10, 99, 0, (byte)c];
            return DnsResponses.WriteAddresses(query.Span, respBuf.Span, ip, 4, 60);
        });

        var opts = new DnsCacheOptions
        {
            MaxEntries = 1000,
            RefreshAgeSeconds = 20,
            StaleSeconds = 300,
            StaleTtl = 13,
        };
        var metrics = new DnsTrafficMetrics();
        await using var cache = new CachingDnsClient(upstream, opts, ownsInner: false, clock) { Metrics = metrics };

        byte[] q = BuildQuery("e2e.refresh.test", DnsRecordType.A, 0x1001);
        byte[] buf = new byte[512];

        // 1. Initial miss -> stores IP 10.99.0.1 (TTL=60s) -> compile into Gen 2!
        int l1 = await cache.QueryAsync(q, buf);
        Assert.AreEqual(1, ((ARecordData)DnsMessage.Parse(buf.AsSpan(0, l1)).Answers[0].Data).Address.GetAddressBytes()[3]);
        Assert.IsTrue(cache.Trim());
        _ = metrics.TakeInterval();

        // 2. Advance 25s (>= RefreshAgeSeconds=20s), make upstream FAIL -> hit returns old IP 10.99.0.1,
        //    triggers background refresh that FAILS and sets NextRefreshOffsetMs backoff (+30s)!
        clock.Advance(TimeSpan.FromSeconds(25));
        Volatile.Write(ref mode, 1);
        int l2 = await cache.QueryAsync(q, buf);
        Assert.AreEqual(1, ((ARecordData)DnsMessage.Parse(buf.AsSpan(0, l2)).Answers[0].Data).Address.GetAddressBytes()[3]);
        for (int w = 0; w < 200 && (cache.RefreshFailures < 1 || cache.ActiveRefreshes > 0); w++) await Task.Delay(10);
        Assert.AreEqual(1, cache.RefreshFailures);

        // During 30s backoff (advance +10s = t=35s), another hit MUST NOT trigger another refresh!
        clock.Advance(TimeSpan.FromSeconds(10));
        int callsBeforeBackoff = Volatile.Read(ref calls);
        _ = await cache.QueryAsync(q, buf);
        await Task.Delay(30);
        Assert.AreEqual(callsBeforeBackoff, Volatile.Read(ref calls), "Failed Gen 2 refresh must honor 30s retry backoff!");

        // After 30s backoff (advance +22s = t=57s, still < 60s expiry!), restore upstream -> hit triggers refresh-ahead!
        clock.Advance(TimeSpan.FromSeconds(22));
        Volatile.Write(ref mode, 0);
        _ = await cache.QueryAsync(q, buf);
        for (int w = 0; w < 200 && (cache.Refreshes < 1 || cache.ActiveRefreshes > 0); w++) await Task.Delay(10);
        Assert.AreEqual(1, cache.Refreshes);

        // Advance past OLD expiry (t=62s) -> refreshed entry (IP 10.99.0.3) serves fresh AND counts Saved.Ahead EXACTLY ONCE!
        clock.Advance(TimeSpan.FromSeconds(5));
        int l3 = await cache.QueryAsync(q, buf);
        Assert.AreEqual(3, ((ARecordData)DnsMessage.Parse(buf.AsSpan(0, l3)).Answers[0].Data).Address.GetAddressBytes()[3]);
        int l4 = await cache.QueryAsync(q, buf);
        Assert.AreEqual(3, ((ARecordData)DnsMessage.Parse(buf.AsSpan(0, l4)).Answers[0].Data).Address.GetAddressBytes()[3]);

        DnsTrafficInterval ivRefresh = metrics.TakeInterval();
        Assert.AreEqual(1, ivRefresh.Saved.Ahead, "Saved.Ahead must be counted EXACTLY ONCE after old expiry!");

        // 3. Compile refreshed entry into Gen 2, advance past its expiry (+70s), set upstream to SERVFAIL -> QueryAsync serves stale with StaleTtl=13!
        Assert.IsTrue(cache.Trim());
        clock.Advance(TimeSpan.FromSeconds(70));
        Volatile.Write(ref mode, 2);
        int lStale = await cache.QueryAsync(q, buf);
        DnsMessage mStale = DnsMessage.Parse(buf.AsSpan(0, lStale));
        Assert.AreEqual(DnsResponseCode.NoError, mStale.ResponseCode);
        Assert.AreEqual(13u, mStale.Answers[0].Ttl);
        Assert.AreEqual(3, ((ARecordData)mStale.Answers[0].Data).Address.GetAddressBytes()[3]);
        Assert.AreEqual(1, cache.StaleHits);
        Assert.AreEqual(1, metrics.TakeInterval().StaleAnswers);
    }

    private sealed class DelegateClient(Func<ReadOnlyMemory<byte>, Memory<byte>, int> handler) : IDnsClient
    {
        public ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
            => ValueTask.FromResult(handler(query, responseBuffer));
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
