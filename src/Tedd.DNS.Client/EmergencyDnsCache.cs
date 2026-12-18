using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics.X86;

namespace Tedd.DNS.Client;

/// <summary>
/// Options for <see cref="DnsEmergencyCache"/>. The cache reads the values at each lookup, so a change to an instance in
/// use applies at once; call <see cref="DnsEmergencyCache.ApplyOptions"/> after a change to free the memory of the data
/// that the new options do not keep.
/// </summary>
public sealed class DnsEmergencyOptions
{
    /// <summary>The value of <see cref="Level"/> that keeps all names and the final answers.</summary>
    public const int AllLevels = int.MaxValue;

    /// <summary>True: keep the data of <see cref="Level"/> and use it when the name servers do not answer. The default is false.</summary>
    public bool Enabled { get; set; }

    /// <summary>
    /// The depth of the kept data. 1 keeps the name servers that the root servers give: those of the top-level domains
    /// ("com"). 2 also keeps the name servers that the servers of a top-level domain give: those of the domains
    /// ("example.com", and "example.co.uk" when "uk" delegates it). <see cref="AllLevels"/> keeps the name servers of
    /// every zone and every final answer. The default is 1.
    /// </summary>
    public int Level { get; set; } = 1;

    /// <summary>
    /// True: use the kept data at once, without a question to the name servers that it replaces. False (default): use
    /// it only after the name servers failed (no answer in time, or "server failure").
    /// </summary>
    public bool Force { get; set; }
}

/// <summary>The name servers of a zone and their addresses, as a referral of the parent zone gave them.</summary>
/// <param name="Depth">The level of the delegation: the label count of the zone that gave the referral, plus one (1 for a delegation of the root).</param>
public sealed record DnsEmergencyDelegation(DnsName[] NameServers, IPEndPoint[] Addresses, int Depth);

/// <summary>
/// The emergency cache: the last known name servers of the zones up to a depth (<see cref="DnsEmergencyOptions.Level"/>),
/// and with all levels the last answer of every question. Nothing in it expires, and no cache rule (size, grace period,
/// flush) removes it; it is in memory only. A <see cref="RecursiveDnsClient"/> with this cache in its options uses the
/// kept name servers when the servers above them do not answer; an <see cref="EmergencyDnsClient"/> uses the kept
/// answers when its inner client fails.
/// </summary>
/// <remarks>
/// Kept answers are stored in sharded open-addressed hash tables backed by <see cref="ChunkedByteStore"/> and a shared
/// <see cref="ByteChunkPool"/>, keeping millions of answers in a small constant number of byte arrays with zero
/// per-entry heap objects or GC references.
/// </remarks>
public sealed class DnsEmergencyCache
{
    /// <summary>The TTL of the records in an answer from this cache, in seconds (as a stale answer of RFC 8767).</summary>
    public const uint AnswerTtl = 30;

    private const int BlobHeaderSize = 2; // ushort keyLength
    private static readonly ulong s_hashSeed = (ulong)Random.Shared.NextInt64();

    [StructLayout(LayoutKind.Sequential)]
    private struct AnswerBucket
    {
        public uint Hash; // 0 means empty.
        public ChunkHandle Handle;
    }

    private sealed class AnswerShard(ByteChunkPool pool)
    {
        public readonly ReaderWriterLockSlim Lock = new(LockRecursionPolicy.NoRecursion);
        public readonly ChunkedByteStore Blobs = new(pool);
        public AnswerBucket[] Buckets = [];
        public int Count;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public int FindBucket(uint hash, ReadOnlySpan<byte> key)
        {
            AnswerBucket[] buckets = Buckets;
            int len = buckets.Length;
            if (len == 0) return -1;
            int mask = len - 1;
            int idx = (int)hash & mask;
            while (true)
            {
                uint bh = buckets[idx].Hash;
                if (bh == 0) return -1;
                if (bh == hash)
                {
                    ReadOnlySpan<byte> blob = Blobs.GetSpan(buckets[idx].Handle);
                    int keyLen = Unsafe.ReadUnaligned<ushort>(ref MemoryMarshal.GetReference(blob));
                    if (keyLen == key.Length && blob.Slice(BlobHeaderSize, keyLen).SequenceEqual(key))
                        return idx;
                }
                idx = (idx + 1) & mask;
            }
        }

        public void InsertBucket(uint hash, ChunkHandle handle)
        {
            if (Buckets.Length == 0 || (Count + 1) * 10 >= Buckets.Length * 7)
                GrowBuckets();
            int mask = Buckets.Length - 1;
            int idx = (int)hash & mask;
            while (Buckets[idx].Hash != 0) idx = (idx + 1) & mask;
            Buckets[idx] = new AnswerBucket { Hash = hash, Handle = handle };
            Count++;
        }

        public void CompactIfNeeded()
        {
            long alloc = Blobs.AllocatedBytes;
            if (alloc > 0 && Blobs.DeadBytes * 4 >= alloc)
                Blobs.Compact(0.25);
        }

        private void GrowBuckets()
        {
            int newCap = Buckets.Length == 0 ? 16 : Buckets.Length * 2;
            var next = new AnswerBucket[newCap];
            int mask = newCap - 1;
            for (int i = 0; i < Buckets.Length; i++)
            {
                uint h = Buckets[i].Hash;
                if (h == 0) continue;
                int idx = (int)h & mask;
                while (next[idx].Hash != 0) idx = (idx + 1) & mask;
                next[idx] = Buckets[i];
            }
            Buckets = next;
        }
    }

    private readonly ConcurrentDictionary<DnsName, DnsEmergencyDelegation> _delegations = new();
    private readonly ByteChunkPool _answerPool;
    private readonly AnswerShard[] _answerShards;
    private readonly int _shardMask;
    private int _answerCount;
    private long _answersSent, _delegationsUsed;

    public DnsEmergencyCache(DnsEmergencyOptions? options = null)
    {
        Options = options ?? new DnsEmergencyOptions();
        int shardCount = Math.Clamp((int)BitOperations.RoundUpToPowerOf2((uint)Environment.ProcessorCount), 4, 16);
        _answerPool = new ByteChunkPool(chunkSize: 1024 * 1024, maxPooled: 4);
        _answerShards = new AnswerShard[shardCount];
        for (int i = 0; i < shardCount; i++) _answerShards[i] = new AnswerShard(_answerPool);
        _shardMask = shardCount - 1;
    }

    /// <summary>The options. A change applies to the next lookup.</summary>
    public DnsEmergencyOptions Options { get; }

    /// <summary>The zones whose name servers are kept.</summary>
    public int DelegationCount => _delegations.Count;
    /// <summary>The kept answers.</summary>
    public int AnswerCount => Volatile.Read(ref _answerCount);
    /// <summary>The answers that came from this cache.</summary>
    public long AnswersSent => Interlocked.Read(ref _answersSent);
    /// <summary>The resolution steps that used kept name servers in place of the servers above them.</summary>
    public long DelegationsUsed => Interlocked.Read(ref _delegationsUsed);

    /// <summary>
    /// True if the cache keeps a delegation of this depth: emergency mode is on, and the depth is within the level. The
    /// depth is the label count of the zone that gave the referral, plus one.
    /// </summary>
    public bool KeepsDepth(int depth) => Options.Enabled && depth >= 1 && depth <= Math.Max(1, Options.Level);

    /// <summary>True if the cache keeps final answers: emergency mode is on with all levels.</summary>
    public bool KeepsAnswers => Options.Enabled && Options.Level == DnsEmergencyOptions.AllLevels;

    /// <summary>True if the kept data is the answer at once, before the name servers are asked.</summary>
    public bool IsForced => Options.Enabled && Options.Force;

    /// <summary>Removes everything.</summary>
    public void Clear()
    {
        _delegations.Clear();
        ClearAnswers();
    }

    private void ClearAnswers()
    {
        foreach (AnswerShard shard in _answerShards)
        {
            shard.Lock.EnterWriteLock();
            try
            {
                int removed = shard.Count;
                if (removed == 0) continue;
                Array.Clear(shard.Buckets);
                shard.Count = 0;
                shard.Blobs.Clear();
                Interlocked.Add(ref _answerCount, -removed);
            }
            finally
            {
                shard.Lock.ExitWriteLock();
            }
        }
    }

    /// <summary>Removes the data that the options do not keep: all of it when emergency mode is off, else the deeper zones and (below all levels) the answers.</summary>
    public void ApplyOptions()
    {
        if (!Options.Enabled)
        {
            Clear();
            return;
        }
        foreach (KeyValuePair<DnsName, DnsEmergencyDelegation> pair in _delegations)
            if (!KeepsDepth(pair.Value.Depth)) _delegations.TryRemove(pair);
        if (!KeepsAnswers) ClearAnswers();
    }

    /// <summary>
    /// Keeps the name servers of a zone from a referral of <paramref name="parent"/>, if the delegation is within the
    /// level. A later call replaces them.
    /// </summary>
    public void StoreDelegation(DnsName zone, DnsName parent, DnsName[] nameServers, IPEndPoint[] addresses)
    {
        int depth = parent.LabelCount + 1;
        if (addresses.Length == 0 || zone.IsRoot || !KeepsDepth(depth)) return;
        _delegations[zone.Clone()] = new DnsEmergencyDelegation([.. nameServers.Select(n => n.Clone())], [.. addresses], depth);
    }

    /// <summary>The kept name servers of one zone.</summary>
    public bool TryGetDelegation(DnsName zone, [NotNullWhen(true)] out DnsEmergencyDelegation? delegation)
    {
        delegation = null;
        if (!Options.Enabled || !_delegations.TryGetValue(zone, out delegation)) return false;
        if (KeepsDepth(delegation.Depth)) return true;
        delegation = null;
        return false;
    }

    /// <summary>
    /// Finds the kept name servers of the deepest zone at or above <paramref name="name"/> and strictly below
    /// <paramref name="above"/>.
    /// </summary>
    public bool TryFindDelegation(DnsName name, DnsName above, out DnsName zone, [NotNullWhen(true)] out DnsEmergencyDelegation? delegation)
    {
        zone = default;
        delegation = null;
        if (!Options.Enabled || _delegations.IsEmpty || !name.IsSubdomainOf(above)) return false;
        for (DnsName candidate = name; !candidate.IsRoot && candidate != above; candidate = candidate.GetParent())
        {
            if (TryGetDelegation(candidate, out delegation))
            {
                zone = candidate;
                return true;
            }
        }
        return false;
    }

    /// <summary>Counts one resolution step that used kept name servers.</summary>
    internal void CountDelegationUse() => Interlocked.Increment(ref _delegationsUsed);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static uint HashKey(ReadOnlySpan<byte> key)
    {
        ulong h;
        if (Sse42.X64.IsSupported)
        {
            int len = key.Length;
            h = s_hashSeed ^ ((ulong)(uint)len * 0x9E3779B97F4A7C15UL);
            ref byte r = ref MemoryMarshal.GetReference(key);
            nuint i = 0, n = (nuint)len;
            while (i + 8 <= n) { h = Sse42.X64.Crc32(h, Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref r, i))); i += 8; }
            if (i + 4 <= n) { h = Sse42.Crc32((uint)h, Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref r, i))) | (h & 0xFFFF_FFFF_0000_0000UL); i += 4; }
            while (i < n) { h = Sse42.Crc32((uint)h, Unsafe.Add(ref r, i)) | (h & 0xFFFF_FFFF_0000_0000UL); i++; }
            h ^= h >> 33; h *= 0xFF51AFD7ED558CCDUL; h ^= h >> 33;
        }
        else
        {
            var hc = new HashCode();
            hc.AddBytes(key);
            h = (uint)hc.ToHashCode();
        }
        uint result = (uint)h;
        return result == 0 ? 1u : result;
    }

    private readonly ref struct AnswerParts(ReadOnlySpan<byte> key, ReadOnlySpan<byte> response)
    {
        public readonly ReadOnlySpan<byte> Key = key;
        public readonly ReadOnlySpan<byte> Response = response;
    }

    /// <summary>
    /// Keeps the answer of a question, if the cache keeps answers and the answer is a complete NOERROR or NXDOMAIN
    /// answer to a standard query. A later answer to the same question replaces it.
    /// </summary>
    /// <param name="partition">Separates the answers of different clients, for example with and without DNSSEC validation.</param>
    [SkipLocalsInit]
    public void StoreAnswer(byte partition, ReadOnlySpan<byte> query, ReadOnlySpan<byte> response)
    {
        if (!KeepsAnswers || !DnsHeader.TryRead(response, out DnsHeader header) || header.IsTruncated) return;
        if (DnsMessageInfo.GetResponseCode(response) is not (DnsResponseCode.NoError or DnsResponseCode.NameError)) return;
        Span<byte> keyBuf = stackalloc byte[CachingDnsClient.MaxKeyLength + 1];
        if (!CachingDnsClient.TryBuildKey(query, keyBuf[1..], out int keyLength)) return;
        keyBuf[0] = partition;
        ReadOnlySpan<byte> key = keyBuf[..(keyLength + 1)];

        uint hash = HashKey(key);
        AnswerShard shard = _answerShards[(int)(hash >> 24) & _shardMask];
        int blobSize = BlobHeaderSize + key.Length + response.Length;
        var parts = new AnswerParts(key, response);

        shard.Lock.EnterWriteLock();
        try
        {
            int idx = shard.FindBucket(hash, key);
            if (idx >= 0)
            {
                shard.Blobs.Set(shard.Buckets[idx].Handle, blobSize, parts, static (dst, state) =>
                {
                    Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(dst), (ushort)state.Key.Length);
                    state.Key.CopyTo(dst[BlobHeaderSize..]);
                    state.Response.CopyTo(dst[(BlobHeaderSize + state.Key.Length)..]);
                });
                shard.CompactIfNeeded();
            }
            else
            {
                ChunkHandle handle = shard.Blobs.Add(blobSize, parts, static (dst, state) =>
                {
                    Unsafe.WriteUnaligned(ref MemoryMarshal.GetReference(dst), (ushort)state.Key.Length);
                    state.Key.CopyTo(dst[BlobHeaderSize..]);
                    state.Response.CopyTo(dst[(BlobHeaderSize + state.Key.Length)..]);
                });
                shard.InsertBucket(hash, handle);
                Interlocked.Increment(ref _answerCount);
            }
        }
        finally
        {
            shard.Lock.ExitWriteLock();
        }
    }

    /// <summary>
    /// Copies the kept answer of a question to <paramref name="responseBuffer"/>, with the identifier and the RD bit of
    /// the query and a TTL of at most <see cref="AnswerTtl"/> seconds.
    /// </summary>
    /// <returns>The response length, or 0 if no answer is kept.</returns>
    [SkipLocalsInit]
    public int TryGetAnswer(byte partition, ReadOnlySpan<byte> query, Span<byte> responseBuffer)
    {
        if (!KeepsAnswers || Volatile.Read(ref _answerCount) == 0) return 0;
        Span<byte> keyBuf = stackalloc byte[CachingDnsClient.MaxKeyLength + 1];
        if (!CachingDnsClient.TryBuildKey(query, keyBuf[1..], out int keyLength)) return 0;
        keyBuf[0] = partition;
        ReadOnlySpan<byte> key = keyBuf[..(keyLength + 1)];

        uint hash = HashKey(key);
        AnswerShard shard = _answerShards[(int)(hash >> 24) & _shardMask];
        int respLen;
        shard.Lock.EnterReadLock();
        try
        {
            int idx = shard.FindBucket(hash, key);
            if (idx < 0) return 0;
            ReadOnlySpan<byte> blob = shard.Blobs.GetSpan(shard.Buckets[idx].Handle);
            int keyLen = Unsafe.ReadUnaligned<ushort>(ref MemoryMarshal.GetReference(blob));
            ReadOnlySpan<byte> stored = blob[(BlobHeaderSize + keyLen)..];
            if (stored.Length > responseBuffer.Length) return 0;
            stored.CopyTo(responseBuffer);
            respLen = stored.Length;
        }
        finally
        {
            shard.Lock.ExitReadLock();
        }

        Span<byte> response = responseBuffer[..respLen];
        query[..2].CopyTo(response);
        response[2] = (byte)((response[2] & 0xFE) | (query[2] & 0x01));
        CachingDnsClient.CapTtls(response, AnswerTtl);
        Interlocked.Increment(ref _answersSent);
        return respLen;
    }
}

/// <summary>
/// A client that keeps the answers of its inner client in a <see cref="DnsEmergencyCache"/> (with all levels) and sends a
/// kept answer when the inner client fails or answers "server failure", or at once when emergency mode is forced.
/// </summary>
/// <param name="inner">The client that answers.</param>
/// <param name="cache">The emergency cache, which can be shared with other clients.</param>
/// <param name="partition">Separates the kept answers of this client from those of other clients of the same cache.</param>
/// <param name="ownsInner">Dispose <paramref name="inner"/> together with this client.</param>
public sealed class EmergencyDnsClient(IDnsClient inner, DnsEmergencyCache cache, byte partition, bool ownsInner = false) : IDnsClient
{
    /// <summary>The client that answers.</summary>
    public IDnsClient Inner => inner;

    /// <summary>The emergency cache.</summary>
    public DnsEmergencyCache Cache => cache;

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    public async ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
    {
        int kept;
        if (cache.IsForced && (kept = cache.TryGetAnswer(partition, query.Span, responseBuffer.Span)) > 0) return kept;
        int length;
        try
        {
            length = await inner.QueryAsync(query, responseBuffer, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not ObjectDisposedException && !cancellationToken.IsCancellationRequested)
        {
            if ((kept = cache.TryGetAnswer(partition, query.Span, responseBuffer.Span)) > 0) return kept;
            throw;
        }
        ReadOnlySpan<byte> response = responseBuffer.Span[..length];
        if (CachingDnsClient.IsServerFailure(response))
        {
            if ((kept = cache.TryGetAnswer(partition, query.Span, responseBuffer.Span)) > 0) return kept;
        }
        else cache.StoreAnswer(partition, query.Span, response);
        return length;
    }

    public ValueTask DisposeAsync() => ownsInner ? inner.DisposeAsync() : ValueTask.CompletedTask;
}
