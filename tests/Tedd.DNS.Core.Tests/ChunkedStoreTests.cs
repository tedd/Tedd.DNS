using System.Runtime.InteropServices;

namespace Tedd.DNS.Core.Tests;

[TestClass]
public sealed class ChunkedStoreTests
{
    [StructLayout(LayoutKind.Sequential)]
    private struct CacheMeta : IEquatable<CacheMeta>
    {
        public ChunkHandle Blob;
        public long StoredAt;
        public uint TtlMs;
        public uint Uses;
        public ulong InlineTtls;
        public int NextRefreshDeltaMs;
        public int Flags;

        public bool Equals(CacheMeta other) =>
            Blob == other.Blob && StoredAt == other.StoredAt && TtlMs == other.TtlMs &&
            Uses == other.Uses && InlineTtls == other.InlineTtls &&
            NextRefreshDeltaMs == other.NextRefreshDeltaMs && Flags == other.Flags;

        public override bool Equals(object? obj) => obj is CacheMeta other && Equals(other);
        public override int GetHashCode() => HashCode.Combine(Blob, StoredAt, TtlMs, Uses, InlineTtls, NextRefreshDeltaMs, Flags);
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private struct OddPackedStruct : IEquatable<OddPackedStruct>
    {
        public byte A;
        public ushort B;
        public int C;

        public bool Equals(OddPackedStruct other) => A == other.A && B == other.B && C == other.C;
        public override bool Equals(object? obj) => obj is OddPackedStruct other && Equals(other);
        public override int GetHashCode() => HashCode.Combine(A, B, C);
    }

    // ---- ByteChunkPool ----

    [TestMethod]
    public void Pool_DefaultsAndValidation()
    {
        var pool = new ByteChunkPool();
        Assert.AreEqual(ByteChunkPool.DefaultChunkSize, pool.ChunkSize);
        Assert.AreEqual(ByteChunkPool.DefaultMaxPooled, pool.MaxPooled);
        Assert.AreEqual(0, pool.PooledCount);
        Assert.AreEqual(0L, pool.PooledBytes);

        Assert.Throws<ArgumentOutOfRangeException>(() => new ByteChunkPool(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new ByteChunkPool(-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new ByteChunkPool(64, -1));
        Assert.Throws<ArgumentNullException>(() => pool.Return(null!));
    }

    [TestMethod]
    public void Pool_RentReturnReusesExactArraysAndEnforcesCap()
    {
        var pool = new ByteChunkPool(chunkSize: 128, maxPooled: 2);

        byte[] a = pool.Rent();
        byte[] b = pool.Rent();
        byte[] c = pool.Rent();
        Assert.HasCount(128, a);
        Assert.AreEqual(0, pool.RentHits);
        Assert.AreEqual(3, pool.RentMisses);

        Assert.IsTrue(pool.Return(a));
        Assert.IsTrue(pool.Return(b));
        Assert.IsFalse(pool.Return(c)); // pool full
        Assert.IsFalse(pool.Return(new byte[64])); // wrong size

        Assert.AreEqual(2, pool.PooledCount);
        Assert.AreEqual(256L, pool.PooledBytes);
        Assert.AreEqual(2, pool.ReturnCount);
        Assert.AreEqual(2, pool.DroppedCount);

        byte[] r1 = pool.Rent();
        byte[] r2 = pool.Rent();
        Assert.IsTrue(ReferenceEquals(r1, b) || ReferenceEquals(r1, a));
        Assert.IsTrue(ReferenceEquals(r2, a) || ReferenceEquals(r2, b));
        Assert.IsFalse(ReferenceEquals(r1, r2));
        Assert.AreEqual(2, pool.RentHits);
        Assert.AreEqual(0, pool.PooledCount);

        Assert.IsTrue(pool.Return(r1));
        Assert.AreEqual(1, pool.Clear());
        Assert.AreEqual(0, pool.PooledCount);
        Assert.AreEqual(0, pool.Clear());
    }

    [TestMethod]
    public void Pool_ZeroMaxPooledDisablesPooling()
    {
        var pool = new ByteChunkPool(chunkSize: 64, maxPooled: 0);
        byte[] chunk = pool.Rent();
        Assert.IsFalse(pool.Return(chunk));
        Assert.AreEqual(0, pool.PooledCount);
        Assert.AreEqual(1, pool.RentMisses);
        Assert.AreEqual(1, pool.DroppedCount);
    }

    [TestMethod]
    public void Pool_ConcurrentRentReturn()
    {
        var pool = new ByteChunkPool(chunkSize: 256, maxPooled: 8);
        Parallel.For(0, 8, _ =>
        {
            for (int i = 0; i < 2000; i++)
            {
                byte[] buf = pool.Rent();
                Assert.HasCount(256, buf);
                buf[0] = (byte)i;
                buf[^1] = (byte)(i ^ 0x5A);
                pool.Return(buf);
                if ((i & 255) == 0) pool.Clear();
            }
        });
        Assert.IsLessThanOrEqualTo(8, pool.PooledCount);
    }

    // ---- ChunkedByteStore ----

    [TestMethod]
    public void ByteStore_ValidationAndBadArguments()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new ChunkedByteStore(0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new ChunkedByteStore(64, initialCapacity: -1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new ChunkedByteStore(64, maxPooledChunks: -1));
        Assert.Throws<ArgumentOutOfRangeException>(() => new ChunkedByteStore(64, alignment: 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => new ChunkedByteStore(64, alignment: 3));
        Assert.Throws<ArgumentOutOfRangeException>(() => new ChunkedByteStore(64, alignment: 128));
        Assert.Throws<ArgumentNullException>(() => new ChunkedByteStore((ByteChunkPool)null!));
    }

    [TestMethod]
    public void ByteStore_ArbitraryBinaryRoundTripAndEmptyAndOversized()
    {
        using var store = new ChunkedByteStore(chunkSize: 64, maxPooledChunks: 4);

        // All 256 byte values including invalid UTF-8 sequences
        byte[] allBytes = new byte[256];
        for (int i = 0; i < 256; i++) allBytes[i] = (byte)i;

        ChunkHandle hEmpty = store.Add(ReadOnlySpan<byte>.Empty);
        ChunkHandle hSmall = store.Add([0xFF, 0xFE, 0x00, 0x80, 0xC0]);
        ChunkHandle hBig = store.Add(allBytes); // dedicated oversized chunk (> 64)

        Assert.AreEqual(3, store.Count);
        Assert.AreEqual(0, store.GetLength(hEmpty));
        Assert.AreEqual(5, store.GetLength(hSmall));
        Assert.AreEqual(256, store.GetLength(hBig));

        CollectionAssert.AreEqual(Array.Empty<byte>(), store.ToArray(hEmpty));
        CollectionAssert.AreEqual(new byte[] { 0xFF, 0xFE, 0x00, 0x80, 0xC0 }, store.ToArray(hSmall));
        CollectionAssert.AreEqual(allBytes, store.ToArray(hBig));

        byte[] dst = new byte[300];
        Assert.IsTrue(store.TryCopyTo(hBig, dst, out int written));
        Assert.AreEqual(256, written);
        CollectionAssert.AreEqual(allBytes, dst[..written]);

        Assert.IsFalse(store.TryCopyTo(hBig, dst.AsSpan(0, 10), out int smallWritten));
        Assert.AreEqual(0, smallWritten);

        int checksum = store.Read(hBig, static span =>
        {
            int s = 0;
            foreach (byte b in span) s += b;
            return s;
        });
        Assert.AreEqual(255 * 256 / 2, checksum);

        Assert.IsTrue(store.TryRead(hSmall, 10, static (span, offset) => span[0] + offset, out int val));
        Assert.AreEqual(0xFF + 10, val);
        Assert.IsFalse(store.TryRead(default, 0, static (span, _) => span.Length, out _));

        store.Validate();
    }

    [TestMethod]
    public void ByteStore_WriterDelegateAndExceptionRollback()
    {
        using var store = new ChunkedByteStore(chunkSize: 64, maxPooledChunks: 2);

        ChunkHandle h = store.Add(10, (byte)0xAB, static (dst, fill) => dst.Fill(fill));
        CollectionAssert.AreEqual(Enumerable.Repeat((byte)0xAB, 10).ToArray(), store.ToArray(h));

        // Throwing writer must release the slot and (for dedicated chunks) the chunk
        Assert.Throws<InvalidOperationException>(() =>
            store.Add(128, 0, static (_, _) => throw new InvalidOperationException("boom")));
        Assert.AreEqual(1, store.Count);
        Assert.AreEqual(1, store.ChunkCount);
        store.Validate();

        store.Set(h, 5, (byte)0xCD, static (dst, fill) => dst.Fill(fill));
        CollectionAssert.AreEqual(Enumerable.Repeat((byte)0xCD, 5).ToArray(), store.ToArray(h));
        store.Validate();
    }

    [TestMethod]
    public void ByteStore_SetInPlaceGrowShrinkAndStaleHandles()
    {
        using var store = new ChunkedByteStore(chunkSize: 64, maxPooledChunks: 4);
        ChunkHandle h = store.Add([1, 2, 3, 4, 5, 6, 7, 8]);
        long deadBefore = store.DeadBytes;

        // Same size -> in-place, zero dead bytes
        store.Set(h, [8, 7, 6, 5, 4, 3, 2, 1]);
        Assert.AreEqual(deadBefore, store.DeadBytes);
        CollectionAssert.AreEqual(new byte[] { 8, 7, 6, 5, 4, 3, 2, 1 }, store.ToArray(h));

        // Shrink -> in-place, 4 dead bytes
        store.Set(h, [10, 20, 30, 40]);
        Assert.AreEqual(4L, store.DeadBytes);
        CollectionAssert.AreEqual(new byte[] { 10, 20, 30, 40 }, store.ToArray(h));

        // Grow -> moves to new space, old 4 bytes become dead
        store.Set(h, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        Assert.AreEqual(8L, store.DeadBytes);
        CollectionAssert.AreEqual(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 }, store.ToArray(h));

        // Remove -> handle becomes stale even after slot reuse and TrimExcess
        Assert.IsTrue(store.Remove(h));
        Assert.IsFalse(store.Remove(h));
        Assert.IsFalse(store.Contains(h));
        Assert.Throws<ArgumentException>(() => store.ToArray(h));
        Assert.Throws<ArgumentException>(() => store.Set(h, [1]));

        store.TrimExcess();
        ChunkHandle h2 = store.Add([99]);
        Assert.AreNotEqual(h, h2);
        Assert.IsFalse(store.Contains(h));
        Assert.IsTrue(store.Contains(h2));
        store.Validate();
    }

    [TestMethod]
    public void ByteStore_CompactionReusesPooledChunksAndPreservesHandles()
    {
        var pool = new ByteChunkPool(chunkSize: 128, maxPooled: 4);
        using var store = new ChunkedByteStore(pool);

        var handles = new List<(ChunkHandle Handle, byte[] Data)>();
        for (int i = 0; i < 40; i++)
        {
            byte[] payload = Enumerable.Repeat((byte)(i + 1), 16).ToArray();
            handles.Add((store.Add(payload), payload));
        }
        int chunksBefore = store.ChunkCount;
        Assert.IsGreaterThanOrEqualTo(5, chunksBefore);

        // Remove 75% of entries to create fragmentation across all chunks
        var live = new List<(ChunkHandle Handle, byte[] Data)>();
        for (int i = 0; i < handles.Count; i++)
        {
            if (i % 4 == 0) live.Add(handles[i]);
            else Assert.IsTrue(store.Remove(handles[i].Handle));
        }
        Assert.IsGreaterThan(0L, store.DeadBytes);

        // First compaction: releases old chunks into pool
        long reclaimed1 = store.Compact(0.0);
        Assert.IsGreaterThan(0L, reclaimed1);
        Assert.AreEqual(0L, store.DeadBytes);
        Assert.IsLessThan(chunksBefore, store.ChunkCount);
        Assert.IsGreaterThan(0, pool.PooledCount);
        Assert.IsGreaterThan(0L, pool.ReturnCount);

        foreach (var (h, expected) in live)
            CollectionAssert.AreEqual(expected, store.ToArray(h));
        store.Validate();

        // Remove half of the remaining entries and compact again: MUST hit the pool!
        long hitsBefore = pool.RentHits;
        for (int i = live.Count - 1; i >= 0; i -= 2)
        {
            Assert.IsTrue(store.Remove(live[i].Handle));
            live.RemoveAt(i);
        }
        store.Compact(0.0);
        Assert.IsGreaterThan(hitsBefore, pool.RentHits);

        foreach (var (h, expected) in live)
            CollectionAssert.AreEqual(expected, store.ToArray(h));
        store.Validate();
    }

    [TestMethod]
    public void ByteStore_AlignmentEnforcedBeforeAndAfterCompaction()
    {
        foreach (int alignment in new[] { 1, 2, 4, 8, 16 })
        {
            using var store = new ChunkedByteStore(chunkSize: 256, maxPooledChunks: 2, alignment: alignment);
            var handles = new List<ChunkHandle>();
            for (int i = 1; i <= 30; i++)
                handles.Add(store.Add(new byte[(i % 13) + 1]));

            using (store.EnterReadLock())
            {
                foreach (ChunkHandle h in handles)
                    Assert.AreEqual(0, store.GetSegment(h).Offset % alignment);
            }
            store.Validate();

            for (int i = 0; i < handles.Count; i += 2) store.Remove(handles[i]);
            store.Compact(0.0);

            using (store.EnterReadLock())
            {
                for (int i = 1; i < handles.Count; i += 2)
                    Assert.AreEqual(0, store.GetSegment(handles[i]).Offset % alignment);
            }
            store.Validate();
        }
    }

    [TestMethod]
    public void ByteStore_GetMutableSpanRequiresWriteLock()
    {
        using var store = new ChunkedByteStore(chunkSize: 64);
        ChunkHandle h = store.Add([1, 2, 3, 4]);

        Assert.Throws<SynchronizationLockException>(() => store.GetMutableSpan(h));

        using (store.EnterReadLock())
            Assert.Throws<SynchronizationLockException>(() => store.GetMutableSpan(h));

        using (store.EnterWriteLock())
        {
            Span<byte> span = store.GetMutableSpan(h);
            span[0] = 42;
            span[3] = 99;
        }
        CollectionAssert.AreEqual(new byte[] { 42, 2, 3, 99 }, store.ToArray(h));
    }

    [TestMethod]
    public void ByteStore_RandomizedModelFuzz()
    {
        var pool = new ByteChunkPool(chunkSize: 256, maxPooled: 3);
        using var store = new ChunkedByteStore(pool, alignment: 4);
        var model = new Dictionary<ChunkHandle, byte[]>();
        var list = new List<ChunkHandle>();
        var rng = new Random(12345);

        for (int step = 0; step < 3000; step++)
        {
            int op = rng.Next(100);
            if (op < 40 || list.Count == 0)
            {
                int len = rng.Next(20) == 0 ? 0 : rng.Next(25) == 0 ? rng.Next(260, 400) : rng.Next(1, 60);
                byte[] data = new byte[len];
                rng.NextBytes(data);
                ChunkHandle h = store.Add(data);
                model[h] = data;
                list.Add(h);
            }
            else if (op < 65)
            {
                int idx = rng.Next(list.Count);
                ChunkHandle h = list[idx];
                int len = rng.Next(20) == 0 ? 0 : rng.Next(1, 70);
                byte[] data = new byte[len];
                rng.NextBytes(data);
                store.Set(h, data);
                model[h] = data;
            }
            else if (op < 88)
            {
                int idx = rng.Next(list.Count);
                ChunkHandle h = list[idx];
                list[idx] = list[^1];
                list.RemoveAt(list.Count - 1);
                Assert.IsTrue(store.Remove(h));
                model.Remove(h);
            }
            else if (op < 96)
            {
                store.Compact(rng.NextDouble());
                store.Validate();
            }
            else if (op < 99)
            {
                store.TrimExcess();
                store.Validate();
            }
            else
            {
                store.Clear();
                model.Clear();
                list.Clear();
                store.Validate();
            }
        }

        Assert.AreEqual(model.Count, store.Count);
        foreach (var (h, expected) in model)
            CollectionAssert.AreEqual(expected, store.ToArray(h));
        store.Validate();
    }

    // ---- ChunkedStructStore<T> ----

    [TestMethod]
    public void StructStore_CrudUpdateRefsAndCompaction()
    {
        var pool = new ByteChunkPool(chunkSize: 512, maxPooled: 4);
        using var store = new ChunkedStructStore<CacheMeta>(pool);

        var entries = new List<(ChunkHandle<CacheMeta> Handle, CacheMeta Value)>();
        for (int i = 0; i < 60; i++)
        {
            var meta = new CacheMeta
            {
                StoredAt = 1000L + i,
                TtlMs = (uint)(60_000 + i),
                Uses = (uint)i,
                InlineTtls = (ulong)i * 0x0001_0001UL,
                NextRefreshDeltaMs = i * 10,
                Flags = i & 7,
            };
            entries.Add((store.Add(in meta), meta));
        }
        Assert.AreEqual(60, store.Count);
        Assert.AreEqual(0L, store.DeadBytes);

        // Set is always in-place (zero dead bytes)
        var updated = entries[0].Value;
        updated.Uses = 999;
        store.Set(entries[0].Handle, in updated);
        entries[0] = (entries[0].Handle, updated);
        Assert.AreEqual(0L, store.DeadBytes);
        Assert.AreEqual(updated, store.Get(entries[0].Handle));

        // TryUpdate in place
        Assert.IsTrue(store.TryUpdate(entries[1].Handle, static (ref CacheMeta m) => m.Uses += 50));
        var expected1 = entries[1].Value;
        expected1.Uses += 50;
        entries[1] = (entries[1].Handle, expected1);
        Assert.AreEqual(expected1, store.Get(entries[1].Handle));

        // Stateful TryUpdate
        Assert.IsTrue(store.TryUpdate(entries[2].Handle, 777u, static (ref CacheMeta m, uint add) => m.Uses += add));
        var expected2 = entries[2].Value;
        expected2.Uses += 777;
        entries[2] = (entries[2].Handle, expected2);
        Assert.AreEqual(expected2, store.Get(entries[2].Handle));

        // Zero-copy GetRef & GetMutableRef
        using (store.EnterReadLock())
        {
            ref readonly CacheMeta r = ref store.GetRef(entries[3].Handle);
            Assert.AreEqual(entries[3].Value, r);
        }
        using (store.EnterWriteLock())
        {
            ref CacheMeta m = ref store.GetMutableRef(entries[3].Handle);
            m.Flags = 12345;
        }
        var expected3 = entries[3].Value;
        expected3.Flags = 12345;
        entries[3] = (entries[3].Handle, expected3);
        Assert.AreEqual(expected3, store.Get(entries[3].Handle));

        // Remove 75% and compact -> pool reuse + all handles stay valid
        var live = new List<(ChunkHandle<CacheMeta> Handle, CacheMeta Value)>();
        for (int i = 0; i < entries.Count; i++)
        {
            if (i % 4 == 0) live.Add(entries[i]);
            else Assert.IsTrue(store.Remove(entries[i].Handle));
        }

        long reclaimed = store.Compact(0.0);
        Assert.IsGreaterThan(0L, reclaimed);
        Assert.AreEqual(0L, store.DeadBytes);
        Assert.IsGreaterThan(0, pool.PooledCount);

        foreach (var (h, expected) in live)
        {
            Assert.IsTrue(store.TryGet(h, out CacheMeta actual));
            Assert.AreEqual(expected, actual);
        }

        // Enumeration matches live set
        var enumerated = new HashSet<ChunkHandle<CacheMeta>>();
        using (store.EnterReadLock())
        {
            foreach (ChunkHandle<CacheMeta> h in store) enumerated.Add(h);
        }
        Assert.HasCount(live.Count, enumerated);
        store.Validate();
    }

    [TestMethod]
    public void StructStore_OddSizedPackedStructAndOversizedStruct()
    {
        using var oddStore = new ChunkedStructStore<OddPackedStruct>(chunkSize: 64);
        var handles = new List<(ChunkHandle<OddPackedStruct>, OddPackedStruct)>();
        for (int i = 0; i < 25; i++)
        {
            var v = new OddPackedStruct { A = (byte)i, B = (ushort)(i * 300), C = i * 100_000 };
            handles.Add((oddStore.Add(in v), v));
        }
        for (int i = 0; i < handles.Count; i += 2) oddStore.Remove(handles[i].Item1);
        oddStore.Compact(0.0);
        for (int i = 1; i < handles.Count; i += 2)
            Assert.AreEqual(handles[i].Item2, oddStore.Get(handles[i].Item1));
        oddStore.Validate();

        // Struct larger than chunkSize (dedicated chunk)
        using var tinyChunkStore = new ChunkedStructStore<CacheMeta>(chunkSize: 16);
        var m = new CacheMeta { StoredAt = 42, TtlMs = 100, Uses = 7 };
        ChunkHandle<CacheMeta> h = tinyChunkStore.Add(in m);
        Assert.AreEqual(m, tinyChunkStore.Get(h));
        tinyChunkStore.Validate();
    }

    [TestMethod]
    public void StructStore_SteadyStateChurnReusesSlotsWithoutCompaction()
    {
        var pool = new ByteChunkPool(chunkSize: 4096, maxPooled: 4);
        using var store = new ChunkedStructStore<CacheMeta>(pool);

        // Fill exactly 2 chunks
        int total = store.ItemsPerChunk * 2;
        var handles = new ChunkHandle<CacheMeta>[total];
        for (int i = 0; i < handles.Length; i++)
        {
            var m = MakeConsistentMeta(i, 1);
            handles[i] = store.Add(in m);
        }
        Assert.AreEqual(2, store.ChunkCount);
        Assert.AreEqual(0L, store.DeadBytes);

        // 20 rounds of batch-removing 32 distinct entries and adding 32 new entries without ever calling Compact()
        var rng = new Random(99);
        for (int round = 2; round <= 21; round++)
        {
            int removed = 0;
            while (removed < 32)
            {
                int idx = rng.Next(handles.Length);
                if (handles[idx].IsDefault) continue;
                Assert.IsTrue(store.Remove(handles[idx]));
                handles[idx] = default;
                removed++;
            }
            for (int idx = 0; idx < handles.Length; idx++)
            {
                if (handles[idx].IsDefault)
                {
                    var m = MakeConsistentMeta(idx, round);
                    handles[idx] = store.Add(in m);
                }
            }
            // No new chunks allocated, zero dead bytes!
            Assert.AreEqual(2, store.ChunkCount);
            Assert.AreEqual(0L, store.DeadBytes);
        }

        for (int i = 0; i < handles.Length; i++)
        {
            CacheMeta m = store.Get(handles[i]);
            VerifyConsistentMeta(in m);
        }
        store.Validate();
    }

    [TestMethod]
    public void StructStore_FastFreeCacheReusesBatchExpiredEntries()
    {
        using var store = new ChunkedStructStore<CacheMeta>(chunkSize: 4096);
        var handles = new ChunkHandle<CacheMeta>[64];
        for (int i = 0; i < 64; i++)
        {
            var m = MakeConsistentMeta(i, 1);
            handles[i] = store.Add(in m);
        }
        Assert.AreEqual(1, store.ChunkCount);

        // Expire a batch of 16 domains (fills the 64-byte fast-free cache line)
        for (int i = 10; i < 26; i++)
            Assert.IsTrue(store.Remove(handles[i]));
        Assert.AreEqual(16, store.FastFreeCachedCount);

        // Next 16 adds drain the fast-free cache with zero new chunks
        for (int i = 10; i < 26; i++)
        {
            var m = MakeConsistentMeta(i, 2);
            handles[i] = store.Add(in m);
        }
        Assert.AreEqual(0, store.FastFreeCachedCount);
        Assert.AreEqual(1, store.ChunkCount);
        Assert.AreEqual(0L, store.DeadBytes);
        store.Validate();
    }

    [TestMethod]
    public void StructStore_SimdMultiWordBitmapAndNonMultipleOf64TailMask()
    {
        // Use a chunk size that produces a non-multiple-of-64 item count > 512 (exercises Vector256 + tail mask!)
        // sizeof(long) = 8, chunkSize = 4600 -> 575 items/chunk (8 full ulongs + 1 partial ulong with 63 valid bits + 1 tail bit)
        using var store = new ChunkedStructStore<long>(chunkSize: 4600);
        Assert.AreEqual(575, store.ItemsPerChunk);

        var handles = new ChunkHandle<long>[575];
        for (int i = 0; i < 575; i++)
        {
            long v = i + 1;
            handles[i] = store.Add(in v);
        }
        Assert.AreEqual(1, store.ChunkCount);
        Assert.AreEqual(0L, store.DeadBytes);
        store.Validate();

        // Remove entries spread across word 0, word 4, word 8 (last partial word), and verify SIMD finds all of them
        int[] freed = [0, 63, 256, 300, 512, 574];
        foreach (int idx in freed) Assert.IsTrue(store.Remove(handles[idx]));

        // Also remove 20 more so fast-free cache (16) overflows and forces SIMD bitmap scan!
        var extraFreed = new List<int>(freed);
        for (int i = 100; i < 120; i++)
        {
            Assert.IsTrue(store.Remove(handles[i]));
            extraFreed.Add(i);
        }

        // Re-add exact same number: must stay in 1 chunk and fill all 575 slots cleanly
        foreach (int idx in extraFreed)
        {
            long v = 10_000 + idx;
            handles[idx] = store.Add(in v);
        }
        Assert.AreEqual(1, store.ChunkCount);
        Assert.AreEqual(575, store.Count);
        Assert.AreEqual(0L, store.DeadBytes);

        // One more add MUST spill into chunk 2 (tail mask prevents allocating index 575 in chunk 1!)
        long extra = 99_999;
        ChunkHandle<long> hExtra = store.Add(in extra);
        Assert.AreEqual(2, store.ChunkCount);
        Assert.AreEqual(99_999L, store.Get(hExtra));
        store.Validate();
    }

    [TestMethod]
    public void StructStore_RandomizedModelFuzz()
    {
        var pool = new ByteChunkPool(chunkSize: 1024, maxPooled: 4);
        using var store = new ChunkedStructStore<CacheMeta>(pool);
        var model = new Dictionary<ChunkHandle<CacheMeta>, CacheMeta>();
        var list = new List<ChunkHandle<CacheMeta>>();
        var rng = new Random(54321);

        for (int step = 0; step < 4000; step++)
        {
            int op = rng.Next(100);
            if (op < 42 || list.Count == 0)
            {
                var m = MakeConsistentMeta(step & 0xFFFF, step + 1);
                ChunkHandle<CacheMeta> h = store.Add(in m);
                model[h] = m;
                list.Add(h);
            }
            else if (op < 65)
            {
                int idx = rng.Next(list.Count);
                ChunkHandle<CacheMeta> h = list[idx];
                var m = MakeConsistentMeta(idx, step + 1);
                store.Set(h, in m);
                model[h] = m;
            }
            else if (op < 88)
            {
                int idx = rng.Next(list.Count);
                ChunkHandle<CacheMeta> h = list[idx];
                list[idx] = list[^1];
                list.RemoveAt(list.Count - 1);
                Assert.IsTrue(store.Remove(h));
                model.Remove(h);
            }
            else if (op < 95)
            {
                store.Compact(rng.NextDouble());
                store.Validate();
            }
            else if (op < 99)
            {
                store.TrimExcess();
                store.Validate();
            }
            else
            {
                store.Clear();
                model.Clear();
                list.Clear();
                store.Validate();
            }
        }

        Assert.AreEqual(model.Count, store.Count);
        foreach (var (h, expected) in model)
            Assert.AreEqual(expected, store.Get(h));
        store.Validate();
    }

    [TestMethod]
    public void SharedPool_PiggybackedByStructStoreByteStoreAndUtf8StringStore()
    {
        var sharedPool = new ByteChunkPool(chunkSize: 512, maxPooled: 6);
        using var structStore = new ChunkedStructStore<CacheMeta>(sharedPool);
        using var byteStore = new ChunkedByteStore(sharedPool);
        using var stringStore = new Utf8StringStore(sharedPool);

        var structs = new List<ChunkHandle<CacheMeta>>();
        var blobs = new List<ChunkHandle>();
        var strings = new List<Utf8StringHandle>();

        for (int i = 0; i < 50; i++)
        {
            byte[] blob = Enumerable.Repeat((byte)(i + 1), 40).ToArray();
            ChunkHandle bh = byteStore.Add(blob);
            blobs.Add(bh);
            var meta = new CacheMeta { Blob = bh, StoredAt = i * 1000L, TtlMs = 30_000, Uses = (uint)i };
            structs.Add(structStore.Add(in meta));
            strings.Add(stringStore.Add($"host-{i:D4}.example.com"));
        }

        // Delete most entries from all three stores
        for (int i = 0; i < 50; i++)
        {
            if (i % 5 != 0)
            {
                structStore.Remove(structs[i]);
                byteStore.Remove(blobs[i]);
                stringStore.Remove(strings[i]);
            }
        }

        // Compact all three: chunks freed by one store are immediately reused by the others!
        structStore.Compact(0.0);
        byteStore.Compact(0.0);
        stringStore.Compact(0.0);

        Assert.IsGreaterThan(0L, sharedPool.RentHits);
        Assert.IsGreaterThan(0L, sharedPool.ReturnCount);

        for (int i = 0; i < 50; i += 5)
        {
            CacheMeta m = structStore.Get(structs[i]);
            Assert.AreEqual(blobs[i], m.Blob);
            CollectionAssert.AreEqual(Enumerable.Repeat((byte)(i + 1), 40).ToArray(), byteStore.ToArray(m.Blob));
            Assert.AreEqual($"host-{i:D4}.example.com", stringStore.GetString(strings[i]));
        }

        structStore.Validate();
        byteStore.Validate();
        stringStore.Validate();
    }

    // ---- Concurrency & Compaction Locking ----

    [TestMethod]
    public void Compact_BlocksWhileReadLockIsHeld()
    {
        var pool = new ByteChunkPool(chunkSize: 128, maxPooled: 4);
        using var store = new ChunkedByteStore(pool);

        var handles = new List<ChunkHandle>();
        for (int i = 0; i < 20; i++) handles.Add(store.Add(Enumerable.Repeat((byte)(i + 1), 16).ToArray()));
        for (int i = 0; i < 15; i++) store.Remove(handles[i]);

        using var readEntered = new ManualResetEventSlim(false);
        using var compactStarted = new ManualResetEventSlim(false);
        using var compactDone = new ManualResetEventSlim(false);
        int compactCompletedBeforeReadExit = 0;

        Task compactTask = Task.Run(() =>
        {
            readEntered.Wait();
            compactStarted.Set();
            store.Compact(0.0);
            compactDone.Set();
        });

        using (store.EnterReadLock())
        {
            ReadOnlySpan<byte> span = store.GetSpan(handles[19]);
            Assert.AreEqual(20, span[0]);
            readEntered.Set();
            compactStarted.Wait();
            // Give the compactor time to hit the write lock; it MUST NOT complete while read lock is held
            if (compactDone.Wait(TimeSpan.FromMilliseconds(50)))
                compactCompletedBeforeReadExit = 1;
            // Span is still untouched
            Assert.AreEqual(20, span[0]);
            Assert.AreEqual(20, span[15]);
        }

        Assert.AreEqual(0, compactCompletedBeforeReadExit, "Compact completed while a reader held EnterReadLock!");
        Assert.IsTrue(compactDone.Wait(TimeSpan.FromSeconds(5)), "Compact did not complete after read lock exited.");
        compactTask.GetAwaiter().GetResult();

        // After compaction, handle is still valid
        CollectionAssert.AreEqual(Enumerable.Repeat((byte)20, 16).ToArray(), store.ToArray(handles[19]));
        store.Validate();
    }

    [TestMethod]
    public void ByteStore_ConcurrentReadersWritersAndCompactionStress()
    {
        var pool = new ByteChunkPool(chunkSize: 256, maxPooled: 4);
        using var store = new ChunkedByteStore(pool);

        const int Slots = 64;
        var activeHandles = new ChunkHandle[Slots];
        var handleLocks = new Lock[Slots];
        for (int i = 0; i < Slots; i++)
        {
            handleLocks[i] = new Lock();
            activeHandles[i] = store.Add(MakeTaggedPayload(i, 1));
        }

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        CancellationToken ct = cts.Token;
        long reads = 0, writes = 0, compactions = 0;

        bool Done() => ct.IsCancellationRequested || (Volatile.Read(ref reads) >= 2000 && Volatile.Read(ref writes) >= 500 && Volatile.Read(ref compactions) >= 10);

        // 4 reader threads continuously reading spans under EnterReadLock() and verifying integrity
        Task[] readers = Enumerable.Range(0, 4).Select(tid => Task.Factory.StartNew(() =>
        {
            var rng = new Random(100 + tid);
            while (!Done())
            {
                int slot = rng.Next(Slots);
                ChunkHandle h;
                lock (handleLocks[slot]) h = activeHandles[slot];
                if (h.IsDefault) continue;

                using (store.EnterReadLock())
                {
                    if (store.TryGetSpan(h, out ReadOnlySpan<byte> data))
                    {
                        VerifyTaggedPayload(data);
                        Interlocked.Increment(ref reads);
                    }
                }
            }
        }, TaskCreationOptions.LongRunning)).ToArray();

        // 2 writer threads mutating/removing/adding entries (reusing pooled chunks!)
        Task[] writers = Enumerable.Range(0, 2).Select(tid => Task.Factory.StartNew(() =>
        {
            var rng = new Random(200 + tid);
            int seq = 2;
            while (!Done())
            {
                int slot = rng.Next(Slots);
                byte[] payload = MakeTaggedPayload(slot, seq++);
                lock (handleLocks[slot])
                {
                    ChunkHandle old = activeHandles[slot];
                    if (rng.Next(2) == 0 && !old.IsDefault)
                    {
                        store.Remove(old);
                        activeHandles[slot] = store.Add(payload);
                    }
                    else if (!old.IsDefault)
                    {
                        store.Set(old, payload);
                    }
                }
                Interlocked.Increment(ref writes);
                if ((seq & 15) == 0) Thread.Yield();
            }
        }, TaskCreationOptions.LongRunning)).ToArray();

        // 1 compactor thread defragmenting periodically
        Task compactor = Task.Factory.StartNew(() =>
        {
            while (!Done())
            {
                store.Compact(0.1);
                Interlocked.Increment(ref compactions);
                Thread.Sleep(2);
            }
        }, TaskCreationOptions.LongRunning);

        Task.WaitAll([.. readers, .. writers, compactor]);

        Assert.IsGreaterThan(0L, Volatile.Read(ref reads));
        Assert.IsGreaterThan(0L, Volatile.Read(ref writes));
        Assert.IsGreaterThan(0L, Volatile.Read(ref compactions));
        Assert.IsGreaterThan(0L, pool.RentHits);
        store.Validate();
    }

    [TestMethod]
    public void StructStore_ConcurrentReadersWritersAndCompactionStress()
    {
        var pool = new ByteChunkPool(chunkSize: 512, maxPooled: 4);
        using var store = new ChunkedStructStore<CacheMeta>(pool);

        const int Slots = 64;
        var activeHandles = new ChunkHandle<CacheMeta>[Slots];
        var handleLocks = new Lock[Slots];
        for (int i = 0; i < Slots; i++)
        {
            handleLocks[i] = new Lock();
            var m = MakeConsistentMeta(i, 1);
            activeHandles[i] = store.Add(in m);
        }

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        CancellationToken ct = cts.Token;
        long reads = 0, writes = 0, compactions = 0;

        bool Done() => ct.IsCancellationRequested || (Volatile.Read(ref reads) >= 2000 && Volatile.Read(ref writes) >= 500 && Volatile.Read(ref compactions) >= 10);

        Task[] readers = Enumerable.Range(0, 4).Select(tid => Task.Factory.StartNew(() =>
        {
            var rng = new Random(300 + tid);
            while (!Done())
            {
                int slot = rng.Next(Slots);
                ChunkHandle<CacheMeta> h;
                lock (handleLocks[slot]) h = activeHandles[slot];
                if (h.IsDefault) continue;

                using (store.EnterReadLock())
                {
                    ref readonly CacheMeta m = ref store.TryGetRef(h, out bool found);
                    if (found)
                    {
                        VerifyConsistentMeta(in m);
                        Interlocked.Increment(ref reads);
                    }
                }
            }
        }, TaskCreationOptions.LongRunning)).ToArray();

        Task writer = Task.Factory.StartNew(() =>
        {
            var rng = new Random(400);
            int seq = 2;
            while (!Done())
            {
                int slot = rng.Next(Slots);
                var m = MakeConsistentMeta(slot, seq++);
                lock (handleLocks[slot])
                {
                    ChunkHandle<CacheMeta> old = activeHandles[slot];
                    if (rng.Next(2) == 0)
                    {
                        store.Remove(old);
                        activeHandles[slot] = store.Add(in m);
                    }
                    else
                    {
                        store.Set(old, in m);
                    }
                }
                Interlocked.Increment(ref writes);
                if ((seq & 15) == 0) Thread.Yield();
            }
        }, TaskCreationOptions.LongRunning);

        Task compactor = Task.Factory.StartNew(() =>
        {
            while (!Done())
            {
                store.Compact(0.1);
                Interlocked.Increment(ref compactions);
                Thread.Sleep(2);
            }
        }, TaskCreationOptions.LongRunning);

        Task.WaitAll([.. readers, writer, compactor]);

        Assert.IsGreaterThan(0L, Volatile.Read(ref reads));
        Assert.IsGreaterThan(0L, Volatile.Read(ref compactions));
        store.Validate();
    }

    private static byte[] MakeTaggedPayload(int slot, int seq)
    {
        int len = 12 + (seq % 45);
        byte[] buf = new byte[len];
        byte tag = (byte)((slot * 31 + seq) & 0xFF);
        buf[0] = tag;
        for (int i = 1; i < len; i++) buf[i] = (byte)(tag ^ i);
        return buf;
    }

    private static void VerifyTaggedPayload(ReadOnlySpan<byte> data)
    {
        Assert.IsGreaterThanOrEqualTo(12, data.Length);
        byte tag = data[0];
        for (int i = 1; i < data.Length; i++)
            Assert.AreEqual((byte)(tag ^ i), data[i], $"Torn/corrupted byte at index {i}");
    }

    private static CacheMeta MakeConsistentMeta(int slot, int seq) => new()
    {
        StoredAt = (long)slot * 1_000_000L + seq,
        TtlMs = (uint)(seq * 10),
        Uses = (uint)(slot + seq),
        InlineTtls = ((ulong)slot << 32) | (uint)seq,
        NextRefreshDeltaMs = seq,
        Flags = slot ^ seq,
    };

    private static void VerifyConsistentMeta(in CacheMeta m)
    {
        int slot = (int)(m.InlineTtls >> 32);
        int seq = (int)(uint)m.InlineTtls;
        Assert.AreEqual((long)slot * 1_000_000L + seq, m.StoredAt);
        Assert.AreEqual((uint)(seq * 10), m.TtlMs);
        Assert.AreEqual((uint)(slot + seq), m.Uses);
        Assert.AreEqual(seq, m.NextRefreshDeltaMs);
        Assert.AreEqual(slot ^ seq, m.Flags);
    }
}
