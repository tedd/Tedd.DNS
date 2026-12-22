using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;

namespace Tedd.DNS.Client;

/// <summary>
/// Shared bit masks and atomic state helpers for lock-free cache entries across Gen 1 (Active),
/// Gen 2 (Compiled Inline128), and Gen 3 (Compiled SwissTable64 + Slab Archive).
/// </summary>
internal static class CacheEntryState
{
    public const uint Deleted = 0x8000_0000u;        // Bit 31: explicitly removed or expired past retention
    public const uint Superseded = 0x4000_0000u;     // Bit 30: replaced by a newer entry in a younger tier
    public const uint DeadMask = Deleted | Superseded;
    public const uint SavedCounted = 0x2000_0000u;   // Bit 29: metrics.CountSaved already recorded
    public const int OriginShift = 27;               // Bits 28..27: CacheRefreshReason (0..3)
    public const uint OriginMask = 0x1800_0000u;
    public const uint UsesMask = 0x07FF_FFFFu;       // Bits 26..0: saturating use count (up to 134M)

    [ThreadStatic]
    private static uint t_useSampleCounter;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint Pack(CacheRefreshReason origin, uint uses)
    {
        if (uses > UsesMask) uses = UsesMask;
        return ((uint)origin << OriginShift) | uses;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static CacheRefreshReason GetOrigin(uint state) => (CacheRefreshReason)((state & OriginMask) >> OriginShift);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint GetUses(uint state) => state & UsesMask;

    /// <summary>
    /// Updates entry use count without causing cache-line ping-pong on hot keys:
    /// exact +1 for the first 16 uses (preserving exact halving semantics for KeepFresh),
    /// then 1-in-64 unbiased sampled +64 increments above 16.
    /// </summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    public static void RecordUse(ref uint stateRef, uint observedState)
    {
        uint uses = observedState & UsesMask;
        if (uses < 16u)
        {
            Interlocked.Add(ref stateRef, 1u);
            return;
        }
        if ((++t_useSampleCounter & 63u) == 0u && uses <= UsesMask - 64u)
        {
            Interlocked.Add(ref stateRef, 64u);
        }
    }

    /// <summary>Atomically transitions a live entry to Deleted or Superseded; returns true only if it was live.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool TryMarkDead(ref uint stateRef, uint deadBit)
        => (Interlocked.Or(ref stateRef, deadBit) & DeadMask) == 0u;
}

/// <summary>
/// Single immutable snapshot published via <see cref="Volatile.Write{T}"/> so readers never acquire locks
/// and never observe partial tier rebuilds or torn memory reclamation.
/// </summary>
internal sealed class CacheSnapshot
{
    public static readonly CacheSnapshot Empty = new(null, null, null);

    public readonly CompiledInlineTier? Gen2;
    public readonly ActiveOverlay? Overlay;
    public readonly CompiledArchiveTier? Gen3;

    public CacheSnapshot(CompiledInlineTier? gen2, ActiveOverlay? overlay, CompiledArchiveTier? gen3)
    {
        Gen2 = gen2;
        Overlay = overlay;
        Gen3 = gen3;
    }

    public long HashTableCapacity
    {
        get
        {
            long total = 0;
            if (Gen2 is not null) total += Gen2.SlotCount;
            if (Overlay is { } ov)
            {
                if (ov.Gen1 is not null) total += ov.Gen1.BucketCapacity;
                if (ov.Freezing is not null) total += ov.Freezing.BucketCapacity;
            }
            if (Gen3 is not null) total += (long)Gen3.BucketCount * CompiledArchiveTier.SlotsPerBucket;
            return total;
        }
    }

    public long AllocatedBytes
    {
        get
        {
            long total = 0;
            if (Gen2 is not null) total += Gen2.AllocatedBytes;
            if (Overlay is { } ov)
            {
                if (ov.Gen1 is not null) total += ov.Gen1.AllocatedBytes;
                if (ov.Freezing is not null) total += ov.Freezing.AllocatedBytes;
            }
            if (Gen3 is not null) total += Gen3.AllocatedBytes;
            return total;
        }
    }
}

/// <summary>
/// Wraps the mutable Gen 1 write buffer and an optional frozen Gen 1 snapshot currently being
/// batch-compiled in the background. Null in steady-state read-heavy operation so readers skip
/// both with a single null check.
/// </summary>
internal sealed class ActiveOverlay
{
    public readonly ActiveTier? Gen1;
    public readonly ActiveTier? Freezing;

    public ActiveOverlay(ActiveTier? gen1, ActiveTier? freezing)
    {
        Gen1 = gen1;
        Freezing = freezing;
    }
}

/// <summary>
/// Gen 1: Lock-free readable, fixed-capacity open-addressed write buffer with append-only entry and byte arrays.
/// Writers hold CachingDnsClient's write lock and publish new keys via release-fenced Hash writes or in-place
/// EntryIndex swaps; readers never block and never observe torn entries.
/// </summary>
internal sealed class ActiveTier
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct Bucket
    {
        public uint Hash;      // 0 = empty; published via Volatile.Write after EntryIndex and entry payload
        public int EntryIndex; // Index into Entries[]; updated via Volatile.Write on in-place overwrite
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct Entry
    {
        public uint Hash;
        public uint State;               // Atomic: Deleted | Superseded | SavedCounted | Origin | Uses
        public long StoredAt;
        public int TtlMs;
        public int NextRefreshOffsetMs;  // Atomic: int.MaxValue = refresh in flight
        public int ReplacedOffsetMs;
        public int DataOffset;           // Byte offset into Data[]: [Key][Response][TtlOffsets]
        public ushort KeyLen;
        public ushort RespLen;
        public ushort TtlCount;
        public ushort Reserved;

        public readonly long ExpiresAt => StoredAt + (long)TtlMs;
        public readonly long ReplacedExpiresAt => StoredAt + (long)ReplacedOffsetMs;
    }

    internal readonly Bucket[] Buckets;
    internal readonly Entry[] Entries;
    internal readonly byte[] Data;
    internal readonly int Mask;

    private int _bucketUsed;
    private int _entryCount;
    private int _dataPos;
    private int _liveCount;
    internal int ReadHits;
    internal int WriteOps;
    internal int LastProbeWriteOps;

    public ActiveTier(int bucketCapacity, int entryCapacity, int dataCapacity)
    {
        bucketCapacity = Math.Max(64, (int)BitOperations.RoundUpToPowerOf2((uint)bucketCapacity));
        Buckets = new Bucket[bucketCapacity];
        Entries = new Entry[Math.Max(bucketCapacity, entryCapacity)];
        Data = GC.AllocateUninitializedArray<byte>(Math.Max(4096, dataCapacity));
        Mask = bucketCapacity - 1;
    }

    public int BucketCapacity => Buckets.Length;
    public int BucketUsed => _bucketUsed;
    public int EntryCount => Volatile.Read(ref _entryCount);
    public int LiveCount => Volatile.Read(ref _liveCount);
    public long AllocatedBytes => (long)Buckets.Length * Unsafe.SizeOf<Bucket>()
                                + (long)Entries.Length * Unsafe.SizeOf<Entry>()
                                + Data.Length;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool CanFit(int payloadBytes, bool mightNeedBucket)
    {
        if (_entryCount >= Entries.Length) return false;
        if ((long)_dataPos + payloadBytes > Data.Length) return false;
        if (mightNeedBucket && (_bucketUsed + 1) * 10 >= Buckets.Length * 6) return false;
        return true;
    }

    /// <summary>Lock-free lookup of a key in Gen 1. Returns entry index, or -1 if absent.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int TryFind(uint hash, ReadOnlySpan<byte> key)
    {
        Bucket[] buckets = Buckets;
        Entry[] entries = Entries;
        byte[] data = Data;
        int mask = Mask;
        int idx = (int)hash & mask;
        int keyLen = key.Length;
        while (true)
        {
            uint bh = Volatile.Read(ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(buckets), idx).Hash);
            if (bh == 0u) return -1;
            if (bh == hash)
            {
                ref Bucket bRef = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(buckets), idx);
                int eIdx = Volatile.Read(ref bRef.EntryIndex);
                ref Entry e = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(entries), eIdx);
                if (e.KeyLen == keyLen
                    && MemoryMarshal.CreateReadOnlySpan(ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(data), e.DataOffset), keyLen).SequenceEqual(key))
                {
                    // If concurrently superseded by an in-place overwrite on this bucket, reload the new EntryIndex.
                    uint st = Volatile.Read(ref e.State);
                    if ((st & CacheEntryState.Superseded) != 0u)
                    {
                        eIdx = Volatile.Read(ref bRef.EntryIndex);
                    }
                    return eIdx;
                }
            }
            idx = (idx + 1) & mask;
        }
    }

    /// <summary>Writer-only lookup returning the bucket index (-1 if not present in this ActiveTier).</summary>
    public int FindBucketForWriter(uint hash, ReadOnlySpan<byte> key)
    {
        int mask = Mask;
        int idx = (int)hash & mask;
        int keyLen = key.Length;
        while (true)
        {
            uint bh = Buckets[idx].Hash;
            if (bh == 0u) return -1;
            if (bh == hash)
            {
                int eIdx = Buckets[idx].EntryIndex;
                ref Entry e = ref Entries[eIdx];
                if (e.KeyLen == keyLen && Data.AsSpan(e.DataOffset, keyLen).SequenceEqual(key))
                    return idx;
            }
            idx = (idx + 1) & mask;
        }
    }

    /// <summary>Writer-only insert or in-place atomic update. Caller must check <see cref="CanFit"/> first.</summary>
    public void PutForWriter(
        int existingBucket,
        uint hash,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> response,
        ReadOnlySpan<ushort> ttls,
        long storedAt,
        int ttlMs,
        int replacedOffsetMs,
        uint state,
        out bool wasLiveInThisTier)
    {
        int dataOff = _dataPos;
        int keyLen = key.Length;
        int respLen = response.Length;
        int ttlBytes = ttls.Length * 2;
        key.CopyTo(Data.AsSpan(dataOff, keyLen));
        response.CopyTo(Data.AsSpan(dataOff + keyLen, respLen));
        if (ttlBytes > 0) MemoryMarshal.AsBytes(ttls).CopyTo(Data.AsSpan(dataOff + keyLen + respLen, ttlBytes));
        _dataPos = dataOff + keyLen + respLen + ttlBytes;

        int newIdx = _entryCount++;
        Entries[newIdx] = new Entry
        {
            Hash = hash,
            State = state,
            StoredAt = storedAt,
            TtlMs = ttlMs,
            NextRefreshOffsetMs = 0,
            ReplacedOffsetMs = replacedOffsetMs,
            DataOffset = dataOff,
            KeyLen = (ushort)keyLen,
            RespLen = (ushort)respLen,
            TtlCount = (ushort)ttls.Length,
        };

        if (existingBucket >= 0)
        {
            int oldIdx = Buckets[existingBucket].EntryIndex;
            Volatile.Write(ref Buckets[existingBucket].EntryIndex, newIdx);
            wasLiveInThisTier = CacheEntryState.TryMarkDead(ref Entries[oldIdx].State, CacheEntryState.Superseded);
            if (!wasLiveInThisTier) Interlocked.Increment(ref _liveCount);
        }
        else
        {
            int mask = Mask;
            int idx = (int)hash & mask;
            while (Buckets[idx].Hash != 0u) idx = (idx + 1) & mask;
            Buckets[idx].EntryIndex = newIdx;
            Volatile.Write(ref Buckets[idx].Hash, hash);
            _bucketUsed++;
            Interlocked.Increment(ref _liveCount);
            wasLiveInThisTier = false;
        }
        WriteOps++;
    }

    public void DecrementLiveCount() => Interlocked.Decrement(ref _liveCount);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public ReadOnlySpan<byte> GetKeySpan(in Entry e) => Data.AsSpan(e.DataOffset, e.KeyLen);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public ReadOnlySpan<byte> GetResponseSpan(in Entry e) => Data.AsSpan(e.DataOffset + e.KeyLen, e.RespLen);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public ReadOnlySpan<ushort> GetTtlSpan(in Entry e)
        => e.TtlCount == 0
            ? default
            : MemoryMarshal.Cast<byte, ushort>(Data.AsSpan(e.DataOffset + e.KeyLen + e.RespLen, e.TtlCount * 2));

    /// <summary>Creates a compacted Gen 1 containing only live entries from this tier.</summary>
    public ActiveTier CompactSelf(int minBucketCap)
    {
        int live = 0;
        long bytes = 0;
        int used = _entryCount;
        for (int i = 0; i < used; i++)
        {
            ref Entry e = ref Entries[i];
            if ((Volatile.Read(ref e.State) & CacheEntryState.DeadMask) != 0u) continue;
            live++;
            bytes += e.KeyLen + e.RespLen + e.TtlCount * 2;
        }
        int cap = Math.Max(minBucketCap, live * 2);
        int entryCap = Math.Max(cap * 2, live * 4);
        int dataCap = (int)Math.Clamp(Math.Max(bytes * 3, (long)cap * 160), 16 * 1024, 32 * 1024 * 1024);
        var next = new ActiveTier(cap, entryCap, dataCap);
        for (int i = 0; i < used; i++)
        {
            ref Entry e = ref Entries[i];
            uint st = Volatile.Read(ref e.State);
            if ((st & CacheEntryState.DeadMask) != 0u) continue;
            next.PutForWriter(
                existingBucket: -1,
                e.Hash,
                GetKeySpan(in e),
                GetResponseSpan(in e),
                GetTtlSpan(in e),
                e.StoredAt,
                e.TtlMs,
                e.ReplacedOffsetMs,
                st,
                out _);
            next.Entries[next._entryCount - 1].NextRefreshOffsetMs = Volatile.Read(ref e.NextRefreshOffsetMs);
        }
        return next;
    }
}

/// <summary>
/// Gen 2: Batch-compiled 1-hop 128-byte aligned inline slot table.
/// Each 128-byte slot (2 cache lines, POH-aligned for tables >= 512 slots) packs:
/// - 32-byte header (Hash, atomic State, StoredAt, TtlMs, NextRefreshOffsetMs, ReplacedOffsetMs, RespLen, KeyLenAndFlags)
/// - 96 bytes of inline payload: for canonical responses (where response[12..] == key[..^1], 99.9%+ of DNS responses),
///   stores TTL offsets + full response inline with ZERO key duplication and ZERO secondary pointer hops!
/// - Large/non-canonical entries set OverflowBit, store keys &lt;= 88B inline at offset 40, and store the response + TTLs in OverflowSlab.
/// </summary>
internal sealed class CompiledInlineTier
{
    public const int SlotSize = 128;
    public const int SlotShift = 7;
    public const int HeaderSize = 32;
    public const int InlinePayloadCapacity = SlotSize - HeaderSize; // 96 bytes
    public const int MaxInlineOverflowKeyLen = 88; // bytes 40..127

    // KeyLenAndFlags (ushort at offset 30):
    // [0..8]   KeyLen (0..511)
    // [9..11]  KeyFlags (0..7: CD=1, DO=2, EDNS=4)
    // [12]     OverflowBit (1 = response in OverflowSlab; 0 = inline canonical at offset 32)
    // [13]     CanonicalBit (1 = key[0..keyLen-2] == response[12..])
    // [14..15] TtlMode (0 = 0 TTLs, 1 = 1 TTL at [32], 2 = 2 TTLs at [32..35], 3 = ushort count at [32] + offsets)
    public const ushort KeyLenMask = 0x01FF;
    public const int KeyFlagsShift = 9;
    public const ushort OverflowBit = 0x1000;
    public const ushort CanonicalBit = 0x2000;
    public const ushort CanonicalInlineCheckMask = 0x3FFF;
    public const int TtlModeShift = 14;

    // Header field byte offsets within each 128-byte slot
    public const int OffHash = 0;
    public const int OffState = 4;
    public const int OffStoredAt = 8;
    public const int OffTtlMs = 16;
    public const int OffNextRefreshOffsetMs = 20;
    public const int OffReplacedOffsetMs = 24;
    public const int OffRespLen = 28;
    public const int OffKeyLenAndFlags = 30;

    // Overflow descriptor field offsets (when OverflowBit != 0)
    public const int OffOverflowSlabOffset = 32; // uint
    public const int OffOverflowTtlCount = 36;   // ushort
    public const int OffOverflowFlags = 38;      // ushort (bit 0 = inline key at offset 40)
    public const int OffOverflowInlineKey = 40;
    public const ushort OverflowInlineKeyFlag = 1;

    internal readonly byte[] Slots;
    internal readonly int BaseOffset;
    internal readonly int SlotCount;
    internal readonly int Mask;
    internal byte[] OverflowSlab;
    internal readonly int InitialLiveCount;

    public CompiledInlineTier(int slotCount, byte[] overflowSlab, int initialLiveCount)
    {
        slotCount = Math.Max(16, (int)BitOperations.RoundUpToPowerOf2((uint)slotCount));
        SlotCount = slotCount;
        Mask = slotCount - 1;
        OverflowSlab = overflowSlab;
        InitialLiveCount = initialLiveCount;

        if (slotCount >= 512)
        {
            Slots = GC.AllocateArray<byte>(slotCount * SlotSize + SlotSize, pinned: true);
            unsafe
            {
                nuint ptr = (nuint)Unsafe.AsPointer(ref MemoryMarshal.GetArrayDataReference(Slots));
                BaseOffset = (int)((SlotSize - (ptr & (SlotSize - 1))) & (SlotSize - 1));
            }
        }
        else
        {
            Slots = GC.AllocateArray<byte>(slotCount * SlotSize, pinned: false);
            BaseOffset = 0;
        }
    }

    public long AllocatedBytes => Slots.Length + (long)OverflowSlab.Length;

    /// <summary>Trims over-estimated overflow slab before the tier is published to readers.</summary>
    internal void TrimOverflowSlab(int usedBytes)
    {
        if (usedBytes >= OverflowSlab.Length) return;
        if (usedBytes == 0)
        {
            OverflowSlab = [];
            return;
        }
        byte[] trimmed = GC.AllocateUninitializedArray<byte>(usedBytes);
        OverflowSlab.AsSpan(0, usedBytes).CopyTo(trimmed);
        OverflowSlab = trimmed;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public ref byte GetSlotRef(int slotIdx)
        => ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(Slots), (nuint)BaseOffset + ((nuint)(uint)slotIdx << SlotShift));

    /// <summary>Checks whether an entry can be stored inline (canonical, fits in 96 bytes).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool CanStoreCanonicalInline(
        int keyPrefixLength,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> response,
        int ttlCount,
        out int ttlMode,
        out int respOffsetInSlot)
    {
        ttlMode = 0;
        respOffsetInSlot = 0;
        int keyLen = key.Length;
        if (keyPrefixLength != 0 || keyLen < 6 || keyLen > KeyLenMask) return false;
        if (key[keyLen - 1] > 7) return false;
        if (response.Length < 12 + keyLen - 1) return false;

        int payloadNeeded;
        if (ttlCount <= 2)
        {
            ttlMode = ttlCount;
            respOffsetInSlot = HeaderSize + (ttlCount << 1);
            payloadNeeded = (ttlCount << 1) + response.Length;
        }
        else
        {
            ttlMode = 3;
            respOffsetInSlot = HeaderSize + 2 + (ttlCount << 1);
            payloadNeeded = 2 + (ttlCount << 1) + response.Length;
        }

        if (payloadNeeded > InlinePayloadCapacity) return false;
        return response.Slice(12, keyLen - 1).SequenceEqual(key[..(keyLen - 1)]);
    }

    /// <summary>Computes the overflow slab byte requirement for a non-inline entry.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static int MeasureOverflowBytes(int keyLen, int respLen, int ttlCount)
        => (keyLen > MaxInlineOverflowKeyLen ? keyLen : 0) + respLen + (ttlCount << 1);

    /// <summary>Inserts one entry during single-threaded batch compilation.</summary>
    public void InsertDuringBuild(
        uint hash,
        uint state,
        long storedAt,
        int ttlMs,
        int nextRefreshOffsetMs,
        int replacedOffsetMs,
        int keyPrefixLength,
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> response,
        ReadOnlySpan<ushort> ttls,
        ref int overflowPos)
    {
        int mask = Mask;
        int idx = (int)hash & mask;
        ref byte baseRef = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(Slots), (nuint)BaseOffset);
        while (Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref baseRef, (nuint)idx << SlotShift)) != 0u)
            idx = (idx + 1) & mask;

        ref byte slotRef = ref Unsafe.Add(ref baseRef, (nuint)idx << SlotShift);
        Unsafe.WriteUnaligned(ref Unsafe.Add(ref slotRef, OffHash), hash);
        Unsafe.WriteUnaligned(ref Unsafe.Add(ref slotRef, OffState), state);
        Unsafe.WriteUnaligned(ref Unsafe.Add(ref slotRef, OffStoredAt), storedAt);
        Unsafe.WriteUnaligned(ref Unsafe.Add(ref slotRef, OffTtlMs), ttlMs);
        Unsafe.WriteUnaligned(ref Unsafe.Add(ref slotRef, OffNextRefreshOffsetMs), nextRefreshOffsetMs);
        Unsafe.WriteUnaligned(ref Unsafe.Add(ref slotRef, OffReplacedOffsetMs), replacedOffsetMs);
        Unsafe.WriteUnaligned(ref Unsafe.Add(ref slotRef, OffRespLen), (ushort)response.Length);

        int keyLen = key.Length;
        if (CanStoreCanonicalInline(keyPrefixLength, key, response, ttls.Length, out int ttlMode, out int respOff))
        {
            byte keyFlags = key[keyLen - 1];
            ushort klf = (ushort)((keyLen & KeyLenMask) | (keyFlags << KeyFlagsShift) | CanonicalBit | (ttlMode << TtlModeShift));
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref slotRef, OffKeyLenAndFlags), klf);
            if (ttlMode == 1)
            {
                Unsafe.WriteUnaligned(ref Unsafe.Add(ref slotRef, HeaderSize), ttls[0]);
            }
            else if (ttlMode == 2)
            {
                Unsafe.WriteUnaligned(ref Unsafe.Add(ref slotRef, HeaderSize), ttls[0]);
                Unsafe.WriteUnaligned(ref Unsafe.Add(ref slotRef, HeaderSize + 2), ttls[1]);
            }
            else if (ttlMode == 3)
            {
                Unsafe.WriteUnaligned(ref Unsafe.Add(ref slotRef, HeaderSize), (ushort)ttls.Length);
                MemoryMarshal.AsBytes(ttls).CopyTo(MemoryMarshal.CreateSpan(ref Unsafe.Add(ref slotRef, HeaderSize + 2), ttls.Length * 2));
            }
            response.CopyTo(MemoryMarshal.CreateSpan(ref Unsafe.Add(ref slotRef, respOff), response.Length));
        }
        else
        {
            ushort klf = (ushort)((keyLen & KeyLenMask) | OverflowBit);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref slotRef, OffKeyLenAndFlags), klf);
            int slabOff = overflowPos;
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref slotRef, OffOverflowSlabOffset), (uint)slabOff);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref slotRef, OffOverflowTtlCount), (ushort)ttls.Length);

            int cur = slabOff;
            if (keyLen <= MaxInlineOverflowKeyLen)
            {
                Unsafe.WriteUnaligned(ref Unsafe.Add(ref slotRef, OffOverflowFlags), OverflowInlineKeyFlag);
                key.CopyTo(MemoryMarshal.CreateSpan(ref Unsafe.Add(ref slotRef, OffOverflowInlineKey), keyLen));
            }
            else
            {
                Unsafe.WriteUnaligned(ref Unsafe.Add(ref slotRef, OffOverflowFlags), (ushort)0);
                key.CopyTo(OverflowSlab.AsSpan(cur, keyLen));
                cur += keyLen;
            }
            response.CopyTo(OverflowSlab.AsSpan(cur, response.Length));
            cur += response.Length;
            if (!ttls.IsEmpty)
            {
                MemoryMarshal.AsBytes(ttls).CopyTo(OverflowSlab.AsSpan(cur, ttls.Length * 2));
                cur += ttls.Length * 2;
            }
            overflowPos = cur;
        }
    }

    /// <summary>Finds the slot index for <paramref name="key"/> in Gen 2, or -1 if absent.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public int TryFindSlot(uint hash, ReadOnlySpan<byte> key)
    {
        int keyLen = key.Length;
        byte keyFlags = Unsafe.Add(ref MemoryMarshal.GetReference(key), keyLen - 1);
        ushort expectedCanonical = (ushort)((keyLen & KeyLenMask) | ((keyFlags & 7) << KeyFlagsShift) | CanonicalBit);
        ref byte baseRef = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(Slots), (nuint)BaseOffset);
        int mask = Mask;
        int idx = (int)hash & mask;
        while (true)
        {
            ref byte slotRef = ref Unsafe.Add(ref baseRef, (nuint)idx << SlotShift);
            uint bh = Unsafe.ReadUnaligned<uint>(ref slotRef);
            if (bh == 0u) return -1;
            if (bh == hash)
            {
                ushort klf = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, OffKeyLenAndFlags));
                if ((klf & CanonicalInlineCheckMask) == expectedCanonical)
                {
                    int ttlMode = klf >> TtlModeShift;
                    int respOff = ttlMode < 3
                        ? HeaderSize + (ttlMode << 1)
                        : HeaderSize + 2 + (Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, HeaderSize)) << 1);
                    if (MemoryMarshal.CreateReadOnlySpan(ref Unsafe.Add(ref slotRef, respOff + 12), keyLen - 1)
                        .SequenceEqual(key[..(keyLen - 1)]))
                        return idx;
                }
                else if ((klf & (OverflowBit | KeyLenMask)) == (OverflowBit | keyLen))
                {
                    if (MatchOverflowKey(ref slotRef, key)) return idx;
                }
            }
            idx = (idx + 1) & mask;
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal bool MatchOverflowKey(ref byte slotRef, ReadOnlySpan<byte> key)
    {
        ushort ovFlags = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, OffOverflowFlags));
        if ((ovFlags & OverflowInlineKeyFlag) != 0)
        {
            return MemoryMarshal.CreateReadOnlySpan(ref Unsafe.Add(ref slotRef, OffOverflowInlineKey), key.Length).SequenceEqual(key);
        }
        uint slabOff = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref slotRef, OffOverflowSlabOffset));
        return OverflowSlab.AsSpan((int)slabOff, key.Length).SequenceEqual(key);
    }

    /// <summary>Extracts key, response, and TTL spans for a slot (used on cold paths: compile, Remove, TakeChanges, RefreshPopular).</summary>
    public void ReadSlotParts(
        int slotIdx,
        Span<byte> keyScratch,
        out ReadOnlySpan<byte> key,
        out ReadOnlySpan<byte> response,
        out ReadOnlySpan<ushort> ttls)
    {
        ref byte slotRef = ref GetSlotRef(slotIdx);
        ushort klf = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, OffKeyLenAndFlags));
        int keyLen = klf & KeyLenMask;
        int respLen = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, OffRespLen));

        if ((klf & OverflowBit) == 0)
        {
            int ttlMode = klf >> TtlModeShift;
            int ttlCount;
            int ttlOff = HeaderSize;
            int respOff;
            if (ttlMode < 3)
            {
                ttlCount = ttlMode;
                respOff = HeaderSize + (ttlMode << 1);
            }
            else
            {
                ttlCount = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, HeaderSize));
                ttlOff = HeaderSize + 2;
                respOff = HeaderSize + 2 + (ttlCount << 1);
            }
            response = MemoryMarshal.CreateReadOnlySpan(ref Unsafe.Add(ref slotRef, respOff), respLen);
            ttls = ttlCount == 0
                ? default
                : MemoryMarshal.Cast<byte, ushort>(MemoryMarshal.CreateReadOnlySpan(ref Unsafe.Add(ref slotRef, ttlOff), ttlCount << 1));
            // Reconstruct canonical key into keyScratch: response[12..12+keyLen-1] + keyFlags
            response.Slice(12, keyLen - 1).CopyTo(keyScratch);
            keyScratch[keyLen - 1] = (byte)((klf >> KeyFlagsShift) & 7);
            key = keyScratch[..keyLen];
        }
        else
        {
            uint slabOff = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref slotRef, OffOverflowSlabOffset));
            int ttlCount = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, OffOverflowTtlCount));
            ushort ovFlags = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref slotRef, OffOverflowFlags));
            int cur = (int)slabOff;
            if ((ovFlags & OverflowInlineKeyFlag) != 0)
            {
                key = MemoryMarshal.CreateReadOnlySpan(ref Unsafe.Add(ref slotRef, OffOverflowInlineKey), keyLen);
            }
            else
            {
                key = OverflowSlab.AsSpan(cur, keyLen);
                cur += keyLen;
            }
            response = OverflowSlab.AsSpan(cur, respLen);
            cur += respLen;
            ttls = ttlCount == 0
                ? default
                : MemoryMarshal.Cast<byte, ushort>(OverflowSlab.AsSpan(cur, ttlCount << 1));
        }
    }
}

/// <summary>
/// Gen 3: Batch-compiled compact archive tier for very large caches (&gt; Gen2MaxEntries, up to millions of entries).
/// Inspired by Tedd.WildcardMatch's ExactHashIndex: 64-byte cache-line-aligned SwissTable buckets (7 H2 tags + overflow
/// flag + 7 packed 8-byte descriptors), chunked 64 MiB flat slabs (~100 B/entry), Bloom filter, and key-length bitmask.
/// </summary>
internal sealed class CompiledArchiveTier
{
    public const int SlotsPerBucket = 7;
    public const int BucketSize = 64;
    public const int BucketShift = 6;
    public const int ChunkSize = 64 * 1024 * 1024; // 64 MiB per chunk (8-byte aligned -> 23 bits offset)
    public const int EntryHeaderSize = 32;

    // Entry header offsets in slab (8-byte aligned):
    public const int OffState = 0;               // uint (atomic)
    public const int OffTtlMs = 4;               // int
    public const int OffStoredAt = 8;            // long
    public const int OffNextRefreshOffsetMs = 16;// int (atomic)
    public const int OffReplacedOffsetMs = 20;   // int
    public const int OffKeyLen = 24;             // ushort
    public const int OffRespLen = 26;            // ushort
    public const int OffTtlCount = 28;           // ushort
    public const int OffFlags = 30;              // ushort (bit 0: canonical, bits 1..3: keyFlags)

    public const ushort FlagCanonical = 1;
    public const int KeyFlagsShift = 1;

    internal readonly byte[] Buckets;
    internal readonly int BucketBaseOffset;
    internal readonly int BucketCount;
    internal readonly int BucketMask;
    internal readonly byte[][] SlabChunks;
    internal readonly byte[] Bloom;
    internal readonly int BloomMask;
    internal readonly ulong LengthMask;
    internal readonly int InitialLiveCount;

    public CompiledArchiveTier(
        byte[] buckets,
        int bucketBaseOffset,
        int bucketCount,
        byte[][] slabChunks,
        byte[] bloom,
        ulong lengthMask,
        int initialLiveCount)
    {
        Buckets = buckets;
        BucketBaseOffset = bucketBaseOffset;
        BucketCount = bucketCount;
        BucketMask = bucketCount - 1;
        SlabChunks = slabChunks;
        Bloom = bloom;
        BloomMask = bloom.Length - 1;
        LengthMask = lengthMask;
        InitialLiveCount = initialLiveCount;
    }

    public long AllocatedBytes
    {
        get
        {
            long total = Buckets.Length + Bloom.Length;
            foreach (byte[] chunk in SlabChunks) total += chunk.Length;
            return total;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static byte ComputeH2(uint hash)
    {
        byte h2 = (byte)(hash >> 24);
        return h2 == 0 ? (byte)1 : h2;
    }

    /// <summary>Lock-free lookup in Gen 3 using length bitmask, Bloom filter, and SIMD 7-way Bucket64 scan.</summary>
    public bool TryFind(uint hash, ReadOnlySpan<byte> key, out int chunkIdx, out int byteOffset)
    {
        chunkIdx = 0;
        byteOffset = 0;
        int keyLen = key.Length;
        if ((LengthMask & (1UL << Math.Min(keyLen, 63))) == 0UL) return false;

        // 2-probe Bloom filter rejects absent keys before touching Bucket64/Slab DRAM.
        byte[] bloom = Bloom;
        int bMask = BloomMask;
        int b1 = (int)(hash >> 3) & bMask;
        int b2 = (int)((hash * 0x9E3779B1u) >> 11) & bMask;
        if ((Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(bloom), b1) & (1 << ((int)hash & 7))) == 0) return false;
        if ((Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(bloom), b2) & (1 << ((int)(hash >> 8) & 7))) == 0) return false;

        byte h2 = ComputeH2(hash);
        ref byte baseRef = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(Buckets), (nuint)BucketBaseOffset);
        int mask = BucketMask;
        int idx = (int)hash & mask;
        Vector128<byte> needle = Sse2.IsSupported ? Vector128.Create(h2) : default;

        while (true)
        {
            ref byte bRef = ref Unsafe.Add(ref baseRef, (nuint)idx << BucketShift);
            int matchMask;
            if (Sse2.IsSupported)
            {
                Vector128<byte> ctrl = Vector128.CreateScalarUnsafe(Unsafe.ReadUnaligned<ulong>(ref bRef)).AsByte();
                matchMask = Sse2.MoveMask(Sse2.CompareEqual(ctrl, needle)) & 0x7F;
            }
            else
            {
                matchMask = 0;
                for (int s = 0; s < SlotsPerBucket; s++)
                    if (Unsafe.Add(ref bRef, s) == h2) matchMask |= 1 << s;
            }

            while (matchMask != 0)
            {
                int slot = BitOperations.TrailingZeroCount(matchMask);
                matchMask &= matchMask - 1;
                ulong desc = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref bRef, 8 + (slot << 3)));
                if ((uint)(desc >> 32) != hash) continue;

                int cIdx = (int)((desc >> 23) & 0x1FFu);
                int bOff = (int)((desc & 0x7F_FFFFu) << 3);
                ref byte entryRef = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(SlabChunks[cIdx]), bOff);
                if (Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref entryRef, OffKeyLen)) != keyLen) continue;
                ushort flags = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref entryRef, OffFlags));
                if ((flags & FlagCanonical) != 0)
                {
                    if ((byte)((flags >> KeyFlagsShift) & 7) != key[keyLen - 1]) continue;
                    if (MemoryMarshal.CreateReadOnlySpan(ref Unsafe.Add(ref entryRef, EntryHeaderSize + 12), keyLen - 1).SequenceEqual(key[..(keyLen - 1)]))
                    {
                        chunkIdx = cIdx;
                        byteOffset = bOff;
                        return true;
                    }
                }
                else
                {
                    if (MemoryMarshal.CreateReadOnlySpan(ref Unsafe.Add(ref entryRef, EntryHeaderSize), keyLen).SequenceEqual(key))
                    {
                        chunkIdx = cIdx;
                        byteOffset = bOff;
                        return true;
                    }
                }
            }

            if (Unsafe.Add(ref bRef, 7) == 0) return false; // No overflow from this bucket
            idx = (idx + 1) & mask;
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public ref byte GetEntryRef(int chunkIdx, int byteOffset)
        => ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(SlabChunks[chunkIdx]), byteOffset);

    public void ReadEntryParts(
        int chunkIdx,
        int byteOffset,
        Span<byte> keyScratch,
        out ReadOnlySpan<byte> key,
        out ReadOnlySpan<byte> response,
        out ReadOnlySpan<ushort> ttls)
    {
        byte[] chunk = SlabChunks[chunkIdx];
        ref byte eRef = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(chunk), byteOffset);
        int keyLen = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref eRef, OffKeyLen));
        int respLen = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref eRef, OffRespLen));
        int ttlCount = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref eRef, OffTtlCount));
        ushort flags = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref eRef, OffFlags));

        int cur = byteOffset + EntryHeaderSize;
        if ((flags & FlagCanonical) != 0)
        {
            response = chunk.AsSpan(cur, respLen);
            cur += respLen;
            response.Slice(12, keyLen - 1).CopyTo(keyScratch);
            keyScratch[keyLen - 1] = (byte)((flags >> KeyFlagsShift) & 7);
            key = keyScratch[..keyLen];
        }
        else
        {
            key = chunk.AsSpan(cur, keyLen);
            cur += keyLen;
            response = chunk.AsSpan(cur, respLen);
            cur += respLen;
        }
        ttls = ttlCount == 0 ? default : MemoryMarshal.Cast<byte, ushort>(chunk.AsSpan(cur, ttlCount << 1));
    }

    /// <summary>Builder for compiling Gen 3 entries in a single pass.</summary>
    internal sealed class Builder
    {
        private readonly byte[] _buckets;
        private readonly int _baseOffset;
        private readonly int _bucketCount;
        private readonly int _bucketMask;
        private readonly byte[] _bloom;
        private readonly int _bloomMask;
        private readonly List<byte[]> _chunks = [];
        private byte[] _curChunk;
        private int _curPos;
        private ulong _lengthMask;
        private int _count;

        public Builder(int expectedEntries)
        {
            int neededBuckets = Math.Max(16, (int)((long)expectedEntries * 10 / (SlotsPerBucket * 7)) + 1);
            _bucketCount = (int)BitOperations.RoundUpToPowerOf2((uint)neededBuckets);
            _bucketMask = _bucketCount - 1;
            _buckets = GC.AllocateArray<byte>(_bucketCount * BucketSize + BucketSize, pinned: true);
            unsafe
            {
                nuint ptr = (nuint)Unsafe.AsPointer(ref MemoryMarshal.GetArrayDataReference(_buckets));
                _baseOffset = (int)((BucketSize - (ptr & (BucketSize - 1))) & (BucketSize - 1));
            }

            int bloomBytes = (int)Math.Clamp(BitOperations.RoundUpToPowerOf2((uint)Math.Max(64, expectedEntries * 2)), 64, 16 * 1024 * 1024);
            _bloom = new byte[bloomBytes];
            _bloomMask = bloomBytes - 1;

            int initialChunk = (int)Math.Min(ChunkSize, Math.Max(65536L, (long)expectedEntries * 128));
            _curChunk = GC.AllocateUninitializedArray<byte>(initialChunk);
            _chunks.Add(_curChunk);
        }

        public void Add(
            uint hash,
            uint state,
            long storedAt,
            int ttlMs,
            int nextRefreshOffsetMs,
            int replacedOffsetMs,
            int keyPrefixLength,
            ReadOnlySpan<byte> key,
            ReadOnlySpan<byte> response,
            ReadOnlySpan<ushort> ttls)
        {
            int keyLen = key.Length;
            bool canonical = keyPrefixLength == 0
                && keyLen >= 6
                && key[keyLen - 1] <= 7
                && response.Length >= 12 + keyLen - 1
                && response.Slice(12, keyLen - 1).SequenceEqual(key[..(keyLen - 1)]);

            int rawBytes = EntryHeaderSize + (canonical ? 0 : keyLen) + response.Length + (ttls.Length << 1);
            int alignedBytes = (rawBytes + 7) & ~7;

            if (_curPos + alignedBytes > _curChunk.Length)
            {
                // Shrink previous chunk tightly if it's not full? Keep chunk size as-is for full chunks; only shrink final chunk in Build().
                _curChunk = GC.AllocateUninitializedArray<byte>(Math.Max(ChunkSize, alignedBytes));
                _chunks.Add(_curChunk);
                _curPos = 0;
            }

            int cIdx = _chunks.Count - 1;
            int bOff = _curPos;
            _curPos += alignedBytes;

            ref byte eRef = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(_curChunk), bOff);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref eRef, OffState), state);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref eRef, OffTtlMs), ttlMs);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref eRef, OffStoredAt), storedAt);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref eRef, OffNextRefreshOffsetMs), nextRefreshOffsetMs);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref eRef, OffReplacedOffsetMs), replacedOffsetMs);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref eRef, OffKeyLen), (ushort)keyLen);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref eRef, OffRespLen), (ushort)response.Length);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref eRef, OffTtlCount), (ushort)ttls.Length);
            ushort flags = canonical ? (ushort)(FlagCanonical | ((key[keyLen - 1] & 7) << KeyFlagsShift)) : (ushort)0;
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref eRef, OffFlags), flags);

            int cur = bOff + EntryHeaderSize;
            if (!canonical)
            {
                key.CopyTo(_curChunk.AsSpan(cur, keyLen));
                cur += keyLen;
            }
            response.CopyTo(_curChunk.AsSpan(cur, response.Length));
            cur += response.Length;
            if (!ttls.IsEmpty)
            {
                MemoryMarshal.AsBytes(ttls).CopyTo(_curChunk.AsSpan(cur, ttls.Length * 2));
            }

            // Insert into Bucket64 SwissTable
            byte h2 = ComputeH2(hash);
            ulong desc = ((ulong)hash << 32) | ((ulong)(uint)cIdx << 23) | (uint)(bOff >> 3);
            ref byte baseRef = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(_buckets), (nuint)_baseOffset);
            int idx = (int)hash & _bucketMask;
            while (true)
            {
                ref byte bRef = ref Unsafe.Add(ref baseRef, (nuint)idx << BucketShift);
                for (int s = 0; s < SlotsPerBucket; s++)
                {
                    if (Unsafe.Add(ref bRef, s) == 0)
                    {
                        Unsafe.Add(ref bRef, s) = h2;
                        Unsafe.WriteUnaligned(ref Unsafe.Add(ref bRef, 8 + (s << 3)), desc);
                        goto Inserted;
                    }
                }
                Unsafe.Add(ref bRef, 7) = 1; // Mark overflow
                idx = (idx + 1) & _bucketMask;
            }
        Inserted:
            _lengthMask |= 1UL << Math.Min(keyLen, 63);
            _bloom[(int)(hash >> 3) & _bloomMask] |= (byte)(1 << ((int)hash & 7));
            _bloom[(int)((hash * 0x9E3779B1u) >> 11) & _bloomMask] |= (byte)(1 << ((int)(hash >> 8) & 7));
            _count++;
        }

        public CompiledArchiveTier Build()
        {
            if (_curPos < _curChunk.Length)
            {
                byte[] trimmed = GC.AllocateUninitializedArray<byte>(_curPos);
                _curChunk.AsSpan(0, _curPos).CopyTo(trimmed);
                _chunks[^1] = trimmed;
            }
            return new CompiledArchiveTier(_buckets, _baseOffset, _bucketCount, _chunks.ToArray(), _bloom, _lengthMask, _count);
        }
    }
}
