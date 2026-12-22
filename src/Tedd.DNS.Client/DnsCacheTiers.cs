using System.Buffers.Binary;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;

namespace Tedd.DNS.Client;

/// <summary>
/// Cctor-free static holder for the cached monotonic millisecond tick, enabling RyuJIT to emit
/// a single direct memory load (~0.6 ns, zero calls, zero register spills) on cache hits.
/// </summary>
internal static class CachedTickHolder
{
    internal static long TickMs;
}

/// <summary>
/// Maintains a 15 ms cached copy of <see cref="Environment.TickCount64"/> (matching Windows' native 15.6 ms
/// interrupt tick resolution) so cache lookups never execute a Kernel32 P/Invoke or clobber registers.
/// </summary>
internal static class CachedSystemClock
{
    private static readonly Timer s_timer;

    static CachedSystemClock()
    {
        Volatile.Write(ref CachedTickHolder.TickMs, Environment.TickCount64);
        s_timer = new Timer(static _ => Volatile.Write(ref CachedTickHolder.TickMs, Environment.TickCount64), null, 15, 15);
    }

    public static void EnsureStarted() => _ = s_timer;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static long Refresh()
    {
        long now = Environment.TickCount64;
        Volatile.Write(ref CachedTickHolder.TickMs, now);
        return now;
    }
}

/// <summary>
/// SIMD ASCII case-folding, fused dual-lane CRC32 hashing, inline case-folded key equality,
/// and inline overlapped response copying for zero-copy DNS cache lookups.
/// </summary>
internal static class DnsCacheSimd
{
    internal const ulong AsciiCaseBitMask = 0x2020_2020_2020_2020UL;
    internal static readonly uint HashSeed0 = (uint)Random.Shared.NextInt64() | 1u;
    internal static readonly uint HashSeed1 = (uint)Random.Shared.NextInt64() | 1u;
    private static readonly ulong s_hashSeed = (ulong)Random.Shared.NextInt64();

    /// <summary>
    /// Folds ASCII uppercase 'A'..'Z' (65..90) to lowercase 'a'..'z' (97..122) in 4 SIMD instructions.
    /// Leaves all wire label lengths (0..63) and non-uppercase bytes completely unchanged.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Vector128<byte> FoldAscii128(Vector128<byte> v)
    {
        // (sbyte)(b + 37) > 101  <==>  65 <= b <= 90, exact for all byte values 0..255.
        Vector128<sbyte> shifted = (v + Vector128.Create((byte)37)).AsSByte();
        Vector128<byte> isUpper = Vector128.GreaterThan(shifted, Vector128.Create((sbyte)101)).AsByte();
        return v | (isUpper & Vector128.Create((byte)0x20));
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool HasZeroByte(ulong x)
        => ((x - 0x0101_0101_0101_0101UL) & ~x & 0x8080_8080_8080_8080UL) != 0UL;

    /// <summary>
    /// Fast branchless SWAR check on a zero-copy miss for 8..32 byte QNAMEs whether any byte in
    /// [0..nameLen-2] is 0x00 (indicating trailing bytes / extra OPT requiring TryBuildKey fallback).
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool HasEmbeddedZero8To32(ref byte qnameRef, int nameLen)
    {
        if (nameLen == 8)
            return HasZeroByte(Unsafe.ReadUnaligned<ulong>(ref qnameRef) | 0xFF00_0000_0000_0000UL);
        if (nameLen <= 16)
        {
            return HasZeroByte(Unsafe.ReadUnaligned<ulong>(ref qnameRef))
                | HasZeroByte(Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref qnameRef, (nuint)(nameLen - 8))) | 0xFF00_0000_0000_0000UL);
        }
        return HasZeroByte(Unsafe.ReadUnaligned<ulong>(ref qnameRef))
            | HasZeroByte(Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref qnameRef, 8)))
            | HasZeroByte(Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref qnameRef, (nuint)(nameLen - 16))))
            | HasZeroByte(Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref qnameRef, (nuint)(nameLen - 8))) | 0xFF00_0000_0000_0000UL);
    }

    /// <summary>
    /// Computes the exact case-insensitive cache hash of a non-partitioned DNS question ([QNAME][QTYPE][QCLASS] + flags)
    /// using pure GPR OR-0x20 case folding + 2 hardware CRC32C lanes (100% byte coverage for 16..32B questions).
    /// Note: applying <c>| 0x20</c> during hashing only affects bucket assignment; exact equality checks never fold QTYPE/QCLASS.
    /// Guarantees non-zero result via bit 31 (<c>| 0x8000_0000u</c>) without disturbing table bucket index bits.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint HashQuestionAndFlags(ref byte questionRef, int questionLen, uint keyFlags)
    {
        if (Sse42.X64.IsSupported)
        {
            if ((uint)(questionLen - 16) <= 16u)
            {
                nuint qTail = (nuint)(questionLen - 16);
                ulong w0 = Unsafe.ReadUnaligned<ulong>(ref questionRef) | AsciiCaseBitMask;
                ulong w2 = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref questionRef, qTail)) | AsciiCaseBitMask;
                uint c0 = (uint)Sse42.X64.Crc32(HashSeed0 ^ (uint)questionLen, w0 + (w2 << 1));
                ulong w1 = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref questionRef, 8)) | AsciiCaseBitMask;
                ulong w3 = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref questionRef, qTail + 8)) | AsciiCaseBitMask;
                uint c1 = (uint)Sse42.X64.Crc32(HashSeed1 ^ keyFlags, w1 + (w3 << 2));
                return (c0 ^ c1) | 0x8000_0000u;
            }
            return HashQuestionShortOrLongSse42(ref questionRef, questionLen, keyFlags);
        }
        return HashFallbackScalar(ref questionRef, questionLen, keyFlags);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static uint HashQuestionShortOrLongSse42(ref byte p, int questionLen, uint keyFlags)
    {
        ulong c0 = HashSeed0 ^ (uint)questionLen;
        ulong c1 = HashSeed1 ^ keyFlags;
        if (questionLen > 32)
        {
            nuint off = 0;
            nuint limit = (nuint)(questionLen - 16);
            while (off < limit)
            {
                c0 = Sse42.X64.Crc32(c0, Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref p, off)) | AsciiCaseBitMask);
                c1 = Sse42.X64.Crc32(c1, Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref p, off + 8)) | AsciiCaseBitMask);
                off += 16;
            }
            c0 = Sse42.X64.Crc32(c0, Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref p, limit)) | AsciiCaseBitMask);
            c1 = Sse42.X64.Crc32(c1, Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref p, limit + 8)) | AsciiCaseBitMask);
            return ((uint)c0 ^ BitOperations.RotateLeft((uint)c1, 13)) | 0x8000_0000u;
        }
        if (questionLen >= 8)
        {
            ulong w0 = Unsafe.ReadUnaligned<ulong>(ref p) | AsciiCaseBitMask;
            ulong w1 = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref p, (nuint)(questionLen - 8))) | AsciiCaseBitMask;
            c0 = Sse42.X64.Crc32(c0, w0);
            c1 = Sse42.X64.Crc32(c1, w1);
            return ((uint)c0 ^ BitOperations.RotateLeft((uint)c1, 13)) | 0x8000_0000u;
        }
        for (int i = 0; i < questionLen; i++)
            c0 = Sse42.Crc32((uint)c0, (byte)(Unsafe.Add(ref p, i) | 0x20));
        return ((uint)c0 ^ BitOperations.RotateLeft((uint)c1, 13)) | 0x8000_0000u;
    }

    /// <summary>
    /// Checks on a zero-copy miss whether QNAME[0..nameLen-2] contains an embedded 0x00 byte, which indicates
    /// trailing wire bytes (such as padding or an extra OPT record) requiring fallback to <see cref="CachingDnsClient.TryBuildKey"/>.
    /// Zero cost on cache hits.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool HasEmbeddedZero(ref byte qnameRef, int nameLen)
    {
        if ((uint)(nameLen - 8) <= 24u)
            return HasEmbeddedZero8To32(ref qnameRef, nameLen);
        return HasEmbeddedZeroSlow(ref qnameRef, nameLen);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static bool HasEmbeddedZeroSlow(ref byte p, int nameLen)
    {
        int checkLen = nameLen - 1;
        if (Sse2.IsSupported && checkLen >= 16)
        {
            nuint off = 0;
            nuint limit = (nuint)(checkLen - 16);
            while (off < limit)
            {
                if (Sse2.MoveMask(Sse2.CompareEqual(Vector128.LoadUnsafe(ref Unsafe.Add(ref p, off)), Vector128<byte>.Zero)) != 0)
                    return true;
                off += 16;
            }
            return Sse2.MoveMask(Sse2.CompareEqual(Vector128.LoadUnsafe(ref Unsafe.Add(ref p, limit)), Vector128<byte>.Zero)) != 0;
        }
        for (int i = 0; i < checkLen; i++)
            if (Unsafe.Add(ref p, i) == 0) return true;
        return false;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static uint HashFallbackScalar(ref byte p, int questionLen, uint keyFlags)
    {
        ulong h = s_hashSeed ^ (uint)questionLen ^ ((ulong)keyFlags << 32);
        for (int i = 0; i < questionLen; i++)
        {
            byte b = (byte)(Unsafe.Add(ref p, i) | 0x20);
            h = (h ^ b) * 0x100000001B3UL;
        }
        h ^= h >> 33;
        h *= 0xFF51AFD7ED558CCDUL;
        h ^= h >> 33;
        return (uint)h | 0x8000_0000u;
    }

    /// <summary>Hashes a pre-built wire key (non-partitioned or 4-byte partitioned) using the exact same algorithm.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static uint HashWireKey(ReadOnlySpan<byte> key, int keyPrefixLength)
    {
        if (keyPrefixLength == 0 && key.Length >= 6)
        {
            int questionLen = key.Length - 1;
            ref byte r = ref MemoryMarshal.GetReference(key);
            uint keyFlags = Unsafe.Add(ref r, (nuint)questionLen);
            return HashQuestionAndFlags(ref r, questionLen, keyFlags);
        }
        return HashExactBytes(key);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static uint HashExactBytes(ReadOnlySpan<byte> key)
    {
        ulong h;
        if (Sse42.X64.IsSupported)
        {
            int len = key.Length;
            h = s_hashSeed ^ ((ulong)(uint)len * 0x9E3779B97F4A7C15UL);
            ref byte r = ref MemoryMarshal.GetReference(key);
            nuint i = 0;
            nuint n = (nuint)len;
            while (i + 8 <= n)
            {
                h = Sse42.X64.Crc32(h, Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref r, i)));
                i += 8;
            }
            if (i + 4 <= n)
            {
                h = Sse42.Crc32((uint)h, Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref r, i))) | (h & 0xFFFF_FFFF_0000_0000UL);
                i += 4;
            }
            while (i < n)
            {
                h = Sse42.Crc32((uint)h, Unsafe.Add(ref r, i)) | (h & 0xFFFF_FFFF_0000_0000UL);
                i++;
            }
            h ^= h >> 33;
            h *= 0xFF51AFD7ED558CCDUL;
            h ^= h >> 33;
        }
        else
        {
            var hc = new HashCode();
            hc.AddBytes(key);
            h = (uint)hc.ToHashCode();
        }
        uint result = (uint)h;
        return result == 0u ? 1u : result;
    }

    /// <summary>
    /// Compares a stored lowercase wire question ([QNAME][QTYPE][QCLASS]) against an incoming raw wire query,
    /// using fast exact-first comparison for lowercase queries and ASCII case-folding fallback for mixed-case queries.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static bool EqualsQuestionFolded(
        ref byte storedQuestionRef,
        ref byte queryQNameRef,
        int nameLen,
        uint qtypeClass)
    {
        // Exact compare of QTYPE + QCLASS first (never case-folded!).
        if (Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref storedQuestionRef, (nuint)nameLen)) != qtypeClass)
            return false;

        if ((uint)(nameLen - 8) <= 24u)
        {
            nuint off1 = (nuint)(nameLen >= 16 ? 8 : 0);
            nuint off2 = (nuint)(nameLen >= 16 ? nameLen - 16 : nameLen - 8);
            nuint off3 = (nuint)(nameLen - 8);
            ulong diff = (Unsafe.ReadUnaligned<ulong>(ref queryQNameRef) ^ Unsafe.ReadUnaligned<ulong>(ref storedQuestionRef))
                       | (Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref queryQNameRef, off1)) ^ Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref storedQuestionRef, off1)))
                       | (Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref queryQNameRef, off2)) ^ Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref storedQuestionRef, off2)))
                       | (Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref queryQNameRef, off3)) ^ Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref storedQuestionRef, off3)));
            if (diff == 0UL) return true;
            if ((diff & ~AsciiCaseBitMask) != 0UL) return false;
        }
        return EqualsQNameFoldedSlow(ref storedQuestionRef, ref queryQNameRef, nameLen);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static bool EqualsQNameFoldedSlow(ref byte storedLowerRef, ref byte queryRef, int nameLen)
    {
        if (Sse2.IsSupported && nameLen >= 16)
        {
            nuint off = 0;
            nuint limit = (nuint)(nameLen - 16);
            while (off < limit)
            {
                Vector128<byte> folded = FoldAscii128(Vector128.LoadUnsafe(ref Unsafe.Add(ref queryRef, off)));
                if (folded != Vector128.LoadUnsafe(ref Unsafe.Add(ref storedLowerRef, off)))
                    return false;
                off += 16;
            }
            Vector128<byte> tailFolded = FoldAscii128(Vector128.LoadUnsafe(ref Unsafe.Add(ref queryRef, limit)));
            return tailFolded == Vector128.LoadUnsafe(ref Unsafe.Add(ref storedLowerRef, limit));
        }

        for (int i = 0; i < nameLen; i++)
        {
            byte b = Unsafe.Add(ref queryRef, i);
            if ((uint)(b - 'A') <= 25u) b |= 0x20;
            if (b != Unsafe.Add(ref storedLowerRef, i)) return false;
        }
        return true;
    }

    /// <summary>
    /// Inline overlapped Vector256/Vector128 copy for Gen 2 inline responses (16..64 bytes) —
    /// branchless 2-load/2-store Vector256 for the common 32..64 byte range.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void CopyInlineResponse(ref byte src, ref byte dst, int len)
    {
        if (Avx.IsSupported && (uint)(len - 32) <= 32u)
        {
            nuint tail = (nuint)(len - 32);
            Vector256<byte> v0 = Vector256.LoadUnsafe(ref src);
            Vector256<byte> v1 = Vector256.LoadUnsafe(ref Unsafe.Add(ref src, tail));
            v0.StoreUnsafe(ref dst);
            v1.StoreUnsafe(ref Unsafe.Add(ref dst, tail));
            return;
        }
        if (Sse2.IsSupported && (uint)(len - 16) <= 16u)
        {
            nuint tail = (nuint)(len - 16);
            Vector128<byte> b0 = Vector128.LoadUnsafe(ref src);
            Vector128<byte> b1 = Vector128.LoadUnsafe(ref Unsafe.Add(ref src, tail));
            b0.StoreUnsafe(ref dst);
            b1.StoreUnsafe(ref Unsafe.Add(ref dst, tail));
            return;
        }
        CopyInlineResponseEdge(ref src, ref dst, len);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void CopyInlineResponseEdge(ref byte src, ref byte dst, int len)
    {
        if (Sse2.IsSupported && len > 64)
        {
            nuint off = 0;
            nuint limit = (nuint)(len - 16);
            while (off < limit)
            {
                Vector128.LoadUnsafe(ref Unsafe.Add(ref src, off)).StoreUnsafe(ref Unsafe.Add(ref dst, off));
                off += 16;
            }
            Vector128.LoadUnsafe(ref Unsafe.Add(ref src, limit)).StoreUnsafe(ref Unsafe.Add(ref dst, limit));
            return;
        }
        Unsafe.CopyBlockUnaligned(ref dst, ref src, (uint)len);
    }
}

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
    /// <summary>Fixed response offset for canonical inline entries with 0..2 TTLs (4 bytes at [32..35] hold TtlOffset0/TtlOffset1).</summary>
    public const int FixedInlineRespOffset = 36;
    /// <summary>16-byte-aligned question offset within a 128B slot (FixedInlineRespOffset + DnsHeader.Size = 48).</summary>
    public const int FixedInlineQuestionOffset = 48;
    public const int InlinePayloadCapacity = SlotSize - HeaderSize; // 96 bytes
    public const int MaxInlineOverflowKeyLen = 88; // bytes 40..127

    // KeyLenAndFlags (ushort at offset 30):
    // [0..8]  KeyLen (0..511)
    // [9..11] KeyFlags (0..7: CD=1, DO=2, EDNS=4)
    // [12]    OverflowBit (1 = response in OverflowSlab; 0 = inline canonical)
    // [13]    CanonicalBit (1 = key[0..keyLen-2] == response[12..])
    // [14]    MultiTtlBit (0 = 0..2 TTLs at [32..35] with fixed respOff=36; 1 = >=3 TTLs: count at [32], offsets at [34..])
    // [15]    FastCopy32To64Bit (1 = CanonicalBit && !MultiTtlBit && 32 <= respLen <= 64)
    public const ushort KeyLenMask = 0x01FF;
    public const ushort KeyLenAndFlagsMask = 0x0FFF;
    public const int KeyFlagsShift = 9;
    public const ushort OverflowBit = 0x1000;
    public const ushort CanonicalBit = 0x2000;
    public const ushort MultiTtlBit = 0x4000;
    public const ushort FastCopy32To64Bit = 0x8000;
    public const ushort CanonicalInlineCheckMask = 0x3FFF;
    public const ushort FastInlineTagBits = CanonicalBit | FastCopy32To64Bit; // 0xA000 (Overflow=0, MultiTtl=0)

    // Header field byte offsets within each 128-byte slot
    public const int OffHash = 0;
    public const int OffState = 4;
    public const int OffStoredAt = 8;
    public const int OffTtlMs = 16;
    public const int OffNextRefreshOffsetMs = 20;
    public const int OffReplacedOffsetMs = 24;
    public const int OffRespLen = 28;
    public const int OffKeyLenAndFlags = 30;
    public const int OffInlineTtlPair = 32; // uint: low ushort = TtlOffset0 (0 if none), high ushort = TtlOffset1 (0 if <=1)

    // Overflow descriptor field offsets (when OverflowBit != 0)
    public const int OffOverflowSlabOffset = 32; // uint
    public const int OffOverflowTtlCount = 36;   // ushort
    public const int OffOverflowFlags = 38;      // ushort (bit 0 = inline key at offset 40)
    public const int OffOverflowInlineKey = 40;
    public const ushort OverflowInlineKeyFlag = 1;

    internal readonly byte[] Slots;
    internal readonly int BaseOffset;
    /// <summary>Direct aligned address of pinned <see cref="Slots"/> (0 only if unpinned); saves 2 loads + null check on hot path.</summary>
    internal readonly nint AlignedSlotsAddr;
    internal readonly int SlotCount;
    internal readonly int Mask;
    internal byte[] OverflowSlab;
    internal readonly int InitialLiveCount;

    /// <summary>When non-null, this tier is a compact L0 hot promotion table backed by <see cref="FallbackGen2"/>.</summary>
    internal readonly CompiledInlineTier? FallbackGen2;
    /// <summary>1 while collecting 1-in-32 hit samples to decide whether to compile an L0 hot promotion table.</summary>
    internal byte HotSamplingActive;
    private int[]? _hotSamples;
    private int _hotSamplePos;
    private int _hotBuilding;
    internal long HotWindowStartHits;
    internal int HotSampledMisses;

    public CompiledInlineTier(int slotCount, byte[] overflowSlab, int initialLiveCount, CompiledInlineTier? fallbackGen2 = null)
    {
        slotCount = Math.Max(16, (int)BitOperations.RoundUpToPowerOf2((uint)slotCount));
        SlotCount = slotCount;
        Mask = slotCount - 1;
        OverflowSlab = overflowSlab;
        InitialLiveCount = initialLiveCount;
        FallbackGen2 = fallbackGen2;
        HotSamplingActive = fallbackGen2 is null && initialLiveCount >= 1024 ? (byte)1 : (byte)0;

        // Allocate pinned in POH (collected normally by GC when unreferenced) so AlignedSlotsAddr
        // stays 128-byte aligned and immovable for the lifetime of this immutable tier.
        Slots = GC.AllocateArray<byte>(slotCount * SlotSize + SlotSize, pinned: true);
        unsafe
        {
            nuint ptr = (nuint)Unsafe.AsPointer(ref MemoryMarshal.GetArrayDataReference(Slots));
            int off = (int)((SlotSize - (ptr & (SlotSize - 1))) & (SlotSize - 1));
            BaseOffset = off;
            AlignedSlotsAddr = (nint)(ptr + (nuint)off);
        }
    }

    internal const int HotSampleWindow = 1024;

    /// <summary>Records one sampled slot index; returns true for the single thread that completes the sample window.</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    internal bool RecordHotSample(int slotIdx, long threadHitCount)
    {
        byte mode = Volatile.Read(ref HotSamplingActive);
        if (mode == 0) return false;
        if (mode == 2)
        {
            // Lock-free, contention-free cooldown using caller's thread-local hit count (zero shared writes on 16 cores!).
            if ((threadHitCount & 262_143L) == 0L)
            {
                Volatile.Write(ref _hotSamples, null);
                Volatile.Write(ref _hotSamplePos, 0);
                Volatile.Write(ref _hotBuilding, 0);
                Volatile.Write(ref HotSamplingActive, 1);
            }
            return false;
        }
        int[]? samples = Volatile.Read(ref _hotSamples);
        if (samples is null)
        {
            int[] created = new int[HotSampleWindow];
            samples = Interlocked.CompareExchange(ref _hotSamples, created, null) ?? created;
        }
        int pos = Interlocked.Increment(ref _hotSamplePos) - 1;
        if ((uint)pos < (uint)samples.Length)
        {
            samples[pos] = slotIdx;
            if (pos == samples.Length - 1)
            {
                Volatile.Write(ref HotSamplingActive, 0);
                return Interlocked.CompareExchange(ref _hotBuilding, 1, 0) == 0;
            }
        }
        return false;
    }

    internal void EnterHotSamplingCooldown()
    {
        Volatile.Write(ref _hotSamples, null);
        Volatile.Write(ref _hotBuilding, 0);
        Volatile.Write(ref HotSamplingActive, 2);
    }

    /// <summary>
    /// Compiles a compact L1D/L1-dTLB-resident L0 hot table from the sampled slot indices if the workload
    /// exhibits strong temporal locality (repeated hits on a compact working set). Returns null for uniform spread traffic.
    /// </summary>
    internal CompiledInlineTier? TryCompileHotTier()
    {
        int[]? samples = _hotSamples;
        if (samples is null) return null;

        Array.Sort(samples);

        // Collect unique slot indices appearing >= 2 times (strong signal of a hot key).
        Span<int> hotSlots = stackalloc int[512];
        int hotCount = 0;
        int repeatedSamples = 0;
        int i = 0;
        while (i < samples.Length)
        {
            int s = samples[i];
            int j = i + 1;
            while (j < samples.Length && samples[j] == s) j++;
            int freq = j - i;
            if (freq >= 2)
            {
                repeatedSamples += freq;
                if (hotCount < hotSlots.Length)
                    hotSlots[hotCount++] = s;
            }
            i = j;
        }

        // Require meaningful locality (>= 25% of sampled hits on repeated hot keys, and <= 384 distinct hot keys).
        if (hotCount == 0 || hotCount > 384 || repeatedSamples < HotSampleWindow / 4)
            return null;

        // Pick a generous low-load power-of-two slot count (256..1024 slots = 32..128 KB, 8..32 pages, ~94-97% probe-1!).
        int targetSlots = Math.Clamp((int)BitOperations.RoundUpToPowerOf2((uint)(hotCount * 10)), 256, 1024);
        var hotTier = new CompiledInlineTier(targetSlots, [], hotCount, fallbackGen2: this);
        int hotMask = hotTier.Mask;
        ref byte srcBase = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(Slots), (nuint)BaseOffset);
        ref byte dstBase = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(hotTier.Slots), (nuint)hotTier.BaseOffset);

        int inserted = 0;
        for (int k = 0; k < hotCount; k++)
        {
            int srcIdx = hotSlots[k];
            if ((uint)srcIdx >= (uint)SlotCount) continue;
            ref byte srcSlot = ref Unsafe.Add(ref srcBase, (nuint)srcIdx << SlotShift);
            uint hash = Unsafe.ReadUnaligned<uint>(ref srcSlot);
            if (hash == 0u) continue;
            uint st = Volatile.Read(ref Unsafe.As<byte, uint>(ref Unsafe.Add(ref srcSlot, OffState)));
            if ((st & (CacheEntryState.DeadMask | CacheEntryState.OriginMask)) != 0u) continue;
            ushort klf = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref srcSlot, OffKeyLenAndFlags));
            if ((klf & FastInlineTagBits) != FastInlineTagBits || (klf & (OverflowBit | MultiTtlBit)) != 0) continue;

            int dstIdx = (int)hash & hotMask;
            while (Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref dstBase, (nuint)dstIdx << SlotShift)) != 0u)
                dstIdx = (dstIdx + 1) & hotMask;
            Unsafe.CopyBlockUnaligned(ref Unsafe.Add(ref dstBase, (nuint)dstIdx << SlotShift), ref srcSlot, SlotSize);
            inserted++;
        }

        return inserted > 0 ? hotTier : null;
    }

    /// <summary>Re-arms hot-key sampling after a workload shift detaches an obsolete L0 hot table.</summary>
    internal void ResetHotSampling()
    {
        Volatile.Write(ref _hotSamples, null);
        Volatile.Write(ref _hotSamplePos, 0);
        Volatile.Write(ref _hotBuilding, 0);
        Volatile.Write(ref HotSamplingActive, InitialLiveCount >= 1024 ? (byte)1 : (byte)0);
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
        out bool multiTtl,
        out int respOffsetInSlot)
    {
        multiTtl = false;
        respOffsetInSlot = 0;
        int keyLen = key.Length;
        if (keyPrefixLength != 0 || keyLen < 6 || keyLen > KeyLenMask) return false;
        if (key[keyLen - 1] > 7) return false;
        if (response.Length < 12 + keyLen - 1) return false;

        int payloadNeeded;
        if (ttlCount <= 2)
        {
            multiTtl = false;
            respOffsetInSlot = FixedInlineRespOffset;
            payloadNeeded = 4 + response.Length; // Fixed 4B TTL offset pair at [32..35] + response at [36..]
        }
        else
        {
            multiTtl = true;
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
        if (CanStoreCanonicalInline(keyPrefixLength, key, response, ttls.Length, out bool multiTtl, out int respOff))
        {
            byte keyFlags = key[keyLen - 1];
            ushort fastCopy = !multiTtl && (uint)(response.Length - 32) <= 32u ? FastCopy32To64Bit : (ushort)0;
            ushort klf = (ushort)((keyLen & KeyLenMask) | (keyFlags << KeyFlagsShift) | CanonicalBit | (multiTtl ? MultiTtlBit : (ushort)0) | fastCopy);
            Unsafe.WriteUnaligned(ref Unsafe.Add(ref slotRef, OffKeyLenAndFlags), klf);
            if (!multiTtl)
            {
                uint ttlPair = 0u;
                if (ttls.Length >= 1)
                {
                    if (ttls[0] == 0 || ttls[0] > response.Length - 4) throw new InvalidOperationException("Invalid TTL offset.");
                    ttlPair = ttls[0];
                }
                if (ttls.Length == 2)
                {
                    if (ttls[1] == 0 || ttls[1] > response.Length - 4) throw new InvalidOperationException("Invalid TTL offset.");
                    ttlPair |= (uint)ttls[1] << 16;
                }
                Unsafe.WriteUnaligned(ref Unsafe.Add(ref slotRef, OffInlineTtlPair), ttlPair);
            }
            else
            {
                Unsafe.WriteUnaligned(ref Unsafe.Add(ref slotRef, HeaderSize), (ushort)ttls.Length);
                MemoryMarshal.AsBytes(ttls).CopyTo(MemoryMarshal.CreateSpan(ref Unsafe.Add(ref slotRef, HeaderSize + 2), ttls.Length * 2));
            }
            response.CopyTo(MemoryMarshal.CreateSpan(ref Unsafe.Add(ref slotRef, respOff), response.Length));
        }
        else
        {
            int keyFlags = keyLen > 0 ? (key[keyLen - 1] & 7) : 0;
            ushort klf = (ushort)((keyLen & KeyLenMask) | (keyFlags << KeyFlagsShift) | OverflowBit);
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
                    int respOff = (klf & MultiTtlBit) == 0
                        ? FixedInlineRespOffset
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
            int ttlCount;
            int ttlOff;
            int respOff;
            if ((klf & MultiTtlBit) == 0)
            {
                uint ttlPair = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref slotRef, OffInlineTtlPair));
                ttlCount = ttlPair == 0u ? 0 : (ttlPair >> 16) == 0u ? 1 : 2;
                ttlOff = OffInlineTtlPair;
                respOff = FixedInlineRespOffset;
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
