using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Tedd.DNS.Client;

internal static class StripedCounterRegistry
{
    /// <summary>Longs between two exclusive slots: 64 bytes (one x64 cache line), preventing false sharing.</summary>
    internal const int Stride = 8;
    internal const int StrideShift = 3;

    /// <summary>
    /// 256 direct-mapped exclusive slots indexed by the current thread's 64 KB stack region
    /// (<c>(nuint)&amp;local &gt;&gt; 16</c>). Because every live OS thread owns strictly disjoint
    /// 64 KB-aligned virtual stack pages, claiming a slot write-once with the stack page tag guarantees
    /// 100% single-writer ownership with ZERO function calls and ZERO atomics on the hot path.
    /// </summary>
    internal const int DirectSlots = 256;
    internal const int DirectMask = DirectSlots - 1;
    internal const int OverflowIndex = DirectSlots * Stride;
    internal const int ArrayLength = (DirectSlots + 1) * Stride;

    /// <summary>
    /// Byte offset into <c>long[]</c> directly extracted from bits 20..27 of the stack pointer
    /// (<c>(sp &gt;&gt; 14) &amp; 0x3FC0</c>): 256 consecutive 1 MB OS thread stacks map to 256 distinct
    /// 64-byte cache lines in 2 instructions with zero collisions, executable in parallel with <c>sp &gt;&gt; 16</c>.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static nuint SlotByteOffsetForStackPointer(nuint stackPointer)
        => (nuint)(((ulong)stackPointer >> 14) & 0x3FC0UL);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static nuint SlotByteOffsetForStackPage(ulong stackPage)
        => (nuint)((stackPage << 2) & 0x3FC0UL);
}

/// <summary>
/// A single-field, zero-indirection, zero-call monotonic counter with 256 cache-line-isolated exclusive slots
/// keyed by the calling thread's 64 KB stack page tag, plus an atomic overflow slot for rare hash collisions.
/// </summary>
internal readonly struct StripedCounter
{
    private readonly long[] _slots;

    public StripedCounter()
    {
        _slots = new long[StripedCounterRegistry.ArrayLength];
    }

    /// <summary>Exposes the underlying slot array for zero-call leaf hit increments.</summary>
    internal long[] Slots => _slots;

    public static void WarmupCurrentThread() { }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public unsafe void Increment()
    {
        if (IntPtr.Size == 8)
        {
            Unsafe.SkipInit(out int stackMarker);
            ulong stackPage = (ulong)(nuint)Unsafe.AsPointer(ref stackMarker) >> 16;
            ref long slot = ref Unsafe.AddByteOffset(ref MemoryMarshal.GetArrayDataReference(_slots), StripedCounterRegistry.SlotByteOffsetForStackPage(stackPage));
            if (Unsafe.Add(ref slot, 1) == (long)stackPage)
            {
                slot++;
                return;
            }
            ClaimAndIncrementSlow(stackPage);
            return;
        }
        Interlocked.Increment(ref _slots[StripedCounterRegistry.OverflowIndex]);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    internal void ClaimAndIncrementSlow(ulong stackPage)
    {
        if (IntPtr.Size == 8 && stackPage != 0UL)
        {
            ref long slot = ref Unsafe.AddByteOffset(ref MemoryMarshal.GetArrayDataReference(_slots), StripedCounterRegistry.SlotByteOffsetForStackPage(stackPage));
            ref long ownerRef = ref Unsafe.Add(ref slot, 1);
            long owner = Volatile.Read(ref ownerRef);
            if (owner == 0L)
            {
                owner = Interlocked.CompareExchange(ref ownerRef, (long)stackPage, 0L);
                if (owner == 0L) owner = (long)stackPage;
            }
            if (owner == (long)stackPage)
            {
                slot++;
                return;
            }
        }
        Interlocked.Increment(ref _slots[StripedCounterRegistry.OverflowIndex]);
    }

    /// <summary>The cumulative sum across all exclusive slots and the overflow slot.</summary>
    public long Read()
    {
        long[] slots = _slots;
        long sum = Volatile.Read(ref slots[StripedCounterRegistry.OverflowIndex]);
        for (int i = 0; i < StripedCounterRegistry.OverflowIndex; i += StripedCounterRegistry.Stride)
            sum += Volatile.Read(ref slots[i]);
        return sum;
    }
}

/// <summary>
/// A paired per-thread counter (first + second + owner tag stored side-by-side inside one 64-byte cache line)
/// so <see cref="DnsTrafficMetrics.CountLookup"/> touches only one cache line with zero calls.
/// </summary>
internal readonly struct StripedCounterPair
{
    private readonly long[] _slots;

    public StripedCounterPair()
    {
        _slots = new long[StripedCounterRegistry.ArrayLength];
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public unsafe void IncrementLookupAndOptionalHit(bool hit)
    {
        if (IntPtr.Size == 8)
        {
            Unsafe.SkipInit(out int stackMarker);
            ulong stackPage = (ulong)(nuint)Unsafe.AsPointer(ref stackMarker) >> 16;
            ref long slot = ref Unsafe.AddByteOffset(ref MemoryMarshal.GetArrayDataReference(_slots), StripedCounterRegistry.SlotByteOffsetForStackPage(stackPage));
            if (Unsafe.Add(ref slot, 2) == (long)stackPage)
            {
                slot++;
                if (hit) Unsafe.Add(ref slot, 1)++;
                return;
            }
            ClaimAndIncrementSlow(stackPage, hit);
            return;
        }
        IncrementAtomic(hit);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void ClaimAndIncrementSlow(ulong stackPage, bool hit)
    {
        if (IntPtr.Size == 8 && stackPage != 0UL)
        {
            ref long slot = ref Unsafe.AddByteOffset(ref MemoryMarshal.GetArrayDataReference(_slots), StripedCounterRegistry.SlotByteOffsetForStackPage(stackPage));
            ref long ownerRef = ref Unsafe.Add(ref slot, 2);
            long owner = Volatile.Read(ref ownerRef);
            if (owner == 0L)
            {
                owner = Interlocked.CompareExchange(ref ownerRef, (long)stackPage, 0L);
                if (owner == 0L) owner = (long)stackPage;
            }
            if (owner == (long)stackPage)
            {
                slot++;
                if (hit) Unsafe.Add(ref slot, 1)++;
                return;
            }
        }
        IncrementAtomic(hit);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void IncrementAtomic(bool hit)
    {
        Interlocked.Increment(ref _slots[StripedCounterRegistry.OverflowIndex]);
        if (hit) Interlocked.Increment(ref _slots[StripedCounterRegistry.OverflowIndex + 1]);
    }

    public (long First, long Second) ReadBoth()
    {
        long[] slots = _slots;
        long s0 = Volatile.Read(ref slots[StripedCounterRegistry.OverflowIndex]);
        long s1 = Volatile.Read(ref slots[StripedCounterRegistry.OverflowIndex + 1]);
        for (int i = 0; i < StripedCounterRegistry.OverflowIndex; i += StripedCounterRegistry.Stride)
        {
            s0 += Volatile.Read(ref slots[i]);
            s1 += Volatile.Read(ref slots[i + 1]);
        }
        return (s0, s1);
    }
}
