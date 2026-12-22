using System.Collections.Concurrent;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Tedd.DNS.Client;

/// <summary>
/// A monotonic counter for many threads with zero per-increment P/Invokes or atomic RMWs on 64-bit runtimes.
/// Each thread claims an exclusive 128-byte-padded slot once for its lifetime and increments it with a plain
/// 64-bit store; overflow threads beyond the slot table fall back to a shared atomic counter.
/// </summary>
internal sealed class StripedCounter
{
    /// <summary>Longs between two slots: 128 bytes (two cache lines), avoiding false sharing and adjacent-line prefetching.</summary>
    private const int Stride = 16;

    private static readonly int s_slotCount = (int)BitOperations.RoundUpToPowerOf2((uint)Math.Clamp(Environment.ProcessorCount * 2, 16, 256));
    private static readonly ConcurrentStack<int> s_freeSlots = new();
    private static int s_nextSlot;

    [ThreadStatic]
    private static int t_slot;

    [ThreadStatic]
    private static ThreadSlotLease? t_lease;

    /// <summary>Returns a thread's exclusive slot index to <see cref="s_freeSlots"/> when the thread exits.</summary>
    private sealed class ThreadSlotLease(int slot)
    {
        ~ThreadSlotLease() => s_freeSlots.Push(slot);
    }

    // Slot 0 is unused padding away from the array header; indices 1.._exclusiveCount are exclusive per-thread slots.
    private readonly long[] _slots;
    private readonly int _exclusiveCount;
    private long _overflow;

    public StripedCounter()
    {
        _exclusiveCount = s_slotCount;
        _slots = new long[(_exclusiveCount + 2) * Stride];
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static int AcquireSlotSlow()
    {
        if (s_freeSlots.TryPop(out int recycled))
        {
            t_slot = recycled;
            t_lease = new ThreadSlotLease(recycled);
            return recycled;
        }
        int allocated = Interlocked.Increment(ref s_nextSlot);
        if (allocated <= s_slotCount)
        {
            t_slot = allocated;
            t_lease = new ThreadSlotLease(allocated);
            return allocated;
        }
        // Beyond fixed table capacity: mark with -1 so this thread uses _overflow without retrying.
        t_slot = -1;
        return -1;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Increment()
    {
        int slot = t_slot;
        if (slot == 0) slot = AcquireSlotSlow();
        if (IntPtr.Size == 8 && (uint)(slot - 1) < (uint)_exclusiveCount)
        {
            ref long target = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(_slots), (nuint)slot * Stride);
            target++;
            return;
        }
        IncrementOverflow(slot);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Add(long value)
    {
        int slot = t_slot;
        if (slot == 0) slot = AcquireSlotSlow();
        if (IntPtr.Size == 8 && (uint)(slot - 1) < (uint)_exclusiveCount)
        {
            ref long target = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(_slots), (nuint)slot * Stride);
            target += value;
            return;
        }
        AddOverflow(slot, value);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void IncrementOverflow(int slot)
    {
        if (IntPtr.Size != 8 && (uint)(slot - 1) < (uint)_exclusiveCount)
            Interlocked.Increment(ref _slots[slot * Stride]);
        else
            Interlocked.Increment(ref _overflow);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void AddOverflow(int slot, long value)
    {
        if (IntPtr.Size != 8 && (uint)(slot - 1) < (uint)_exclusiveCount)
            Interlocked.Add(ref _slots[slot * Stride], value);
        else
            Interlocked.Add(ref _overflow, value);
    }

    /// <summary>The cumulative sum of all slots.</summary>
    public long Read()
    {
        long sum = Volatile.Read(ref _overflow);
        long[] slots = _slots;
        int end = (_exclusiveCount + 1) * Stride;
        for (int i = Stride; i < end; i += Stride)
            sum += Volatile.Read(ref slots[i]);
        return sum;
    }
}
