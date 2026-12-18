using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Tedd.DNS.Client;

/// <summary>
/// A counter for many threads, with one slot for each processor. An increment writes only to the slot of the current
/// processor, so threads on different cores do not move one cache line between them. A read adds all slots.
/// </summary>
internal sealed class StripedCounter
{
    /// <summary>Longs between two slots: 128 bytes, two cache lines, also apart for the adjacent line prefetcher.</summary>
    private const int Stride = 16;

    private readonly long[] _slots;
    private readonly int _mask;

    public StripedCounter()
    {
        int count = (int)BitOperations.RoundUpToPowerOf2((uint)Math.Clamp(Environment.ProcessorCount, 1, 1024));
        _mask = count - 1;
        // Slot 0 starts one stride into the array: away from the array header and the object before it.
        _slots = new long[(count + 1) * Stride];
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private ref long Slot()
    {
        nuint index = (nuint)(uint)((Thread.GetCurrentProcessorId() & _mask) + 1) * Stride;
        return ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(_slots), index);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Increment() => Interlocked.Increment(ref Slot());

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void Add(long value) => Interlocked.Add(ref Slot(), value);

    /// <summary>The sum of all slots.</summary>
    public long Read()
    {
        long sum = 0;
        for (int i = Stride; i < _slots.Length; i += Stride) sum += Volatile.Read(ref _slots[i]);
        return sum;
    }

    /// <summary>Returns the sum of all slots and sets them to 0. An increment during the call counts once: now or later.</summary>
    public long Exchange()
    {
        long sum = 0;
        for (int i = Stride; i < _slots.Length; i += Stride) sum += Interlocked.Exchange(ref _slots[i], 0);
        return sum;
    }
}
