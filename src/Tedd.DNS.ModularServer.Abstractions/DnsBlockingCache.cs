using System.ComponentModel;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;

namespace Tedd.DNS.Modular;

/// <summary>
/// Lock-free, bounded, zero-GC-reference 2-generation lookup cache for DNS blocking scripts:
/// maps client addresses to canonical group-set IDs, caches <c>(GroupSetId, QuestionNameWire)</c>
/// verdicts, and writes blocked wire responses directly on cache hits.
/// </summary>
/// <remarks>
/// Lives in the compiled server assembly so hot lookups benefit from <see cref="SkipLocalsInitAttribute"/>,
/// Tier 1 Dynamic PGO, and direct by-reference access to <see cref="DnsScriptRequest"/> wire buffers.
/// Readers take no locks; writers synchronize via private <see cref="Lock"/> instances and publish
/// append-only slots via release <see cref="Volatile.Write(ref uint, uint)"/>.
/// </remarks>
[EditorBrowsable(EditorBrowsableState.Advanced)]
public sealed class DnsBlockingCache
{
    private const int MaxResolvedSlots = 131_072;
    private const int MaxVerdictSlots = 131_072;

    /// <summary>Blocking response modes matching <c>blocking.cs</c>.</summary>
    public const byte ModeNull = 0;
    public const byte ModeIp = 1;
    public const byte ModeNxDomain = 2;
    public const byte ModeNoData = 3;

    [StructLayout(LayoutKind.Sequential)]
    private struct ResolvedSlot
    {
        public uint Hash; // 0 = empty; published last via Volatile.Write.
        public int GroupSetId;
        public NetAddress Address;
    }

    private sealed class ResolvedGeneration
    {
        public readonly ResolvedSlot[] Slots;
        public readonly int Mask;
        public readonly int MaxCount;
        public int Count;

        public ResolvedGeneration(int capacity)
        {
            Slots = new ResolvedSlot[capacity];
            Mask = capacity - 1;
            MaxCount = capacity >> 1;
        }

        [SkipLocalsInit]
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public bool TryGet(uint hash, in NetAddress address, out int groupSetId)
        {
            ref ResolvedSlot baseRef = ref MemoryMarshal.GetArrayDataReference(Slots);
            int mask = Mask;
            int idx = (int)hash & mask;
            while (true)
            {
                ref ResolvedSlot s = ref Unsafe.Add(ref baseRef, (nuint)idx);
                uint h = Volatile.Read(ref s.Hash);
                if (h == 0)
                {
                    groupSetId = 0;
                    return false;
                }
                if (h == hash && s.Address.Equals(in address))
                {
                    groupSetId = s.GroupSetId;
                    return true;
                }
                idx = (idx + 1) & mask;
            }
        }

        public void InsertUniqueLocked(uint hash, in NetAddress address, int groupSetId)
        {
            ResolvedSlot[] slots = Slots;
            int mask = Mask;
            int idx = (int)hash & mask;
            while (slots[idx].Hash != 0) idx = (idx + 1) & mask;
            ref ResolvedSlot s = ref slots[idx];
            s.GroupSetId = groupSetId;
            s.Address = address;
            Volatile.Write(ref s.Hash, hash);
            Count++;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct VerdictSlot
    {
        public uint Hash; // 0 = empty; published last via Volatile.Write.
        public int Offset; // Byte offset in VerdictGeneration.Bytes.
        public int GroupAndLen; // (GroupSetId << 8) | NameLength
        public DnsQueryStatus Verdict; // Unknown (0) = allowed; otherwise blocked status.
    }

    private sealed class VerdictGeneration
    {
        public readonly VerdictSlot[] Slots;
        public readonly byte[] Bytes;
        public readonly int Mask;
        public readonly int MaxCount;
        public int Count;
        public int BytePos;

        public VerdictGeneration(int slotCapacity)
        {
            Slots = new VerdictSlot[slotCapacity];
            Bytes = GC.AllocateUninitializedArray<byte>(slotCapacity * 16);
            Mask = slotCapacity - 1;
            MaxCount = slotCapacity >> 1;
        }

        [SkipLocalsInit]
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public bool TryGet(uint hash, int groupAndLen, ref byte wireRef, int wireLen, out DnsQueryStatus verdict)
        {
            ref VerdictSlot s = ref Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(Slots), (nuint)((int)hash & Mask));
            uint h = Volatile.Read(ref s.Hash);
            if (h == hash && s.GroupAndLen == groupAndLen)
            {
                ref byte slabRef = ref MemoryMarshal.GetArrayDataReference(Bytes);
                if (FastEquals(ref Unsafe.Add(ref slabRef, (nuint)s.Offset), ref wireRef, wireLen))
                {
                    verdict = s.Verdict;
                    return true;
                }
            }
            if (h == 0)
            {
                verdict = DnsQueryStatus.Unknown;
                return false;
            }
            return TryGetCollisionSlow(hash, groupAndLen, ref wireRef, wireLen, out verdict);
        }

        [SkipLocalsInit]
        [MethodImpl(MethodImplOptions.NoInlining)]
        private bool TryGetCollisionSlow(uint hash, int groupAndLen, ref byte wireRef, int wireLen, out DnsQueryStatus verdict)
        {
            ref VerdictSlot baseRef = ref MemoryMarshal.GetArrayDataReference(Slots);
            ref byte slabRef = ref MemoryMarshal.GetArrayDataReference(Bytes);
            int mask = Mask;
            int idx = ((int)hash + 1) & mask;
            while (true)
            {
                ref VerdictSlot s = ref Unsafe.Add(ref baseRef, (nuint)idx);
                uint h = Volatile.Read(ref s.Hash);
                if (h == 0)
                {
                    verdict = DnsQueryStatus.Unknown;
                    return false;
                }
                if (h == hash && s.GroupAndLen == groupAndLen)
                {
                    if (FastEquals(ref Unsafe.Add(ref slabRef, (nuint)s.Offset), ref wireRef, wireLen))
                    {
                        verdict = s.Verdict;
                        return true;
                    }
                }
                idx = (idx + 1) & mask;
            }
        }

        public void InsertUniqueLocked(uint hash, int groupAndLen, ReadOnlySpan<byte> wire, DnsQueryStatus verdict)
        {
            int offset = BytePos;
            wire.CopyTo(Bytes.AsSpan(offset));
            BytePos = offset + wire.Length;

            VerdictSlot[] slots = Slots;
            int mask = Mask;
            int idx = (int)hash & mask;
            while (slots[idx].Hash != 0) idx = (idx + 1) & mask;
            ref VerdictSlot s = ref slots[idx];
            s.Offset = offset;
            s.GroupAndLen = groupAndLen;
            s.Verdict = verdict;
            Volatile.Write(ref s.Hash, hash);
            Count++;
        }
    }

    // Instance hash seeds avoid static constructor checks on hot lookup paths.
    private readonly ulong _hashSeed;
    private readonly ulong _hashSeed2;
    private readonly Dictionary<NetAddress, int>? _hosts;
    private readonly (NetAddress Network, int Prefix, int GroupSetId)[] _networks;
    private readonly int _defaultGroupSetId;
    private readonly Lock? _resolvedWriteLock;
    private volatile ResolvedGeneration? _resolvedCurrent;
    private volatile ResolvedGeneration? _resolvedPrevious;

    private readonly Lock _verdictWriteLock = new();
    private volatile VerdictGeneration _verdictsCurrent = new(256);
    private volatile VerdictGeneration? _verdictsPrevious;
    private int _verdictEpoch;

    private NetAddress _replyV4;
    private NetAddress _replyV6;
    private uint _replyTtl;
    private byte _replyMode;

    /// <summary>Creates a cache for one compiled client/group table and reply configuration.</summary>
    public DnsBlockingCache(
        Dictionary<NetAddress, int>? hosts,
        (NetAddress Network, int Prefix, int GroupSetId)[] networks,
        int defaultGroupSetId,
        byte replyMode = ModeNull,
        NetAddress replyV4 = default,
        NetAddress replyV6 = default,
        uint replyTtl = 2)
    {
        _hashSeed = (ulong)Random.Shared.NextInt64();
        _hashSeed2 = (ulong)Random.Shared.NextInt64();
        _hosts = hosts is { Count: > 0 } ? hosts : null;
        _networks = networks;
        _defaultGroupSetId = defaultGroupSetId;
        if (networks.Length > 0)
        {
            _resolvedWriteLock = new Lock();
            _resolvedCurrent = new ResolvedGeneration(256);
        }
        ConfigureReply(replyMode, replyV4, replyV6, replyTtl);
    }

    /// <summary>Updates the blocked-response settings without clearing cached verdicts.</summary>
    public void ConfigureReply(byte mode, NetAddress replyV4, NetAddress replyV6, uint ttl)
    {
        _replyV4 = replyV4;
        _replyV6 = replyV6;
        _replyTtl = ttl;
        Volatile.Write(ref _replyMode, mode);
    }

    /// <summary>Atomically clears cached verdicts so concurrent in-flight evaluations cannot poison the fresh cache.</summary>
    public void ClearVerdicts()
    {
        lock (_verdictWriteLock)
        {
            Volatile.Write(ref _verdictEpoch, _verdictEpoch + 1);
            _verdictsPrevious = null;
            _verdictsCurrent = new VerdictGeneration(256);
        }
    }

    /// <summary>
    /// Fast-path lookup and blocked-response writer. Returns <see langword="true"/> when the request is completely handled
    /// (allowed, no question/groups, or blocked response already written to <paramref name="response"/>), or
    /// <see langword="false"/> on a verdict cache miss.
    /// </summary>
    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.NoInlining)]
    public bool TryHandle(DnsScriptRequest request, DnsScriptResponse response)
    {
        int wireLen = request.QuestionNameWireLength;
        if (wireLen <= 1) return true;

        int groupSetId = ResolveGroupSetId(in request.RemoteAddressRef);
        if (groupSetId == 0) return true;

        int groupAndLen = (groupSetId << 8) | wireLen;
        ref byte wireRef = ref request.QuestionNameWireRef;
        uint hash = HashWire(groupAndLen, ref wireRef, wireLen);

        if (!_verdictsCurrent.TryGet(hash, groupAndLen, ref wireRef, wireLen, out DnsQueryStatus verdict))
        {
            if (!TryGetPreviousVerdictSlow(hash, groupAndLen, ref wireRef, wireLen, out verdict))
                return false;
        }

        if (verdict == DnsQueryStatus.Unknown) return true;
        WriteBlockedFast(request, response, verdict);
        return true;
    }

    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private void WriteBlockedFast(DnsScriptRequest request, DnsScriptResponse response, DnsQueryStatus verdict)
    {
        byte mode = _replyMode;
        if (mode <= ModeIp)
        {
            int qEnd = request.SimpleQuestionEnd;
            DnsRecordType qType = request.QuestionType;
            if (qEnd > 0 && (qType == DnsRecordType.A || qType == DnsRecordType.AAAA))
            {
                ref readonly NetAddress replyAddr = ref (qType == DnsRecordType.A ? ref _replyV4 : ref _replyV6);
                int written = DnsResponses.WriteSingleAddressFast(request.BufferSpan, response.Buffer.Span, qEnd, request.Header.RawFlags, in replyAddr, _replyTtl);
                if (written > 0)
                {
                    response.SetFastResult(written, verdict);
                    return;
                }
            }
            WriteBlockedAddressSlow(request, response, verdict);
            return;
        }

        WriteBlockedOtherModeSlow(response, mode, verdict);
    }

    /// <summary>Captures group set, hash, and verdict epoch on the cold cache-miss path.</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    public bool BeginMiss(DnsScriptRequest request, out int groupSetId, out uint hash, out int groupAndLen, out int verdictEpoch)
    {
        int wireLen = request.QuestionNameWireLength;
        if (wireLen <= 1)
        {
            groupSetId = 0;
            hash = 0;
            groupAndLen = 0;
            verdictEpoch = 0;
            return false;
        }

        groupSetId = ResolveGroupSetId(in request.RemoteAddressRef);
        if (groupSetId == 0)
        {
            hash = 0;
            groupAndLen = 0;
            verdictEpoch = 0;
            return false;
        }

        verdictEpoch = Volatile.Read(ref _verdictEpoch);
        groupAndLen = (groupSetId << 8) | wireLen;
        hash = HashWire(groupAndLen, ref request.QuestionNameWireRef, wireLen);
        return true;
    }

    /// <summary>Stores a newly evaluated verdict (if the cache epoch has not advanced) and writes a blocked response if needed.</summary>
    [MethodImpl(MethodImplOptions.NoInlining)]
    public void CompleteMiss(int verdictEpoch, uint hash, int groupAndLen, DnsScriptRequest request, DnsScriptResponse response, DnsQueryStatus verdict)
    {
        StoreVerdictLocked(verdictEpoch, hash, groupAndLen, request.QuestionNameWire, verdict);
        if (verdict == DnsQueryStatus.Unknown) return;
        byte mode = Volatile.Read(ref _replyMode);
        if (mode <= ModeIp) WriteBlockedAddressSlow(request, response, verdict);
        else WriteBlockedOtherModeSlow(response, mode, verdict);
    }

    private void StoreVerdictLocked(int verdictEpoch, uint hash, int groupAndLen, ReadOnlySpan<byte> wire, DnsQueryStatus verdict)
    {
        lock (_verdictWriteLock)
        {
            if (_verdictEpoch != verdictEpoch) return;
            VerdictGeneration cur = _verdictsCurrent;
            if (cur.TryGet(hash, groupAndLen, ref MemoryMarshal.GetReference(wire), wire.Length, out _)) return;
            if (cur.Count >= cur.MaxCount || cur.BytePos + wire.Length > cur.Bytes.Length)
            {
                if (cur.Slots.Length < MaxVerdictSlots)
                {
                    int nextCap = Math.Min(cur.Slots.Length * 4, MaxVerdictSlots);
                    var grown = new VerdictGeneration(nextCap);
                    VerdictSlot[] oldSlots = cur.Slots;
                    byte[] oldBytes = cur.Bytes;
                    for (int i = 0; i < oldSlots.Length; i++)
                    {
                        ref VerdictSlot os = ref oldSlots[i];
                        uint h = os.Hash;
                        if (h != 0) grown.InsertUniqueLocked(h, os.GroupAndLen, oldBytes.AsSpan(os.Offset, os.GroupAndLen & 0xFF), os.Verdict);
                    }
                    cur = grown;
                    _verdictsCurrent = cur;
                }
                else
                {
                    _verdictsPrevious = cur;
                    cur = new VerdictGeneration(MaxVerdictSlots);
                    _verdictsCurrent = cur;
                }
            }
            cur.InsertUniqueLocked(hash, groupAndLen, wire, verdict);
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private bool TryGetPreviousVerdictSlow(uint hash, int groupAndLen, ref byte wireRef, int wireLen, out DnsQueryStatus verdict)
    {
        VerdictGeneration? prev = _verdictsPrevious;
        if (prev is not null) return prev.TryGet(hash, groupAndLen, ref wireRef, wireLen, out verdict);
        verdict = DnsQueryStatus.Unknown;
        return false;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void WriteBlockedAddressSlow(DnsScriptRequest request, DnsScriptResponse response, DnsQueryStatus verdict)
    {
        response.SetAddress(request.QuestionType == DnsRecordType.AAAA ? _replyV6 : _replyV4, _replyTtl, verdict);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void WriteBlockedOtherModeSlow(DnsScriptResponse response, byte mode, DnsQueryStatus verdict)
    {
        if (mode == ModeNxDomain) response.SetNxDomain(verdict);
        else response.SetEmpty(DnsResponseCode.NoError, verdict);
    }

    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private int ResolveGroupSetId(in NetAddress client)
    {
        Dictionary<NetAddress, int>? hosts = _hosts;
        if (hosts is not null && TryResolveHostSlow(hosts, in client, out int hostGroupSetId)) return hostGroupSetId;
        ResolvedGeneration? cur = _resolvedCurrent;
        if (cur is null) return _defaultGroupSetId;

        uint hash = client.ComputeHash(_hashSeed);
        if (cur.TryGet(hash, in client, out int cached)) return cached;
        return ResolveNetworkSlow(hash, in client);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static bool TryResolveHostSlow(Dictionary<NetAddress, int> hosts, in NetAddress client, out int groupSetId) =>
        hosts.TryGetValue(client, out groupSetId);

    [MethodImpl(MethodImplOptions.NoInlining)]
    private int ResolveNetworkSlow(uint hash, in NetAddress client)
    {
        ResolvedGeneration? prev = _resolvedPrevious;
        if (prev is not null && prev.TryGet(hash, in client, out int prevCached)) return prevCached;

        int groupSetId = _defaultGroupSetId;
        foreach ((NetAddress network, int prefix, int netGroupSetId) in _networks)
        {
            if (client.IsInSubnet(network, prefix))
            {
                groupSetId = netGroupSetId;
                break;
            }
        }

        if (_resolvedWriteLock is { } writeLock)
        {
            lock (writeLock)
            {
                ResolvedGeneration cur = _resolvedCurrent!;
                if (cur.TryGet(hash, in client, out _)) return groupSetId;
                if (cur.Count >= cur.MaxCount)
                {
                    if (cur.Slots.Length < MaxResolvedSlots)
                    {
                        var grown = new ResolvedGeneration(Math.Min(cur.Slots.Length * 4, MaxResolvedSlots));
                        ResolvedSlot[] old = cur.Slots;
                        for (int i = 0; i < old.Length; i++)
                        {
                            uint h = old[i].Hash;
                            if (h != 0) grown.InsertUniqueLocked(h, in old[i].Address, old[i].GroupSetId);
                        }
                        cur = grown;
                        _resolvedCurrent = cur;
                    }
                    else
                    {
                        _resolvedPrevious = cur;
                        cur = new ResolvedGeneration(MaxResolvedSlots);
                        _resolvedCurrent = cur;
                    }
                }
                cur.InsertUniqueLocked(hash, in client, groupSetId);
            }
        }
        return groupSetId;
    }

    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private uint HashWire(int groupAndLen, ref byte p, int len)
    {
        if (Sse42.X64.IsSupported)
        {
            // Hash wire bytes before folding groupAndLen so OOO execution overlaps CRC32 with client group lookup.
            ulong c0 = _hashSeed;
            if (len >= 16)
            {
                ulong c1 = _hashSeed2;
                nuint nLen = (nuint)len;
                if (nLen <= 32)
                {
                    c0 = Sse42.X64.Crc32(c0, Unsafe.ReadUnaligned<ulong>(ref p));
                    c1 = Sse42.X64.Crc32(c1, Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref p, 8)));
                    if (nLen > 16)
                    {
                        c0 = Sse42.X64.Crc32(c0, Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref p, nLen - 16)));
                        c1 = Sse42.X64.Crc32(c1, Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref p, nLen - 8)));
                    }
                }
                else
                {
                    nuint i = 0;
                    nuint end = nLen - 16;
                    for (; i <= end; i += 16)
                    {
                        c0 = Sse42.X64.Crc32(c0, Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref p, i)));
                        c1 = Sse42.X64.Crc32(c1, Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref p, i + 8)));
                    }
                    if (i < nLen)
                    {
                        c0 = Sse42.X64.Crc32(c0, Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref p, end)));
                        c1 = Sse42.X64.Crc32(c1, Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref p, nLen - 8)));
                    }
                }
                ulong combined = Sse42.X64.Crc32(Sse42.X64.Crc32(c0, c1), (uint)groupAndLen);
                uint r16 = (uint)combined;
                return r16 == 0 ? 1u : r16;
            }
            c0 = Sse42.X64.Crc32(c0, (uint)groupAndLen);
            if (len >= 8)
            {
                c0 = Sse42.X64.Crc32(c0, Unsafe.ReadUnaligned<ulong>(ref p));
                c0 = Sse42.X64.Crc32(c0, Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref p, len - 8)));
                uint r8 = (uint)c0;
                return r8 == 0 ? 1u : r8;
            }
            if (len >= 4)
            {
                c0 = Sse42.Crc32((uint)c0, Unsafe.ReadUnaligned<uint>(ref p));
                c0 = Sse42.Crc32((uint)c0, Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref p, len - 4)));
            }
            else
            {
                for (int i = 0; i < len; i++) c0 = Sse42.Crc32((uint)c0, Unsafe.Add(ref p, i));
            }
            uint r = (uint)c0;
            return r == 0 ? 1u : r;
        }

        const ulong K1 = 0x9E3779B97F4A7C15UL, K2 = 0xC2B2AE3D27D4EB4FUL;
        ulong h = _hashSeed ^ ((ulong)(uint)groupAndLen * K1);
        int j = 0;
        for (; j <= len - 8; j += 8)
            h = BitOperations.RotateLeft((h ^ Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref p, j))) * K1, 29);
        if (j < len)
        {
            ulong v;
            if (len >= 8) v = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref p, len - 8));
            else if (len >= 4) v = Unsafe.ReadUnaligned<uint>(ref p) | ((ulong)Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref p, len - 4)) << 32);
            else
            {
                v = p;
                if (len > 1) v |= (ulong)Unsafe.Add(ref p, 1) << 8;
                if (len > 2) v |= (ulong)Unsafe.Add(ref p, 2) << 16;
            }
            h = BitOperations.RotateLeft((h ^ v) * K1, 29);
        }
        h ^= h >> 32;
        h *= K2;
        uint res = (uint)(h ^ (h >> 29));
        return res == 0 ? 1u : res;
    }

    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool FastEquals(ref byte a, ref byte b, int len)
    {
        if (Vector256.IsHardwareAccelerated && len >= 32)
        {
            if (len <= 64)
            {
                Vector256<byte> va0 = Vector256.LoadUnsafe(ref a);
                Vector256<byte> vb0 = Vector256.LoadUnsafe(ref b);
                Vector256<byte> va1 = Vector256.LoadUnsafe(ref a, (nuint)(len - 32));
                Vector256<byte> vb1 = Vector256.LoadUnsafe(ref b, (nuint)(len - 32));
                return ((va0 ^ vb0) | (va1 ^ vb1)) == Vector256<byte>.Zero;
            }
            return FastEqualsSlow(ref a, ref b, len);
        }
        if (Vector128.IsHardwareAccelerated && len >= 16)
        {
            if (len <= 32)
            {
                Vector128<byte> va0 = Vector128.LoadUnsafe(ref a);
                Vector128<byte> vb0 = Vector128.LoadUnsafe(ref b);
                Vector128<byte> va1 = Vector128.LoadUnsafe(ref a, (nuint)(len - 16));
                Vector128<byte> vb1 = Vector128.LoadUnsafe(ref b, (nuint)(len - 16));
                return ((va0 ^ vb0) | (va1 ^ vb1)) == Vector128<byte>.Zero;
            }
            return FastEqualsSlow(ref a, ref b, len);
        }
        if (len >= 8)
        {
            ulong d0 = Unsafe.ReadUnaligned<ulong>(ref a) ^ Unsafe.ReadUnaligned<ulong>(ref b);
            ulong d1 = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref a, len - 8)) ^ Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref b, len - 8));
            return (d0 | d1) == 0;
        }
        if (len >= 4)
        {
            uint d0 = Unsafe.ReadUnaligned<uint>(ref a) ^ Unsafe.ReadUnaligned<uint>(ref b);
            uint d1 = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref a, len - 4)) ^ Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref b, len - 4));
            return (d0 | d1) == 0;
        }
        for (int i = 0; i < len; i++)
            if (Unsafe.Add(ref a, i) != Unsafe.Add(ref b, i)) return false;
        return true;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static bool FastEqualsSlow(ref byte a, ref byte b, int len) =>
        MemoryMarshal.CreateReadOnlySpan(ref a, len).SequenceEqual(MemoryMarshal.CreateReadOnlySpan(ref b, len));
}
