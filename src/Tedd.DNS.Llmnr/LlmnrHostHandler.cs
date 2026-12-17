using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace Tedd.DNS.Llmnr;

/// <summary>
/// Allocation-free, lock-free-on-read LLMNR responder for a set of local host names and IP addresses.
/// Answers A, AAAA, ANY, and (when <see cref="AutoReverse"/> is enabled) PTR reverse lookups in O(1) time.
/// </summary>
public sealed class LlmnrHostHandler : ILlmnrRequestHandler
{
    private readonly Lock _writeLock = new();
    private readonly Dictionary<string, HostRecord> _hosts = new(StringComparer.OrdinalIgnoreCase);
    private volatile Snapshot _snapshot = Snapshot.Empty;

    /// <summary>
    /// When true (default), automatically answers PTR reverse queries (<c>in-addr.arpa</c> and <c>ip6.arpa</c>)
    /// for all registered hosts.
    /// </summary>
    public bool AutoReverse { get; set; } = true;

    /// <summary>Optional callback invoked when a conflict-notification query (C=1) is received for a registered host.</summary>
    public Action<LlmnrRequestContext, DnsName>? OnConflict { get; set; }

    /// <summary>Registers a host name with a single IPv4 or IPv6 address.</summary>
    public LlmnrHostHandler AddHost(string name, IPAddress address, uint ttl = LlmnrConstants.DefaultTtl)
    {
        ArgumentNullException.ThrowIfNull(address);
        return AddHost(name, [address], ttl);
    }

    /// <summary>Registers a host name with one or more IPv4/IPv6 addresses.</summary>
    public LlmnrHostHandler AddHost(string name, IEnumerable<IPAddress> addresses, uint ttl = LlmnrConstants.DefaultTtl)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentNullException.ThrowIfNull(addresses);

        DnsName dnsName = DnsName.Parse(name.Trim().TrimEnd('.'));
        DnsName lowerName = dnsName.ToLowerInvariant();
        string key = lowerName.ToString(trailingDot: false);
        var ipv4 = new List<byte[]>();
        var ipv6 = new List<byte[]>();
        var reverse = new List<byte[]>();

        foreach (IPAddress raw in addresses)
        {
            if (raw is null) continue;
            IPAddress address = raw.IsIPv4MappedToIPv6 ? raw.MapToIPv4() : raw;
            if (address.AddressFamily == AddressFamily.InterNetwork)
            {
                ipv4.Add(address.GetAddressBytes());
                reverse.Add(LlmnrMessage.GetReverseName(address).ToLowerInvariant().Wire.ToArray());
            }
            else if (address.AddressFamily == AddressFamily.InterNetworkV6)
            {
                ipv6.Add(address.GetAddressBytes());
                reverse.Add(LlmnrMessage.GetReverseName(address).ToLowerInvariant().Wire.ToArray());
            }
        }

        lock (_writeLock)
        {
            _hosts[key] = new HostRecord(dnsName, lowerName.Wire.ToArray(), [.. ipv4], [.. ipv6], [.. reverse], ttl);
            RebuildSnapshotLocked();
        }
        return this;
    }

    /// <summary>Removes a registered host name.</summary>
    public bool RemoveHost(string name)
    {
        if (string.IsNullOrWhiteSpace(name)) return false;
        string key = name.Trim().TrimEnd('.').ToLowerInvariant();
        lock (_writeLock)
        {
            if (!_hosts.Remove(key)) return false;
            RebuildSnapshotLocked();
            return true;
        }
    }

    /// <summary>Removes all registered hosts.</summary>
    public void Clear()
    {
        lock (_writeLock)
        {
            _hosts.Clear();
            _snapshot = Snapshot.Empty;
        }
    }

    private void RebuildSnapshotLocked()
    {
        var hostsByName = new Dictionary<byte[], HostRecord>(_hosts.Count, WireNameComparer.Instance);
        var reverseBuckets = new Dictionary<byte[], List<ReverseEntry>>(WireNameComparer.Instance);

        foreach (HostRecord host in _hosts.Values)
        {
            hostsByName[host.LowerWireName] = host;
            foreach (byte[] revWire in host.ReverseWires)
            {
                if (!reverseBuckets.TryGetValue(revWire, out List<ReverseEntry>? list))
                {
                    list = [];
                    reverseBuckets[revWire] = list;
                }
                list.Add(new ReverseEntry(host.LowerWireName, host.Ttl));
            }
        }

        var reverseByName = new Dictionary<byte[], ReverseEntry[]>(reverseBuckets.Count, WireNameComparer.Instance);
        foreach (KeyValuePair<byte[], List<ReverseEntry>> kvp in reverseBuckets)
            reverseByName[kvp.Key] = [.. kvp.Value];

        _snapshot = new Snapshot(hostsByName, reverseByName);
    }

    public ValueTask<int> HandleAsync(LlmnrRequestContext context, Memory<byte> request, Memory<byte> response, CancellationToken cancellationToken)
    {
        Snapshot snap = _snapshot;
        if (snap.HostsByName.Count == 0) return ValueTask.FromResult(0);

        ReadOnlySpan<byte> reqSpan = request.Span;
        if (reqSpan.Length < LlmnrHeader.Size + 5) return ValueTask.FromResult(0);

        // Fast path: scan uncompressed question name directly at offset 12 (zero copy, zero stackalloc).
        if (!TryScanUncompressedName(reqSpan, LlmnrHeader.Size, out int qEnd))
            return ValueTask.FromResult(HandleCompressedFallback(snap, context, reqSpan, response.Span));

        if ((uint)(qEnd + 4) > (uint)reqSpan.Length)
            return ValueTask.FromResult(0);

        ReadOnlySpan<byte> qWireName = reqSpan.Slice(LlmnrHeader.Size, qEnd - LlmnrHeader.Size);
        DnsRecordType qType = (DnsRecordType)BinaryPrimitives.ReadUInt16BigEndian(reqSpan.Slice(qEnd));
        DnsClass qClass = (DnsClass)BinaryPrimitives.ReadUInt16BigEndian(reqSpan.Slice(qEnd + 2));
        return ValueTask.FromResult(Dispatch(snap, context, qWireName, qType, qClass, response.Span));
    }

    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private int HandleCompressedFallback(Snapshot snap, LlmnrRequestContext context, ReadOnlySpan<byte> reqSpan, Span<byte> respSpan)
    {
        Span<byte> decompressed = stackalloc byte[DnsName.MaxWireLength];
        if (!DnsNameWire.TryRead(reqSpan, LlmnrHeader.Size, decompressed, out int written, out int qEnd))
            return 0;
        if ((uint)(qEnd + 4) > (uint)reqSpan.Length)
            return 0;

        DnsRecordType qType = (DnsRecordType)BinaryPrimitives.ReadUInt16BigEndian(reqSpan.Slice(qEnd));
        DnsClass qClass = (DnsClass)BinaryPrimitives.ReadUInt16BigEndian(reqSpan.Slice(qEnd + 2));
        return Dispatch(snap, context, decompressed[..written], qType, qClass, respSpan);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private int Dispatch(Snapshot snap, LlmnrRequestContext context, ReadOnlySpan<byte> qWireName, DnsRecordType qType, DnsClass qClass, Span<byte> respSpan)
    {
        if (qClass is not (DnsClass.IN or DnsClass.Any))
            return 0;

        // RFC 4795 §4.2: a query with C=1 is a conflict notification, not a request for an answer.
        if (context.Header.IsConflict)
        {
            if (OnConflict is { } callback && snap.HostsByName.GetAlternateLookup<ReadOnlySpan<byte>>().TryGetValue(qWireName, out HostRecord? conflictHost))
                callback(context, conflictHost.Name);
            return 0;
        }

        // [ALG-05] PTR queries target reverse names; check ReverseByName first to avoid a wasted HostsByName hash/lookup.
        if (qType == DnsRecordType.PTR && AutoReverse && snap.ReverseByName.Count > 0)
        {
            if (snap.ReverseByName.GetAlternateLookup<ReadOnlySpan<byte>>().TryGetValue(qWireName, out ReverseEntry[]? ptrEntries))
                return WriteReverseResponse(respSpan, context.Header, qWireName, qType, qClass, ptrEntries);
        }

        // O(1) forward lookup.
        if (snap.HostsByName.GetAlternateLookup<ReadOnlySpan<byte>>().TryGetValue(qWireName, out HostRecord? host))
            return WriteForwardResponse(respSpan, context.Header, qWireName, qType, qClass, host);

        // Reverse lookup for ANY queries.
        if (qType == DnsRecordType.ANY && AutoReverse && snap.ReverseByName.Count > 0)
        {
            if (snap.ReverseByName.GetAlternateLookup<ReadOnlySpan<byte>>().TryGetValue(qWireName, out ReverseEntry[]? anyEntries))
                return WriteReverseResponse(respSpan, context.Header, qWireName, qType, qClass, anyEntries);
        }

        return 0;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool TryScanUncompressedName(ReadOnlySpan<byte> message, int offset, out int endOffset)
    {
        int pos = offset;
        int len = message.Length;
        while ((uint)pos < (uint)len)
        {
            byte labelLen = message[pos++];
            if (labelLen == 0)
            {
                endOffset = pos;
                return (pos - offset) <= DnsName.MaxWireLength;
            }
            if (labelLen > 63)
            {
                endOffset = 0;
                return false;
            }
            pos += labelLen;
        }
        endOffset = 0;
        return false;
    }

    private static int WriteForwardResponse(Span<byte> dest, LlmnrHeader requestHeader, ReadOnlySpan<byte> qWireName, DnsRecordType qType, DnsClass qClass, HostRecord host)
    {
        int headerAndQuestion = LlmnrHeader.Size + qWireName.Length + 4;
        if ((uint)headerAndQuestion > (uint)dest.Length)
            return 0;

        // Write question section (uncompressed at offset 12, so answer records can point to 0xC00C).
        qWireName.CopyTo(dest.Slice(LlmnrHeader.Size));
        int pos = LlmnrHeader.Size + qWireName.Length;
        BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(pos), (ushort)qType);
        BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(pos + 2), (ushort)qClass);
        pos += 4;

        ushort answerCount = 0;
        bool truncated = false;
        uint ttl = host.Ttl;

        if (qType is DnsRecordType.A or DnsRecordType.ANY)
        {
            foreach (byte[] addr in host.IPv4)
            {
                if ((uint)(pos + 16) > (uint)dest.Length) { truncated = true; break; }
                BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(pos), 0xC00C);
                BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(pos + 2), (ushort)DnsRecordType.A);
                BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(pos + 4), (ushort)DnsClass.IN);
                BinaryPrimitives.WriteUInt32BigEndian(dest.Slice(pos + 6), ttl);
                BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(pos + 10), 4);
                addr.AsSpan().CopyTo(dest.Slice(pos + 12));
                pos += 16;
                answerCount++;
            }
        }

        if (!truncated && qType is DnsRecordType.AAAA or DnsRecordType.ANY)
        {
            foreach (byte[] addr in host.IPv6)
            {
                if ((uint)(pos + 28) > (uint)dest.Length) { truncated = true; break; }
                BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(pos), 0xC00C);
                BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(pos + 2), (ushort)DnsRecordType.AAAA);
                BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(pos + 4), (ushort)DnsClass.IN);
                BinaryPrimitives.WriteUInt32BigEndian(dest.Slice(pos + 6), ttl);
                BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(pos + 10), 16);
                addr.AsSpan().CopyTo(dest.Slice(pos + 12));
                pos += 28;
                answerCount++;
            }
        }

        ushort flags = (ushort)(LlmnrHeaderFlags.Response | (truncated ? LlmnrHeaderFlags.Truncated : LlmnrHeaderFlags.None));
        BinaryPrimitives.WriteUInt16BigEndian(dest, requestHeader.Id);
        BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(2), flags);
        BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(4), 1);
        BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(6), answerCount);
        BinaryPrimitives.WriteUInt32BigEndian(dest.Slice(8), 0);
        return pos;
    }

    private static int WriteReverseResponse(Span<byte> dest, LlmnrHeader requestHeader, ReadOnlySpan<byte> qWireName, DnsRecordType qType, DnsClass qClass, ReverseEntry[] entries)
    {
        int headerAndQuestion = LlmnrHeader.Size + qWireName.Length + 4;
        if ((uint)headerAndQuestion > (uint)dest.Length)
            return 0;

        qWireName.CopyTo(dest.Slice(LlmnrHeader.Size));
        int pos = LlmnrHeader.Size + qWireName.Length;
        BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(pos), (ushort)qType);
        BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(pos + 2), (ushort)qClass);
        pos += 4;

        ushort answerCount = 0;
        bool truncated = false;

        foreach (ReverseEntry entry in entries)
        {
            int rrLen = 12 + entry.TargetWire.Length;
            if ((uint)(pos + rrLen) > (uint)dest.Length) { truncated = true; break; }
            BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(pos), 0xC00C);
            BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(pos + 2), (ushort)DnsRecordType.PTR);
            BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(pos + 4), (ushort)DnsClass.IN);
            BinaryPrimitives.WriteUInt32BigEndian(dest.Slice(pos + 6), entry.Ttl);
            BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(pos + 10), (ushort)entry.TargetWire.Length);
            entry.TargetWire.AsSpan().CopyTo(dest.Slice(pos + 12));
            pos += rrLen;
            answerCount++;
        }

        ushort flags = (ushort)(LlmnrHeaderFlags.Response | (truncated ? LlmnrHeaderFlags.Truncated : LlmnrHeaderFlags.None));
        BinaryPrimitives.WriteUInt16BigEndian(dest, requestHeader.Id);
        BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(2), flags);
        BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(4), 1);
        BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(6), answerCount);
        BinaryPrimitives.WriteUInt32BigEndian(dest.Slice(8), 0);
        return pos;
    }

    private sealed class WireNameComparer : IEqualityComparer<byte[]>, IAlternateEqualityComparer<ReadOnlySpan<byte>, byte[]>
    {
        public static readonly WireNameComparer Instance = new();

        public bool Equals(byte[]? x, byte[]? y)
        {
            if (ReferenceEquals(x, y)) return true;
            if (x is null || y is null) return false;
            return Equals(x.AsSpan(), y);
        }

        public int GetHashCode(byte[] obj) => GetHashCode(obj.AsSpan());

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public bool Equals(ReadOnlySpan<byte> alternate, byte[] other)
            => Ascii.EqualsIgnoreCase(alternate, other);

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public int GetHashCode(ReadOnlySpan<byte> alternate)
        {
            // Setting bit 5 (0x20) on every byte preserves case-insensitive equality (ToLowerAscii(a)==ToLowerAscii(b) => (a|0x20)==(b|0x20))
            // while allowing branchless 8-byte SWAR hashing.
            const ulong LowerMask = 0x2020_2020_2020_2020UL;
            const ulong Prime = 0x9E37_79B9_7F4A_7C15UL;

            ref byte p = ref MemoryMarshal.GetReference(alternate);
            nuint len = (nuint)alternate.Length;
            ulong hash = 0xCBF2_9CE4_8422_2325UL ^ len;
            nuint i = 0;

            while (i + 8 <= len)
            {
                ulong word = Unsafe.ReadUnaligned<ulong>(ref Unsafe.Add(ref p, i)) | LowerMask;
                hash = BitOperations.RotateLeft(hash ^ word, 27) * Prime;
                i += 8;
            }
            if (i + 4 <= len)
            {
                ulong word = Unsafe.ReadUnaligned<uint>(ref Unsafe.Add(ref p, i)) | 0x2020_2020UL;
                hash = BitOperations.RotateLeft(hash ^ word, 27) * Prime;
                i += 4;
            }
            while (i < len)
            {
                hash = BitOperations.RotateLeft(hash ^ (uint)(Unsafe.Add(ref p, i) | 0x20), 13) * Prime;
                i++;
            }

            return (int)(hash ^ (hash >> 32));
        }

        public byte[] Create(ReadOnlySpan<byte> alternate)
        {
            byte[] copy = GC.AllocateUninitializedArray<byte>(alternate.Length);
            for (int i = 0; i < alternate.Length; i++)
            {
                byte c = alternate[i];
                copy[i] = (uint)(c - 'A') <= ('Z' - 'A') ? (byte)(c | 0x20) : c;
            }
            return copy;
        }
    }

    private sealed record HostRecord(DnsName Name, byte[] LowerWireName, byte[][] IPv4, byte[][] IPv6, byte[][] ReverseWires, uint Ttl);
    private readonly record struct ReverseEntry(byte[] TargetWire, uint Ttl);
    private sealed record Snapshot(Dictionary<byte[], HostRecord> HostsByName, Dictionary<byte[], ReverseEntry[]> ReverseByName)
    {
        public static readonly Snapshot Empty = new(new Dictionary<byte[], HostRecord>(WireNameComparer.Instance), new Dictionary<byte[], ReverseEntry[]>(WireNameComparer.Instance));
    }
}
