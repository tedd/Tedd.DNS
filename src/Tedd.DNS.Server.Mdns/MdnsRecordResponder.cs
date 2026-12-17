using System.Buffers;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace Tedd.DNS.Server.Mdns;

/// <summary>Describes a DNS-SD (RFC 6763) service advertised by <see cref="MdnsRecordResponder"/>.</summary>
public sealed class MdnsServiceDefinition
{
    /// <summary>Human-readable service instance label, for example <c>"My NAS"</c>.</summary>
    public required string InstanceName { get; init; }

    /// <summary>Service type under <c>.local</c>, for example <c>"_http._tcp.local"</c>.</summary>
    public required string ServiceType { get; init; }

    /// <summary>Target host name under <c>.local</c>, for example <c>"nas.local"</c>.</summary>
    public required string HostName { get; init; }

    /// <summary>TCP or UDP port number of the service.</summary>
    public ushort Port { get; init; }

    /// <summary>SRV priority (default 0).</summary>
    public ushort Priority { get; init; }

    /// <summary>SRV weight (default 0).</summary>
    public ushort Weight { get; init; }

    /// <summary>Record TTL in seconds (default 120 per RFC 6762 §10).</summary>
    public uint Ttl { get; init; } = 120;

    /// <summary>Host IPv4/IPv6 addresses to register alongside the service.</summary>
    public IReadOnlyList<IPAddress> Addresses { get; init; } = [];

    /// <summary>Optional TXT key=value strings (RFC 6763 §6).</summary>
    public IReadOnlyList<string> TxtRecords { get; init; } = [];
}

/// <summary>
/// High-performance, thread-safe in-memory mDNS and DNS-SD responder.
/// Reads use an immutable, hash-indexed snapshot with flat value-type entries, pre-encoded RDATA for A/AAAA/TXT,
/// zero locking, and zero heap allocation on the request path.
/// Implements RFC 6762 cache-flush bits, Known-Answer Suppression (§7.1), legacy unicast responses (§6.7),
/// RFC 6763 additional-record inclusion (§12), unsolicited announcements, and TTL=0 goodbye packets (§10.1).
/// </summary>
public sealed class MdnsRecordResponder : IMdnsRequestHandler
{
    private const ushort CacheFlushBit = 0x8000;
    private const ushort ClassMask = 0x7FFF;
    private const uint LegacyUnicastMaxTtl = 10;
    private const int StackBitmapWords = 64; // Covers up to 4,096 records on the stack with zero heap allocation.
    private static readonly DnsName ServicesMetaName = DnsName.Parse("_services._dns-sd._udp.local");

    private struct Entry
    {
        public DnsRecord Record;
        public byte[] WireName;
        public byte[]? PreEncodedRData;
        public int[] RelatedAdditionals;
        public DnsRecordType Type;
        public DnsClass Class;
        public uint Ttl;
        public bool IsUnique;
    }

    private readonly struct PreBuiltResponse(DnsRecordType type, byte[] packet)
    {
        public readonly DnsRecordType Type = type;
        public readonly byte[] Packet = packet;
    }

    private sealed class NameBucket(int[] indices, PreBuiltResponse[] responses)
    {
        public readonly int[] Indices = indices;
        public readonly PreBuiltResponse[] Responses = responses;
    }

    private sealed class Snapshot
    {
        public static readonly Snapshot Empty = new([], new Dictionary<byte[], NameBucket>(WireNameComparer.Instance));

        public readonly Entry[] Entries;
        public readonly Dictionary<byte[], NameBucket> ByName;

        public Snapshot(Entry[] entries, Dictionary<byte[], NameBucket> byName)
        {
            Entries = entries;
            ByName = byName;
        }
    }

    /// <summary>
    /// Case-insensitive DNS wire-name comparer supporting zero-allocation <see cref="ReadOnlySpan{Byte}"/> alternate lookups.
    /// Label length octets (0..63) never overlap ASCII uppercase 'A'..'Z' (65..90), so byte-wise ASCII folding is exact.
    /// </summary>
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
        {
            if (alternate.Length != other.Length) return false;
            ref byte a = ref MemoryMarshal.GetReference(alternate);
            ref byte b = ref MemoryMarshal.GetArrayDataReference(other);
            nuint len = (nuint)alternate.Length;
            for (nuint i = 0; i < len; i++)
            {
                byte ba = Unsafe.Add(ref a, i);
                byte bb = Unsafe.Add(ref b, i);
                if (ba == bb) continue;
                if ((uint)(ba - 'A') <= ('Z' - 'A')) ba |= 0x20;
                if ((uint)(bb - 'A') <= ('Z' - 'A')) bb |= 0x20;
                if (ba != bb) return false;
            }
            return true;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public int GetHashCode(ReadOnlySpan<byte> alternate)
        {
            ref byte p = ref MemoryMarshal.GetReference(alternate);
            nuint len = (nuint)alternate.Length;
            uint hash = 2166136261u;
            for (nuint i = 0; i < len; i++)
            {
                byte c = Unsafe.Add(ref p, i);
                if ((uint)(c - 'A') <= ('Z' - 'A')) c |= 0x20;
                hash = (hash ^ c) * 16777619u;
            }
            return (int)hash;
        }

        public byte[] Create(ReadOnlySpan<byte> alternate) => alternate.ToArray();
    }

    private readonly Lock _writeLock = new();
    private readonly List<(DnsRecord Record, bool IsUnique)> _mutable = [];
    private volatile Snapshot _snapshot = Snapshot.Empty;

    /// <summary>Number of records currently registered.</summary>
    public int Count => _snapshot.Entries.Length;

    /// <summary>Registers an arbitrary DNS record.</summary>
    /// <param name="record">The record to serve.</param>
    /// <param name="isUnique">True for unique RRsets (A, AAAA, SRV, TXT) that should carry the RFC 6762 cache-flush bit; false for shared RRsets (PTR).</param>
    public void AddRecord(DnsRecord record, bool isUnique = true)
    {
        ArgumentNullException.ThrowIfNull(record);
        lock (_writeLock)
        {
            if (AddRecordCore(record, isUnique))
                RebuildSnapshotLocked();
        }
    }

    /// <summary>Registers a host <c>A</c> or <c>AAAA</c> record and optionally its reverse <c>PTR</c> record.</summary>
    public void AddHost(string hostName, IPAddress address, uint ttl = 120, bool addReversePtr = true)
    {
        ArgumentNullException.ThrowIfNull(address);
        DnsName name = DnsName.Parse(hostName);
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        DnsRecordData data = address.AddressFamily == AddressFamily.InterNetwork
            ? new ARecordData(address)
            : new AaaaRecordData(address);

        lock (_writeLock)
        {
            bool changed = AddRecordCore(new DnsRecord(name, ttl, data), isUnique: true);
            if (addReversePtr)
            {
                DnsName reverse = GetReverseName(address);
                changed |= AddRecordCore(new DnsRecord(reverse, ttl, new NameRecordData(DnsRecordType.PTR, name)), isUnique: false);
            }
            if (changed) RebuildSnapshotLocked();
        }
    }

    /// <summary>
    /// Registers all records for a DNS-SD service: <c>_services._dns-sd._udp.local</c> PTR, service type PTR,
    /// instance SRV, instance TXT, and host A/AAAA + reverse PTR records.
    /// </summary>
    public void AddService(MdnsServiceDefinition service)
    {
        ArgumentNullException.ThrowIfNull(service);
        DnsName serviceType = DnsName.Parse(service.ServiceType);
        DnsName instanceName = DnsName.Parse($"{EscapeInstanceLabel(service.InstanceName)}.{serviceType.ToString(trailingDot: false)}");
        DnsName hostName = DnsName.Parse(service.HostName);

        byte[][] txtBytes = service.TxtRecords.Count == 0
            ? [[]]
            : [.. service.TxtRecords.Select(Encoding.UTF8.GetBytes)];

        lock (_writeLock)
        {
            bool changed = false;
            changed |= AddRecordCore(new DnsRecord(ServicesMetaName, service.Ttl, new NameRecordData(DnsRecordType.PTR, serviceType)), isUnique: false);
            changed |= AddRecordCore(new DnsRecord(serviceType, service.Ttl, new NameRecordData(DnsRecordType.PTR, instanceName)), isUnique: false);
            changed |= AddRecordCore(new DnsRecord(instanceName, service.Ttl, new SrvRecordData(service.Priority, service.Weight, service.Port, hostName)), isUnique: true);
            changed |= AddRecordCore(new DnsRecord(instanceName, service.Ttl, new TextRecordData(DnsRecordType.TXT, txtBytes)), isUnique: true);

            foreach (IPAddress addr in service.Addresses)
            {
                IPAddress ip = addr.IsIPv4MappedToIPv6 ? addr.MapToIPv4() : addr;
                DnsRecordData data = ip.AddressFamily == AddressFamily.InterNetwork
                    ? new ARecordData(ip)
                    : new AaaaRecordData(ip);
                changed |= AddRecordCore(new DnsRecord(hostName, service.Ttl, data), isUnique: true);
                changed |= AddRecordCore(new DnsRecord(GetReverseName(ip), service.Ttl, new NameRecordData(DnsRecordType.PTR, hostName)), isUnique: false);
            }

            if (changed) RebuildSnapshotLocked();
        }
    }

    /// <summary>Removes all records with the given owner name.</summary>
    public void RemoveRecords(DnsName name)
    {
        lock (_writeLock)
        {
            if (_mutable.RemoveAll(e => e.Record.Name.Equals(name)) > 0)
                RebuildSnapshotLocked();
        }
    }

    /// <summary>Removes all registered records.</summary>
    public void Clear()
    {
        lock (_writeLock)
        {
            if (_mutable.Count == 0) return;
            _mutable.Clear();
            _snapshot = Snapshot.Empty;
        }
    }

    private bool AddRecordCore(DnsRecord record, bool isUnique)
    {
        foreach ((DnsRecord existing, _) in _mutable)
        {
            if (existing.Type == record.Type
                && existing.Name.Equals(record.Name)
                && existing.Data.ToString().Equals(record.Data.ToString(), StringComparison.OrdinalIgnoreCase))
                return false;
        }
        _mutable.Add((record, isUnique));
        return true;
    }

    private static byte[]? PreEncodeRData(DnsRecordData data)
    {
        switch (data)
        {
            case ARecordData a4:
                return a4.Address.GetAddressBytes();
            case AaaaRecordData a6:
                return a6.Address.GetAddressBytes();
            case TextRecordData txt:
                int total = 0;
                foreach (byte[] s in txt.Strings) total += 1 + s.Length;
                byte[] buf = new byte[total];
                int pos = 0;
                foreach (byte[] s in txt.Strings)
                {
                    buf[pos++] = (byte)s.Length;
                    s.CopyTo(buf, pos);
                    pos += s.Length;
                }
                return buf;
            default:
                return null;
        }
    }

    private void RebuildSnapshotLocked()
    {
        int count = _mutable.Count;
        if (count == 0)
        {
            _snapshot = Snapshot.Empty;
            return;
        }

        var entries = new Entry[count];
        var buckets = new Dictionary<byte[], List<int>>(count, WireNameComparer.Instance);
        for (int i = 0; i < count; i++)
        {
            (DnsRecord record, bool isUnique) = _mutable[i];
            byte[] wire = record.Name.Wire.ToArray();
            entries[i] = new Entry
            {
                Record = record,
                WireName = wire,
                PreEncodedRData = PreEncodeRData(record.Data),
                RelatedAdditionals = [],
                Type = record.Type,
                Class = record.Class,
                Ttl = record.Ttl,
                IsUnique = isUnique,
            };
            if (!buckets.TryGetValue(wire, out List<int>? list))
            {
                list = [];
                buckets[wire] = list;
            }
            list.Add(i);
        }

        var byNameRaw = new Dictionary<byte[], int[]>(buckets.Count, WireNameComparer.Instance);
        foreach ((byte[] key, List<int> list) in buckets)
            byNameRaw[key] = [.. list];

        // Precompute RFC 6763 §12 related additional indices for PTR and SRV records so queries do O(K) work.
        var lookup = byNameRaw.GetAlternateLookup<ReadOnlySpan<byte>>();
        var related = new List<int>(8);
        for (int i = 0; i < count; i++)
        {
            DnsRecord record = entries[i].Record;
            related.Clear();
            if (record.Data is NameRecordData { Type: DnsRecordType.PTR } ptr
                && lookup.TryGetValue(ptr.Target.Wire, out int[]? targetIndices))
            {
                foreach (int j in targetIndices)
                {
                    DnsRecord candidate = entries[j].Record;
                    if (candidate.Type is DnsRecordType.SRV or DnsRecordType.TXT)
                    {
                        if (!related.Contains(j)) related.Add(j);
                        if (candidate.Data is SrvRecordData srv && lookup.TryGetValue(srv.Target.Wire, out int[]? hostIndices))
                        {
                            foreach (int k in hostIndices)
                            {
                                if (entries[k].Type is DnsRecordType.A or DnsRecordType.AAAA && !related.Contains(k))
                                    related.Add(k);
                            }
                        }
                    }
                }
            }
            else if (record.Data is SrvRecordData srv && lookup.TryGetValue(srv.Target.Wire, out int[]? hostIndices))
            {
                foreach (int k in hostIndices)
                {
                    if (entries[k].Type is DnsRecordType.A or DnsRecordType.AAAA && !related.Contains(k))
                        related.Add(k);
                }
            }

            if (related.Count > 0) entries[i].RelatedAdditionals = [.. related];
        }

        // Pre-serialize standard mDNS responses per (owner, type) + ANY so standard single-question hits are one lookup + memcpy.
        byte[] scratch = ArrayPool<byte>.Shared.Rent(9000);
        try
        {
            var byName = new Dictionary<byte[], NameBucket>(byNameRaw.Count, WireNameComparer.Instance);
            var distinctTypes = new List<DnsRecordType>(4);
            var preBuilt = new List<PreBuiltResponse>(4);

            foreach ((byte[] key, int[] indices) in byNameRaw)
            {
                distinctTypes.Clear();
                preBuilt.Clear();
                for (int i = 0; i < indices.Length; i++)
                {
                    DnsRecordType t = entries[indices[i]].Type;
                    if (!distinctTypes.Contains(t)) distinctTypes.Add(t);
                }
                for (int i = 0; i < distinctTypes.Count; i++)
                {
                    DnsRecordType t = distinctTypes[i];
                    int len = BuildStandardResponse(entries, indices, t, scratch);
                    if (len > 0) preBuilt.Add(new PreBuiltResponse(t, scratch[..len]));
                }
                int anyLen = BuildStandardResponse(entries, indices, DnsRecordType.ANY, scratch);
                if (anyLen > 0) preBuilt.Add(new PreBuiltResponse(DnsRecordType.ANY, scratch[..anyLen]));

                byName[key] = new NameBucket(indices, [.. preBuilt]);
            }

            _snapshot = new Snapshot(entries, byName);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(scratch);
        }
    }

    private static int BuildStandardResponse(Entry[] entries, int[] indices, DnsRecordType qtype, Span<byte> destination)
    {
        var header = new DnsHeader
        {
            Id = 0,
            Flags = DnsHeaderFlags.Response | DnsHeaderFlags.AuthoritativeAnswer,
        };
        var writer = new DnsMessageWriter(destination, id: 0, header.RawFlags);
        int firstRelatedIdx = -1;
        int relatedOwnerCount = 0;
        for (int i = 0; i < indices.Length; i++)
        {
            ref readonly Entry e = ref entries[indices[i]];
            if (qtype != e.Type && qtype != DnsRecordType.ANY) continue;
            DnsClass cls = e.IsUnique ? (DnsClass)((ushort)e.Class | CacheFlushBit) : e.Class;
            WriteEntry(ref writer, DnsSection.Answer, in e, cls, e.Ttl);
            if (e.RelatedAdditionals.Length > 0)
            {
                if (firstRelatedIdx < 0) firstRelatedIdx = indices[i];
                relatedOwnerCount++;
            }
        }
        if (relatedOwnerCount == 1)
        {
            int[] related = entries[firstRelatedIdx].RelatedAdditionals;
            for (int r = 0; r < related.Length; r++)
            {
                ref readonly Entry add = ref entries[related[r]];
                DnsClass cls = add.IsUnique ? (DnsClass)((ushort)add.Class | CacheFlushBit) : add.Class;
                WriteEntry(ref writer, DnsSection.Additional, in add, cls, add.Ttl);
            }
        }
        else if (relatedOwnerCount > 1)
        {
            WriteDeduplicatedAdditionals(ref writer, entries, indices, qtype, legacy: false);
        }
        return writer.Complete();
    }

    /// <summary>Handles an incoming mDNS query without heap allocation.</summary>
    [SkipLocalsInit]
    public ValueTask<int> HandleAsync(MdnsRequestContext context, Memory<byte> request, Memory<byte> response, CancellationToken cancellationToken)
    {
        Snapshot snapshot = _snapshot;
        Entry[] entries = snapshot.Entries;
        if (entries.Length == 0) return ValueTask.FromResult(0);
        if (!DnsMessageReader.TryCreate(request.Span, out DnsMessageReader reader)) return ValueTask.FromResult(0);
        if (reader.Header.IsResponse || reader.Header.OpCode != DnsOpCode.Query || reader.Header.QuestionCount == 0)
            return ValueTask.FromResult(0);

        // Fast path: single-question query without Known-Answer Suppression (the vast majority of mDNS queries).
        if (reader.Header.QuestionCount == 1 && reader.Header.AnswerCount == 0)
            return ValueTask.FromResult(HandleSingleQuestionFast(context, snapshot, entries, ref reader, request.Span, response.Span));

        return ValueTask.FromResult(HandleGeneral(context, snapshot, entries, ref reader, request.Span, response.Span));
    }

    [SkipLocalsInit]
    private static int HandleSingleQuestionFast(
        MdnsRequestContext context,
        Snapshot snapshot,
        Entry[] entries,
        ref DnsMessageReader reader,
        ReadOnlySpan<byte> request,
        Span<byte> response)
    {
        if (!reader.TryReadQuestion(out DnsQuestionView question) || reader.IsMalformed) return 0;
        if (((ushort)question.Class & ClassMask) is not ((ushort)DnsClass.IN or 255)) return 0;

        Span<byte> wireName = stackalloc byte[DnsName.MaxWireLength];
        if (!question.TryGetName(wireName, out int wireLen)) return 0;

        var byName = snapshot.ByName.GetAlternateLookup<ReadOnlySpan<byte>>();
        if (!byName.TryGetValue(wireName[..wireLen], out NameBucket? bucket)) return 0;

        DnsRecordType qtype = question.Type;
        bool legacy = context.IsLegacyUnicastQuery;
        if (!legacy)
        {
            PreBuiltResponse[] preBuilt = bucket.Responses;
            for (int i = 0; i < preBuilt.Length; i++)
            {
                if (preBuilt[i].Type != qtype) continue;
                byte[] packet = preBuilt[i].Packet;
                if (packet.Length <= response.Length)
                {
                    packet.AsSpan().CopyTo(response);
                    return packet.Length;
                }
                break;
            }
        }

        int[] indices = bucket.Indices;
        int matchCount = 0;
        int firstRelatedIdx = -1;
        int relatedOwnerCount = 0;
        for (int i = 0; i < indices.Length; i++)
        {
            ref readonly Entry e = ref entries[indices[i]];
            if (qtype != e.Type && qtype != DnsRecordType.ANY) continue;
            matchCount++;
            if (e.RelatedAdditionals.Length > 0)
            {
                if (firstRelatedIdx < 0) firstRelatedIdx = indices[i];
                relatedOwnerCount++;
            }
        }
        if (matchCount == 0) return 0;

        var header = new DnsHeader
        {
            Id = legacy ? reader.Header.Id : (ushort)0,
            Flags = DnsHeaderFlags.Response | DnsHeaderFlags.AuthoritativeAnswer,
        };
        var writer = new DnsMessageWriter(response, header.Id, header.RawFlags);
        if (legacy && !writer.TryCopyQuestions(request))
            return 0;

        for (int i = 0; i < indices.Length; i++)
        {
            ref readonly Entry e = ref entries[indices[i]];
            if (qtype != e.Type && qtype != DnsRecordType.ANY) continue;
            DnsClass cls = !legacy && e.IsUnique ? (DnsClass)((ushort)e.Class | CacheFlushBit) : e.Class;
            uint ttl = legacy ? Math.Min(e.Ttl, LegacyUnicastMaxTtl) : e.Ttl;
            WriteEntry(ref writer, DnsSection.Answer, in e, cls, ttl);
        }

        if (relatedOwnerCount == 1)
        {
            int[] related = entries[firstRelatedIdx].RelatedAdditionals;
            for (int r = 0; r < related.Length; r++)
            {
                ref readonly Entry add = ref entries[related[r]];
                DnsClass cls = !legacy && add.IsUnique ? (DnsClass)((ushort)add.Class | CacheFlushBit) : add.Class;
                uint ttl = legacy ? Math.Min(add.Ttl, LegacyUnicastMaxTtl) : add.Ttl;
                WriteEntry(ref writer, DnsSection.Additional, in add, cls, ttl);
            }
        }
        else if (relatedOwnerCount > 1)
        {
            WriteDeduplicatedAdditionals(ref writer, entries, indices, qtype, legacy);
        }

        return writer.Complete();
    }

    [SkipLocalsInit]
    private static void WriteDeduplicatedAdditionals(
        ref DnsMessageWriter writer,
        Entry[] entries,
        int[] answerIndices,
        DnsRecordType qtype,
        bool legacy)
    {
        int wordCount = (entries.Length + 63) >> 6;
        ulong[]? rented = wordCount > StackBitmapWords ? ArrayPool<ulong>.Shared.Rent(wordCount * 2) : null;
        try
        {
            Span<ulong> answerBits = rented is null ? stackalloc ulong[wordCount] : rented.AsSpan(0, wordCount);
            Span<ulong> additionalBits = rented is null ? stackalloc ulong[wordCount] : rented.AsSpan(wordCount, wordCount);
            answerBits.Clear();
            additionalBits.Clear();

            for (int i = 0; i < answerIndices.Length; i++)
            {
                int idx = answerIndices[i];
                ref readonly Entry e = ref entries[idx];
                if (qtype != e.Type && qtype != DnsRecordType.ANY) continue;
                answerBits[idx >> 6] |= 1UL << (idx & 63);
                int[] related = e.RelatedAdditionals;
                for (int r = 0; r < related.Length; r++)
                {
                    int addIdx = related[r];
                    additionalBits[addIdx >> 6] |= 1UL << (addIdx & 63);
                }
            }

            for (int w = 0; w < wordCount; w++)
            {
                ulong word = additionalBits[w] & ~answerBits[w];
                int baseIdx = w << 6;
                while (word != 0)
                {
                    int idx = baseIdx + BitOperations.TrailingZeroCount(word);
                    word &= word - 1;
                    ref readonly Entry add = ref entries[idx];
                    DnsClass cls = !legacy && add.IsUnique ? (DnsClass)((ushort)add.Class | CacheFlushBit) : add.Class;
                    uint ttl = legacy ? Math.Min(add.Ttl, LegacyUnicastMaxTtl) : add.Ttl;
                    WriteEntry(ref writer, DnsSection.Additional, in add, cls, ttl);
                }
            }
        }
        finally
        {
            if (rented is not null) ArrayPool<ulong>.Shared.Return(rented);
        }
    }

    [SkipLocalsInit]
    private static int HandleGeneral(
        MdnsRequestContext context,
        Snapshot snapshot,
        Entry[] entries,
        ref DnsMessageReader reader,
        ReadOnlySpan<byte> request,
        Span<byte> response)
    {
        int wordCount = (entries.Length + 63) >> 6;
        ulong[]? rented = wordCount > StackBitmapWords ? ArrayPool<ulong>.Shared.Rent(wordCount * 2) : null;
        try
        {
            Span<ulong> answerBits = rented is null ? stackalloc ulong[wordCount] : rented.AsSpan(0, wordCount);
            Span<ulong> additionalBits = rented is null ? stackalloc ulong[wordCount] : rented.AsSpan(wordCount, wordCount);
            answerBits.Clear();

            var byName = snapshot.ByName.GetAlternateLookup<ReadOnlySpan<byte>>();
            Span<byte> wireName = stackalloc byte[DnsName.MaxWireLength];

            bool anyMatch = false;
            while (reader.TryReadQuestion(out DnsQuestionView question))
            {
                if (((ushort)question.Class & ClassMask) is not ((ushort)DnsClass.IN or 255)) continue;
                if (!question.TryGetName(wireName, out int wireLen)) continue;
                if (!byName.TryGetValue(wireName[..wireLen], out NameBucket? bucket)) continue;

                DnsRecordType qtype = question.Type;
                foreach (int idx in bucket.Indices)
                {
                    if (qtype != entries[idx].Type && qtype != DnsRecordType.ANY) continue;
                    answerBits[idx >> 6] |= 1UL << (idx & 63);
                    anyMatch = true;
                }
            }
            if (reader.IsMalformed || !anyMatch) return 0;

            // RFC 6762 §7.1 Known-Answer Suppression.
            if (reader.Header.AnswerCount > 0)
            {
                while (reader.TryReadRecord(out DnsRecordView known))
                {
                    if (known.Section != DnsSection.Answer) continue;
                    if (((ushort)known.RawClass & ClassMask) != (ushort)DnsClass.IN) continue;
                    if (!known.TryGetName(wireName, out int wireLen)) continue;
                    if (!byName.TryGetValue(wireName[..wireLen], out NameBucket? bucket)) continue;

                    foreach (int idx in bucket.Indices)
                    {
                        ulong mask = 1UL << (idx & 63);
                        if ((answerBits[idx >> 6] & mask) == 0) continue;
                        ref readonly Entry entry = ref entries[idx];
                        if (known.Type != entry.Type) continue;
                        if (known.Ttl >= entry.Ttl / 2 && KnownDataMatches(in known, in entry))
                            answerBits[idx >> 6] &= ~mask;
                    }
                }
            }

            ulong anySurviving = 0;
            for (int w = 0; w < wordCount; w++) anySurviving |= answerBits[w];
            if (anySurviving == 0) return 0;

            bool legacy = context.IsLegacyUnicastQuery;
            var header = new DnsHeader
            {
                Id = legacy ? reader.Header.Id : (ushort)0,
                Flags = DnsHeaderFlags.Response | DnsHeaderFlags.AuthoritativeAnswer,
            };
            var writer = new DnsMessageWriter(response, header.Id, header.RawFlags);
            if (legacy && !writer.TryCopyQuestions(request))
                return 0;

            additionalBits.Clear();
            bool hasAdditional = false;

            for (int w = 0; w < wordCount; w++)
            {
                ulong word = answerBits[w];
                int baseIdx = w << 6;
                while (word != 0)
                {
                    int idx = baseIdx + BitOperations.TrailingZeroCount(word);
                    word &= word - 1;
                    ref readonly Entry entry = ref entries[idx];
                    DnsClass cls = !legacy && entry.IsUnique ? (DnsClass)((ushort)entry.Class | CacheFlushBit) : entry.Class;
                    uint ttl = legacy ? Math.Min(entry.Ttl, LegacyUnicastMaxTtl) : entry.Ttl;
                    WriteEntry(ref writer, DnsSection.Answer, in entry, cls, ttl);

                    int[] related = entry.RelatedAdditionals;
                    for (int r = 0; r < related.Length; r++)
                    {
                        int addIdx = related[r];
                        additionalBits[addIdx >> 6] |= 1UL << (addIdx & 63);
                        hasAdditional = true;
                    }
                }
            }

            if (hasAdditional)
            {
                for (int w = 0; w < wordCount; w++)
                {
                    ulong word = additionalBits[w] & ~answerBits[w];
                    int baseIdx = w << 6;
                    while (word != 0)
                    {
                        int idx = baseIdx + BitOperations.TrailingZeroCount(word);
                        word &= word - 1;
                        ref readonly Entry entry = ref entries[idx];
                        DnsClass cls = !legacy && entry.IsUnique ? (DnsClass)((ushort)entry.Class | CacheFlushBit) : entry.Class;
                        uint ttl = legacy ? Math.Min(entry.Ttl, LegacyUnicastMaxTtl) : entry.Ttl;
                        WriteEntry(ref writer, DnsSection.Additional, in entry, cls, ttl);
                    }
                }
            }

            return writer.Complete();
        }
        finally
        {
            if (rented is not null) ArrayPool<ulong>.Shared.Return(rented);
        }
    }

    /// <summary>Writes an unsolicited RFC 6762 announcement containing all registered records.</summary>
    public int WriteAnnouncement(Span<byte> destination) => WriteUnsolicited(destination, goodbye: false);

    /// <summary>Writes an RFC 6762 §10.1 goodbye packet (TTL = 0) containing all registered records.</summary>
    public int WriteGoodbye(Span<byte> destination) => WriteUnsolicited(destination, goodbye: true);

    private int WriteUnsolicited(Span<byte> destination, bool goodbye)
    {
        Entry[] entries = _snapshot.Entries;
        if (entries.Length == 0) return 0;

        var header = new DnsHeader
        {
            Id = 0,
            Flags = DnsHeaderFlags.Response | DnsHeaderFlags.AuthoritativeAnswer,
        };
        var writer = new DnsMessageWriter(destination, id: 0, header.RawFlags);
        for (int i = 0; i < entries.Length; i++)
        {
            ref readonly Entry entry = ref entries[i];
            DnsClass cls = !goodbye && entry.IsUnique ? (DnsClass)((ushort)entry.Class | CacheFlushBit) : entry.Class;
            uint ttl = goodbye ? 0 : entry.Ttl;
            if (!WriteEntry(ref writer, DnsSection.Answer, in entry, cls, ttl))
                break;
        }
        return writer.Complete();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool WriteEntry(ref DnsMessageWriter writer, DnsSection section, in Entry entry, DnsClass cls, uint ttl)
    {
        if (entry.PreEncodedRData is { } rdata)
            return writer.TryAddRecord(section, entry.WireName, entry.Type, cls, ttl, rdata);

        writer.BeginRecord(section, entry.WireName, entry.Type, cls, ttl);
        entry.Record.Data.Write(ref writer.Data);
        return writer.TryEndRecord();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool KnownDataMatches(in DnsRecordView known, in Entry entry)
    {
        if (entry.PreEncodedRData is { } rdata)
            return known.Data.SequenceEqual(rdata);

        if (entry.Record.Data is NameRecordData nameData)
            return DnsNameWire.CompressedEquals(known.Message, known.DataOffset, nameData.Target.Wire);

        return false;
    }

    private static DnsName GetReverseName(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        byte[] bytes = address.GetAddressBytes();
        var sb = new StringBuilder(80);
        if (bytes.Length == 4)
        {
            for (int i = 3; i >= 0; i--) sb.Append(bytes[i]).Append('.');
            sb.Append("in-addr.arpa");
        }
        else
        {
            for (int i = 15; i >= 0; i--)
                sb.Append("0123456789abcdef"[bytes[i] & 0xF]).Append('.').Append("0123456789abcdef"[bytes[i] >> 4]).Append('.');
            sb.Append("ip6.arpa");
        }
        return DnsName.Parse(sb.ToString());
    }

    private static string EscapeInstanceLabel(string label) => label.Replace("\\", "\\\\").Replace(".", "\\.");
}
