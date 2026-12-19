// @order 12000
// Built-in: answers from zone files in the format of BIND. The zones come from two places:
//   - the page Zones of the web interface (key-value store "rt.zones": zone name -> zone file);
//   - files on the disk of this server (setting "zones.paths": one full path of a file or of a directory for each line,
//     or "zone=path" to give the zone name of a file; a directory gives its files "*.zone").
// At startup, and when the store, the setting, or a file changes, DnsZoneFile parses each zone file, and the records go
// into a compact unmanaged lookup table in memory. The script looks at the files each "zones.pollSeconds" seconds (default 5)
// and reads them again when two looks in sequence show the same change. A zone of the page wins over a file with the same name.
// The server is the authority for each name in a zone:
//   - a name that the zone does not have gets NXDOMAIN with the SOA record, and the request does not go upstream;
//   - a wildcard record ("*.example.com") answers the names below it that the zone does not have;
//   - a delegation (NS records below the zone name) gives a referral to the name servers of the delegation;
//   - a CNAME record is followed in all zones, and upstream if its target is in no zone.
// A zone file with an error is not loaded: a zone with missing records would give wrong NXDOMAIN answers.
//
// Settings (zones.paths is on the page Zones of the web interface; each setting is on the page Settings > All):
//   zones.paths        the files and directories, for example:
//                        C:\dns\zones
//                        example.com=/etc/bind/db.example.com
//   zones.pollSeconds  the time between two looks at the files, 1 to 3600 seconds (default 5).
// The trace of the script tells which zones were loaded, and why a zone or a file was not.
// The script runs after the local records (order 10000) and before the blocking (order 20000), so a name of a zone
// is never blocked. Answers have the status "Local" in the query log.
public sealed class Zones : DnsScript
{
    private const string Store = "rt.zones", PathsKey = "zones.paths", PollKey = "zones.pollSeconds", Timer = "files";

    /// <summary>
    /// Compact authoritative zone backed by <see cref="ChunkedByteStore"/> and an open-addressed unmanaged bucket table.
    /// Holds zero per-record managed objects or strings on Gen2 and answers synchronous queries directly into wire buffers.
    /// </summary>
    private sealed class Zone
    {
        // Node blob layout:
        // [0..2)   ushort nameWireLen
        // [2..6)   int recordBytesLen
        // [6..10)  int wildcardBytesLen
        // [10..10+nameWireLen) lower-case wire name
        // [..+recordBytesLen)  packed records: [ushort type][uint ttl][ushort rdataLen][rdata]
        // [..+wildcardBytesLen) packed wildcard records: same format
        private const int NodeHeaderSize = 10;
        private const int RecordHeaderSize = 8;

        private const byte FlagHasRecords = 1;
        private const byte FlagIsCut = 2;
        private const byte FlagHasWildcard = 4;

        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
        private struct NodeBucket
        {
            public uint Hash;   // 0 = empty
            public int Slot;    // slot in _blobs
            public byte Flags;  // FlagHasRecords | FlagIsCut | FlagHasWildcard
        }

        private readonly ChunkedByteStore _blobs;
        private readonly NodeBucket[] _buckets;
        private readonly int _mask;

        public readonly byte[] OriginWire;
        public readonly byte[] NegativeSoaRdata;
        public readonly uint NegativeSoaTtl;
        public readonly bool HasCuts;
        public readonly bool HasWildcards;

        private Zone(ChunkedByteStore blobs, NodeBucket[] buckets, byte[] originWire, byte[] negativeSoaRdata, uint negativeSoaTtl, bool hasCuts, bool hasWildcards)
        {
            _blobs = blobs;
            _buckets = buckets;
            _mask = buckets.Length - 1;
            OriginWire = originWire;
            NegativeSoaRdata = negativeSoaRdata;
            NegativeSoaTtl = negativeSoaTtl;
            HasCuts = hasCuts;
            HasWildcards = hasWildcards;
        }

        public static Zone Build(DnsZoneFile file, out int recordCount)
        {
            DnsName origin = file.Origin;
            DnsRecord soa = file.Records.First(r => r.Type == DnsRecordType.SOA && r.Class == DnsClass.IN && r.Name == origin);
            byte[] originWire = LowerWire(origin.Wire);
            byte[] negativeSoaRdata = soa.Data.ToArray();
            uint negativeSoaTtl = Math.Min(soa.Ttl, ((SoaRecordData)soa.Data).Minimum);

            // Temporary grouping by lower-case wire name during build (discarded once packed into ChunkedByteStore).
            var nodes = new Dictionary<byte[], NodeBuild>(WireByteComparer.Instance);
            recordCount = 0;

            foreach (DnsRecord record in file.Records)
            {
                if (record.Class != DnsClass.IN || !record.Name.IsSubdomainOf(origin)) continue;
                recordCount++;
                DnsName name = record.Name;
                if (name.IsWildcard)
                {
                    byte[] parentWire = LowerWire(name.GetParent().Wire);
                    GetOrAdd(nodes, parentWire).Wildcards.Add(record);
                }
                else
                {
                    byte[] wire = LowerWire(name.Wire);
                    NodeBuild nb = GetOrAdd(nodes, wire);
                    nb.Records.Add(record);
                    if (record.Type == DnsRecordType.NS && !wire.AsSpan().SequenceEqual(originWire))
                        nb.IsCut = true;
                }

                // Ensure all non-terminal ancestors up to origin exist in the node table.
                DnsName ancestor = name.IsWildcard ? name.GetParent() : name;
                while (ancestor != origin)
                {
                    ancestor = ancestor.GetParent();
                    byte[] ancWire = LowerWire(ancestor.Wire);
                    if (nodes.ContainsKey(ancWire)) break;
                    nodes[ancWire] = new NodeBuild();
                }
            }
            if (!nodes.ContainsKey(originWire)) nodes[originWire] = new NodeBuild();

            int tableSize = 16;
            while (tableSize * 7 < nodes.Count * 10) tableSize <<= 1;
            var buckets = new NodeBucket[tableSize];
            int mask = tableSize - 1;

            int chunkSize = Math.Clamp(nodes.Count * 64, 16 * 1024, 1024 * 1024);
            var blobs = new ChunkedByteStore(chunkSize: chunkSize, maxPooledChunks: 2, synchronized: false);
            byte[] scratch = System.Buffers.ArrayPool<byte>.Shared.Rent(DnsMessage.MaxLength);
            bool hasCuts = false;
            bool hasWildcards = false;

            try
            {
                foreach (KeyValuePair<byte[], NodeBuild> pair in nodes)
                {
                    byte[] wire = pair.Key;
                    NodeBuild nb = pair.Value;
                    byte flags = 0;
                    if (nb.Records.Count > 0) flags |= FlagHasRecords;
                    if (nb.IsCut) { flags |= FlagIsCut; hasCuts = true; }
                    if (nb.Wildcards.Count > 0) { flags |= FlagHasWildcard; hasWildcards = true; }

                    int recBytes = MeasureRecords(nb.Records, scratch);
                    int wildBytes = MeasureRecords(nb.Wildcards, scratch);
                    int totalSize = NodeHeaderSize + wire.Length + recBytes + wildBytes;

                    ChunkHandle handle = blobs.Add(totalSize, new NodeWriteState(wire, nb.Records, nb.Wildcards, recBytes, wildBytes, scratch), static (dst, s) =>
                    {
                        ref byte r = ref System.Runtime.InteropServices.MemoryMarshal.GetReference(dst);
                        System.Runtime.CompilerServices.Unsafe.WriteUnaligned(ref r, (ushort)s.Wire.Length);
                        System.Runtime.CompilerServices.Unsafe.WriteUnaligned(ref System.Runtime.CompilerServices.Unsafe.Add(ref r, 2), s.RecBytes);
                        System.Runtime.CompilerServices.Unsafe.WriteUnaligned(ref System.Runtime.CompilerServices.Unsafe.Add(ref r, 6), s.WildBytes);
                        int pos = NodeHeaderSize;
                        s.Wire.CopyTo(dst[pos..]);
                        pos += s.Wire.Length;
                        pos += WriteRecords(dst[pos..], s.Records, s.Scratch);
                        WriteRecords(dst[pos..], s.Wildcards, s.Scratch);
                    });

                    uint hash = HashWire(wire);
                    int idx = (int)hash & mask;
                    while (buckets[idx].Hash != 0) idx = (idx + 1) & mask;
                    buckets[idx] = new NodeBucket { Hash = hash, Slot = handle.SlotIndex, Flags = flags };
                }
            }
            finally
            {
                System.Buffers.ArrayPool<byte>.Shared.Return(scratch);
            }

            return new Zone(blobs, buckets, originWire, negativeSoaRdata, negativeSoaTtl, hasCuts, hasWildcards);
        }

        private sealed class NodeBuild
        {
            public readonly List<DnsRecord> Records = [];
            public readonly List<DnsRecord> Wildcards = [];
            public bool IsCut;
        }

        private readonly struct NodeWriteState(byte[] wire, List<DnsRecord> records, List<DnsRecord> wildcards, int recBytes, int wildBytes, byte[] scratch)
        {
            public readonly byte[] Wire = wire;
            public readonly List<DnsRecord> Records = records;
            public readonly List<DnsRecord> Wildcards = wildcards;
            public readonly int RecBytes = recBytes;
            public readonly int WildBytes = wildBytes;
            public readonly byte[] Scratch = scratch;
        }

        private static NodeBuild GetOrAdd(Dictionary<byte[], NodeBuild> map, byte[] wire)
        {
            if (!map.TryGetValue(wire, out NodeBuild? nb))
                map[wire] = nb = new NodeBuild();
            return nb;
        }

        private static int MeasureRecords(List<DnsRecord> records, byte[] scratch)
        {
            int total = 0;
            for (int i = 0; i < records.Count; i++)
            {
                var w = new DnsWireWriter(scratch.AsSpan(0, DnsMessage.MaxLength), compress: false);
                records[i].Data.Write(ref w);
                total += RecordHeaderSize + w.Position;
            }
            return total;
        }

        private static int WriteRecords(Span<byte> dst, List<DnsRecord> records, byte[] scratch)
        {
            int pos = 0;
            ref byte r = ref System.Runtime.InteropServices.MemoryMarshal.GetReference(dst);
            for (int i = 0; i < records.Count; i++)
            {
                DnsRecord rec = records[i];
                var w = new DnsWireWriter(scratch.AsSpan(0, DnsMessage.MaxLength), compress: false);
                rec.Data.Write(ref w);
                int rdataLen = w.Position;
                System.Runtime.CompilerServices.Unsafe.WriteUnaligned(ref System.Runtime.CompilerServices.Unsafe.Add(ref r, pos), (ushort)rec.Type);
                System.Runtime.CompilerServices.Unsafe.WriteUnaligned(ref System.Runtime.CompilerServices.Unsafe.Add(ref r, pos + 2), rec.Ttl);
                System.Runtime.CompilerServices.Unsafe.WriteUnaligned(ref System.Runtime.CompilerServices.Unsafe.Add(ref r, pos + 6), (ushort)rdataLen);
                pos += RecordHeaderSize;
                w.WrittenSpan.CopyTo(dst.Slice(pos, rdataLen));
                pos += rdataLen;
            }
            return pos;
        }

        private static byte[] LowerWire(ReadOnlySpan<byte> wire)
        {
            byte[] lower = new byte[wire.Length];
            DnsNameWire.ToLower(wire, lower);
            return lower;
        }

        private static uint HashWire(ReadOnlySpan<byte> wire)
        {
            HashCode hc = default;
            hc.AddBytes(wire);
            uint h = (uint)hc.ToHashCode();
            return h == 0 ? 1u : h;
        }

        private sealed class WireByteComparer : IEqualityComparer<byte[]>
        {
            public static readonly WireByteComparer Instance = new();
            public bool Equals(byte[]? x, byte[]? y) => ReferenceEquals(x, y) || (x is not null && y is not null && x.AsSpan().SequenceEqual(y));
            public int GetHashCode(byte[] obj) => (int)HashWire(obj);
        }

        private bool TryFindNode(ReadOnlySpan<byte> lowerWire, out int slot, out byte flags)
        {
            uint hash = HashWire(lowerWire);
            int idx = (int)hash & _mask;
            NodeBucket[] buckets = _buckets;
            while (true)
            {
                uint bh = buckets[idx].Hash;
                if (bh == 0) { slot = -1; flags = 0; return false; }
                if (bh == hash)
                {
                    ReadOnlySpan<byte> blob = _blobs.GetSpanBySlot(buckets[idx].Slot);
                    int nameLen = System.Runtime.CompilerServices.Unsafe.ReadUnaligned<ushort>(ref System.Runtime.InteropServices.MemoryMarshal.GetReference(blob));
                    if (nameLen == lowerWire.Length && blob.Slice(NodeHeaderSize, nameLen).SequenceEqual(lowerWire))
                    {
                        slot = buckets[idx].Slot;
                        flags = buckets[idx].Flags;
                        return true;
                    }
                }
                idx = (idx + 1) & _mask;
            }
        }

        /// <summary>The delegation nearest to the zone apex that <paramref name="lowerWire"/> is at or below.</summary>
        public bool TryFindCut(ReadOnlySpan<byte> lowerWire, out int cutSlot, out int cutOffset)
        {
            cutSlot = -1;
            cutOffset = -1;
            if (!HasCuts) return false;
            int pos = 0;
            while (lowerWire.Length - pos > OriginWire.Length)
            {
                if (TryFindNode(lowerWire[pos..], out int slot, out byte flags) && (flags & FlagIsCut) != 0)
                {
                    cutSlot = slot;
                    cutOffset = pos;
                }
                int labelLen = lowerWire[pos];
                if (labelLen == 0) break;
                pos += 1 + labelLen;
            }
            return cutSlot >= 0;
        }

        /// <summary>Finds exact records or RFC 4592 wildcard records for <paramref name="lowerWire"/>.</summary>
        public bool TryFindRecords(ReadOnlySpan<byte> lowerWire, out ReadOnlySpan<byte> packedRecords, out bool nameExists)
        {
            if (TryFindNode(lowerWire, out int exactSlot, out byte exactFlags))
            {
                nameExists = true;
                if ((exactFlags & FlagHasRecords) != 0)
                {
                    packedRecords = GetRecordBytes(exactSlot, wildcard: false);
                    return true;
                }
                packedRecords = default;
                return false;
            }

            nameExists = false;
            if (!HasWildcards)
            {
                packedRecords = default;
                return false;
            }

            int pos = 0;
            while (lowerWire.Length - pos > OriginWire.Length)
            {
                int labelLen = lowerWire[pos];
                if (labelLen == 0) break;
                pos += 1 + labelLen;
                if (TryFindNode(lowerWire[pos..], out int encSlot, out byte encFlags))
                {
                    if ((encFlags & FlagHasWildcard) != 0)
                    {
                        packedRecords = GetRecordBytes(encSlot, wildcard: true);
                        return true;
                    }
                    packedRecords = default;
                    return false;
                }
            }
            packedRecords = default;
            return false;
        }

        public bool TryGetExactRecords(ReadOnlySpan<byte> lowerWire, out ReadOnlySpan<byte> packedRecords)
        {
            if (TryFindNode(lowerWire, out int slot, out byte flags) && (flags & FlagHasRecords) != 0)
            {
                packedRecords = GetRecordBytes(slot, wildcard: false);
                return true;
            }
            packedRecords = default;
            return false;
        }

        public ReadOnlySpan<byte> GetRecordBytes(int slot, bool wildcard)
        {
            ReadOnlySpan<byte> blob = _blobs.GetSpanBySlot(slot);
            ref byte r = ref System.Runtime.InteropServices.MemoryMarshal.GetReference(blob);
            int nameLen = System.Runtime.CompilerServices.Unsafe.ReadUnaligned<ushort>(ref r);
            int recLen = System.Runtime.CompilerServices.Unsafe.ReadUnaligned<int>(ref System.Runtime.CompilerServices.Unsafe.Add(ref r, 2));
            int wildLen = System.Runtime.CompilerServices.Unsafe.ReadUnaligned<int>(ref System.Runtime.CompilerServices.Unsafe.Add(ref r, 6));
            return wildcard
                ? blob.Slice(NodeHeaderSize + nameLen + recLen, wildLen)
                : blob.Slice(NodeHeaderSize + nameLen, recLen);
        }

        public static bool TryReadNextRecord(ReadOnlySpan<byte> packed, ref int pos, out DnsRecordType type, out uint ttl, out ReadOnlySpan<byte> rdata)
        {
            if (pos + RecordHeaderSize > packed.Length)
            {
                type = default;
                ttl = 0;
                rdata = default;
                return false;
            }
            ref byte r = ref System.Runtime.InteropServices.MemoryMarshal.GetReference(packed);
            type = (DnsRecordType)System.Runtime.CompilerServices.Unsafe.ReadUnaligned<ushort>(ref System.Runtime.CompilerServices.Unsafe.Add(ref r, pos));
            ttl = System.Runtime.CompilerServices.Unsafe.ReadUnaligned<uint>(ref System.Runtime.CompilerServices.Unsafe.Add(ref r, pos + 2));
            int rdataLen = System.Runtime.CompilerServices.Unsafe.ReadUnaligned<ushort>(ref System.Runtime.CompilerServices.Unsafe.Add(ref r, pos + 6));
            pos += RecordHeaderSize;
            rdata = packed.Slice(pos, rdataLen);
            pos += rdataLen;
            return true;
        }
    }

    private IKeyValueStore _store = null!;
    // Zone name → zone. Build replaces the whole table, so a request always sees a complete set of zones.
    private volatile Dictionary<string, Zone> _zones = new(StringComparer.Ordinal);
    // Only one Build at a time: the store, the settings, and the timer can each start one.
    private readonly Lock _gate = new();
    // The files of the last read, and the state of the disk that the last look showed if it was not that of the last read.
    private DnsZoneFileSet? _files;
    private string _paths = "";
    private string? _changed;
    private int _pollSeconds;

    /// <summary>Runs one time when the script is loaded: opens the store of the page Zones, reads the settings, and loads all zones.</summary>
    public override async ValueTask StartupAsync(CancellationToken cancellationToken)
    {
        _store = await Host.GetStoreAsync(Store, cancellationToken);
        ReadConfig();
        Build();
    }

    /// <summary>Reads the settings. True: the list of paths changed.</summary>
    private bool ReadConfig()
    {
        string paths = Host.Config.Get(PathsKey, "").Trim();
        int pollSeconds = Math.Clamp(Host.Config.GetInt32(PollKey, 5), 1, 3600);
        bool changed = paths != _paths;
        if (changed || pollSeconds != _pollSeconds)
        {
            if (paths.Length == 0) Host.Timers.Remove(Timer);
            else Host.Timers.Add(Timer, TimeSpan.FromSeconds(pollSeconds));
        }
        (_paths, _pollSeconds) = (paths, pollSeconds);
        return changed;
    }

    public override ValueTask OnSyncAsync(DnsSyncEvent syncEvent, CancellationToken cancellationToken)
    {
        if (syncEvent.IsStartup) return default;
        if (syncEvent.IsKeyValueStore(Store) || (syncEvent.Token == "config" && ReadConfig())) Build();
        return default;
    }

    public override ValueTask OnTimerAsync(IDnsScriptTimer timer, CancellationToken cancellationToken)
    {
        if (_files is not { } files) return default;
        string now = files.ReadSignature();
        if (now == files.Signature) _changed = null;
        else if (now != _changed) _changed = now;
        else Build();
        return default;
    }

    private static string Key(DnsName name) => name.ToLowerInvariant().ToString(false);

    private void Build()
    {
        lock (_gate)
        {
            var zones = new Dictionary<string, Zone>(StringComparer.Ordinal);
            var names = new List<DnsName>();
            int count = 0;
            foreach (KeyValuePair<string, string> pair in _store.GetAll())
            {
                if (!DnsName.TryParse(pair.Key, out DnsName origin))
                {
                    Host.Trace($"The zone '{pair.Key}' is not loaded: the key is not a zone name.");
                    continue;
                }
                DnsZoneFile file = DnsZoneFile.ParseZone(pair.Value, origin);
                if (!file.Success)
                {
                    Host.Trace($"The zone '{pair.Key}' is not loaded: {file.Errors.Count} error(s). {file.Errors[0]}");
                    continue;
                }
                zones[Key(file.Origin)] = Zone.Build(file, out int added);
                count += added;
                names.Add(file.Origin);
            }

            DnsZoneFileSet? files = _paths.Length == 0 ? null : DnsZoneFileSet.Load(_paths, names);
            if (files is not null)
            {
                foreach (DnsZoneFileError error in files.Errors) Host.Trace($"The setting {PathsKey}, line {error.Line}: {error.Message}");
                foreach (DnsZoneFile file in files.Files)
                {
                    if (file.Success)
                    {
                        zones[Key(file.Origin)] = Zone.Build(file, out int added);
                        count += added;
                    }
                    else Host.Trace($"The zone file '{file.Path}' is not loaded: {file.Errors.Count} error(s). {file.Errors[0]}");
                }
                files.ReleaseFiles();
            }
            (_files, _changed) = (files, null);
            _zones = zones;
            if (zones.Count > 0) Host.Trace($"Loaded {zones.Count} zone(s) with {count} records.");
        }
    }

    private static Zone? FindZone(Dictionary<string, Zone> zones, ReadOnlySpan<char> name)
    {
        Dictionary<string, Zone>.AlternateLookup<ReadOnlySpan<char>> lookup = zones.GetAlternateLookup<ReadOnlySpan<char>>();
        while (true)
        {
            if (lookup.TryGetValue(name, out Zone? zone)) return zone;
            int period = name.IndexOf('.');
            if (period < 0) return null;
            name = name[(period + 1)..];
        }
    }

    public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
    {
        Dictionary<string, Zone> zones = _zones;
        if (zones.Count == 0 || !request.HasQuestion || request.QuestionClass != DnsClass.IN) return default;
        Zone? zone = FindZone(zones, request.QuestionName);
        return zone is null ? default : Answer(request, response, zones, zone, cancellationToken);
    }

    /// <summary>
    /// Answers synchronously directly into the response wire buffer with zero heap allocations.
    /// Falls back to an async helper only when a CNAME target lies outside all configured zones.
    /// </summary>
    private ValueTask Answer(DnsScriptRequest request, DnsScriptResponse response, Dictionary<string, Zone> zones, Zone zone, CancellationToken cancellationToken)
    {
        ReadOnlySpan<byte> reqBytes = request.Data.Span;
        if (!DnsMessageReader.TryCreate(reqBytes, out DnsMessageReader reader) || !reader.TryReadQuestion(out DnsQuestionView q))
            return default;

        Span<byte> ownerBuf = stackalloc byte[DnsName.MaxWireLength];
        Span<byte> lowerBuf = stackalloc byte[DnsName.MaxWireLength];
        Span<byte> glueLowerBuf = stackalloc byte[DnsName.MaxWireLength];
        Span<byte> cnameTargetBuf = stackalloc byte[DnsName.MaxWireLength];
        Span<char> nameTextBuf = stackalloc char[DnsNameWire.MaxPresentationLength];

        if (!q.TryGetName(ownerBuf, out int ownerLen)) return default;
        DnsNameWire.ToLower(ownerBuf[..ownerLen], lowerBuf);
        int lowerLen = ownerLen;

        DnsRecordType type = q.Type;
        bool hasEdns = DnsMessageInfo.TryGetEdns(reqBytes, out DnsEdnsView edns);

        DnsMessageWriter writer = DnsMessageWriter.CreateResponse(
            response.Buffer.Span,
            request.Header,
            DnsResponseCode.NoError,
            DnsHeaderFlags.AuthoritativeAnswer | DnsHeaderFlags.RecursionAvailable);
        if (!writer.TryCopyQuestions(reqBytes)) return default;

        int answerCount = 0;

        for (int hop = 0; hop < 8; hop++)
        {
            ReadOnlySpan<byte> ownerWire = ownerBuf[..ownerLen];
            ReadOnlySpan<byte> lowerWire = lowerBuf[..lowerLen];

            // Delegation cut check (DS at the cut itself belongs to the parent zone).
            if (zone.TryFindCut(lowerWire, out int cutSlot, out int cutOffset) && !(type == DnsRecordType.DS && cutOffset == 0))
            {
                writer.Header.Flags &= ~DnsHeaderFlags.AuthoritativeAnswer;
                ReadOnlySpan<byte> cutWire = ownerWire[cutOffset..];
                ReadOnlySpan<byte> cutRecords = zone.GetRecordBytes(cutSlot, wildcard: false);

                // First pass: write NS records to Authority section.
                int pos = 0;
                while (Zone.TryReadNextRecord(cutRecords, ref pos, out DnsRecordType rType, out uint rTtl, out ReadOnlySpan<byte> rData))
                {
                    if (rType == DnsRecordType.NS)
                        writer.TryAddNameRecord(DnsSection.Authority, cutWire, DnsRecordType.NS, rTtl, rData);
                }

                // Second pass: write A / AAAA glue records to Additional section.
                pos = 0;
                while (Zone.TryReadNextRecord(cutRecords, ref pos, out DnsRecordType rType, out _, out ReadOnlySpan<byte> rData))
                {
                    if (rType != DnsRecordType.NS || rData.Length > DnsName.MaxWireLength) continue;
                    DnsNameWire.ToLower(rData, glueLowerBuf);
                    if (!zone.TryGetExactRecords(glueLowerBuf[..rData.Length], out ReadOnlySpan<byte> glueRecords)) continue;
                    int gPos = 0;
                    while (Zone.TryReadNextRecord(glueRecords, ref gPos, out DnsRecordType gType, out uint gTtl, out ReadOnlySpan<byte> gData))
                    {
                        if (gType is DnsRecordType.A or DnsRecordType.AAAA)
                            writer.TryAddRecord(DnsSection.Additional, rData, gType, DnsClass.IN, gTtl, gData);
                    }
                }
                break;
            }

            if (!zone.TryFindRecords(lowerWire, out ReadOnlySpan<byte> records, out bool nameExists))
            {
                if (!nameExists) writer.Header.ResponseCode = DnsResponseCode.NameError;
                writer.TryAddRecord(DnsSection.Authority, zone.OriginWire, DnsRecordType.SOA, DnsClass.IN, zone.NegativeSoaTtl, zone.NegativeSoaRdata);
                break;
            }

            // Look for CNAME unless the query is for CNAME or ANY.
            bool foundCname = false;
            uint cnameTtl = 0;
            int cnameTargetLen = 0;
            if (type is not (DnsRecordType.CNAME or DnsRecordType.ANY))
            {
                int pos = 0;
                while (Zone.TryReadNextRecord(records, ref pos, out DnsRecordType rType, out uint rTtl, out ReadOnlySpan<byte> rData))
                {
                    if (rType == DnsRecordType.CNAME && rData.Length <= cnameTargetBuf.Length)
                    {
                        foundCname = true;
                        cnameTtl = rTtl;
                        rData.CopyTo(cnameTargetBuf);
                        cnameTargetLen = rData.Length;
                        break;
                    }
                }
            }

            if (!foundCname)
            {
                int before = answerCount;
                int pos = 0;
                while (Zone.TryReadNextRecord(records, ref pos, out DnsRecordType rType, out uint rTtl, out ReadOnlySpan<byte> rData))
                {
                    if (rType == type || type == DnsRecordType.ANY)
                    {
                        writer.TryAddRecord(DnsSection.Answer, ownerWire, rType, DnsClass.IN, rTtl, rData);
                        answerCount++;
                    }
                }
                if (answerCount == before)
                    writer.TryAddRecord(DnsSection.Authority, zone.OriginWire, DnsRecordType.SOA, DnsClass.IN, zone.NegativeSoaTtl, zone.NegativeSoaRdata);
                break;
            }

            // Emit the CNAME record and advance to its target.
            ReadOnlySpan<byte> cnameTarget = cnameTargetBuf[..cnameTargetLen];
            writer.TryAddNameRecord(DnsSection.Answer, ownerWire, DnsRecordType.CNAME, cnameTtl, cnameTarget);
            answerCount++;

            cnameTarget.CopyTo(ownerBuf);
            ownerLen = cnameTargetLen;
            DnsNameWire.ToLower(ownerBuf[..ownerLen], lowerBuf);
            lowerLen = ownerLen;

            if (DnsNameWire.TryFormat(lowerBuf[..lowerLen], nameTextBuf, out int written, false)
                && FindZone(zones, nameTextBuf[..written]) is { } nextZone)
            {
                zone = nextZone;
                continue;
            }

            // Target is outside all configured zones: chase upstream asynchronously.
            if (hasEdns) writer.TryAddOpt(1232, dnssecOk: edns.DnssecOk);
            int partialLen = writer.Complete();
            DnsMessage partial = DnsMessage.Parse(response.Buffer.Span[..partialLen]);
            DnsName externalTarget = DnsName.FromWireUnchecked(ownerBuf[..ownerLen].ToArray());
            return FinishExternalCnameAsync(partial, response, externalTarget, type, cancellationToken);
        }

        if (hasEdns) writer.TryAddOpt(1232, dnssecOk: edns.DnssecOk);
        response.Length = writer.Complete();
        response.Status = DnsQueryStatus.Local;
        response.Handled = true;
        return default;
    }

    [System.Runtime.CompilerServices.AsyncMethodBuilder(typeof(System.Runtime.CompilerServices.PoolingAsyncValueTaskMethodBuilder))]
    private async ValueTask FinishExternalCnameAsync(DnsMessage reply, DnsScriptResponse response, DnsName target, DnsRecordType type, CancellationToken cancellationToken)
    {
        try
        {
            DnsMessage upstream = await Host.Client.QueryAsync(target, type, cancellationToken: cancellationToken);
            reply.Answers.AddRange(upstream.Answers);
            reply.IsAuthoritative = false;
        }
        catch (DnsClientException)
        {
            reply.ResponseCode = DnsResponseCode.ServerFailure;
        }
        response.SetMessage(reply, DnsQueryStatus.Local);
    }
}
