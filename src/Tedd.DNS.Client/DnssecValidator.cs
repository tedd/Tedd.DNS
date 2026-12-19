using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;

namespace Tedd.DNS.Client;

/// <summary>The security status of a response (RFC 4035 section 4.3).</summary>
public enum DnssecStatus
{
    /// <summary>A chain of trust from a trust anchor to the data exists and every signature is valid.</summary>
    Secure = 0,
    /// <summary>A validated proof shows that the zone is not signed, or the zone uses only unsupported algorithms.</summary>
    Insecure = 1,
    /// <summary>The validator could not obtain the records it needs.</summary>
    Indeterminate = 2,
    /// <summary>The data should be signed, but a signature is absent or invalid.</summary>
    Bogus = 3,
}

/// <summary>A response with its validation result.</summary>
/// <param name="Response">The response as received.</param>
/// <param name="Status">The combined status of all record sets in the response.</param>
/// <param name="Reason">An explanation when the status is not <see cref="DnssecStatus.Secure"/>.</param>
public sealed record DnssecResult(DnsMessage Response, DnssecStatus Status, string? Reason);

/// <summary>
/// A DNSSEC validator that builds the chain of trust from the root trust anchors with DS and DNSKEY queries
/// through any <see cref="IDnsClient"/>. Validated keys are cached for their TTL.
/// </summary>
/// <remarks>
/// Limits: Ed25519 and Ed448 are not available in the .NET base class library, so zones signed only with them are
/// reported as insecure, as RFC 4035 section 5.2 specifies. For a wildcard-expanded answer the validator verifies the
/// signature but not the proof that no closer name exists. For NXDOMAIN it verifies that a signed NSEC or NSEC3 record
/// covers the name, but not the wildcard denial.
/// </remarks>
public sealed class DnssecValidator
{
    private sealed class RecordSet
    {
        public required DnsName Name;
        public required DnsRecordType Type;
        public List<DnsRecord> Records = [];
        public List<RrsigRecordData> Signatures = [];
    }

    private readonly record struct KeySet(DnssecStatus Status, DnsKeyRecordData[] Keys, string? Reason, long ExpiresAt);
    private readonly record struct DsSet(DnssecStatus Status, DsRecordData[] Records, bool IsDelegation, string? Reason);

    private const int MaxDepth = 24;

    private readonly IDnsClient _client;
    private readonly DsRecordData[] _trustAnchors;
    private readonly KeyCache _keyCache = new();

    /// <summary>The maximum number of zones kept in the DNSKEY cache. The default is 50 000.</summary>
    public int MaxCachedKeys { get; set; } = 50_000;

    /// <summary>The root zone trust anchors published by IANA: KSK-2017 (20326) and KSK-2024 (38696).</summary>
    public static IReadOnlyList<DsRecordData> RootTrustAnchors { get; } =
    [
        new DsRecordData(20326, DnssecAlgorithm.RsaSha256, DnssecDigestType.Sha256,
            Convert.FromHexString("E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D")),
        new DsRecordData(38696, DnssecAlgorithm.RsaSha256, DnssecDigestType.Sha256,
            Convert.FromHexString("683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16")),
    ];

    /// <param name="client">The client for the DS and DNSKEY queries. A recursive resolver that returns DNSSEC records is required.</param>
    /// <param name="rootTrustAnchors">DS records for the root zone, or null for <see cref="RootTrustAnchors"/>.</param>
    public DnssecValidator(IDnsClient client, IEnumerable<DsRecordData>? rootTrustAnchors = null)
    {
        _client = client ?? throw new ArgumentNullException(nameof(client));
        _trustAnchors = (rootTrustAnchors ?? RootTrustAnchors).ToArray();
    }

    /// <summary>The validation time. Null uses the system clock. Tests set a fixed time.</summary>
    public DateTimeOffset? ValidationTime { get; set; }

    /// <summary>The number of zones whose validated keys (or validation failure) are cached.</summary>
    public int CachedKeyCount => _keyCache.Count;

    /// <summary>Removes the cached keys of all zones.</summary>
    public void ClearCache() => _keyCache.Clear();

    /// <summary>Queries with the DO and CD bits and validates the response.</summary>
    public async ValueTask<DnssecResult> QueryAsync(DnsName name, DnsRecordType type, CancellationToken cancellationToken = default)
    {
        DnsMessage response = await SendAsync(name, type, cancellationToken).ConfigureAwait(false);
        return await ValidateAsync(response, cancellationToken).ConfigureAwait(false);
    }

    public ValueTask<DnssecResult> QueryAsync(string name, DnsRecordType type, CancellationToken cancellationToken = default)
        => QueryAsync(DnsName.Parse(name), type, cancellationToken);

    private ValueTask<DnsMessage> SendAsync(DnsName name, DnsRecordType type, CancellationToken cancellationToken)
    {
        DnsMessage query = DnsMessage.CreateQuery(name, type, dnssecOk: true);
        query.CheckingDisabled = true;
        return _client.QueryAsync(query, cancellationToken);
    }

    /// <summary>Validates a response that was obtained with the DO bit.</summary>
    public async ValueTask<DnssecResult> ValidateAsync(DnsMessage response, CancellationToken cancellationToken = default)
    {
        if (response.ResponseCode is not (DnsResponseCode.NoError or DnsResponseCode.NameError))
            return new DnssecResult(response, DnssecStatus.Indeterminate, $"The server answered {response.ResponseCode.ToMnemonic()}.");
        if (response.Questions.Count != 1) return new DnssecResult(response, DnssecStatus.Indeterminate, "The response does not have exactly one question.");
        DnsQuestion question = response.Questions[0];

        var status = DnssecStatus.Secure;
        string? reason = null;
        void Combine(DnssecStatus s, string? r)
        {
            if (s > status)
            {
                status = s;
                reason = r;
            }
        }

        List<RecordSet> answers = Group(response.Answers);
        foreach (RecordSet set in answers)
        {
            (DnssecStatus s, string? r) = await ValidateSetAsync(set, 0, cancellationToken).ConfigureAwait(false);
            Combine(s, r);
        }

        bool hasFinalAnswer = false;
        for (int i = 0; i < answers.Count; i++)
        {
            if (answers[i].Type == question.Type || question.Type == DnsRecordType.ANY) { hasFinalAnswer = true; break; }
        }
        if (!hasFinalAnswer)
        {
            // Negative response or a CNAME chain that ends without data: validate the denial records.
            List<RecordSet> authority = Group(response.Authorities);
            bool anySigned = false;
            foreach (RecordSet set in authority)
            {
                if (set.Type == DnsRecordType.NS && set.Signatures.Count == 0) continue;
                (DnssecStatus s, string? r) = await ValidateSetAsync(set, 0, cancellationToken).ConfigureAwait(false);
                Combine(s, r);
                anySigned |= set.Signatures.Count > 0;
            }
            if (authority.Count == 0 && answers.Count == 0)
            {
                (DnssecStatus s, string? r) = await GetUnsignedStatusAsync(question.Name, 0, cancellationToken).ConfigureAwait(false);
                Combine(s, r);
            }
            else if (status == DnssecStatus.Secure && anySigned)
            {
                DnsName denied = answers.Count > 0 && answers[^1].Records[^1].Data is NameRecordData { Type: DnsRecordType.CNAME } cname ? cname.Target : question.Name;
                if (!IsDenialProven(denied, question.Type, response.ResponseCode == DnsResponseCode.NameError, authority))
                    Combine(DnssecStatus.Bogus, $"No NSEC or NSEC3 record proves the absence of {denied} {question.Type.ToMnemonic()}.");
            }
        }
        return new DnssecResult(response, status, reason);
    }

    private static List<RecordSet> Group(List<DnsRecord> records)
    {
        var sets = new List<RecordSet>();
        for (int i = 0; i < records.Count; i++)
        {
            DnsRecord record = records[i];
            if (record.Type == DnsRecordType.RRSIG) continue;
            RecordSet? set = FindSet(sets, record.Type, record.Name);
            if (set is null) sets.Add(set = new RecordSet { Name = record.Name, Type = record.Type });
            set.Records.Add(record);
        }
        for (int i = 0; i < records.Count; i++)
        {
            DnsRecord record = records[i];
            if (record.Data is not RrsigRecordData rrsig) continue;
            FindSet(sets, rrsig.TypeCovered, record.Name)?.Signatures.Add(rrsig);
        }
        return sets;
    }

    private static RecordSet? FindSet(List<RecordSet> sets, DnsRecordType type, DnsName name)
    {
        for (int i = 0; i < sets.Count; i++)
        {
            RecordSet s = sets[i];
            if (s.Type == type && s.Name == name) return s;
        }
        return null;
    }

    private async ValueTask<(DnssecStatus, string?)> ValidateSetAsync(RecordSet set, int depth, CancellationToken cancellationToken)
    {
        if (depth > MaxDepth) return (DnssecStatus.Bogus, "The chain of trust is too deep.");
        if (set.Signatures.Count == 0) return await GetUnsignedStatusAsync(set.Name, depth + 1, cancellationToken).ConfigureAwait(false);

        string? failure = null;
        bool onlyUnsupported = true;
        foreach (RrsigRecordData rrsig in set.Signatures)
        {
            if (!set.Name.IsSubdomainOf(rrsig.SignerName))
            {
                failure = $"The signer {rrsig.SignerName} is not an ancestor of {set.Name}.";
                onlyUnsupported = false;
                continue;
            }
            KeySet keys = await GetKeysAsync(rrsig.SignerName, depth + 1, cancellationToken).ConfigureAwait(false);
            if (keys.Status != DnssecStatus.Secure) return (keys.Status, keys.Reason);
            foreach (DnsKeyRecordData key in keys.Keys)
            {
                if (key.KeyTag != rrsig.KeyTag || key.Algorithm != rrsig.Algorithm) continue;
                DnssecVerifyResult result = Dnssec.VerifyRecordSet(set.Records, rrsig, key, ValidationTime);
                if (result == DnssecVerifyResult.Valid) return (DnssecStatus.Secure, null);
                if (result != DnssecVerifyResult.UnsupportedAlgorithm) onlyUnsupported = false;
                failure = $"The signature over {set.Name} {set.Type.ToMnemonic()} with key {key.KeyTag} is not valid: {result}.";
            }
            failure ??= $"No DNSKEY with tag {rrsig.KeyTag} exists in {rrsig.SignerName}.";
            if (Dnssec.IsSupported(rrsig.Algorithm)) onlyUnsupported = false;
        }
        return onlyUnsupported
            ? (DnssecStatus.Insecure, $"{set.Name} is signed only with unsupported algorithms.")
            : (DnssecStatus.Bogus, failure);
    }

    /// <summary>
    /// Decides the status of data without signatures: insecure if a validated proof shows an unsigned delegation
    /// between the root and the name, otherwise bogus.
    /// </summary>
    private async ValueTask<(DnssecStatus, string?)> GetUnsignedStatusAsync(DnsName name, int depth, CancellationToken cancellationToken)
    {
        if (depth > MaxDepth) return (DnssecStatus.Bogus, "The chain of trust is too deep.");
        int labels = name.LabelCount;
        for (int i = 1; i <= labels; i++)
        {
            DnsName candidate = name.GetSuffix(i);
            DsSet ds = await GetDsAsync(candidate, depth + 1, cancellationToken).ConfigureAwait(false);
            if (ds.Status == DnssecStatus.Insecure) return (DnssecStatus.Insecure, ds.Reason ?? $"{candidate} is an unsigned delegation.");
            if (ds.Status != DnssecStatus.Secure) return (ds.Status, ds.Reason);
        }
        return (DnssecStatus.Bogus, $"{name} is in a signed zone, but the records have no signature.");
    }

    /// <summary>Obtains the validated DNSKEY set of a zone.</summary>
    private async ValueTask<KeySet> GetKeysAsync(DnsName zone, int depth, CancellationToken cancellationToken)
    {
        long now = Environment.TickCount64;
        if (_keyCache.TryGet(zone, now, out KeySet cached)) return cached;
        KeySet result = await LoadKeysAsync(zone, depth, cancellationToken).ConfigureAwait(false);
        if (result.Status != DnssecStatus.Indeterminate)
            _keyCache.Set(zone, result, MaxCachedKeys, Environment.TickCount64);
        return result;
    }

    /// <summary>
    /// Compact open-addressed DNSKEY cache backed by <see cref="ChunkedByteStore"/> with 8-byte buckets
    /// (<c>Hash</c> + <c>Slot</c>), holding zero per-zone heap objects or strings on Gen2.
    /// </summary>
    private sealed class KeyCache
    {
        // Blob layout:
        // [0..8)   long ExpiresAt
        // [8..9)   byte Status
        // [9..11)  ushort ZoneLen
        // [11..13) ushort KeyCount
        // [13..15) ushort ReasonLen
        // [15..15+ZoneLen) lower-case wire zone name
        // [..+ReasonLen)   UTF-8 reason text (empty for Secure)
        // [..end)          KeyCount entries: ushort Flags, byte Protocol, byte Algorithm, ushort PubKeyLen, PubKey bytes
        private const int HeaderSize = 15;

        [StructLayout(LayoutKind.Sequential)]
        private struct Bucket
        {
            public uint Hash; // 0 means empty.
            public int Slot;  // Direct slot index into _blobs.
        }

        private readonly ref struct BlobParts(ReadOnlySpan<byte> zone, KeySet value, int reasonByteLen)
        {
            public readonly ReadOnlySpan<byte> Zone = zone;
            public readonly KeySet Value = value;
            public readonly int ReasonByteLen = reasonByteLen;
        }

        private readonly Lock _lock = new();
        private readonly ChunkedByteStore _blobs = new(chunkSize: 256 * 1024, maxPooledChunks: 2, synchronized: false);
        private Bucket[] _buckets = [];
        private int _count;

        public int Count => Volatile.Read(ref _count);

        public void Clear()
        {
            lock (_lock)
            {
                _buckets = [];
                Volatile.Write(ref _count, 0);
                _blobs.Clear();
                _blobs.TrimExcess();
            }
        }

        [SkipLocalsInit]
        public bool TryGet(DnsName zone, long now, out KeySet value)
        {
            value = default;
            if (Volatile.Read(ref _count) == 0) return false;

            Span<byte> keyBuf = stackalloc byte[DnsName.MaxWireLength];
            DnsNameWire.ToLower(zone.Wire, keyBuf);
            ReadOnlySpan<byte> key = keyBuf[..zone.WireLength];
            uint hash = HashKey(key);

            lock (_lock)
            {
                int idx = FindBucket(hash, key);
                if (idx < 0) return false;
                ReadOnlySpan<byte> blob = _blobs.GetSpanBySlot(_buckets[idx].Slot);
                ref byte r = ref MemoryMarshal.GetReference(blob);
                long expiresAt = Unsafe.ReadUnaligned<long>(ref r);
                if (now >= expiresAt) return false;

                var status = (DnssecStatus)Unsafe.Add(ref r, 8);
                int zoneLen = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref r, 9));
                int keyCount = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref r, 11));
                int reasonLen = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref r, 13));
                int pos = HeaderSize + zoneLen;
                string? reason = reasonLen == 0 ? null : Encoding.UTF8.GetString(blob.Slice(pos, reasonLen));
                pos += reasonLen;

                DnsKeyRecordData[] keys = keyCount == 0 ? [] : new DnsKeyRecordData[keyCount];
                for (int i = 0; i < keyCount; i++)
                {
                    ushort flags = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref r, pos));
                    byte protocol = Unsafe.Add(ref r, pos + 2);
                    var algorithm = (DnssecAlgorithm)Unsafe.Add(ref r, pos + 3);
                    int pubLen = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref r, pos + 4));
                    pos += 6;
                    byte[] pubKey = blob.Slice(pos, pubLen).ToArray();
                    pos += pubLen;
                    keys[i] = new DnsKeyRecordData(flags, algorithm, pubKey, protocol);
                }

                value = new KeySet(status, keys, reason, expiresAt);
                return true;
            }
        }

        [SkipLocalsInit]
        public void Set(DnsName zone, KeySet value, int maxCachedKeys, long now)
        {
            Span<byte> keyBuf = stackalloc byte[DnsName.MaxWireLength];
            DnsNameWire.ToLower(zone.Wire, keyBuf);
            ReadOnlySpan<byte> key = keyBuf[..zone.WireLength];
            uint hash = HashKey(key);

            int reasonLen = string.IsNullOrEmpty(value.Reason) ? 0 : Encoding.UTF8.GetByteCount(value.Reason);
            if (reasonLen > ushort.MaxValue) reasonLen = 0;
            int blobSize = HeaderSize + key.Length + reasonLen;
            for (int i = 0; i < value.Keys.Length; i++)
                blobSize += 6 + value.Keys[i].PublicKey.Length;
            var parts = new BlobParts(key, value, reasonLen);

            lock (_lock)
            {
                int max = Math.Max(16, maxCachedKeys);
                if (_count >= max) TrimLocked(max, now);

                int idx = FindBucket(hash, key);
                ChunkHandle newHandle = _blobs.Add(blobSize, parts, static (dst, state) =>
                {
                    ref byte r = ref MemoryMarshal.GetReference(dst);
                    Unsafe.WriteUnaligned(ref r, state.Value.ExpiresAt);
                    Unsafe.Add(ref r, 8) = (byte)state.Value.Status;
                    Unsafe.WriteUnaligned(ref Unsafe.Add(ref r, 9), (ushort)state.Zone.Length);
                    Unsafe.WriteUnaligned(ref Unsafe.Add(ref r, 11), (ushort)state.Value.Keys.Length);
                    Unsafe.WriteUnaligned(ref Unsafe.Add(ref r, 13), (ushort)state.ReasonByteLen);
                    int pos = HeaderSize;
                    state.Zone.CopyTo(dst[pos..]);
                    pos += state.Zone.Length;
                    if (state.ReasonByteLen > 0)
                    {
                        Encoding.UTF8.GetBytes(state.Value.Reason!, dst.Slice(pos, state.ReasonByteLen));
                        pos += state.ReasonByteLen;
                    }
                    for (int i = 0; i < state.Value.Keys.Length; i++)
                    {
                        DnsKeyRecordData k = state.Value.Keys[i];
                        byte[] pub = k.PublicKey;
                        Unsafe.WriteUnaligned(ref Unsafe.Add(ref r, pos), k.Flags);
                        Unsafe.Add(ref r, pos + 2) = k.Protocol;
                        Unsafe.Add(ref r, pos + 3) = (byte)k.Algorithm;
                        Unsafe.WriteUnaligned(ref Unsafe.Add(ref r, pos + 4), (ushort)pub.Length);
                        pos += 6;
                        pub.CopyTo(dst[pos..]);
                        pos += pub.Length;
                    }
                });

                if (idx >= 0)
                {
                    int oldSlot = _buckets[idx].Slot;
                    _buckets[idx].Slot = newHandle.SlotIndex;
                    _blobs.RemoveBySlot(oldSlot);
                    CompactIfNeeded();
                }
                else
                {
                    InsertBucket(hash, newHandle.SlotIndex);
                }
            }
        }

        private void TrimLocked(int max, long now)
        {
            int removed = 0;
            int i = 0;
            while (i < _buckets.Length)
            {
                if (_buckets[i].Hash == 0) { i++; continue; }
                int slot = _buckets[i].Slot;
                long expiresAt = Unsafe.ReadUnaligned<long>(ref MemoryMarshal.GetReference(_blobs.GetSpanBySlot(slot)));
                if (now >= expiresAt)
                {
                    RemoveBucketAt(i);
                    _blobs.RemoveBySlot(slot);
                    removed++;
                    continue;
                }
                i++;
            }

            int target = max - Math.Max(1, max / 10);
            i = 0;
            while (_count > target && i < _buckets.Length)
            {
                if (_buckets[i].Hash == 0) { i++; continue; }
                int slot = _buckets[i].Slot;
                RemoveBucketAt(i);
                _blobs.RemoveBySlot(slot);
                removed++;
            }
            if (removed > 0) CompactIfNeeded();
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private int FindBucket(uint hash, ReadOnlySpan<byte> key)
        {
            Bucket[] buckets = _buckets;
            int len = buckets.Length;
            if (len == 0) return -1;
            int mask = len - 1;
            int idx = (int)hash & mask;
            while (true)
            {
                uint bh = buckets[idx].Hash;
                if (bh == 0) return -1;
                if (bh == hash)
                {
                    ReadOnlySpan<byte> blob = _blobs.GetSpanBySlot(buckets[idx].Slot);
                    int zoneLen = Unsafe.ReadUnaligned<ushort>(ref Unsafe.Add(ref MemoryMarshal.GetReference(blob), 9));
                    if (zoneLen == key.Length && blob.Slice(HeaderSize, zoneLen).SequenceEqual(key))
                        return idx;
                }
                idx = (idx + 1) & mask;
            }
        }

        private void InsertBucket(uint hash, int slot)
        {
            if (_buckets.Length == 0 || (_count + 1) * 10 >= _buckets.Length * 7)
                GrowBuckets();
            int mask = _buckets.Length - 1;
            int idx = (int)hash & mask;
            while (_buckets[idx].Hash != 0) idx = (idx + 1) & mask;
            _buckets[idx] = new Bucket { Hash = hash, Slot = slot };
            Volatile.Write(ref _count, _count + 1);
        }

        private void RemoveBucketAt(int index)
        {
            Bucket[] buckets = _buckets;
            int mask = buckets.Length - 1;
            int hole = index;
            int scan = (hole + 1) & mask;
            while (buckets[scan].Hash != 0)
            {
                int home = (int)buckets[scan].Hash & mask;
                if (((hole - home) & mask) < ((scan - home) & mask))
                {
                    buckets[hole] = buckets[scan];
                    hole = scan;
                }
                scan = (scan + 1) & mask;
            }
            buckets[hole] = default;
            Volatile.Write(ref _count, _count - 1);
        }

        private void GrowBuckets()
        {
            int newCap = _buckets.Length == 0 ? 32 : _buckets.Length * 2;
            var next = new Bucket[newCap];
            int mask = newCap - 1;
            for (int i = 0; i < _buckets.Length; i++)
            {
                uint h = _buckets[i].Hash;
                if (h == 0) continue;
                int idx = (int)h & mask;
                while (next[idx].Hash != 0) idx = (idx + 1) & mask;
                next[idx] = _buckets[i];
            }
            _buckets = next;
        }

        private void CompactIfNeeded()
        {
            long alloc = _blobs.AllocatedBytes;
            if (alloc > 0 && _blobs.DeadBytes * 4 >= alloc)
                _blobs.Compact(0.25);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static uint HashKey(ReadOnlySpan<byte> key)
        {
            HashCode hc = default;
            hc.AddBytes(key);
            uint h = (uint)hc.ToHashCode();
            return h == 0 ? 1u : h;
        }
    }

    private async ValueTask<KeySet> LoadKeysAsync(DnsName zone, int depth, CancellationToken cancellationToken)
    {
        long shortExpiry = Environment.TickCount64 + 60_000;
        if (depth > MaxDepth) return new KeySet(DnssecStatus.Bogus, [], "The chain of trust is too deep.", shortExpiry);

        DsRecordData[] dsRecords;
        if (zone.IsRoot) dsRecords = _trustAnchors;
        else
        {
            DsSet ds = await GetDsAsync(zone, depth + 1, cancellationToken).ConfigureAwait(false);
            if (ds.Status != DnssecStatus.Secure) return new KeySet(ds.Status, [], ds.Reason, shortExpiry);
            if (ds.Records.Length == 0) return new KeySet(DnssecStatus.Bogus, [], $"{zone} signs records but is not a signed delegation.", shortExpiry);
            dsRecords = ds.Records;
        }
        bool anySupportedDs = false;
        for (int i = 0; i < dsRecords.Length; i++)
        {
            if (Dnssec.IsSupported(dsRecords[i].Algorithm) && Dnssec.IsSupported(dsRecords[i].DigestType)) { anySupportedDs = true; break; }
        }
        if (!anySupportedDs)
            return new KeySet(DnssecStatus.Insecure, [], $"{zone} uses only unsupported DNSSEC algorithms.", shortExpiry);

        DnsMessage response;
        try
        {
            response = await SendAsync(zone, DnsRecordType.DNSKEY, cancellationToken).ConfigureAwait(false);
        }
        catch (DnsClientException e)
        {
            return new KeySet(DnssecStatus.Indeterminate, [], $"The DNSKEY query for {zone} failed: {e.Message}", shortExpiry);
        }
        RecordSet? set = FindSet(Group(response.Answers), DnsRecordType.DNSKEY, zone);
        if (set is null) return new KeySet(DnssecStatus.Bogus, [], $"{zone} has a DS record but no DNSKEY records.", shortExpiry);

        int keyCount = 0;
        for (int i = 0; i < set.Records.Count; i++)
            if (set.Records[i].Data is DnsKeyRecordData) keyCount++;
        DnsKeyRecordData[] keys = keyCount == 0 ? [] : new DnsKeyRecordData[keyCount];
        int ki = 0;
        for (int i = 0; i < set.Records.Count; i++)
            if (set.Records[i].Data is DnsKeyRecordData k) keys[ki++] = k;

        string? failure = null;
        foreach (DnsKeyRecordData key in keys)
        {
            // The key must match a DS record, and it must sign the DNSKEY set.
            bool matchesDs = false;
            for (int i = 0; i < dsRecords.Length; i++)
            {
                if (Dnssec.VerifyDs(dsRecords[i], zone, key)) { matchesDs = true; break; }
            }
            if (!matchesDs) continue;
            foreach (RrsigRecordData rrsig in set.Signatures)
            {
                if (rrsig.KeyTag != key.KeyTag || rrsig.SignerName != zone) continue;
                DnssecVerifyResult result = Dnssec.VerifyRecordSet(set.Records, rrsig, key, ValidationTime);
                if (result == DnssecVerifyResult.Valid)
                {
                    uint minTtl = uint.MaxValue;
                    for (int i = 0; i < set.Records.Count; i++)
                        if (set.Records[i].Ttl < minTtl) minTtl = set.Records[i].Ttl;
                    uint ttl = Math.Min(minTtl, 3600);
                    return new KeySet(DnssecStatus.Secure, keys, null, Environment.TickCount64 + Math.Max(ttl, 30) * 1000L);
                }
                failure = $"The signature over the DNSKEY set of {zone} is not valid: {result}.";
            }
        }
        return new KeySet(DnssecStatus.Bogus, [], failure ?? $"No DNSKEY of {zone} matches its DS records.", shortExpiry);
    }

    /// <summary>Obtains the validated DS set of a name from its parent zone, or the validated proof that it has none.</summary>
    private async ValueTask<DsSet> GetDsAsync(DnsName name, int depth, CancellationToken cancellationToken)
    {
        if (depth > MaxDepth) return new DsSet(DnssecStatus.Bogus, [], false, "The chain of trust is too deep.");
        DnsMessage response;
        try
        {
            response = await SendAsync(name, DnsRecordType.DS, cancellationToken).ConfigureAwait(false);
        }
        catch (DnsClientException e)
        {
            return new DsSet(DnssecStatus.Indeterminate, [], false, $"The DS query for {name} failed: {e.Message}");
        }

        RecordSet? dsSet = FindSet(Group(response.Answers), DnsRecordType.DS, name);
        if (dsSet is not null)
        {
            (DnssecStatus s, string? r) = await ValidateSetAsync(dsSet, depth + 1, cancellationToken).ConfigureAwait(false);
            DsRecordData[] dsData = [];
            if (s == DnssecStatus.Secure)
            {
                int dsCount = 0;
                for (int i = 0; i < dsSet.Records.Count; i++)
                    if (dsSet.Records[i].Data is DsRecordData) dsCount++;
                if (dsCount > 0)
                {
                    dsData = new DsRecordData[dsCount];
                    int di = 0;
                    for (int i = 0; i < dsSet.Records.Count; i++)
                        if (dsSet.Records[i].Data is DsRecordData d) dsData[di++] = d;
                }
            }
            return new DsSet(s, dsData, true, r);
        }

        // No DS record. The authority section must prove that with signed NSEC or NSEC3 records.
        List<RecordSet> authority = Group(response.Authorities);
        var denial = new List<RecordSet>();
        bool anySignedDenial = false;
        RecordSet? soa = null;
        for (int i = 0; i < authority.Count; i++)
        {
            RecordSet s = authority[i];
            if (s.Type is DnsRecordType.NSEC or DnsRecordType.NSEC3)
            {
                denial.Add(s);
                if (s.Signatures.Count > 0) anySignedDenial = true;
            }
            else if (soa is null && s.Type == DnsRecordType.SOA)
            {
                soa = s;
            }
        }
        if (denial.Count == 0 || !anySignedDenial)
        {
            // An unsigned denial is acceptable only if the zone that answered is itself insecure.
            DnsName apex = soa?.Name ?? name.GetParent();
            if (apex.IsRoot || apex == name) return new DsSet(DnssecStatus.Bogus, [], false, $"The absence of a DS record for {name} is not signed.");
            (DnssecStatus s, string? r) = await GetUnsignedStatusAsync(apex, depth + 1, cancellationToken).ConfigureAwait(false);
            return new DsSet(s, [], false, r);
        }
        foreach (RecordSet set in denial)
        {
            (DnssecStatus s, string? r) = await ValidateSetAsync(set, depth + 1, cancellationToken).ConfigureAwait(false);
            if (s != DnssecStatus.Secure) return new DsSet(s, [], false, r);
        }

        Span<byte> hash = stackalloc byte[20];
        foreach (RecordSet set in denial)
        {
            foreach (DnsRecord record in set.Records)
            {
                if (record.Data is NsecRecordData nsec && record.Name == name)
                {
                    if (nsec.Types.Contains(DnsRecordType.DS)) return new DsSet(DnssecStatus.Bogus, [], false, $"The NSEC record of {name} lists DS, but the response has none.");
                    bool delegation = nsec.Types.Contains(DnsRecordType.NS) && !nsec.Types.Contains(DnsRecordType.SOA);
                    return delegation
                        ? new DsSet(DnssecStatus.Insecure, [], true, $"{name} is an unsigned delegation.")
                        : new DsSet(DnssecStatus.Secure, [], false, null);
                }
                if (record.Data is Nsec3RecordData nsec3 && nsec3.HashAlgorithm == 1)
                {
                    Dnssec.ComputeNsec3Hash(name, nsec3.Salt, nsec3.Iterations, hash);
                    byte[] owner = Nsec3Owner(record.Name);
                    if (owner.AsSpan().SequenceEqual(hash))
                    {
                        if (nsec3.Types.Contains(DnsRecordType.DS)) return new DsSet(DnssecStatus.Bogus, [], false, $"The NSEC3 record of {name} lists DS, but the response has none.");
                        bool delegation = nsec3.Types.Contains(DnsRecordType.NS) && !nsec3.Types.Contains(DnsRecordType.SOA);
                        return delegation
                            ? new DsSet(DnssecStatus.Insecure, [], true, $"{name} is an unsigned delegation.")
                            : new DsSet(DnssecStatus.Secure, [], false, null);
                    }
                    if (nsec3.OptOut && HashCovers(owner, nsec3.NextHashedOwner, hash))
                        return new DsSet(DnssecStatus.Insecure, [], true, $"{name} is in an opt-out range: an unsigned delegation.");
                }
            }
        }
        // The name is not a delegation point: it is inside the zone that answered.
        return new DsSet(DnssecStatus.Secure, [], false, null);
    }

    private static byte[] Nsec3Owner(DnsName owner)
    {
        ReadOnlySpan<byte> wire = owner.Wire;
        if (wire.Length < 2) return [];
        Span<char> text = stackalloc char[wire[0]];
        for (int i = 0; i < text.Length; i++) text[i] = (char)wire[1 + i];
        try
        {
            return PresentationText.FromBase32Hex(text);
        }
        catch (DnsFormatException)
        {
            return [];
        }
    }

    private static bool HashCovers(ReadOnlySpan<byte> owner, ReadOnlySpan<byte> next, ReadOnlySpan<byte> hash)
    {
        int ownerToHash = owner.SequenceCompareTo(hash), hashToNext = hash.SequenceCompareTo(next), ownerToNext = owner.SequenceCompareTo(next);
        // The last record of the chain wraps around to the first.
        return ownerToNext < 0 ? ownerToHash < 0 && hashToNext < 0 : ownerToHash < 0 || hashToNext < 0;
    }

    private static bool NameCovers(DnsName owner, DnsName next, DnsName name)
    {
        int ownerToName = owner.CompareTo(name), nameToNext = name.CompareTo(next), ownerToNext = owner.CompareTo(next);
        return ownerToNext < 0 ? ownerToName < 0 && nameToNext < 0 : ownerToName < 0 || nameToNext < 0;
    }

    /// <summary>Verifies that the validated NSEC or NSEC3 records deny the name (NXDOMAIN) or the type (no data).</summary>
    private static bool IsDenialProven(DnsName name, DnsRecordType type, bool nameError, List<RecordSet> authority)
    {
        Span<byte> hash = stackalloc byte[20];
        foreach (RecordSet set in authority)
        {
            foreach (DnsRecord record in set.Records)
            {
                if (record.Data is NsecRecordData nsec)
                {
                    if (!nameError && record.Name == name && !nsec.Types.Contains(type) && !nsec.Types.Contains(DnsRecordType.CNAME)) return true;
                    if (NameCovers(record.Name, nsec.NextDomain, name)) return true;
                    // An empty non-terminal: the next name is below the denied name.
                    if (!nameError && nsec.NextDomain.IsSubdomainOf(name) && record.Name.CompareTo(name) < 0) return true;
                }
                else if (record.Data is Nsec3RecordData nsec3 && nsec3.HashAlgorithm == 1)
                {
                    byte[] owner = Nsec3Owner(record.Name);
                    // Test the name and every ancestor: a match proves no data or gives the closest encloser, and a cover of the next closer name proves NXDOMAIN.
                    DnsName candidate = name;
                    while (true)
                    {
                        Dnssec.ComputeNsec3Hash(candidate, nsec3.Salt, nsec3.Iterations, hash);
                        if (owner.AsSpan().SequenceEqual(hash))
                        {
                            if (candidate == name && !nameError && !nsec3.Types.Contains(type) && !nsec3.Types.Contains(DnsRecordType.CNAME)) return true;
                        }
                        else if (HashCovers(owner, nsec3.NextHashedOwner, hash)) return true;
                        if (candidate.IsRoot) break;
                        candidate = candidate.GetParent();
                    }
                }
            }
        }
        return false;
    }
}
