using System.Collections.Concurrent;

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
    private readonly ConcurrentDictionary<DnsName, KeySet> _keyCache = new();
    private int _trimmingKeys;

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

        bool hasFinalAnswer = answers.Any(s => s.Type == question.Type || question.Type == DnsRecordType.ANY);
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
        foreach (DnsRecord record in records)
        {
            if (record.Type == DnsRecordType.RRSIG) continue;
            RecordSet? set = sets.Find(s => s.Type == record.Type && s.Name == record.Name);
            if (set is null) sets.Add(set = new RecordSet { Name = record.Name, Type = record.Type });
            set.Records.Add(record);
        }
        foreach (DnsRecord record in records)
        {
            if (record.Data is not RrsigRecordData rrsig) continue;
            sets.Find(s => s.Type == rrsig.TypeCovered && s.Name == record.Name)?.Signatures.Add(rrsig);
        }
        return sets;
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
        if (_keyCache.TryGetValue(zone, out KeySet cached) && Environment.TickCount64 < cached.ExpiresAt) return cached;
        KeySet result = await LoadKeysAsync(zone, depth, cancellationToken).ConfigureAwait(false);
        if (result.Status != DnssecStatus.Indeterminate)
        {
            if (_keyCache.Count >= MaxCachedKeys) TrimKeyCache();
            _keyCache[zone.Clone()] = result;
        }
        return result;
    }

    private void TrimKeyCache()
    {
        int max = Math.Max(16, MaxCachedKeys);
        if (_keyCache.Count < max || Interlocked.Exchange(ref _trimmingKeys, 1) != 0) return;
        try
        {
            long now = Environment.TickCount64;
            foreach (KeyValuePair<DnsName, KeySet> pair in _keyCache)
                if (now >= pair.Value.ExpiresAt) _keyCache.TryRemove(pair);

            int target = max - Math.Max(1, max / 10);
            if (_keyCache.Count <= target) return;
            foreach (KeyValuePair<DnsName, KeySet> pair in _keyCache)
            {
                if (_keyCache.Count <= target) break;
                _keyCache.TryRemove(pair);
            }
        }
        finally
        {
            Volatile.Write(ref _trimmingKeys, 0);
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
        if (!dsRecords.Any(d => Dnssec.IsSupported(d.Algorithm) && Dnssec.IsSupported(d.DigestType)))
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
        RecordSet? set = Group(response.Answers).Find(s => s.Type == DnsRecordType.DNSKEY && s.Name == zone);
        if (set is null) return new KeySet(DnssecStatus.Bogus, [], $"{zone} has a DS record but no DNSKEY records.", shortExpiry);

        DnsKeyRecordData[] keys = set.Records.Select(r => r.Data).OfType<DnsKeyRecordData>().ToArray();
        string? failure = null;
        foreach (DnsKeyRecordData key in keys)
        {
            // The key must match a DS record, and it must sign the DNSKEY set.
            if (!dsRecords.Any(ds => Dnssec.VerifyDs(ds, zone, key))) continue;
            foreach (RrsigRecordData rrsig in set.Signatures)
            {
                if (rrsig.KeyTag != key.KeyTag || rrsig.SignerName != zone) continue;
                DnssecVerifyResult result = Dnssec.VerifyRecordSet(set.Records, rrsig, key, ValidationTime);
                if (result == DnssecVerifyResult.Valid)
                {
                    uint ttl = Math.Min(set.Records.Min(r => r.Ttl), 3600);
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

        RecordSet? dsSet = Group(response.Answers).Find(s => s.Type == DnsRecordType.DS && s.Name == name);
        if (dsSet is not null)
        {
            (DnssecStatus s, string? r) = await ValidateSetAsync(dsSet, depth + 1, cancellationToken).ConfigureAwait(false);
            return new DsSet(s, s == DnssecStatus.Secure ? dsSet.Records.Select(x => x.Data).OfType<DsRecordData>().ToArray() : [], true, r);
        }

        // No DS record. The authority section must prove that with signed NSEC or NSEC3 records.
        List<RecordSet> authority = Group(response.Authorities);
        List<RecordSet> denial = authority.FindAll(s => s.Type is DnsRecordType.NSEC or DnsRecordType.NSEC3);
        if (denial.Count == 0 || denial.All(s => s.Signatures.Count == 0))
        {
            // An unsigned denial is acceptable only if the zone that answered is itself insecure.
            RecordSet? soa = authority.Find(s => s.Type == DnsRecordType.SOA);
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
                    byte[] hash = Dnssec.ComputeNsec3Hash(name, nsec3.Salt, nsec3.Iterations);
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
                        byte[] hash = Dnssec.ComputeNsec3Hash(candidate, nsec3.Salt, nsec3.Iterations);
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
