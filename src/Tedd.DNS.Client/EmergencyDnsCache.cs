using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Runtime.CompilerServices;

namespace Tedd.DNS.Client;

/// <summary>
/// Options for <see cref="DnsEmergencyCache"/>. The cache reads the values at each lookup, so a change to an instance in
/// use applies at once; call <see cref="DnsEmergencyCache.ApplyOptions"/> after a change to free the memory of the data
/// that the new options do not keep.
/// </summary>
public sealed class DnsEmergencyOptions
{
    /// <summary>The value of <see cref="Level"/> that keeps all names and the final answers.</summary>
    public const int AllLevels = int.MaxValue;

    /// <summary>True: keep the data of <see cref="Level"/> and use it when the name servers do not answer. The default is false.</summary>
    public bool Enabled { get; set; }

    /// <summary>
    /// The depth of the kept data. 1 keeps the name servers that the root servers give: those of the top-level domains
    /// ("com"). 2 also keeps the name servers that the servers of a top-level domain give: those of the domains
    /// ("example.com", and "example.co.uk" when "uk" delegates it). <see cref="AllLevels"/> keeps the name servers of
    /// every zone and every final answer. The default is 1.
    /// </summary>
    public int Level { get; set; } = 1;

    /// <summary>
    /// True: use the kept data at once, without a question to the name servers that it replaces. False (default): use
    /// it only after the name servers failed (no answer in time, or "server failure").
    /// </summary>
    public bool Force { get; set; }
}

/// <summary>The name servers of a zone and their addresses, as a referral of the parent zone gave them.</summary>
/// <param name="Depth">The level of the delegation: the label count of the zone that gave the referral, plus one (1 for a delegation of the root).</param>
public sealed record DnsEmergencyDelegation(DnsName[] NameServers, IPEndPoint[] Addresses, int Depth);

/// <summary>
/// The emergency cache: the last known name servers of the zones up to a depth (<see cref="DnsEmergencyOptions.Level"/>),
/// and with all levels the last answer of every question. Nothing in it expires, and no cache rule (size, grace period,
/// flush) removes it; it is in memory only. A <see cref="RecursiveDnsClient"/> with this cache in its options uses the
/// kept name servers when the servers above them do not answer; an <see cref="EmergencyDnsClient"/> uses the kept
/// answers when its inner client fails.
/// </summary>
public sealed class DnsEmergencyCache
{
    /// <summary>The TTL of the records in an answer from this cache, in seconds (as a stale answer of RFC 8767).</summary>
    public const uint AnswerTtl = 30;

    private sealed class KeyComparer : IEqualityComparer<byte[]>, IAlternateEqualityComparer<ReadOnlySpan<byte>, byte[]>
    {
        public bool Equals(byte[]? x, byte[]? y) => x.AsSpan().SequenceEqual(y);
        public int GetHashCode([DisallowNull] byte[] obj) => GetHashCode(obj.AsSpan());
        public bool Equals(ReadOnlySpan<byte> alternate, byte[] other) => alternate.SequenceEqual(other);
        public byte[] Create(ReadOnlySpan<byte> alternate) => alternate.ToArray();

        public int GetHashCode(ReadOnlySpan<byte> alternate)
        {
            var hash = new HashCode();
            hash.AddBytes(alternate);
            return hash.ToHashCode();
        }
    }

    private readonly ConcurrentDictionary<DnsName, DnsEmergencyDelegation> _delegations = new();
    private readonly ConcurrentDictionary<byte[], byte[]> _answers = new(new KeyComparer());
    private readonly ConcurrentDictionary<byte[], byte[]>.AlternateLookup<ReadOnlySpan<byte>> _answerLookup;
    private long _answersSent, _delegationsUsed;

    public DnsEmergencyCache(DnsEmergencyOptions? options = null)
    {
        Options = options ?? new DnsEmergencyOptions();
        _answerLookup = _answers.GetAlternateLookup<ReadOnlySpan<byte>>();
    }

    /// <summary>The options. A change applies to the next lookup.</summary>
    public DnsEmergencyOptions Options { get; }

    /// <summary>The zones whose name servers are kept.</summary>
    public int DelegationCount => _delegations.Count;
    /// <summary>The kept answers.</summary>
    public int AnswerCount => _answers.Count;
    /// <summary>The answers that came from this cache.</summary>
    public long AnswersSent => Interlocked.Read(ref _answersSent);
    /// <summary>The resolution steps that used kept name servers in place of the servers above them.</summary>
    public long DelegationsUsed => Interlocked.Read(ref _delegationsUsed);

    /// <summary>
    /// True if the cache keeps a delegation of this depth: emergency mode is on, and the depth is within the level. The
    /// depth is the label count of the zone that gave the referral, plus one.
    /// </summary>
    public bool KeepsDepth(int depth) => Options.Enabled && depth >= 1 && depth <= Math.Max(1, Options.Level);

    /// <summary>True if the cache keeps final answers: emergency mode is on with all levels.</summary>
    public bool KeepsAnswers => Options.Enabled && Options.Level == DnsEmergencyOptions.AllLevels;

    /// <summary>True if the kept data is the answer at once, before the name servers are asked.</summary>
    public bool IsForced => Options.Enabled && Options.Force;

    /// <summary>Removes everything.</summary>
    public void Clear()
    {
        _delegations.Clear();
        _answers.Clear();
    }

    /// <summary>Removes the data that the options do not keep: all of it when emergency mode is off, else the deeper zones and (below all levels) the answers.</summary>
    public void ApplyOptions()
    {
        if (!Options.Enabled)
        {
            Clear();
            return;
        }
        foreach (KeyValuePair<DnsName, DnsEmergencyDelegation> pair in _delegations)
            if (!KeepsDepth(pair.Value.Depth)) _delegations.TryRemove(pair);
        if (!KeepsAnswers) _answers.Clear();
    }

    /// <summary>
    /// Keeps the name servers of a zone from a referral of <paramref name="parent"/>, if the delegation is within the
    /// level. A later call replaces them.
    /// </summary>
    public void StoreDelegation(DnsName zone, DnsName parent, DnsName[] nameServers, IPEndPoint[] addresses)
    {
        int depth = parent.LabelCount + 1;
        if (addresses.Length == 0 || zone.IsRoot || !KeepsDepth(depth)) return;
        _delegations[zone.Clone()] = new DnsEmergencyDelegation([.. nameServers.Select(n => n.Clone())], [.. addresses], depth);
    }

    /// <summary>The kept name servers of one zone.</summary>
    public bool TryGetDelegation(DnsName zone, [NotNullWhen(true)] out DnsEmergencyDelegation? delegation)
    {
        delegation = null;
        if (!Options.Enabled || !_delegations.TryGetValue(zone, out delegation)) return false;
        if (KeepsDepth(delegation.Depth)) return true;
        delegation = null;
        return false;
    }

    /// <summary>
    /// Finds the kept name servers of the deepest zone at or above <paramref name="name"/> and strictly below
    /// <paramref name="above"/>.
    /// </summary>
    public bool TryFindDelegation(DnsName name, DnsName above, out DnsName zone, [NotNullWhen(true)] out DnsEmergencyDelegation? delegation)
    {
        zone = default;
        delegation = null;
        if (!Options.Enabled || _delegations.IsEmpty || !name.IsSubdomainOf(above)) return false;
        for (DnsName candidate = name; !candidate.IsRoot && candidate != above; candidate = candidate.GetParent())
        {
            if (TryGetDelegation(candidate, out delegation))
            {
                zone = candidate;
                return true;
            }
        }
        return false;
    }

    /// <summary>Counts one resolution step that used kept name servers.</summary>
    internal void CountDelegationUse() => Interlocked.Increment(ref _delegationsUsed);

    /// <summary>
    /// Keeps the answer of a question, if the cache keeps answers and the answer is a complete NOERROR or NXDOMAIN
    /// answer to a standard query. A later answer to the same question replaces it.
    /// </summary>
    /// <param name="partition">Separates the answers of different clients, for example with and without DNSSEC validation.</param>
    public void StoreAnswer(byte partition, ReadOnlySpan<byte> query, ReadOnlySpan<byte> response)
    {
        if (!KeepsAnswers || !DnsHeader.TryRead(response, out DnsHeader header) || header.IsTruncated) return;
        if (DnsMessageInfo.GetResponseCode(response) is not (DnsResponseCode.NoError or DnsResponseCode.NameError)) return;
        Span<byte> key = stackalloc byte[CachingDnsClient.MaxKeyLength + 1];
        if (!CachingDnsClient.TryBuildKey(query, key[1..], out int keyLength)) return;
        key[0] = partition;
        _answers[key[..(keyLength + 1)].ToArray()] = response.ToArray();
    }

    /// <summary>
    /// Copies the kept answer of a question to <paramref name="responseBuffer"/>, with the identifier and the RD bit of
    /// the query and a TTL of at most <see cref="AnswerTtl"/> seconds.
    /// </summary>
    /// <returns>The response length, or 0 if no answer is kept.</returns>
    public int TryGetAnswer(byte partition, ReadOnlySpan<byte> query, Span<byte> responseBuffer)
    {
        if (!KeepsAnswers || _answers.IsEmpty) return 0;
        Span<byte> key = stackalloc byte[CachingDnsClient.MaxKeyLength + 1];
        if (!CachingDnsClient.TryBuildKey(query, key[1..], out int keyLength)) return 0;
        key[0] = partition;
        if (!_answerLookup.TryGetValue(key[..(keyLength + 1)], out byte[]? stored) || stored.Length > responseBuffer.Length) return 0;
        stored.CopyTo(responseBuffer);
        Span<byte> response = responseBuffer[..stored.Length];
        query[..2].CopyTo(response);
        response[2] = (byte)((response[2] & 0xFE) | (query[2] & 0x01));
        CachingDnsClient.CapTtls(response, AnswerTtl);
        Interlocked.Increment(ref _answersSent);
        return stored.Length;
    }
}

/// <summary>
/// A client that keeps the answers of its inner client in a <see cref="DnsEmergencyCache"/> (with all levels) and sends a
/// kept answer when the inner client fails or answers "server failure", or at once when emergency mode is forced.
/// </summary>
/// <param name="inner">The client that answers.</param>
/// <param name="cache">The emergency cache, which can be shared with other clients.</param>
/// <param name="partition">Separates the kept answers of this client from those of other clients of the same cache.</param>
/// <param name="ownsInner">Dispose <paramref name="inner"/> together with this client.</param>
public sealed class EmergencyDnsClient(IDnsClient inner, DnsEmergencyCache cache, byte partition, bool ownsInner = false) : IDnsClient
{
    /// <summary>The client that answers.</summary>
    public IDnsClient Inner => inner;

    /// <summary>The emergency cache.</summary>
    public DnsEmergencyCache Cache => cache;

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    public async ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
    {
        int kept;
        if (cache.IsForced && (kept = cache.TryGetAnswer(partition, query.Span, responseBuffer.Span)) > 0) return kept;
        int length;
        try
        {
            length = await inner.QueryAsync(query, responseBuffer, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not ObjectDisposedException && !cancellationToken.IsCancellationRequested)
        {
            if ((kept = cache.TryGetAnswer(partition, query.Span, responseBuffer.Span)) > 0) return kept;
            throw;
        }
        ReadOnlySpan<byte> response = responseBuffer.Span[..length];
        if (CachingDnsClient.IsServerFailure(response))
        {
            if ((kept = cache.TryGetAnswer(partition, query.Span, responseBuffer.Span)) > 0) return kept;
        }
        else cache.StoreAnswer(partition, query.Span, response);
        return length;
    }

    public ValueTask DisposeAsync() => ownsInner ? inner.DisposeAsync() : ValueTask.CompletedTask;
}
