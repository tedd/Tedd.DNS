using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;

namespace Tedd.DNS.Client;

/// <summary>Options for <see cref="CachingDnsClient"/>.</summary>
public sealed class DnsCacheOptions
{
    /// <summary>The maximum number of cached responses. The default is 100 000.</summary>
    public int MaxEntries { get; set; } = 100_000;

    /// <summary>The longest time a response stays cached, in seconds. The default is one day.</summary>
    public uint MaxTtl { get; set; } = 86_400;

    /// <summary>The shortest time a positive response stays cached, in seconds. The default is 0: honour the record TTL.</summary>
    public uint MinTtl { get; set; }

    /// <summary>The longest time a negative response (NXDOMAIN or no data) stays cached, in seconds. The default is one hour.</summary>
    public uint MaxNegativeTtl { get; set; } = 3_600;

    /// <summary>The cache time for a negative response that has no SOA record, in seconds. The default is 30.</summary>
    public uint DefaultNegativeTtl { get; set; } = 30;
}

/// <summary>
/// A response cache in front of another client. The key is the question name, type, class, and the DO and CD bits.
/// A hit copies the stored response to the caller's buffer, sets the caller's identifier, and lowers every TTL by
/// the age of the entry. A lookup allocates nothing.
/// </summary>
public sealed class CachingDnsClient : IDnsClient
{
    private sealed class Entry
    {
        public required byte[] Response;
        public long StoredAt;
        public long ExpiresAt;
    }

    /// <summary>Compares key arrays by content and permits lookups with a span.</summary>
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

    private const int MaxKeyLength = DnsName.MaxWireLength + 5;

    private readonly IDnsClient _inner;
    private readonly bool _ownsInner;
    private readonly DnsCacheOptions _options;
    private readonly ConcurrentDictionary<byte[], Entry> _entries = new(new KeyComparer());
    private readonly ConcurrentDictionary<byte[], Entry>.AlternateLookup<ReadOnlySpan<byte>> _lookup;
    private long _hits, _misses;
    private int _evicting;

    /// <param name="inner">The client that answers cache misses.</param>
    /// <param name="options">Cache limits, or null for the defaults.</param>
    /// <param name="ownsInner">Dispose <paramref name="inner"/> together with this client.</param>
    public CachingDnsClient(IDnsClient inner, DnsCacheOptions? options = null, bool ownsInner = true)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        _options = options ?? new DnsCacheOptions();
        _ownsInner = ownsInner;
        _lookup = _entries.GetAlternateLookup<ReadOnlySpan<byte>>();
    }

    public long Hits => Interlocked.Read(ref _hits);
    public long Misses => Interlocked.Read(ref _misses);
    public int Count => _entries.Count;

    /// <summary>Removes all entries.</summary>
    public void Clear() => _entries.Clear();

    /// <summary>Removes the entries of one name for all types.</summary>
    public void Remove(DnsName name)
    {
        Span<byte> lower = stackalloc byte[DnsName.MaxWireLength];
        DnsNameWire.ToLower(name.Wire, lower);
        lower = lower[..name.WireLength];
        foreach (byte[] key in _entries.Keys)
            if (key.AsSpan(0, key.Length - 5).SequenceEqual(lower)) _entries.TryRemove(key, out _);
    }

    /// <summary>
    /// Builds the cache key of a query: lower-case question name, type, class, and one octet with the EDNS, DO, and CD bits.
    /// Returns false for a message that must not be cached: not a standard query or not exactly one question.
    /// </summary>
    private static bool TryBuildKey(ReadOnlySpan<byte> query, Span<byte> key, out int keyLength)
    {
        keyLength = 0;
        if (!DnsMessageReader.TryCreate(query, out DnsMessageReader reader)) return false;
        DnsHeader header = reader.Header;
        if (header.IsResponse || header.OpCode != DnsOpCode.Query || header.QuestionCount != 1) return false;
        if (!reader.TryReadQuestion(out DnsQuestionView question) || !question.TryGetName(key, out int nameLength)) return false;
        DnsNameWire.ToLower(key[..nameLength], key);
        BinaryPrimitives.WriteUInt16BigEndian(key[nameLength..], (ushort)question.Type);
        BinaryPrimitives.WriteUInt16BigEndian(key[(nameLength + 2)..], (ushort)question.Class);
        byte flags = (byte)((header.Flags & DnsHeaderFlags.CheckingDisabled) != 0 ? 1 : 0);
        if (header.AdditionalCount != 0 && DnsMessageInfo.TryGetEdns(query, out DnsEdnsView edns))
        {
            // A query without EDNS(0) must not receive a cached response that has an OPT record.
            flags |= 4;
            if (edns.DnssecOk) flags |= 2;
        }
        key[nameLength + 4] = flags;
        keyLength = nameLength + 5;
        return true;
    }

    /// <summary>Looks up a response without a call to the inner client.</summary>
    /// <returns>The response length, or 0 for a miss.</returns>
    public int TryGetCached(ReadOnlySpan<byte> query, Span<byte> responseBuffer)
    {
        Span<byte> key = stackalloc byte[MaxKeyLength];
        return TryBuildKey(query, key, out int keyLength) ? Lookup(key[..keyLength], query, responseBuffer) : 0;
    }

    private int Lookup(ReadOnlySpan<byte> key, ReadOnlySpan<byte> query, Span<byte> responseBuffer)
    {
        if (!_lookup.TryGetValue(key, out Entry? entry)) return 0;
        long now = Environment.TickCount64;
        if (now >= entry.ExpiresAt)
        {
            _lookup.TryRemove(key, out _);
            return 0;
        }
        byte[] stored = entry.Response;
        if (stored.Length > responseBuffer.Length) return 0;
        stored.CopyTo(responseBuffer);
        Span<byte> response = responseBuffer[..stored.Length];
        // Restore the identifier and the RD bit of this query.
        query[..2].CopyTo(response);
        response[2] = (byte)((response[2] & 0xFE) | (query[2] & 0x01));
        AgeTtls(response, (uint)((now - entry.StoredAt) / 1000));
        return stored.Length;
    }

    /// <summary>Lowers the TTL of every record by the age of the cache entry.</summary>
    private static void AgeTtls(Span<byte> response, uint ageSeconds)
    {
        if (ageSeconds == 0 || !DnsMessageReader.TryCreate(response, out DnsMessageReader reader)) return;
        while (reader.TryReadRecord(out DnsRecordView record))
        {
            if (record.Type == DnsRecordType.OPT) continue;
            int ttlOffset = record.DataOffset - 6;
            BinaryPrimitives.WriteUInt32BigEndian(response[ttlOffset..], record.Ttl > ageSeconds ? record.Ttl - ageSeconds : 0);
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    public async ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
    {
        int cached = TryGetCached(query.Span, responseBuffer.Span);
        if (cached > 0)
        {
            Interlocked.Increment(ref _hits);
            return cached;
        }
        Interlocked.Increment(ref _misses);
        int length = await _inner.QueryAsync(query, responseBuffer, cancellationToken).ConfigureAwait(false);
        Store(query.Span, responseBuffer.Span[..length]);
        return length;
    }

    /// <summary>Stores a response if it is cacheable: a complete NOERROR or NXDOMAIN answer to a standard query.</summary>
    public void Store(ReadOnlySpan<byte> query, ReadOnlySpan<byte> response)
    {
        if (!DnsHeader.TryRead(response, out DnsHeader header) || header.IsTruncated) return;
        DnsResponseCode code = DnsMessageInfo.GetResponseCode(response);
        if (code is not (DnsResponseCode.NoError or DnsResponseCode.NameError)) return;
        Span<byte> key = stackalloc byte[MaxKeyLength];
        if (!TryBuildKey(query, key, out int keyLength)) return;

        bool negative = code == DnsResponseCode.NameError || header.AnswerCount == 0;
        uint ttl = DnsMessageInfo.GetMinimumTtl(response, _options.MaxTtl);
        if (negative) ttl = header.AuthorityCount == 0 ? _options.DefaultNegativeTtl : Math.Min(ttl, _options.MaxNegativeTtl);
        else ttl = Math.Max(ttl, _options.MinTtl);
        if (ttl == 0) return;

        if (_entries.Count >= _options.MaxEntries) Evict();
        long now = Environment.TickCount64;
        _entries[key[..keyLength].ToArray()] = new Entry { Response = response.ToArray(), StoredAt = now, ExpiresAt = now + ttl * 1000L };
    }

    /// <summary>Removes expired entries, then entries in enumeration order until the cache is 10 % below its limit.</summary>
    private void Evict()
    {
        if (Interlocked.Exchange(ref _evicting, 1) != 0) return;
        try
        {
            long now = Environment.TickCount64;
            foreach (KeyValuePair<byte[], Entry> pair in _entries)
                if (now >= pair.Value.ExpiresAt) _entries.TryRemove(pair.Key, out _);
            int target = _options.MaxEntries - Math.Max(1, _options.MaxEntries / 10);
            if (_entries.Count <= target) return;
            foreach (KeyValuePair<byte[], Entry> pair in _entries)
            {
                _entries.TryRemove(pair.Key, out _);
                if (_entries.Count <= target) break;
            }
        }
        finally
        {
            Volatile.Write(ref _evicting, 0);
        }
    }

    public ValueTask DisposeAsync() => _ownsInner ? _inner.DisposeAsync() : ValueTask.CompletedTask;
}
