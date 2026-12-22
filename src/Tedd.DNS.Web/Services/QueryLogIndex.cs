using System.Buffers;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Claims;
using System.Text;
using System.Text.Unicode;
using Tedd.DNS.Modular;
using Tedd.DNS.Web.Data;

namespace Tedd.DNS.Web.Services;

/// <summary>One query of the query log, decoded for the web interface.</summary>
public readonly record struct QueryEntry(long Sequence, uint UnixSeconds, NetAddress Client, DnsRecordType Type, DnsQueryStatus Status,
    DnsTransportProtocol Protocol, ushort ElapsedUnits, DnsResponseCode? ResponseCode, string Domain, ushort Milliseconds = 0)
{
    /// <summary>The time of the query in Unix milliseconds.</summary>
    public long UnixMilliseconds => UnixSeconds * 1000L + Milliseconds;
    public DateTimeOffset Time => DateTimeOffset.FromUnixTimeMilliseconds(UnixMilliseconds);
    /// <summary>The time to answer in milliseconds.</summary>
    public double ElapsedMilliseconds => ElapsedUnits / 10.0;
    public bool IsBlocked => Status.IsBlocked();
}

/// <summary>The queries of one client address in the query log.</summary>
public sealed record ClientActivity(NetAddress Client, long Queries, long Blocked, DateTimeOffset LastSeen);

/// <summary>A filter for <see cref="QueryLogIndex.Query"/>. Null members do not filter.</summary>
public sealed record QueryFilter(string? Domain = null, string? Client = null, DnsRecordType? Type = null, IReadOnlyCollection<DnsQueryStatus>? Status = null,
    DateTimeOffset? From = null, DateTimeOffset? To = null);

/// <summary>The numbers of the dashboard for one time range.</summary>
public sealed record DashboardData(long Total, long Blocked, long Cached, long Forwarded, long Local, int UniqueDomains, int UniqueClients,
    IReadOnlyList<TimeBucket> Timeline, IReadOnlyList<NameCount> TopPermitted, IReadOnlyList<NameCount> TopBlocked, IReadOnlyList<NameCount> TopClients,
    IReadOnlyList<NameCount> QueryTypes, IReadOnlyList<NameCount> StatusCounts, double AverageMilliseconds)
{
    public double BlockedPercent => Total == 0 ? 0 : Blocked * 100.0 / Total;
    public double CachedPercent => Total == 0 ? 0 : Cached * 100.0 / Total;
}

/// <summary>The queries of one interval of the timeline.</summary>
public readonly record struct TimeBucket(DateTimeOffset Start, int Permitted, int Blocked, int Cached);

public readonly record struct NameCount(string Name, long Count);

/// <summary>
/// The limit of the data that a signed-in user can see. An administrator and a user without restriction see all
/// queries; a restricted user sees only the queries from the own client addresses.
/// </summary>
public sealed class UserScope
{
    private readonly (NetAddress Network, int Prefix)[] _networks;

    private UserScope(bool isAdmin, bool isRestricted, (NetAddress, int)[] networks)
    {
        IsAdmin = isAdmin;
        IsRestricted = isRestricted;
        _networks = networks;
    }

    public bool IsAdmin { get; }
    public bool IsRestricted { get; }

    /// <summary>The scope that sees nothing: for a request without a signed-in user.</summary>
    public static UserScope None { get; } = new(false, true, []);

    /// <summary>Builds the scope of a user.</summary>
    /// <param name="browserAddress">The address that the browser of the user connects from.</param>
    public static UserScope For(ApplicationUser? user, string? browserAddress)
    {
        if (user is null) return None;
        bool isAdmin = user.Role == AppRoles.Admin;
        if (isAdmin || !user.RestrictToOwnData) return new UserScope(isAdmin, false, []);
        var networks = new List<(NetAddress, int)>();
        IEnumerable<string> addresses = user.IncludeBrowserAddress && !string.IsNullOrEmpty(browserAddress) ? user.OwnAddresses.Append(browserAddress) : user.OwnAddresses;
        foreach (string text in addresses)
        {
            if (DnsData.NormalizeClientAddress(text, out _) is not { } normal) continue;
            int slash = normal.IndexOf('/');
            if (!NetAddress.TryParse(slash < 0 ? normal : normal.AsSpan(0, slash), out NetAddress address)) continue;
            networks.Add((address, slash < 0 ? address.Length * 8 : int.Parse(normal.AsSpan(slash + 1))));
        }
        return new UserScope(false, true, [.. networks]);
    }

    /// <summary>True if the user can see queries of this client.</summary>
    public bool CanSee(NetAddress client)
    {
        if (!IsRestricted) return true;
        foreach ((NetAddress network, int prefix) in _networks)
            if (network.Length == client.Length && client.IsInSubnet(network, prefix)) return true;
        return false;
    }

    /// <summary>The own addresses as text, for display.</summary>
    public IEnumerable<string> Describe() => _networks.Select(n => n.Prefix == n.Network.Length * 8 ? n.Network.ToString() : $"{n.Network}/{n.Prefix}");
}

/// <summary>
/// The recent query log in memory. The service reads the log blocks that the DNS servers store through the storage
/// module, decodes them, and keeps the newest records (configuration "Ui:QueryLogRecords", default 200 000) for the
/// query log page and top-domain lists, plus a 24-hour per-minute rollup so the dashboard timeline and totals always
/// cover the full 24 hours even when more than <see cref="Capacity"/> queries arrive in a day.
/// </summary>
public sealed class QueryLogIndex(IDnsIoModule io, DnsServerHost host, IConfiguration configuration, ILogger<QueryLogIndex> logger, StorageStatus? storage = null) : BackgroundService
{
    // A batch that another server wrote with a clock that is behind ours can appear with an older time, so each read goes back this far.
    private const long OverlapMilliseconds = 60_000;
    // 25 hours of 1-minute buckets so a 24-hour dashboard window never wraps onto itself.
    private const int RollupMinutes = 25 * 60;
    // Caps per-minute client maps so a spoofed-IP flood cannot exhaust memory.
    private const int MaxRollupClientsPerMinute = 2_048;

    [InlineArray(16)]
    private struct StatusCounts64
    {
        private long _e0;
    }

    [InlineArray(16)]
    private struct StatusCounts32
    {
        private uint _e0;
    }

    private struct ClientMinute
    {
        public long Total;
        public long ElapsedUnits;
        public StatusCounts32 Status;
    }

    private struct MinuteSlot
    {
        public long Minute;
        public long Total;
        public long ElapsedUnits;
        public StatusCounts64 Status;
        public Dictionary<DnsRecordType, long>? Types;
        public Dictionary<NetAddress, ClientMinute>? Clients;
    }

    /// <summary>
    /// Unmanaged ring-buffer entry (zero GC references). The domain text is interned in <see cref="DomainTable"/>
    /// backed by <see cref="Utf8StringStore"/> and decoded to a <see cref="string"/> only at the UI boundary.
    /// </summary>
    [StructLayout(LayoutKind.Auto)]
    private readonly struct RingEntry(
        long sequence,
        uint unixSeconds,
        NetAddress client,
        DnsRecordType type,
        DnsQueryStatus status,
        DnsTransportProtocol protocol,
        ushort elapsedUnits,
        DnsResponseCode? responseCode,
        Utf8StringHandle domain,
        ushort milliseconds)
    {
        public readonly long Sequence = sequence;
        public readonly uint UnixSeconds = unixSeconds;
        public readonly NetAddress Client = client;
        public readonly DnsRecordType Type = type;
        public readonly DnsQueryStatus Status = status;
        public readonly DnsTransportProtocol Protocol = protocol;
        public readonly ushort ElapsedUnits = elapsedUnits;
        public readonly DnsResponseCode? ResponseCode = responseCode;
        public readonly Utf8StringHandle Domain = domain;
        public readonly ushort Milliseconds = milliseconds;

        public long UnixMilliseconds => UnixSeconds * 1000L + Milliseconds;
        public bool IsBlocked => Status.IsBlocked();
    }

    /// <summary>
    /// Reference-counted UTF-8 domain intern table backed by <see cref="Utf8StringStore"/>.
    /// Holds only unmanaged bucket structs and pooled UTF-8 byte chunks (zero per-domain strings or GC references).
    /// All callers must hold <see cref="_lock"/>.
    /// </summary>
    private sealed class DomainTable : IDisposable
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct Bucket
        {
            public uint Hash; // 0 means empty.
            public Utf8StringHandle Handle;
            public int RefCount;
        }

        private readonly Utf8StringStore _store;
        private Bucket[] _buckets = [];
        private int _count;

        public DomainTable(int ringCapacity)
        {
            int chunkSize = (int)Math.Clamp(
                BitOperations.RoundUpToPowerOf2((uint)Math.Min((long)ringCapacity * 8, 4 * 1024 * 1024)),
                64 * 1024,
                4 * 1024 * 1024);
            _store = new Utf8StringStore(chunkSize);
        }

        public int Count => _count;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public ReadOnlySpan<byte> GetUtf8(Utf8StringHandle handle) => _store.GetUtf8(handle);

        public string GetString(Utf8StringHandle handle) => _store.GetString(handle);

        public Utf8StringHandle Acquire(ReadOnlySpan<byte> utf8)
        {
            uint hash = HashUtf8(utf8);
            if (_buckets.Length > 0)
            {
                int mask = _buckets.Length - 1;
                int idx = (int)hash & mask;
                while (true)
                {
                    ref Bucket b = ref _buckets[idx];
                    if (b.Hash == 0) break;
                    if (b.Hash == hash && _store.Equals(b.Handle, utf8))
                    {
                        b.RefCount++;
                        return b.Handle;
                    }
                    idx = (idx + 1) & mask;
                }
            }

            Utf8StringHandle handle = _store.Add(utf8);
            if (_buckets.Length == 0 || (_count + 1) * 10 >= _buckets.Length * 7)
                GrowBuckets();

            int insertMask = _buckets.Length - 1;
            int insertIdx = (int)hash & insertMask;
            while (_buckets[insertIdx].Hash != 0) insertIdx = (insertIdx + 1) & insertMask;
            _buckets[insertIdx] = new Bucket { Hash = hash, Handle = handle, RefCount = 1 };
            _count++;
            return handle;
        }

        public void Release(Utf8StringHandle handle)
        {
            if (handle.IsDefault || _buckets.Length == 0) return;
            uint hash = HashUtf8(_store.GetUtf8(handle));
            int mask = _buckets.Length - 1;
            int idx = (int)hash & mask;
            while (true)
            {
                ref Bucket b = ref _buckets[idx];
                if (b.Hash == 0) return;
                if (b.Hash == hash && b.Handle == handle)
                {
                    if (--b.RefCount > 0) return;
                    RemoveBucketAt(idx);
                    _store.Remove(handle);
                    return;
                }
                idx = (idx + 1) & mask;
            }
        }

        public void CompactIfNeeded()
        {
            long alloc = _store.AllocatedBytes;
            if (alloc > 0 && _store.DeadBytes * 4 >= alloc)
                _store.Compact(0.25);
            if (_buckets.Length > 1024 && _count < _buckets.Length / 8)
            {
                int target = Math.Max(1024, (int)BitOperations.RoundUpToPowerOf2((uint)Math.Max(_count * 4, 1024)));
                if (target < _buckets.Length) ResizeBuckets(target);
            }
        }

        public void Dispose() => _store.Dispose();

        /// <summary>Removes the bucket at <paramref name="index"/> using Knuth Algorithm R backward-shift (no tombstones).</summary>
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
            _count--;
        }

        private void GrowBuckets() => ResizeBuckets(_buckets.Length == 0 ? 64 : _buckets.Length * 2);

        private void ResizeBuckets(int newCap)
        {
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

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static uint HashUtf8(ReadOnlySpan<byte> utf8)
        {
            var hc = new HashCode();
            hc.AddBytes(utf8);
            uint h = (uint)hc.ToHashCode();
            return h == 0 ? 1u : h;
        }
    }

    private readonly Lock _lock = new();
    private readonly SemaphoreSlim _refreshLock = new(1, 1);
    private readonly int _capacity = Math.Clamp(configuration.GetValue("Ui:QueryLogRecords", 200_000), 1_000, 5_000_000);
    private DomainTable? _domains;
    private readonly HashSet<string> _recentKeys = new(StringComparer.Ordinal);
    private readonly Queue<(string Key, long WrittenAt)> _recentOrder = new();
    private readonly List<RingEntry> _pending = [];
    private RingEntry[] _ring = [];
    private MinuteSlot[] _rollup = [];
    private long _newestRollupMinute = -1;
    private int _start, _count;
    private long _sequence;
    private long _lastWrittenAt;
    private long _lastRefresh;
    private bool _loaded;

    private DomainTable Domains => _domains ??= new DomainTable(_capacity);

    public override void Dispose()
    {
        lock (_lock) _domains?.Dispose();
        base.Dispose();
    }

    /// <summary>Raised after new records arrived. Pages use it to update themselves.</summary>
    public event Action? Updated;

    /// <summary>The number of records in memory.</summary>
    public int Count
    {
        get { lock (_lock) return _count; }
    }

    public int Capacity => _capacity;

    /// <summary>The number of distinct domain names currently held in the UTF-8 string store.</summary>
    public int UniqueDomainCount
    {
        get { lock (_lock) return _domains?.Count ?? 0; }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (storage is { IsAvailable: false }) return;
        TimeSpan interval = TimeSpan.FromSeconds(Math.Clamp(configuration.GetValue("Ui:QueryLogSeconds", 5), 1, 3600));
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await RefreshAsync(flush: false, stoppingToken);
                await Task.Delay(interval, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception e)
            {
                logger.LogError(e, "The query log could not be read.");
                await Task.Delay(TimeSpan.FromSeconds(10), stoppingToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            }
        }
    }

    /// <summary>Reads the new log blocks now.</summary>
    /// <param name="flush">True: the DNS server of this process first stores its buffered records, so that the newest queries are included. At most one time each second.</param>
    public async Task RefreshAsync(bool flush = false, CancellationToken cancellationToken = default)
    {
        await _refreshLock.WaitAsync(cancellationToken);
        try
        {
            long now = Environment.TickCount64;
            if (flush && now - _lastRefresh < 1000) return;
            _lastRefresh = now;
            if (flush && host.Server is { } server) await server.FlushLogAsync(cancellationToken);

            // The first read takes the last 24 hours; later reads continue after the newest block.
            long after = _loaded ? _lastWrittenAt - OverlapMilliseconds : DateTimeOffset.UtcNow.AddHours(-24).ToUnixTimeMilliseconds();
            int added = 0;
            await foreach (QueryLogBatch batch in io.ReadQueryLogAsync(after, cancellationToken))
            {
                lock (_lock)
                {
                    if (!_recentKeys.Add(batch.Key)) continue;
                    _recentOrder.Enqueue((batch.Key, batch.WrittenAt));
                    if (batch.WrittenAt > _lastWrittenAt) _lastWrittenAt = batch.WrittenAt;
                    Decode(batch.Data.Span);
                    // Keys older than the overlap cannot come again.
                    while (_recentOrder.TryPeek(out (string Key, long WrittenAt) oldest) && oldest.WrittenAt < _lastWrittenAt - 2 * OverlapMilliseconds)
                    {
                        _recentKeys.Remove(oldest.Key);
                        _recentOrder.Dequeue();
                    }
                    // Flush periodically during large initial loads so pending records and interned domains stay bounded.
                    if (_pending.Count >= 65_536) added += Commit();
                }
            }
            lock (_lock) added += Commit();
            _loaded = true;
            if (added > 0) Updated?.Invoke();
        }
        finally
        {
            _refreshLock.Release();
        }
    }

    /// <summary>Decodes a block into the pending records. The caller holds the lock.</summary>
    [SkipLocalsInit]
    private void Decode(ReadOnlySpan<byte> data)
    {
        DomainTable domains = Domains;
        Span<char> charBuffer = stackalloc char[DnsName.MaxWireLength * 4];
        Span<byte> utf8Buffer = stackalloc byte[DnsName.MaxWireLength * 4];
        while (DnsQueryLogFormat.TryRead(data, out DnsQueryLogRecord record, out int consumed))
        {
            data = data[consumed..];
            ReadOnlySpan<char> text = DnsNameWire.TryFormat(record.QuestionName, charBuffer, out int written) && written > 0 ? charBuffer[..written] : ".";
            int utf8Len;
            if (Ascii.FromUtf16(text, utf8Buffer, out utf8Len) != OperationStatus.Done)
                utf8Len = Encoding.UTF8.GetBytes(text, utf8Buffer);
            Utf8StringHandle domain = domains.Acquire(utf8Buffer[..utf8Len]);
            RecordToRollup(record.UnixSeconds, record.Source, record.QuestionType, record.Status, record.ElapsedUnits);
            _pending.Add(new RingEntry(++_sequence, record.UnixSeconds, record.Source, record.QuestionType, record.Status, record.Protocol, record.ElapsedUnits,
                record.ResponseCode, domain, record.Milliseconds));
        }
    }

    /// <summary>Adds one decoded record to the 25-hour per-minute rollup. The caller holds <see cref="_lock"/>.</summary>
    private void RecordToRollup(uint unixSeconds, NetAddress client, DnsRecordType type, DnsQueryStatus status, ushort elapsedUnits)
    {
        long minute = unixSeconds / 60L;
        if (_rollup.Length == 0)
        {
            _rollup = new MinuteSlot[RollupMinutes];
            for (int i = 0; i < _rollup.Length; i++) _rollup[i].Minute = -1;
            _newestRollupMinute = minute;
        }
        else if (minute > _newestRollupMinute)
        {
            _newestRollupMinute = minute;
        }
        else if (minute <= _newestRollupMinute - RollupMinutes)
        {
            return;
        }

        ref MinuteSlot slot = ref _rollup[(int)(minute % RollupMinutes)];
        if (slot.Minute != minute)
        {
            slot.Minute = minute;
            slot.Total = 0;
            slot.ElapsedUnits = 0;
            slot.Status = default;
            slot.Types?.Clear();
            slot.Clients?.Clear();
        }

        int statusIndex = (int)status & 15;
        slot.Total++;
        slot.ElapsedUnits += elapsedUnits;
        slot.Status[statusIndex]++;

        slot.Types ??= new Dictionary<DnsRecordType, long>(8);
        CollectionsMarshal.GetValueRefOrAddDefault(slot.Types, type, out _)++;

        slot.Clients ??= new Dictionary<NetAddress, ClientMinute>(16);
        ref ClientMinute cm = ref CollectionsMarshal.GetValueRefOrNullRef(slot.Clients, client);
        if (!Unsafe.IsNullRef(ref cm))
        {
            cm.Total++;
            cm.ElapsedUnits += elapsedUnits;
            cm.Status[statusIndex]++;
        }
        else if (slot.Clients.Count < MaxRollupClientsPerMinute)
        {
            ClientMinute created = new() { Total = 1, ElapsedUnits = elapsedUnits };
            created.Status[statusIndex] = 1;
            slot.Clients.Add(client, created);
        }
    }

    /// <summary>
    /// Moves the pending records into the ring in time order. The caller holds the lock.
    /// The blocks of the store are not in time order: the log writer has one buffer for each thread stripe, and the nodes of a cluster
    /// store their blocks at different times.
    /// </summary>
    /// <returns>The number of new records.</returns>
    private int Commit()
    {
        int added = _pending.Count;
        if (added == 0) return 0;
        if (_ring.Length == 0) _ring = new RingEntry[_capacity];
        _pending.Sort(ByTime);

        // Records of the ring that are newer than the oldest new record go back into the sort.
        long oldest = _pending[0].UnixMilliseconds;
        int newer = 0;
        while (newer < _count && _ring[(_start + _count - 1 - newer) % _capacity].UnixMilliseconds > oldest) newer++;
        if (newer > 0)
        {
            for (int i = _count - newer; i < _count; i++) _pending.Add(_ring[(_start + i) % _capacity]);
            _count -= newer;
            _pending.Sort(ByTime);
        }

        DomainTable domains = Domains;
        bool evictedAny = false;
        foreach (RingEntry entry in _pending)
        {
            if (_count < _capacity) _ring[(_start + _count++) % _capacity] = entry;
            else
            {
                domains.Release(_ring[_start].Domain);
                _ring[_start] = entry;
                _start = (_start + 1) % _capacity;
                evictedAny = true;
            }
        }
        _pending.Clear();
        if (_pending.Capacity > 65_536) _pending.Capacity = 4_096;
        if (evictedAny) domains.CompactIfNeeded();
        return added;
    }

    /// <summary>Time order; the arrival number decides for records of the same millisecond, because the sort is not stable.</summary>
    private static readonly Comparison<RingEntry> ByTime = static (a, b) =>
    {
        int order = a.UnixMilliseconds.CompareTo(b.UnixMilliseconds);
        return order != 0 ? order : a.Sequence.CompareTo(b.Sequence);
    };

    /// <summary>One page of the query log, newest first.</summary>
    /// <param name="total">The number of records that match the filter.</param>
    [SkipLocalsInit]
    public List<QueryEntry> Query(UserScope scope, QueryFilter filter, int skip, int take, out int total)
    {
        uint from = filter.From is { } f ? (uint)Math.Max(0, f.ToUnixTimeSeconds()) : 0;
        uint to = filter.To is { } t ? (uint)Math.Max(0, t.ToUnixTimeSeconds()) : uint.MaxValue;
        string? domain = string.IsNullOrWhiteSpace(filter.Domain) ? null : filter.Domain.Trim();
        string? client = string.IsNullOrWhiteSpace(filter.Client) ? null : filter.Client.Trim();
        // A full address selects that client only: "192.168.1.1" must not show 192.168.1.10. Other text is the start of an address.
        NetAddress exactClient = default;
        bool isExactClient = client is not null && NetAddress.TryParse(client, out exactClient);
        bool hasStatus = filter.Status is { Count: > 0 };

        bool domainIsAscii = domain is not null && Ascii.IsValid(domain);
        byte[]? rentedNeedle = null;
        Span<byte> domainLower = domainIsAscii
            ? (domain!.Length <= 256 ? stackalloc byte[256] : (rentedNeedle = ArrayPool<byte>.Shared.Rent(domain.Length))).Slice(0, domain.Length)
            : default;
        if (domainIsAscii)
        {
            for (int i = 0; i < domain!.Length; i++)
            {
                byte b = (byte)domain[i];
                domainLower[i] = (uint)(b - 'A') <= ('Z' - 'A') ? (byte)(b | 0x20) : b;
            }
        }

        var result = new List<QueryEntry>(Math.Min(Math.Max(take, 0), 1024));
        total = 0;
        try
        {
            Span<char> decodeBuf = stackalloc char[DnsName.MaxWireLength * 4];
            Span<char> clientBuf = stackalloc char[64];
            lock (_lock)
            {
                DomainTable? domains = _domains;
                for (int i = _count - 1; i >= 0; i--)
                {
                    ref readonly RingEntry entry = ref _ring[(_start + i) % _capacity];
                    if (!scope.CanSee(entry.Client)) continue;
                    if (entry.UnixSeconds < from || entry.UnixSeconds > to) continue;
                    if (filter.Type is not null && entry.Type != filter.Type) continue;
                    if (hasStatus && !filter.Status!.Contains(entry.Status)) continue;
                    if (domain is not null)
                    {
                        ReadOnlySpan<byte> utf8 = domains!.GetUtf8(entry.Domain);
                        if (domainIsAscii)
                        {
                            if (!ContainsIgnoreAsciiCase(utf8, domainLower)) continue;
                        }
                        else if (!ContainsUtf8IgnoreCase(utf8, domain, decodeBuf)) continue;
                    }
                    if (client is not null)
                    {
                        if (isExactClient)
                        {
                            if (entry.Client != exactClient) continue;
                        }
                        else if (!entry.Client.TryFormat(clientBuf, out int clientChars)
                            || !clientBuf[..clientChars].StartsWith(client, StringComparison.OrdinalIgnoreCase))
                        {
                            continue;
                        }
                    }

                    if (total++ >= skip && result.Count < take)
                    {
                        result.Add(new QueryEntry(entry.Sequence, entry.UnixSeconds, entry.Client, entry.Type, entry.Status, entry.Protocol,
                            entry.ElapsedUnits, entry.ResponseCode, domains!.GetString(entry.Domain), entry.Milliseconds));
                    }
                }
            }
        }
        finally
        {
            if (rentedNeedle is not null) ArrayPool<byte>.Shared.Return(rentedNeedle);
        }
        return result;
    }

    private static bool ContainsIgnoreAsciiCase(ReadOnlySpan<byte> haystack, ReadOnlySpan<byte> lowerNeedle)
    {
        if (lowerNeedle.IsEmpty) return true;
        int limit = haystack.Length - lowerNeedle.Length;
        if (limit < 0) return false;
        byte first = lowerNeedle[0];
        bool firstIsLetter = (uint)(first - 'a') <= ('z' - 'a');
        for (int i = 0; i <= limit; i++)
        {
            byte b = haystack[i];
            if (firstIsLetter ? (byte)(b | 0x20) != first : b != first) continue;
            bool match = true;
            for (int j = 1; j < lowerNeedle.Length; j++)
            {
                byte hb = haystack[i + j];
                byte nb = lowerNeedle[j];
                if (hb == nb) continue;
                if ((uint)(nb - 'a') <= ('z' - 'a') && (byte)(hb | 0x20) == nb) continue;
                match = false;
                break;
            }
            if (match) return true;
        }
        return false;
    }

    private static bool ContainsUtf8IgnoreCase(ReadOnlySpan<byte> utf8, ReadOnlySpan<char> needle, Span<char> scratch)
    {
        char[]? rented = null;
        Span<char> dst = utf8.Length <= scratch.Length ? scratch : (rented = ArrayPool<char>.Shared.Rent(utf8.Length));
        try
        {
            int chars = Encoding.UTF8.GetChars(utf8, dst);
            return dst[..chars].Contains(needle, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (rented is not null) ArrayPool<char>.Shared.Return(rented);
        }
    }

    /// <summary>The clients of the records that the scope can see, the one with the most queries first.</summary>
    public List<ClientActivity> GetClients(UserScope scope)
    {
        var clients = new Dictionary<NetAddress, (long Queries, long Blocked, long LastSeen)>();
        lock (_lock)
        {
            for (int i = 0; i < _count; i++)
            {
                ref readonly RingEntry entry = ref _ring[(_start + i) % _capacity];
                if (!scope.CanSee(entry.Client)) continue;
                ref (long Queries, long Blocked, long LastSeen) value = ref CollectionsMarshal.GetValueRefOrAddDefault(clients, entry.Client, out _);
                value.Queries++;
                if (entry.IsBlocked) value.Blocked++;
                value.LastSeen = Math.Max(value.LastSeen, entry.UnixMilliseconds);
            }
        }
        return [.. clients.OrderByDescending(c => c.Value.Queries).ThenBy(c => c.Key)
            .Select(c => new ClientActivity(c.Key, c.Value.Queries, c.Value.Blocked, DateTimeOffset.FromUnixTimeMilliseconds(c.Value.LastSeen)))];
    }

    /// <summary>The numbers of the dashboard for the last <paramref name="hours"/> hours.</summary>
    /// <param name="bucketMinutes">The length of one interval of the timeline.</param>
    public DashboardData GetDashboard(UserScope scope, int hours = 24, int bucketMinutes = 10, int top = 10)
    {
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        long bucketSeconds = bucketMinutes * 60L;
        long first = (now - hours * 3600L) / bucketSeconds * bucketSeconds + bucketSeconds;
        int bucketCount = (int)((now - first) / bucketSeconds) + 1;
        var permitted = new long[bucketCount];
        var blocked = new long[bucketCount];
        var cached = new long[bucketCount];
        int domainHint = Math.Clamp(_domains?.Count ?? 64, 64, _capacity);
        var domains = new Dictionary<Utf8StringHandle, (long Permitted, long Blocked)>(domainHint);
        var clients = new Dictionary<NetAddress, long>(64);
        var types = new Dictionary<DnsRecordType, long>(16);
        var status = new long[16];
        long total = 0, elapsed = 0;
        NameCount[] topPermitted;
        NameCount[] topBlocked;

        lock (_lock)
        {
            long firstMinute = first / 60L;
            long nowMinute = now / 60L;
            bool useRollup = hours <= 24 && bucketMinutes >= 1 && _rollup.Length > 0 && firstMinute > _newestRollupMinute - RollupMinutes;

            if (useRollup)
            {
                long lastMinute = Math.Min(Math.Max(nowMinute, _newestRollupMinute), firstMinute + RollupMinutes - 1);
                for (long m = firstMinute; m <= lastMinute; m++)
                {
                    ref MinuteSlot slot = ref _rollup[(int)(m % RollupMinutes)];
                    if (slot.Minute != m || slot.Total == 0) continue;
                    int bucket = (int)Math.Min((m - firstMinute) / bucketMinutes, bucketCount - 1);

                    if (!scope.IsRestricted)
                    {
                        total += slot.Total;
                        elapsed += slot.ElapsedUnits;
                        for (int s = 0; s < 16; s++) status[s] += slot.Status[s];
                        long slotBlocked = slot.Status[(int)DnsQueryStatus.BlockedList]
                            + slot.Status[(int)DnsQueryStatus.BlockedExact]
                            + slot.Status[(int)DnsQueryStatus.BlockedRegex];
                        long slotCached = slot.Status[(int)DnsQueryStatus.Cached];
                        blocked[bucket] += slotBlocked;
                        cached[bucket] += slotCached;
                        permitted[bucket] += slot.Total - slotBlocked - slotCached;
                        if (slot.Types is not null)
                        {
                            foreach (KeyValuePair<DnsRecordType, long> kv in slot.Types)
                                CollectionsMarshal.GetValueRefOrAddDefault(types, kv.Key, out _) += kv.Value;
                        }
                        if (slot.Clients is not null)
                        {
                            foreach (KeyValuePair<NetAddress, ClientMinute> kv in slot.Clients)
                                CollectionsMarshal.GetValueRefOrAddDefault(clients, kv.Key, out _) += kv.Value.Total;
                        }
                    }
                    else if (slot.Clients is not null)
                    {
                        foreach (KeyValuePair<NetAddress, ClientMinute> kv in slot.Clients)
                        {
                            if (!scope.CanSee(kv.Key)) continue;
                            ClientMinute cm = kv.Value;
                            total += cm.Total;
                            elapsed += cm.ElapsedUnits;
                            for (int s = 0; s < 16; s++) status[s] += cm.Status[s];
                            long cmBlocked = (long)cm.Status[(int)DnsQueryStatus.BlockedList]
                                + cm.Status[(int)DnsQueryStatus.BlockedExact]
                                + cm.Status[(int)DnsQueryStatus.BlockedRegex];
                            long cmCached = cm.Status[(int)DnsQueryStatus.Cached];
                            blocked[bucket] += cmBlocked;
                            cached[bucket] += cmCached;
                            permitted[bucket] += cm.Total - cmBlocked - cmCached;
                            CollectionsMarshal.GetValueRefOrAddDefault(clients, kv.Key, out _) += cm.Total;
                        }
                    }
                }

                // Top domains (and query types for restricted scopes) come from the in-memory query ring.
                for (int i = _count - 1; i >= 0; i--)
                {
                    ref readonly RingEntry entry = ref _ring[(_start + i) % _capacity];
                    if (entry.UnixSeconds < first || !scope.CanSee(entry.Client)) continue;
                    ref (long Permitted, long Blocked) counts = ref CollectionsMarshal.GetValueRefOrAddDefault(domains, entry.Domain, out _);
                    if (entry.IsBlocked) counts.Blocked++;
                    else counts.Permitted++;
                    if (scope.IsRestricted)
                        CollectionsMarshal.GetValueRefOrAddDefault(types, entry.Type, out _)++;
                }
            }
            else
            {
                for (int i = _count - 1; i >= 0; i--)
                {
                    ref readonly RingEntry entry = ref _ring[(_start + i) % _capacity];
                    // The ring is in arrival order, which is close to time order: older blocks from another server can still follow.
                    if (entry.UnixSeconds < first || !scope.CanSee(entry.Client)) continue;
                    int bucket = (int)Math.Min((entry.UnixSeconds - first) / bucketSeconds, bucketCount - 1);
                    total++;
                    elapsed += entry.ElapsedUnits;
                    status[(int)entry.Status & 15]++;
                    bool isBlocked = entry.IsBlocked;
                    if (isBlocked) blocked[bucket]++;
                    else if (entry.Status == DnsQueryStatus.Cached) cached[bucket]++;
                    else permitted[bucket]++;
                    ref (long Permitted, long Blocked) counts = ref CollectionsMarshal.GetValueRefOrAddDefault(domains, entry.Domain, out _);
                    if (isBlocked) counts.Blocked++;
                    else counts.Permitted++;
                    CollectionsMarshal.GetValueRefOrAddDefault(clients, entry.Client, out _)++;
                    CollectionsMarshal.GetValueRefOrAddDefault(types, entry.Type, out _)++;
                }
            }

            // Materialize only the top-N domain strings while holding _lock using bounded min-heaps (O(U log top) instead of sorting all U domains).
            DomainTable? domainTable = _domains;
            topPermitted = TopDomains(domains, domainTable!, top, blockedOnly: false);
            topBlocked = TopDomains(domains, domainTable!, top, blockedOnly: true);
        }

        var timeline = new TimeBucket[bucketCount];
        for (int i = 0; i < bucketCount; i++)
        {
            timeline[i] = new TimeBucket(
                DateTimeOffset.FromUnixTimeSeconds(first + i * bucketSeconds),
                (int)Math.Min(permitted[i], int.MaxValue),
                (int)Math.Min(blocked[i], int.MaxValue),
                (int)Math.Min(cached[i], int.MaxValue));
        }
        long blockedTotal = status[(int)DnsQueryStatus.BlockedList] + status[(int)DnsQueryStatus.BlockedExact] + status[(int)DnsQueryStatus.BlockedRegex];
        return new DashboardData(total, blockedTotal, status[(int)DnsQueryStatus.Cached], status[(int)DnsQueryStatus.Forwarded] + status[(int)DnsQueryStatus.Allowed],
            status[(int)DnsQueryStatus.Local], domains.Count, clients.Count, timeline,
            topPermitted,
            topBlocked,
            TopClients(clients, top),
            [.. types.OrderByDescending(t => t.Value).Select(t => new NameCount(t.Key.ToString(), t.Value))],
            [.. Enumerable.Range(0, 16).Where(i => status[i] > 0).OrderByDescending(i => status[i]).Select(i => new NameCount(((DnsQueryStatus)i).ToString(), status[i]))],
            total == 0 ? 0 : elapsed / 10.0 / total);
    }

    private static NameCount[] TopClients(Dictionary<NetAddress, long> clients, int top)
    {
        if (top <= 0 || clients.Count == 0) return [];
        var heap = new PriorityQueue<(NetAddress Client, long Count), long>(top + 1);
        foreach (KeyValuePair<NetAddress, long> kv in clients)
        {
            long count = kv.Value;
            if (heap.Count < top)
            {
                heap.Enqueue((kv.Key, count), count);
            }
            else if (heap.TryPeek(out _, out long minCount) && count > minCount)
            {
                heap.EnqueueDequeue((kv.Key, count), count);
            }
        }
        int n = heap.Count;
        if (n == 0) return [];
        var result = new NameCount[n];
        for (int i = n - 1; i >= 0; i--)
        {
            (NetAddress client, long count) = heap.Dequeue();
            result[i] = new NameCount(client.ToString(), count);
        }
        return result;
    }

    private static NameCount[] TopDomains(Dictionary<Utf8StringHandle, (long Permitted, long Blocked)> domains, DomainTable table, int top, bool blockedOnly)
    {
        if (top <= 0 || domains.Count == 0) return [];
        var heap = new PriorityQueue<(Utf8StringHandle Handle, long Count), long>(top + 1);
        foreach (KeyValuePair<Utf8StringHandle, (long Permitted, long Blocked)> kv in domains)
        {
            long count = blockedOnly ? kv.Value.Blocked : kv.Value.Permitted;
            if (count <= 0) continue;
            if (heap.Count < top)
            {
                heap.Enqueue((kv.Key, count), count);
            }
            else if (heap.TryPeek(out _, out long minCount) && count > minCount)
            {
                heap.EnqueueDequeue((kv.Key, count), count);
            }
        }
        int n = heap.Count;
        if (n == 0) return [];
        var result = new NameCount[n];
        for (int i = n - 1; i >= 0; i--)
        {
            (Utf8StringHandle handle, long count) = heap.Dequeue();
            result[i] = new NameCount(table.GetString(handle), count);
        }
        return result;
    }
}
