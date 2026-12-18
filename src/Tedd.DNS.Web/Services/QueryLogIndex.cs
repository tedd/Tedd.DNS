using System.Security.Claims;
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
/// dashboard and the query log page.
/// </summary>
public sealed class QueryLogIndex(IDnsIoModule io, DnsServerHost host, IConfiguration configuration, ILogger<QueryLogIndex> logger, StorageStatus? storage = null) : BackgroundService
{
    // A batch that another server wrote with a clock that is behind ours can appear with an older time, so each read goes back this far.
    private const long OverlapMilliseconds = 60_000;

    private readonly Lock _lock = new();
    private readonly SemaphoreSlim _refreshLock = new(1, 1);
    private readonly int _capacity = Math.Clamp(configuration.GetValue("Ui:QueryLogRecords", 200_000), 1_000, 5_000_000);
    private readonly Dictionary<string, string> _names = new(StringComparer.Ordinal);
    private readonly HashSet<string> _recentKeys = new(StringComparer.Ordinal);
    private readonly Queue<(string Key, long WrittenAt)> _recentOrder = new();
    private readonly List<QueryEntry> _pending = [];
    private QueryEntry[] _ring = [];
    private int _start, _count;
    private long _sequence;
    private long _lastWrittenAt;
    private long _lastRefresh;
    private bool _loaded;

    /// <summary>Raised after new records arrived. Pages use it to update themselves.</summary>
    public event Action? Updated;

    /// <summary>The number of records in memory.</summary>
    public int Count
    {
        get { lock (_lock) return _count; }
    }

    public int Capacity => _capacity;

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
                }
            }
            int added;
            lock (_lock) added = Commit();
            _loaded = true;
            if (added > 0) Updated?.Invoke();
        }
        finally
        {
            _refreshLock.Release();
        }
    }

    /// <summary>Decodes a block into the pending records. The caller holds the lock.</summary>
    private void Decode(ReadOnlySpan<byte> data)
    {
        Span<char> buffer = stackalloc char[DnsName.MaxWireLength * 4];
        while (DnsQueryLogFormat.TryRead(data, out DnsQueryLogRecord record, out int consumed))
        {
            data = data[consumed..];
            ReadOnlySpan<char> text = DnsNameWire.TryFormat(record.QuestionName, buffer, out int written) && written > 0 ? buffer[..written] : ".";
            // Most queries repeat a small set of names, so one string for each name saves most of the memory.
            var lookup = _names.GetAlternateLookup<ReadOnlySpan<char>>();
            if (!lookup.TryGetValue(text, out string? domain))
            {
                if (_names.Count >= _capacity) _names.Clear();
                domain = new string(text);
                _names[domain] = domain;
            }
            _pending.Add(new QueryEntry(++_sequence, record.UnixSeconds, record.Source, record.QuestionType, record.Status, record.Protocol, record.ElapsedUnits,
                record.ResponseCode, domain, record.Milliseconds));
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
        if (_ring.Length == 0) _ring = new QueryEntry[_capacity];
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

        foreach (QueryEntry entry in _pending)
        {
            if (_count < _capacity) _ring[(_start + _count++) % _capacity] = entry;
            else
            {
                _ring[_start] = entry;
                _start = (_start + 1) % _capacity;
            }
        }
        _pending.Clear();
        return added;
    }

    /// <summary>Time order; the arrival number decides for records of the same millisecond, because the sort is not stable.</summary>
    private static readonly Comparison<QueryEntry> ByTime = static (a, b) =>
    {
        int order = a.UnixMilliseconds.CompareTo(b.UnixMilliseconds);
        return order != 0 ? order : a.Sequence.CompareTo(b.Sequence);
    };

    /// <summary>Copies the records that the scope can see and that the predicate accepts, newest first.</summary>
    private List<QueryEntry> Select(UserScope scope, Func<QueryEntry, bool>? predicate, int skip, int take, out int total)
    {
        var result = new List<QueryEntry>(Math.Min(take, 1024));
        total = 0;
        lock (_lock)
        {
            for (int i = _count - 1; i >= 0; i--)
            {
                ref readonly QueryEntry entry = ref _ring[(_start + i) % _capacity];
                if (!scope.CanSee(entry.Client) || (predicate is not null && !predicate(entry))) continue;
                if (total++ >= skip && result.Count < take) result.Add(entry);
            }
        }
        return result;
    }

    /// <summary>One page of the query log, newest first.</summary>
    /// <param name="total">The number of records that match the filter.</param>
    public List<QueryEntry> Query(UserScope scope, QueryFilter filter, int skip, int take, out int total)
    {
        uint from = filter.From is { } f ? (uint)Math.Max(0, f.ToUnixTimeSeconds()) : 0;
        uint to = filter.To is { } t ? (uint)Math.Max(0, t.ToUnixTimeSeconds()) : uint.MaxValue;
        string? domain = string.IsNullOrWhiteSpace(filter.Domain) ? null : filter.Domain.Trim();
        string? client = string.IsNullOrWhiteSpace(filter.Client) ? null : filter.Client.Trim();
        // A full address selects that client only: "192.168.1.1" must not show 192.168.1.10. Other text is the start of an address.
        NetAddress exactClient = default;
        bool isExactClient = client is not null && NetAddress.TryParse(client, out exactClient);
        bool hasPredicate = domain is not null || client is not null || filter.Type is not null || filter.Status is { Count: > 0 } || from != 0 || to != uint.MaxValue;
        return Select(scope, !hasPredicate ? null : entry =>
            entry.UnixSeconds >= from && entry.UnixSeconds <= to
            && (filter.Type is null || entry.Type == filter.Type)
            && (filter.Status is not { Count: > 0 } || filter.Status.Contains(entry.Status))
            && (domain is null || entry.Domain.Contains(domain, StringComparison.OrdinalIgnoreCase))
            && (client is null || (isExactClient ? entry.Client == exactClient : entry.Client.ToString().StartsWith(client, StringComparison.OrdinalIgnoreCase))),
            skip, take, out total);
    }

    /// <summary>The clients of the records that the scope can see, the one with the most queries first.</summary>
    public List<ClientActivity> GetClients(UserScope scope)
    {
        var clients = new Dictionary<NetAddress, (long Queries, long Blocked, long LastSeen)>();
        lock (_lock)
        {
            for (int i = 0; i < _count; i++)
            {
                ref readonly QueryEntry entry = ref _ring[(_start + i) % _capacity];
                if (!scope.CanSee(entry.Client)) continue;
                ref (long Queries, long Blocked, long LastSeen) value = ref System.Runtime.InteropServices.CollectionsMarshal.GetValueRefOrAddDefault(clients, entry.Client, out _);
                value.Queries++;
                if (entry.IsBlocked) value.Blocked++;
                value.LastSeen = Math.Max(value.LastSeen, entry.UnixMilliseconds);
            }
        }
        return [.. clients.OrderByDescending(c => c.Value.Queries).ThenBy(c => c.Key.ToString(), StringComparer.Ordinal)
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
        var permitted = new int[bucketCount];
        var blocked = new int[bucketCount];
        var cached = new int[bucketCount];
        var domains = new Dictionary<string, (long Permitted, long Blocked)>(StringComparer.Ordinal);
        var clients = new Dictionary<NetAddress, long>();
        var types = new Dictionary<DnsRecordType, long>();
        var status = new long[16];
        long total = 0, elapsed = 0;

        lock (_lock)
        {
            for (int i = _count - 1; i >= 0; i--)
            {
                ref readonly QueryEntry entry = ref _ring[(_start + i) % _capacity];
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
                (long Permitted, long Blocked) counts = domains.GetValueOrDefault(entry.Domain);
                domains[entry.Domain] = isBlocked ? (counts.Permitted, counts.Blocked + 1) : (counts.Permitted + 1, counts.Blocked);
                clients[entry.Client] = clients.GetValueOrDefault(entry.Client) + 1;
                types[entry.Type] = types.GetValueOrDefault(entry.Type) + 1;
            }
        }

        var timeline = new TimeBucket[bucketCount];
        for (int i = 0; i < bucketCount; i++) timeline[i] = new TimeBucket(DateTimeOffset.FromUnixTimeSeconds(first + i * bucketSeconds), permitted[i], blocked[i], cached[i]);
        long blockedTotal = status[(int)DnsQueryStatus.BlockedList] + status[(int)DnsQueryStatus.BlockedExact] + status[(int)DnsQueryStatus.BlockedRegex];
        return new DashboardData(total, blockedTotal, status[(int)DnsQueryStatus.Cached], status[(int)DnsQueryStatus.Forwarded] + status[(int)DnsQueryStatus.Allowed],
            status[(int)DnsQueryStatus.Local], domains.Count, clients.Count, timeline,
            [.. domains.Where(d => d.Value.Permitted > 0).OrderByDescending(d => d.Value.Permitted).Take(top).Select(d => new NameCount(d.Key, d.Value.Permitted))],
            [.. domains.Where(d => d.Value.Blocked > 0).OrderByDescending(d => d.Value.Blocked).Take(top).Select(d => new NameCount(d.Key, d.Value.Blocked))],
            [.. clients.OrderByDescending(c => c.Value).Take(top).Select(c => new NameCount(c.Key.ToString(), c.Value))],
            [.. types.OrderByDescending(t => t.Value).Select(t => new NameCount(t.Key.ToString(), t.Value))],
            [.. Enumerable.Range(0, 16).Where(i => status[i] > 0).OrderByDescending(i => status[i]).Select(i => new NameCount(((DnsQueryStatus)i).ToString(), status[i]))],
            total == 0 ? 0 : elapsed / 10.0 / total);
    }
}
