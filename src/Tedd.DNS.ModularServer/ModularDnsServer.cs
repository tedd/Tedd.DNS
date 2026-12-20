using System.Collections.Concurrent;
using System.Net;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tedd.DNS.Client;
using Tedd.DNS.Client.Doh;
using Tedd.DNS.Server;
using Tedd.DNS.Server.Doh;

namespace Tedd.DNS.Modular;

/// <summary>Options for <see cref="ModularDnsServer"/> that do not belong in the shared store because they differ for each process.</summary>
public sealed class ModularDnsServerOptions
{
    /// <summary>The name of this server in a cluster. The default is the machine name.</summary>
    public string NodeName { get; set; } = Environment.MachineName;

    /// <summary>Receives the server's log output. Null disables it.</summary>
    public ILoggerFactory? LoggerFactory { get; set; }

    /// <summary>False: the server opens no sockets. Requests then arrive only through <see cref="ModularDnsServer.HandleAsync"/>.</summary>
    public bool StartListeners { get; set; } = true;

    /// <summary>Replaces the configuration value <see cref="DnsConfigKeys.Listen"/> for this process.</summary>
    public string? ListenOverride { get; set; }

    /// <summary>Replaces the configuration value <see cref="DnsConfigKeys.DohListen"/> for this process.</summary>
    public string? DohListenOverride { get; set; }

    /// <summary>Replaces the interval of the synchronization token poll for this process. For tests.</summary>
    public TimeSpan? SyncIntervalOverride { get; set; }

    /// <summary>True: <see cref="ModularDnsServer.DisposeAsync"/> also disposes the storage module.</summary>
    public bool OwnsIoModule { get; set; }

    /// <summary>Creates the client for one name server address of the recursive resolution. Null uses UDP with TCP fallback. For tests.</summary>
    public Func<IPEndPoint, IDnsClient>? RecursionTransportFactory { get; set; }

    /// <summary>The DS records of the root zone for DNSSEC validation. Null uses the trust anchors of IANA. For tests.</summary>
    public IReadOnlyList<DsRecordData>? RootTrustAnchors { get; set; }
}

/// <summary>A snapshot of the counters of a <see cref="ModularDnsServer"/>.</summary>
/// <remarks>
/// The cache counters are those of the response cache of the resolution mode in use. The recursion counters are those
/// of the resolution from the root servers: the known zones, the entries of the step caches, the steps (from a step
/// cache or not), the steps that went to a name server, and the DNSSEC results.
/// </remarks>
public sealed record ModularServerStatistics(DateTimeOffset StartedAt, long Requests, IReadOnlyList<long> ByStatus, long ScriptErrors,
    long LogRecordsWritten, long LogRecordsDropped, int CacheEntries, long CacheHits, long CacheMisses, int OpenTcpConnections, long SyncPolls, long ScriptReloads,
    bool Recursive = false, int RecursionZones = 0, int StepCacheEntries = 0, long Steps = 0, long StepServerQueries = 0,
    long DnssecSecure = 0, long DnssecInsecure = 0, long DnssecBogus = 0, long DnssecIndeterminate = 0)
{
    public long this[DnsQueryStatus status] => ByStatus[(int)status];
    public long Blocked => this[DnsQueryStatus.BlockedList] + this[DnsQueryStatus.BlockedExact] + this[DnsQueryStatus.BlockedRegex];
}

/// <summary>
/// The modular DNS server. It needs one storage module; everything else (listen addresses, upstream servers, scripts,
/// data) comes from that module. C# scripts decide what happens to each request.
/// </summary>
public sealed partial class ModularDnsServer : IDnsRequestHandler, IAsyncDisposable
{
    private sealed class RequestState
    {
        public readonly ModularDnsServer Owner;
        public readonly DnsScriptRequest Request = new();
        public readonly DnsScriptResponse Response = new();
        public readonly bool Tracked;
        public bool IsThreadCached;
        public bool InUse;
        public long Requests;
        public readonly long[] ByStatus = new long[16];

        public RequestState(ModularDnsServer owner, bool tracked)
        {
            Owner = owner;
            Tracked = tracked;
            Response.BindRequest(Request);
        }
    }

    private const int UnhandledRefused = 0, UnhandledServerFailure = 1, UnhandledDrop = 2;
    private const int MaxTraceEntries = 500;
    private static readonly char[] ListSeparators = [',', ';', ' ', '\t', '\r', '\n'];

    private readonly ModularDnsServerOptions _options;
    private readonly ILogger _logger;
    private readonly ServerConfig _config;
    private readonly QueryLogWriter _log;
    private readonly CancellationTokenSource _stop = new();
    private readonly SemaphoreSlim _pollLock = new(1, 1);
    private readonly SemaphoreSlim _pollSignal = new(0);
    private static readonly int MaxStatePoolSize = Math.Clamp(Environment.ProcessorCount * 64, 64, 2048);
    [ThreadStatic]
    private static RequestState? t_cachedState;
    private readonly ConcurrentQueue<RequestState> _statePool = new();
    private readonly ConcurrentBag<RequestState> _trackedStates = [];
    private int _trackedStateCount;
    private int _statePoolCount;
    private readonly ConcurrentDictionary<string, Lazy<Task<CachedKeyValueStore>>> _stores = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, Lazy<Task<CachedValueList>>> _lists = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, IDnsClient> _clients = new(StringComparer.Ordinal);
    private readonly Dictionary<string, long> _knownTokens = new(StringComparer.Ordinal);
    private readonly ConcurrentQueue<ScriptTraceEntry> _trace = new();
    private readonly long[] _byStatus = new long[16];

    private volatile ScriptGeneration _generation;
    /// <summary>The client of the resolution mode: <see cref="_forward"/> or <see cref="_root"/>.</summary>
    private volatile IDnsClient _client;
    /// <summary>The response cache of <see cref="_client"/>, or null.</summary>
    private volatile CachingDnsClient? _cache;
    /// <summary>The upstream servers, with the response cache if it is on.</summary>
    private volatile IDnsClient _forward;
    private CachingDnsClient? _forwardCache;
    /// <summary>The resolution from the root servers: the recursive resolver, its DNSSEC layer, and the client of each with the response cache if it is on.</summary>
    private volatile RootClients? _root;
    private string _rootKey = "";
    private bool _recursive, _rootDnssec;
    /// <summary>The options of every response cache of the server, changed in place when the configuration changes.</summary>
    private readonly DnsCacheOptions _cacheOptions = new();
    private string _clientKey = "";
    /// <summary>The value of <see cref="DnsConfigKeys.CacheEnabled"/> that is applied.</summary>
    private volatile bool _cacheEnabled = true;
    /// <summary>The value of <see cref="DnsConfigKeys.LogRetentionDays"/> that is applied, or the smallest number before the first read.</summary>
    private int _logRetentionDays = int.MinValue;
    private DnsUpstreamMode _upstreamMode = ParseUpstreamMode(null);
    /// <summary>How a client for more than one upstream server sends a question.</summary>
    internal DnsUpstreamMode UpstreamMode => _upstreamMode;
    /// <summary>The last value of <see cref="DnsConfigKeys.CacheFlush"/> that this server read, or null before the first read.</summary>
    private string? _cacheFlush;
    /// <summary>The response caches in the shared cache store of the storage module, or null if they are not shared.</summary>
    private volatile CacheSharing? _sharing;
    private string _listenKey = "";
    private string _dohKey = "";
    private DnsServer? _dns;
    private DohServer? _doh;
    private Task? _pollLoop;
    private int _unhandled;
    private int _started;
    private long _requests, _polls, _reloads;
    private long _lastPurge;
    private long _lastMaintenanceCheck;
    private readonly StorageMaintenanceRunner _maintenance;
    /// <summary>The counters of the answer caches and the upstream clients, and their history for the dashboard.</summary>
    private readonly DnsTrafficMetrics _traffic = new();
    private Task? _metricsLoop;

    public ModularDnsServer(IDnsIoModule io, ModularDnsServerOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(io);
        Io = io;
        _options = options ?? new ModularDnsServerOptions();
        _logger = _options.LoggerFactory?.CreateLogger("Tedd.DNS.ModularServer") ?? NullLogger.Instance;
        _config = new ServerConfig(io);
        _log = new QueryLogWriter(io, _logger);
        _maintenance = new StorageMaintenanceRunner(io, _options.NodeName, _logger);
        Metrics = new DnsMetricsHistory(_traffic);
        _generation = ScriptGeneration.Empty(this);
        _client = _forward = new DnsClient(DnsConfigKeys.DefaultUpstreams.Split(ListSeparators, StringSplitOptions.RemoveEmptyEntries));
    }

    /// <summary>The recursive resolver and the clients that scripts get for it, with and without DNSSEC validation.</summary>
    private sealed class RootClients(RecursiveDnsClient resolver, ValidatingDnsClient validating, IDnsClient plain, IDnsClient secure) : IAsyncDisposable
    {
        public RecursiveDnsClient Resolver => resolver;
        public ValidatingDnsClient Validating => validating;
        /// <summary>Without validation, with the response cache if it is on.</summary>
        public IDnsClient Plain => plain;
        /// <summary>With validation, with the response cache if it is on.</summary>
        public IDnsClient Secure => secure;

        public int Flush(DnsNamePattern pattern, CacheSharing? sharing)
        {
            int removed = sharing is not null
                ? sharing.Remove(CacheSharing.Root, plain as CachingDnsClient, pattern) + sharing.Remove(CacheSharing.RootDnssec, secure as CachingDnsClient, pattern)
                : ((plain as CachingDnsClient)?.Remove(pattern) ?? 0) + ((secure as CachingDnsClient)?.Remove(pattern) ?? 0);
            removed += resolver.Remove(pattern);
            validating.Validator.ClearCache();
            return removed;
        }

        public async ValueTask DisposeAsync()
        {
            if (plain is CachingDnsClient) await plain.DisposeAsync().ConfigureAwait(false);
            if (secure is CachingDnsClient) await secure.DisposeAsync().ConfigureAwait(false);
            await validating.DisposeAsync().ConfigureAwait(false);
            await resolver.DisposeAsync().ConfigureAwait(false);
        }
    }

    /// <summary>The storage module.</summary>
    public IDnsIoModule Io { get; }
    public string NodeName => _options.NodeName;
    /// <summary>The configuration values with the local copy that the server uses.</summary>
    public IDnsScriptConfig Config => _config;
    /// <summary>The DNS client of the resolution mode: the upstream servers, or the resolution from the root servers.</summary>
    public IDnsClient Client => _client;
    /// <summary>The DNS client for the configured upstream servers, in both resolution modes.</summary>
    public IDnsClient ForwardClient => _forward;
    /// <summary>True if the resolution mode is "recursive": <see cref="Client"/> resolves from the root servers.</summary>
    public bool IsRecursive => _recursive;
    /// <summary>The root servers in use by the recursive resolution, or empty before the configuration is read.</summary>
    public IReadOnlyList<IPEndPoint> RootServers => _root?.Resolver.RootServers ?? [];

    /// <summary>The DNS client that resolves from the root servers, in both resolution modes.</summary>
    /// <param name="dnssec">Validate DNSSEC; null for the setting <see cref="DnsConfigKeys.RecursionDnssec"/>.</param>
    public IDnsClient GetRootClient(bool? dnssec = null)
    {
        RootClients root = _root ?? throw new InvalidOperationException("The recursive resolution is not available: the list of root servers is not valid.");
        return dnssec ?? _rootDnssec ? root.Secure : root.Plain;
    }

    /// <summary>Resolves from the root servers and validates DNSSEC, and returns the answer with its validation status.</summary>
    public ValueTask<DnssecResult> ResolveValidatedAsync(DnsName name, DnsRecordType type, CancellationToken cancellationToken = default)
    {
        RootClients root = _root ?? throw new InvalidOperationException("The recursive resolution is not available: the list of root servers is not valid.");
        return root.Validating.ResolveAsync(name, type, cancellationToken);
    }
    public DateTimeOffset StartedAt { get; private set; }
    public bool IsRunning => Volatile.Read(ref _started) == 1 && !_stop.IsCancellationRequested;
    /// <summary>The bound DNS endpoints. Empty if the listeners are off or failed to start.</summary>
    public IReadOnlyList<IPEndPoint> LocalEndPoints => _dns?.LocalEndPoints ?? [];
    /// <summary>The bound DNS-over-HTTPS URLs.</summary>
    public IReadOnlyCollection<string> DohUrls => _doh is null ? [] : [.. _doh.Urls];
    /// <summary>The HTTP versions that DNS over HTTPS accepts now, or <see cref="HttpProtocols.None"/> if it is off.</summary>
    public HttpProtocols DohProtocols => _doh?.Protocols ?? HttpProtocols.None;
    /// <summary>Why DNS over HTTPS runs without HTTP/3 although <see cref="DnsConfigKeys.DohProtocols"/> asks for it, or null.</summary>
    public string? DohHttp3Unavailable => _doh?.Http3Unavailable;
    /// <summary>
    /// The reason of the last failure of the DNS listeners (UDP, TCP, TLS), or null. A failed listener does not stop the
    /// server: the scripts, the timers, and the synchronization still run.
    /// </summary>
    public string? ListenerError { get; private set; }
    /// <summary>The reason of the last failure of DNS over HTTPS, or null. It has no effect on the other listeners.</summary>
    public string? DohError { get; private set; }

    internal ServerConfig ConfigStore => _config;
    internal QueryLogWriter QueryLog => _log;
    internal CancellationToken StopToken => _stop.Token;

    /// <summary>The embedded default script: forward each request to the upstream servers and log it.</summary>
    public static string DefaultForwardScript { get; } = ReadResource("forward.cs");

    private static string ReadResource(string fileName)
    {
        Assembly assembly = typeof(ModularDnsServer).Assembly;
        string name = assembly.GetManifestResourceNames().First(n => n.EndsWith("." + fileName, StringComparison.Ordinal));
        using var reader = new StreamReader(assembly.GetManifestResourceStream(name)!);
        return reader.ReadToEnd();
    }

    /// <summary>Stores <see cref="DefaultForwardScript"/> as "forward" if the store has no script, so that a new store gives a working resolver.</summary>
    /// <returns>True if the script was stored.</returns>
    public static async ValueTask<bool> InstallDefaultScriptAsync(IDnsIoModule io, CancellationToken cancellationToken = default)
    {
        if ((await io.GetScriptsAsync(cancellationToken).ConfigureAwait(false)).Count != 0) return false;
        await io.SaveScriptAsync(new DnsScriptSource("forward", DefaultForwardScript, Enabled: true, Order: 1000), cancellationToken).ConfigureAwait(false);
        return true;
    }

    // ----- Start and stop -----

    /// <summary>Loads the configuration and the scripts, runs the startup events, and opens the listeners.</summary>
    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        if (Interlocked.Exchange(ref _started, 1) != 0) throw new InvalidOperationException("The server was already started.");
        StartedAt = DateTimeOffset.UtcNow;
        await _config.ReloadAsync(cancellationToken).ConfigureAwait(false);
        await ApplyConfigAsync(startListeners: false, cancellationToken).ConfigureAwait(false);
        // The load of the shared cache gets a few seconds before the listeners open; a slow store does not delay the start longer.
        if (_sharing is { } sharing)
        {
            Task load = LoadSharedCacheAsync(sharing, _stop.Token);
            await Task.WhenAny(load, Task.Delay(TimeSpan.FromSeconds(5), cancellationToken)).ConfigureAwait(false);
        }

        foreach (SyncToken token in await Io.GetSyncTokensAsync(cancellationToken).ConfigureAwait(false)) _knownTokens[token.Name] = token.Version;
        await ReloadScriptsAsync(cancellationToken).ConfigureAwait(false);

        if (_options.StartListeners) await StartListenersAsync(cancellationToken).ConfigureAwait(false);
        _pollLoop = Task.Run(PollLoopAsync, CancellationToken.None);
        _metricsLoop = Task.Run(MetricsLoopAsync, CancellationToken.None);
        _logger.LogInformation("The modular DNS server '{Node}' started with {Scripts} script classes on storage module '{Module}'.", NodeName, _generation.All.Length, Io.Name);
    }

    /// <summary>Closes the listeners, stops the scripts, and stores the buffered query log.</summary>
    public async Task StopAsync()
    {
        if (Volatile.Read(ref _started) == 0 || _stop.IsCancellationRequested) return;
        await StopListenersAsync().ConfigureAwait(false);
        _stop.Cancel();
        foreach (Task? loop in new[] { _pollLoop, _metricsLoop })
        {
            if (loop is null) continue;
            try
            {
                await loop.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }
        ScriptGeneration generation = _generation;
        _generation = ScriptGeneration.Empty(this);
        await generation.UnloadAsync(TimeSpan.Zero).ConfigureAwait(false);
        await _log.DisposeAsync().ConfigureAwait(false);
        // The last write of the shared cache runs before the caches are disposed, with its own time limit: _stop is cancelled.
        if (Interlocked.Exchange(ref _sharing, null) is { } sharing) await sharing.StopAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        foreach (IDnsClient client in _clients.Values) await client.DisposeAsync().ConfigureAwait(false);
        _clients.Clear();
        await _forward.DisposeAsync().ConfigureAwait(false);
        if (_root is { } root) await root.DisposeAsync().ConfigureAwait(false);
        _logger.LogInformation("The modular DNS server '{Node}' stopped.", NodeName);
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync().ConfigureAwait(false);
        // A server that was never started still owns the log writer and the first client.
        await _log.DisposeAsync().ConfigureAwait(false);
        if (_options.OwnsIoModule) await Io.DisposeAsync().ConfigureAwait(false);
    }

    // ----- Configuration -----

    private static string[] SplitList(string text) => text.Split(ListSeparators, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    /// <summary>Applies the configuration values: upstream client, query log, unhandled mode, and (after a change) the listeners.</summary>
    private async Task ApplyConfigAsync(bool startListeners, CancellationToken cancellationToken)
    {
        _unhandled = _config.Get(DnsConfigKeys.Unhandled, "refused").Trim().ToLowerInvariant() switch
        {
            "servfail" => UnhandledServerFailure,
            "drop" => UnhandledDrop,
            _ => UnhandledRefused,
        };
        _log.Configure(_config.GetBoolean(DnsConfigKeys.LogEnabled, true), _config.GetInt32(DnsConfigKeys.LogFlushSeconds, 5),
            _config.GetInt32(DnsConfigKeys.LogBufferBytes, 262_144), _config.GetInt32(DnsConfigKeys.LogResponseBytes, 512));

        string upstreams = _config.Get(DnsConfigKeys.Upstreams, DnsConfigKeys.DefaultUpstreams);
        DnsUpstreamMode upstreamMode = ParseUpstreamMode(_config.Get(DnsConfigKeys.UpstreamMode, ""));
        _upstreamMode = upstreamMode;
        bool cacheEnabled = _config.GetBoolean(DnsConfigKeys.CacheEnabled, true);
        _cacheEnabled = cacheEnabled;
        // The cache settings change the shared options in place: a change keeps the cached responses.
        int oldMaxEntries = _cacheOptions.MaxEntries;
        long oldRetention = RetentionSeconds(_cacheOptions);
        ApplyCacheOptions(_cacheOptions);
        bool fewerEntries = _cacheOptions.MaxEntries < oldMaxEntries, shorterRetention = RetentionSeconds(_cacheOptions) < oldRetention;
        ApplyEmergencyOptions();
        string clientKey = $"{upstreams}|{upstreamMode}|{cacheEnabled}";
        if (clientKey != _clientKey)
        {
            IDnsClient replacement;
            CachingDnsClient? cache = null;
            try
            {
                replacement = new EmergencyDnsClient(new MeasuredDnsClient(CreateClient(upstreams, upstreamMode, _traffic), _traffic), _emergency, EmergencyForward, ownsInner: true);
                if (cacheEnabled) replacement = cache = new CachingDnsClient(replacement, _cacheOptions) { Metrics = _traffic };
            }
            catch (Exception e) when (e is FormatException or ArgumentException)
            {
                _logger.LogError("The upstream servers '{Upstreams}' are not valid: {Reason}. The previous upstream servers stay in use.", upstreams, e.Message);
                replacement = null!;
            }
            if (replacement is not null)
            {
                IDnsClient old = _forward;
                _forward = replacement;
                _forwardCache = cache;
                _clientKey = clientKey;
                DisposeLater(old);
            }
        }

        ApplyRecursion(cacheEnabled);
        ApplySharing(cacheEnabled);
        // A lower limit applies now, to the caches that the lines above left in use. Without this, it applies only when
        // a cache stores its next response, and the memory of the removed answers stays in use.
        if (fewerEntries || shorterRetention) TrimCaches(shorterRetention);
        // A changed retention of the query log applies at this pass of the poll task, not at the next hourly purge.
        int logRetentionDays = _config.GetInt32(DnsConfigKeys.LogRetentionDays, 30);
        if (logRetentionDays != _logRetentionDays)
        {
            _logRetentionDays = logRetentionDays;
            Volatile.Write(ref _lastPurge, 0);
        }
        _rootDnssec = _config.GetBoolean(DnsConfigKeys.RecursionDnssec, false);
        bool recursive = IsRecursiveResolution(_config.Get(DnsConfigKeys.Resolution, ""));
        if (recursive && _root is null) _logger.LogError("The resolution mode is 'recursive', but no list of root servers is valid. The upstream servers answer until the list is corrected.");
        _recursive = recursive && _root is not null;
        if (_recursive)
        {
            _client = GetRootClient();
            _cache = _client as CachingDnsClient;
        }
        else
        {
            _client = _forward;
            _cache = _forwardCache;
        }

        // A new value of the flush key is a request to flush; the value at start was handled before this server ran.
        string flush = _config.Get(DnsConfigKeys.CacheFlush, "");
        if (_cacheFlush is null)
        {
            // The caches are empty at the start, so the request removes nothing. The shared cache store can still have
            // answers from before the request, of a server that did not read the request yet: they are not read.
            if (DnsCacheFlushRequest.TryParse(flush, out DnsCacheFlushRequest stored))
                _sharing?.AddFloor(stored.Pattern, Math.Min(stored.UnixMilliseconds, DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()), deleteRows: false);
        }
        else if (flush != _cacheFlush && flush.Length != 0) HandleFlushRequest(flush, _cacheFlush);
        _cacheFlush = flush;

        if (startListeners && _options.StartListeners)
        {
            // The two kinds of listener start again on their own: a change of DNS over HTTPS does not interrupt port 53.
            if (ListenKey() != _listenKey)
            {
                await StopDnsListenersAsync().ConfigureAwait(false);
                await StartDnsListenersAsync(cancellationToken).ConfigureAwait(false);
            }
            if (DohKey() != _dohKey)
            {
                await StopDohAsync().ConfigureAwait(false);
                await StartDohAsync(cancellationToken).ConfigureAwait(false);
            }
            await ApplyDiscoveryListenersAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Disposes a replaced client after the requests that still use it have ended.</summary>
    private void DisposeLater(IAsyncDisposable client) => _ = Task.Run(async () =>
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(30), _stop.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
        await client.DisposeAsync().ConfigureAwait(false);
    });

    /// <summary>
    /// Builds the recursive resolver again after a change of the root servers, the IPv6 switch, the minimisation, or the
    /// cache switch. A list that is not valid keeps the previous resolver.
    /// </summary>
    private void ApplyRecursion(bool cacheEnabled)
    {
        string roots = _config.Get(DnsConfigKeys.RootServers, "");
        if (string.IsNullOrWhiteSpace(roots)) roots = RootServerHints.DefaultText;
        bool ipv6 = _config.GetBoolean(DnsConfigKeys.RecursionIPv6, false);
        int minimise = Math.Clamp(_config.GetInt32(DnsConfigKeys.RecursionMinimiseLabels, DnsConfigKeys.DefaultMinimiseLabels), 0, 127);
        string rootKey = $"{roots}|{ipv6}|{minimise}|{cacheEnabled}";
        if (rootKey == _rootKey) return;
        RootClients replacement;
        try
        {
            var options = new RecursiveDnsClientOptions
            {
                UseIPv6 = ipv6,
                MinimiseLabels = minimise,
                // Each step has a cache with the settings of the response cache, and the same limit for all steps together.
                StepCache = cacheEnabled ? _cacheOptions : null,
                TransportFactory = _options.RecursionTransportFactory,
                Emergency = _emergency,
            };
            options.RootServers.AddRange(RootServerHints.Parse(roots));
            var resolver = new RecursiveDnsClient(options);
            var validating = new ValidatingDnsClient(resolver, _options.RootTrustAnchors);
            // The time of a resolution from the root servers is the time of the outgoing request; the steps inside it are not counted alone.
            IDnsClient plain = new EmergencyDnsClient(new MeasuredDnsClient(resolver, _traffic, ownsInner: false), _emergency, EmergencyRoot),
                secure = new EmergencyDnsClient(new MeasuredDnsClient(validating, _traffic, ownsInner: false), _emergency, EmergencyRootDnssec);
            replacement = cacheEnabled
                ? new RootClients(resolver, validating, new CachingDnsClient(plain, _cacheOptions, ownsInner: false) { Metrics = _traffic }, new CachingDnsClient(secure, _cacheOptions, ownsInner: false) { Metrics = _traffic })
                : new RootClients(resolver, validating, plain, secure);
        }
        catch (Exception e) when (e is FormatException or ArgumentException)
        {
            _logger.LogError("The root servers '{Roots}' are not valid: {Reason}. {Previous}", roots, e.Message,
                _root is null ? "The recursive resolution is not available." : "The previous root servers stay in use.");
            return;
        }
        RootClients? old = _root;
        _root = replacement;
        _rootKey = rootKey;
        if (old is not null) DisposeLater(old);
    }

    /// <summary>
    /// True if a value of <see cref="DnsConfigKeys.Resolution"/> means the resolution from the root servers. An absent
    /// value, and a value that is not a mode, is the default (<see cref="DnsConfigKeys.DefaultResolution"/>).
    /// </summary>
    public static bool IsRecursiveResolution(string? value) => value?.Trim().ToLowerInvariant() switch
    {
        DnsConfigKeys.ResolutionRecursive => true,
        DnsConfigKeys.ResolutionForward => false,
        _ => DnsConfigKeys.DefaultResolution == DnsConfigKeys.ResolutionRecursive,
    };

    /// <summary>
    /// Parses <see cref="DnsConfigKeys.UpstreamMode"/> into a <see cref="DnsUpstreamMode"/>. An absent value, and a value
    /// that is not a mode, is the default (<see cref="DnsConfigKeys.DefaultUpstreamMode"/>): send to all.
    /// </summary>
    public static DnsUpstreamMode ParseUpstreamMode(string? value) => value?.Trim().ToLowerInvariant() switch
    {
        DnsConfigKeys.UpstreamModeFailover => DnsUpstreamMode.Failover,
        DnsConfigKeys.UpstreamModeRoundRobin or "roundrobin" => DnsUpstreamMode.RoundRobin,
        _ => DnsUpstreamMode.Parallel,
    };

    /// <summary>Formats a <see cref="DnsUpstreamMode"/> for storage in <see cref="DnsConfigKeys.UpstreamMode"/>.</summary>
    public static string FormatUpstreamMode(DnsUpstreamMode mode) => mode switch
    {
        DnsUpstreamMode.RoundRobin => DnsConfigKeys.UpstreamModeRoundRobin,
        DnsUpstreamMode.Parallel => DnsConfigKeys.UpstreamModeParallel,
        _ => DnsConfigKeys.UpstreamModeFailover,
    };

    /// <summary>Builds a client from a server list with per-server latency metrics and the selected forwarding strategy.</summary>
    private static IDnsClient CreateClient(string servers, DnsUpstreamMode mode = DnsUpstreamMode.Failover, DnsTrafficMetrics? metrics = null)
    {
        string[] entries = SplitList(servers);
        if (entries.Length == 0) throw new FormatException("The server list is empty.");
        var named = new List<NamedDnsClient>(entries.Length);
        foreach (string entry in entries)
        {
            IDnsClient client;
            if (entry.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            {
                client = new DohDnsClient(entry);
            }
            else
            {
                var options = new DnsClientOptions { Attempts = 1 };
                options.Servers.Add(DnsServerAddress.Parse(entry));
                client = new DnsClient(options);
            }
            named.Add(new NamedDnsClient(entry, client));
        }
        return new UpstreamDnsClient(named, mode, metrics);
    }

    /// <summary>
    /// Removes the cached answers of the names that match the pattern from the response caches of this server (of the
    /// upstream servers, and of the resolution from the root servers with its step caches and delegations) and from
    /// the caches of the upstream servers that scripts chose. To flush on all servers of a cluster, store the request in
    /// <see cref="DnsConfigKeys.CacheFlush"/> instead.
    /// </summary>
    /// <returns>The number of removed answers.</returns>
    public int FlushCache(DnsNamePattern pattern)
    {
        ArgumentNullException.ThrowIfNull(pattern);
        CacheSharing? sharing = _sharing;
        int removed = sharing is not null ? sharing.Remove(CacheSharing.Forward, _forwardCache, pattern) : _forwardCache?.Remove(pattern) ?? 0;
        removed += _root?.Flush(pattern, sharing) ?? 0;
        foreach (IDnsClient client in _clients.Values)
            if (client is CachingDnsClient cache) removed += cache.Remove(pattern);
        // The rows leave the store now, not after the write delay: a server that starts or reads in that time must not
        // get the removed answers back.
        sharing?.RequestWrite();
        return removed;
    }

    /// <summary>Handles a new value of <see cref="DnsConfigKeys.CacheFlush"/>: a request to flush on each server of the cluster.</summary>
    /// <param name="value">The new value.</param>
    /// <param name="previous">The value that this server read before, or empty.</param>
    private void HandleFlushRequest(string value, string previous)
    {
        DnsNamePattern? pattern;
        long time = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        if (DnsCacheFlushRequest.TryParse(value, out DnsCacheFlushRequest request))
        {
            pattern = request.Pattern;
            // The clock of the server that made the request can be ahead: a time in the future is now.
            time = Math.Min(time, request.UnixMilliseconds);
            // The store has only the last request. A number that is not the next one shows a request that this server
            // did not see: two requests between two looks at the store, or two at the same time. The names of that
            // request are not known, so all answers are removed. The first request after no request, and after a
            // request in the form of an earlier version, has the number 1.
            long expected = DnsCacheFlushRequest.TryParse(previous, out DnsCacheFlushRequest last) ? last.Sequence + 1 : 1;
            if (!pattern.MatchesAll && request.Sequence != expected)
            {
                _logger.LogInformation("The cache flush request has the number {Number}, and the next number is {Expected}: a request was not seen. All answers are removed.", request.Sequence, expected);
                pattern = DnsNamePattern.All;
            }
        }
        else
        {
            // The form of an earlier version: a unique value, a space, and the pattern.
            string text = value[(value.IndexOf(' ') + 1)..];
            if (!DnsNamePattern.TryParse(text, out pattern, out string? error))
            {
                _logger.LogWarning("The cache flush request '{Request}' is not valid: {Reason}", text, error);
                return;
            }
        }
        int removed = FlushCache(pattern);
        _sharing?.AddFloor(pattern, time, deleteRows: true);
        _logger.LogInformation("The response cache removed {Count} answers for the pattern '{Pattern}'.", removed, pattern.Text);
    }

    internal IDnsClient GetClient(string servers)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(servers);
        if (servers.Trim().Equals("root", StringComparison.OrdinalIgnoreCase)) return GetRootClient();
        string trimmed = servers.Trim();
        DnsUpstreamMode mode = _upstreamMode;
        // The cache switch is a part of the key: a client that was made with a cache is not the client after the switch goes off.
        bool cached = _cacheEnabled;
        string key = $"{trimmed}|{mode}|{cached}";
        return _clients.GetOrAdd(key, static (_, state) =>
        {
            IDnsClient client = new EmergencyDnsClient(new MeasuredDnsClient(CreateClient(state.Text, state.Mode, state.Traffic), state.Traffic), state.Emergency, EmergencyForward, ownsInner: true);
            return state.Options is not null ? new CachingDnsClient(client, state.Options) { Metrics = state.Traffic } : client;
        }, (Text: trimmed, Mode: mode, Options: cached ? _cacheOptions : null, Emergency: _emergency, Traffic: _traffic));
    }

    /// <summary>The time in seconds that a cache keeps an expired response: the longer of the grace period and the serve-stale window.</summary>
    private static long RetentionSeconds(DnsCacheOptions options) => Math.Max(options.StaleSeconds, options.QuickReplyStaleSeconds);

    /// <summary>Each response cache that the server holds, in use by the resolution mode or not.</summary>
    private IEnumerable<CachingDnsClient> AllCaches()
    {
        if (_forwardCache is { } forward) yield return forward;
        if (_root is { } root)
        {
            if (root.Plain is CachingDnsClient plain) yield return plain;
            if (root.Secure is CachingDnsClient secure) yield return secure;
        }
        foreach (IDnsClient client in _clients.Values)
            if (client is CachingDnsClient cache) yield return cache;
    }

    /// <summary>
    /// Applies decreased limits of the response caches now: each cache removes the answers past the grace period and
    /// the answers above the entry limit, and gives the memory back. After a shorter grace period, the shared cache
    /// store deletes its rows past that period at a write that starts at once.
    /// </summary>
    private void TrimCaches(bool shorterRetention)
    {
        long before = 0, after = 0;
        foreach (CachingDnsClient cache in AllCaches())
        {
            before += cache.Count;
            // A cache does nothing while another removal runs in it. That removal is short.
            if (!SpinWait.SpinUntil(cache.Trim, 1_000))
                _logger.LogWarning("A response cache was busy and did not apply the new limits. It applies them when it stores its next response.");
            after += cache.Count;
        }
        if (_root is { } root)
        {
            before += root.Resolver.StepCacheCount;
            SpinWait.SpinUntil(root.Resolver.TrimStepCache, 1_000);
            after += root.Resolver.StepCacheCount;
        }
        if (shorterRetention) _sharing?.RequestPurge();
        if (before != after) _logger.LogInformation("The response caches removed {Count} answers for the new cache limits.", before - after);
    }

    /// <summary>The time between two writes of the changed responses to the shared cache store (<see cref="DnsConfigKeys.CacheShareWriteSeconds"/>).</summary>
    internal TimeSpan SharedCacheWriteInterval =>
        TimeSpan.FromSeconds(Math.Max(1, _config.GetInt32(DnsConfigKeys.CacheShareWriteSeconds, DnsConfigKeys.DefaultCacheShareWriteSeconds)));
    private TimeSpan _sharedCacheWriteInterval;

    /// <summary>
    /// Starts or stops the shared cache (<see cref="DnsConfigKeys.CacheShare"/>) and gives it the current caches. The
    /// caches of the upstream servers that scripts choose are not shared.
    /// </summary>
    private void ApplySharing(bool cacheEnabled)
    {
        bool share = cacheEnabled && Io is IDnsCacheStore && _config.GetBoolean(DnsConfigKeys.CacheShare, true);
        if (!share)
        {
            if (Interlocked.Exchange(ref _sharing, null) is { } old) _ = old.StopAsync(TimeSpan.FromSeconds(5));
            return;
        }
        CacheSharing? sharing = _sharing;
        bool created = sharing is null;
        sharing ??= new CacheSharing((IDnsCacheStore)Io, _logger, () => SharedCacheWriteInterval);
        sharing.Attach(CacheSharing.Forward, _forwardCache);
        sharing.Attach(CacheSharing.Root, _root?.Plain as CachingDnsClient);
        sharing.Attach(CacheSharing.RootDnssec, _root?.Secure as CachingDnsClient);
        // A new delay starts with a write: the writer does not finish a wait of the old length first.
        TimeSpan writeInterval = SharedCacheWriteInterval;
        if (!created && writeInterval != _sharedCacheWriteInterval) sharing.RequestWrite();
        _sharedCacheWriteInterval = writeInterval;
        if (!created) return;
        _sharing = sharing;
        // At start, StartAsync loads the cache before the listeners open. A server that runs loads it in the background.
        if (_pollLoop is not null) _ = Task.Run(() => LoadSharedCacheAsync(sharing, _stop.Token));
    }

    /// <summary>Reads the shared cache and starts its writer. A failure leaves the caches empty and the server running.</summary>
    private async Task LoadSharedCacheAsync(CacheSharing sharing, CancellationToken cancellationToken)
    {
        try
        {
            int added = await sharing.ReadAsync(cancellationToken).ConfigureAwait(false);
            _logger.LogInformation("Loaded {Count} cached responses from the storage module.", added);
        }
        catch (Exception e) when (e is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            _logger.LogWarning(e, "The response cache could not be loaded from the storage module. The cache starts empty.");
        }
        sharing.Start();
    }

    /// <summary>Reads the cache settings into <paramref name="options"/>.</summary>
    private void ApplyCacheOptions(DnsCacheOptions options)
    {
        options.MaxEntries = Math.Max(16, _config.GetInt32(DnsConfigKeys.CacheMaxEntries, DnsConfigKeys.DefaultCacheMaxEntries));
        options.StaleSeconds = Math.Max(0, _config.GetInt64(DnsConfigKeys.CacheStaleSeconds, DnsConfigKeys.DefaultCacheStaleSeconds));
        // Serve stale: without its own window, each expired response that the grace period keeps is the answer at once.
        bool quickReply = _config.GetBoolean(DnsConfigKeys.CacheQuickReply, DnsConfigKeys.DefaultCacheQuickReply);
        options.QuickReplyStaleSeconds = quickReply ? Math.Max(0, _config.GetInt64(DnsConfigKeys.CacheQuickReplySeconds, options.StaleSeconds)) : 0;
        // Early refresh sends only answers that are not expired, so it does not need quick reply.
        options.RefreshAgeSeconds = Math.Max(0, _config.GetInt64(DnsConfigKeys.CacheRefreshAgeSeconds, DnsConfigKeys.DefaultCacheRefreshAgeSeconds));
        // No upper limit: a count above the number of cached answers means all of them.
        options.KeepFreshCount = Math.Max(0, _config.GetInt32(DnsConfigKeys.CacheKeepFreshCount, DnsConfigKeys.DefaultCacheKeepFreshCount));
        options.CleanupSeconds = Math.Max(1, _config.GetInt64(DnsConfigKeys.CacheCleanupSeconds, 60));
    }

    // ----- Listeners -----

    /// <summary>The stored certificate and the intermediate certificates that were imported with it.</summary>
    private async Task<(X509Certificate2 Certificate, X509Certificate2Collection Chain)> GetCertificateAsync(CancellationToken cancellationToken)
    {
        if (_config[DnsConfigKeys.Certificate] is { Length: > 0 } stored)
        {
            try
            {
                X509Certificate2 loaded = DnsCertificate.LoadPkcs12(Convert.FromBase64String(stored), null, out X509Certificate2Collection chain);
                return (loaded, chain);
            }
            catch (Exception e) when (e is FormatException or System.Security.Cryptography.CryptographicException)
            {
                _logger.LogError("The stored TLS certificate is not readable ({Reason}). A new self-signed certificate replaces it.", e.Message);
            }
        }
        X509Certificate2 certificate = DnsCertificate.CreateSelfSigned("Tedd.DNS", ["localhost", Environment.MachineName], [IPAddress.Loopback, IPAddress.IPv6Loopback]);
        // The certificate goes into the shared configuration so that every server of a cluster presents the same one.
        await _config.SetAsync(DnsConfigKeys.Certificate, Convert.ToBase64String(certificate.Export(X509ContentType.Pfx)), cancellationToken).ConfigureAwait(false);
        _logger.LogInformation("Created a self-signed TLS certificate, SHA-256 {Thumbprint}.", certificate.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256));
        return (certificate, []);
    }

    /// <summary>Tells whether an end point text ("192.0.2.1:8443", "[2001:db8::1]:8443") has a port, as opposed to an address only ("192.0.2.1", "2001:db8::1", "[2001:db8::1]").</summary>
    private static bool HasPort(string endPoint)
    {
        int bracket = endPoint.LastIndexOf(']');
        if (bracket >= 0) return bracket + 1 < endPoint.Length && endPoint[bracket + 1] == ':';
        int colon = endPoint.IndexOf(':');
        // One colon: an IPv4 address with a port. More than one: an IPv6 address without brackets, which cannot have a port.
        return colon >= 0 && colon == endPoint.LastIndexOf(':');
    }

    private string DnsListenText() => _options.ListenOverride ?? _config.Get(DnsConfigKeys.Listen, DnsConfigKeys.DefaultListen);

    private static bool UsesTls(string spec) => spec.StartsWith("tls://", StringComparison.OrdinalIgnoreCase) || spec.StartsWith("dot://", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The DNS listeners start again when this text changes: the addresses, and the stored certificate if a listener
    /// uses TLS. A listener holds its certificate, so a new certificate in the store needs a new listener.
    /// </summary>
    private string ListenKey()
    {
        string listen = DnsListenText();
        return SplitList(listen).Any(UsesTls) ? listen + "\n" + _config.Get(DnsConfigKeys.Certificate, "") : listen;
    }

    /// <summary>The addresses of DNS over HTTPS, or an empty text if it is off.</summary>
    private string DohListenText()
    {
        // The start-up override is a decision for this process, so it applies even if the store turns DNS over HTTPS off.
        if (_options.DohListenOverride is { } overridden) return overridden;
        return _config.GetBoolean(DnsConfigKeys.DohEnabled, true) ? _config.Get(DnsConfigKeys.DohListen, "") : "";
    }

    /// <summary>DNS over HTTPS starts again when this text changes: the addresses, the HTTP versions, and the stored certificate.</summary>
    private string DohKey()
    {
        string listen = DohListenText();
        string key = $"{listen}|{ParseDohProtocols(_config.Get(DnsConfigKeys.DohProtocols, DnsConfigKeys.DefaultDohProtocols))}";
        return listen.Length != 0 ? key + "\n" + _config.Get(DnsConfigKeys.Certificate, "") : key;
    }

    /// <summary>
    /// Reads the HTTP versions of <see cref="DnsConfigKeys.DohProtocols"/>: "http1", "http2", "http3" (also "h1", "h2",
    /// "h3", "1.1", "2", "3"). A text without a known version gives the default, HTTP/1.1 and HTTP/2.
    /// </summary>
    public static HttpProtocols ParseDohProtocols(string? text)
    {
        var protocols = HttpProtocols.None;
        foreach (string entry in SplitList(text ?? ""))
        {
            protocols |= entry.ToLowerInvariant() switch
            {
                "http1" or "http/1.1" or "1.1" or "1" or "h1" => HttpProtocols.Http1,
                "http2" or "http/2" or "2" or "h2" => HttpProtocols.Http2,
                "http3" or "http/3" or "3" or "h3" => HttpProtocols.Http3,
                _ => HttpProtocols.None,
            };
        }
        return protocols == HttpProtocols.None ? HttpProtocols.Http1AndHttp2 : protocols;
    }

    /// <summary>The normal form of a set of HTTP versions for <see cref="DnsConfigKeys.DohProtocols"/>, for example "http1, http2, http3".</summary>
    public static string FormatDohProtocols(HttpProtocols protocols)
    {
        var parts = new List<string>(3);
        if (protocols.HasFlag(HttpProtocols.Http1)) parts.Add("http1");
        if (protocols.HasFlag(HttpProtocols.Http2)) parts.Add("http2");
        if (protocols.HasFlag(HttpProtocols.Http3)) parts.Add("http3");
        return string.Join(", ", parts);
    }

    private async Task StartListenersAsync(CancellationToken cancellationToken)
    {
        await StartDnsListenersAsync(cancellationToken).ConfigureAwait(false);
        await StartDohAsync(cancellationToken).ConfigureAwait(false);
        await ApplyDiscoveryListenersAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task StopListenersAsync()
    {
        await StopDiscoveryListenersAsync().ConfigureAwait(false);
        await StopDnsListenersAsync().ConfigureAwait(false);
        await StopDohAsync().ConfigureAwait(false);
    }

    private async Task StartDnsListenersAsync(CancellationToken cancellationToken)
    {
        string listen = DnsListenText();
        _listenKey = ListenKey();
        ListenerError = null;
        try
        {
            string[] specs = SplitList(listen);
            if (specs.Length == 0) return;
            bool needsCertificate = specs.Any(UsesTls);
            X509Certificate2? certificate = null;
            X509Certificate2Collection? chain = null;
            if (needsCertificate)
            {
                (certificate, chain) = await GetCertificateAsync(cancellationToken).ConfigureAwait(false);
                // The call stores a new certificate if the store has none: that one is the certificate in use.
                _listenKey = ListenKey();
            }

            var options = new DnsServerOptions { ErrorHandler = (e, where) => _logger.LogWarning("DNS listener: {Where}: {Error}", where, e.Message) };
            foreach (string spec in specs) options.Endpoints.AddRange(DnsListenEndpoint.Parse(spec, certificate, chain));
            var dns = new DnsServer(this, options);
            dns.Start();
            _dns = dns;
            _logger.LogInformation("DNS listeners: {Endpoints}", string.Join(", ", dns.LocalEndPoints));
        }
        catch (Exception e) when (e is DnsBindException or FormatException or IOException or System.Net.Sockets.SocketException or ArgumentException)
        {
            _logger.LogError("The DNS listeners did not start: {Reason}", e.Message);
            await StopDnsListenersAsync().ConfigureAwait(false);
            ListenerError = e.Message;
        }
    }

    /// <summary>The end points of one entry of <see cref="DnsConfigKeys.DohListen"/>: "*", "*:port", "address", or "address:port".</summary>
    public static IEnumerable<IPEndPoint> ParseDohEndPoints(string spec)
    {
        if (spec == "*" || spec.StartsWith("*:", StringComparison.Ordinal))
        {
            int port = 443;
            if (spec.Length > 2 && (!int.TryParse(spec.AsSpan(2), System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out port) || port > IPEndPoint.MaxPort))
                throw new FormatException($"The DNS over HTTPS address '{spec}' has no valid port.");
            // One dual-mode socket on [::] takes IPv4 and IPv6, as Kestrel does for "any address". A second socket on
            // 0.0.0.0 conflicts with it on Linux (address already in use), for TCP and for QUIC.
            return [new IPEndPoint(System.Net.Sockets.Socket.OSSupportsIPv6 ? IPAddress.IPv6Any : IPAddress.Any, port)];
        }
        // An address without a port gets port 443. The explicit port 0 lets the operating system select the port.
        if (!IPEndPoint.TryParse(spec, out IPEndPoint? endPoint)) throw new FormatException($"The DNS over HTTPS address '{spec}' is not an IP address with an optional port.");
        return [HasPort(spec) ? endPoint : new IPEndPoint(endPoint.Address, 443)];
    }

    private async Task StartDohAsync(CancellationToken cancellationToken)
    {
        _dohKey = DohKey();
        DohError = null;
        string[] dohSpecs = SplitList(DohListenText());
        if (dohSpecs.Length == 0) return;
        DohServer? doh = null;
        try
        {
            (X509Certificate2 certificate, X509Certificate2Collection chain) = await GetCertificateAsync(cancellationToken).ConfigureAwait(false);
            // The call stores a new certificate if the store has none: that one is the certificate in use.
            _dohKey = DohKey();
            var options = new DohServerOptions
            {
                Certificate = certificate,
                CertificateChain = chain,
                Protocols = ParseDohProtocols(_config.Get(DnsConfigKeys.DohProtocols, DnsConfigKeys.DefaultDohProtocols)),
            };
            foreach (string spec in dohSpecs) options.Endpoints.AddRange(ParseDohEndPoints(spec));
            doh = new DohServer(this, options);
            await doh.StartAsync(cancellationToken).ConfigureAwait(false);
            _doh = doh;
            _logger.LogInformation("DNS over HTTPS listeners: {Urls} ({Protocols})", string.Join(", ", doh.Urls), FormatDohProtocols(doh.Protocols));
            if (doh.Http3Unavailable is { } reason) _logger.LogWarning("DNS over HTTPS runs without HTTP/3: {Reason}", reason);
        }
        catch (Exception e) when (e is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            // Each failure of the web server (a port in use, an address that is not valid, QUIC) stops DNS over HTTPS only.
            _logger.LogError("DNS over HTTPS did not start: {Reason}", e.Message);
            if (doh is not null) await doh.DisposeAsync().ConfigureAwait(false);
            DohError = e.Message;
        }
    }

    private async Task StopDnsListenersAsync()
    {
        DnsServer? dns = Interlocked.Exchange(ref _dns, null);
        if (dns is not null) await dns.DisposeAsync().ConfigureAwait(false);
    }

    private async Task StopDohAsync()
    {
        DohServer? doh = Interlocked.Exchange(ref _doh, null);
        if (doh is null) return;
        try
        {
            await doh.StopAsync().ConfigureAwait(false);
        }
        finally
        {
            await doh.DisposeAsync().ConfigureAwait(false);
        }
    }
    // ----- Stores -----

    internal ValueTask<IKeyValueStore> GetStoreAsync(string store, CancellationToken cancellationToken)
    {
        DnsStoreNames.Validate(store);
        if (_stores.TryGetValue(store, out Lazy<Task<CachedKeyValueStore>>? existing) && existing.IsValueCreated && existing.Value.IsCompletedSuccessfully)
            return new ValueTask<IKeyValueStore>(existing.Value.Result);
        return GetStoreSlowAsync(store, cancellationToken);
    }

    private async ValueTask<IKeyValueStore> GetStoreSlowAsync(string store, CancellationToken cancellationToken)
    {
        Lazy<Task<CachedKeyValueStore>> entry = _stores.GetOrAdd(store, static (name, self) => new Lazy<Task<CachedKeyValueStore>>(async () =>
        {
            var cached = new CachedKeyValueStore(self.Io, name);
            await cached.ReloadAsync(self._stop.Token).ConfigureAwait(false);
            return cached;
        }), this);
        try
        {
            return await entry.Value.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch when (entry.Value.IsFaulted)
        {
            // A failed first load must not stay in the cache for ever.
            _stores.TryRemove(new KeyValuePair<string, Lazy<Task<CachedKeyValueStore>>>(store, entry));
            throw;
        }
    }

    internal ValueTask<IValueList> GetListAsync(string store, CancellationToken cancellationToken)
    {
        DnsStoreNames.Validate(store);
        if (_lists.TryGetValue(store, out Lazy<Task<CachedValueList>>? existing) && existing.IsValueCreated && existing.Value.IsCompletedSuccessfully)
            return new ValueTask<IValueList>(existing.Value.Result);
        return GetListSlowAsync(store, cancellationToken);
    }

    private async ValueTask<IValueList> GetListSlowAsync(string store, CancellationToken cancellationToken)
    {
        Lazy<Task<CachedValueList>> entry = _lists.GetOrAdd(store, static (name, self) => new Lazy<Task<CachedValueList>>(async () =>
        {
            var cached = new CachedValueList(self.Io, name);
            await cached.ReloadAsync(self._stop.Token).ConfigureAwait(false);
            return cached;
        }), this);
        try
        {
            return await entry.Value.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch when (entry.Value.IsFaulted)
        {
            _lists.TryRemove(new KeyValuePair<string, Lazy<Task<CachedValueList>>>(store, entry));
            throw;
        }
    }

    // ----- Scripts and synchronization -----

    /// <summary>The state of each stored script.</summary>
    public IReadOnlyList<ScriptStatus> GetScriptStatus() => _generation.GetStatus();

    /// <summary>The most recent diagnostic lines of the scripts, oldest first.</summary>
    public IReadOnlyList<ScriptTraceEntry> GetTrace() => [.. _trace];

    internal void AddTrace(string script, string message, bool isError)
    {
        _trace.Enqueue(new ScriptTraceEntry(DateTimeOffset.UtcNow, script, message, isError));
        while (_trace.Count > MaxTraceEntries && _trace.TryDequeue(out _)) { }
        if (isError) _logger.LogError("[{Script}] {Message}", script, message);
        else _logger.LogInformation("[{Script}] {Message}", script, message);
    }

    /// <summary>Builds a new script generation from the store, reports each known token to it as a startup event, and puts it in service.</summary>
    private async Task ReloadScriptsAsync(CancellationToken cancellationToken)
    {
        IReadOnlyList<DnsScriptSource> sources = await Io.GetScriptsAsync(cancellationToken).ConfigureAwait(false);
        ScriptGeneration generation = await ScriptGeneration.LoadAsync(this, sources, cancellationToken).ConfigureAwait(false);
        foreach ((string name, long version) in _knownTokens.OrderBy(t => t.Key, StringComparer.Ordinal))
            await generation.DispatchSyncAsync(new DnsSyncEvent(name, version, IsStartup: true), cancellationToken).ConfigureAwait(false);
        ScriptGeneration old = _generation;
        _generation = generation;
        Interlocked.Increment(ref _reloads);
        if (generation.All.Length == 0)
            _logger.LogWarning("No script class is loaded. Each request gets the '{Unhandled}' response.", _config.Get(DnsConfigKeys.Unhandled, "refused"));
        _ = old.UnloadAsync(TimeSpan.FromSeconds(1));
    }

    /// <summary>The time between two looks at the store for changes: 1 second or more, with no upper limit.</summary>
    private long SyncIntervalMilliseconds() =>
        _options.SyncIntervalOverride is { } fixedInterval ? (long)fixedInterval.TotalMilliseconds : Math.Max(1, _config.GetInt32(DnsConfigKeys.SyncSeconds, 60)) * 1000L;

    private async Task PollLoopAsync()
    {
        CancellationToken stop = _stop.Token;
        long lastPoll = Environment.TickCount64;
        while (!stop.IsCancellationRequested)
        {
            try
            {
                // The interval has no upper limit, so the wait is in steps. Each step reads the interval again: a shorter
                // value applies during a long wait.
                long left = lastPoll + SyncIntervalMilliseconds() - Environment.TickCount64;
                bool signalled = await _pollSignal.WaitAsync((int)Math.Clamp(left, 0, LongWait.StepMilliseconds), stop).ConfigureAwait(false);
                if (signalled || Environment.TickCount64 >= lastPoll + SyncIntervalMilliseconds())
                {
                    // The time is set before the poll: after a failure the next poll is one interval later, not at once.
                    lastPoll = Environment.TickCount64;
                    await PollAsync(stop).ConfigureAwait(false);
                }
                // The log purge and the storage maintenance have their own schedule (a look each hour). They run after
                // each step, so a long synchronization interval does not delay them.
                await PurgeLogAsync(stop).ConfigureAwait(false);
                await RunMaintenanceIfDueAsync(stop).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stop.IsCancellationRequested)
            {
                break;
            }
            catch (Exception e)
            {
                _logger.LogError(e, "The synchronization poll failed.");
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(1), stop).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }
    }

    /// <summary>Deletes query log data older than the retention time, at most one time each hour.</summary>
    private async Task PurgeLogAsync(CancellationToken cancellationToken)
    {
        long now = Environment.TickCount64;
        if (_lastPurge != 0 && now - _lastPurge < 3_600_000) return;
        _lastPurge = now;
        int days = _config.GetInt32(DnsConfigKeys.LogRetentionDays, 30);
        if (days <= 0) return;
        long deleted = await Io.PurgeQueryLogAsync(DateTimeOffset.UtcNow.AddDays(-days).ToUnixTimeMilliseconds(), cancellationToken).ConfigureAwait(false);
        if (deleted > 0) _logger.LogInformation("Deleted {Count} query log batches older than {Days} days.", deleted, days);
    }

    /// <summary>Checks whether periodic storage maintenance is due, at most one time each hour.</summary>
    private async Task RunMaintenanceIfDueAsync(CancellationToken cancellationToken)
    {
        if (!_maintenance.IsSupported) return;
        long now = Environment.TickCount64;
        if (_lastMaintenanceCheck != 0 && now - _lastMaintenanceCheck < 3_600_000) return;
        _lastMaintenanceCheck = now;
        StorageMaintenanceInterval interval = StorageMaintenanceSchedule.Parse(_config.Get(DnsConfigKeys.StorageMaintenanceInterval, DnsConfigKeys.DefaultStorageMaintenanceInterval));
        await _maintenance.RunIfDueAsync(interval, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Reads the synchronization tokens now and handles each change: the server loads changed configuration, scripts,
    /// stores, and lists again, then calls <see cref="IDnsScript.OnSyncAsync"/> of each script one time for each changed token.
    /// The server does this by itself at the configured interval; call this method to apply a change at once.
    /// </summary>
    /// <returns>The number of changed tokens.</returns>
    public async Task<int> PollAsync(CancellationToken cancellationToken = default)
    {
        await _pollLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            Interlocked.Increment(ref _polls);
            IReadOnlyList<SyncToken> tokens = await Io.GetSyncTokensAsync(cancellationToken).ConfigureAwait(false);
            var changed = new List<SyncToken>();
            foreach (SyncToken token in tokens)
            {
                if (_knownTokens.TryGetValue(token.Name, out long version) && version == token.Version) continue;
                _knownTokens[token.Name] = token.Version;
                changed.Add(token);
            }
            if (changed.Count == 0) return 0;

            bool scriptsChanged = false;
            foreach (SyncToken token in changed)
            {
                try
                {
                    if (token.Name == DnsSyncTokens.Config)
                    {
                        await _config.ReloadAsync(cancellationToken).ConfigureAwait(false);
                        await ApplyConfigAsync(startListeners: true, cancellationToken).ConfigureAwait(false);
                    }
                    else if (token.Name == DnsSyncTokens.Scripts) scriptsChanged = true;
                    else if (token.Name == DnsSyncTokens.Cache)
                    {
                        if (_sharing is { } sharing) await sharing.ReadAsync(cancellationToken).ConfigureAwait(false);
                    }
                    else if (token.Name.StartsWith(DnsSyncTokens.KeyValuePrefix, StringComparison.Ordinal))
                    {
                        if (_stores.TryGetValue(token.Name[DnsSyncTokens.KeyValuePrefix.Length..], out Lazy<Task<CachedKeyValueStore>>? store))
                            await (await store.Value.ConfigureAwait(false)).ReloadAsync(cancellationToken).ConfigureAwait(false);
                    }
                    else if (token.Name.StartsWith(DnsSyncTokens.ListPrefix, StringComparison.Ordinal))
                    {
                        if (_lists.TryGetValue(token.Name[DnsSyncTokens.ListPrefix.Length..], out Lazy<Task<CachedValueList>>? list))
                            await (await list.Value.ConfigureAwait(false)).ReloadAsync(cancellationToken).ConfigureAwait(false);
                    }
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    _logger.LogError(e, "The reload for the token '{Token}' failed. The next poll tries again.", token.Name);
                    // The change is not applied: without this line the server ignores it until the token changes again.
                    _knownTokens.Remove(token.Name);
                }
            }

            // A new script generation receives every token as a startup event, which includes the changes of this poll.
            if (scriptsChanged) await ReloadScriptsAsync(cancellationToken).ConfigureAwait(false);
            else
            {
                ScriptGeneration generation = _generation;
                foreach (SyncToken token in changed)
                    await generation.DispatchSyncAsync(new DnsSyncEvent(token.Name, token.Version, IsStartup: false), cancellationToken).ConfigureAwait(false);
            }
            return changed.Count;
        }
        finally
        {
            _pollLock.Release();
        }
    }

    /// <summary>Asks the poll task to read the synchronization tokens soon, without a wait for the result.</summary>
    public void RequestPoll()
    {
        if (_pollSignal.CurrentCount == 0) _pollSignal.Release();
    }

    /// <summary>
    /// Writes the changed responses of the shared cache (<see cref="DnsConfigKeys.CacheShare"/>) now, without the wait for
    /// the write delay. Does nothing if the cache is not shared.
    /// </summary>
    public Task WriteSharedCacheAsync(CancellationToken cancellationToken = default) =>
        _sharing is { } sharing ? sharing.WriteAsync(cancellationToken) : Task.CompletedTask;

    /// <summary>True if the response caches are kept in the shared cache store of the storage module.</summary>
    public bool IsCacheShared => _sharing is not null;

    /// <summary>Stores all buffered query log records now.</summary>
    public ValueTask FlushLogAsync(CancellationToken cancellationToken = default) => _log.FlushAsync(cancellationToken);

    /// <summary>
    /// The answer caches in use: of the resolution mode (both caches of the resolution from the root servers), of the
    /// upstream servers, and of the upstream servers that scripts chose. Each cache once.
    /// </summary>
    internal IEnumerable<CachingDnsClient> ActiveCaches()
    {
        var seen = new HashSet<CachingDnsClient>(ReferenceEqualityComparer.Instance);
        if (_cache is { } current && seen.Add(current)) yield return current;
        if (_forwardCache is { } forward && seen.Add(forward)) yield return forward;
        if (_recursive && _root is { } root)
        {
            if (root.Plain is CachingDnsClient plain && seen.Add(plain)) yield return plain;
            if (root.Secure is CachingDnsClient secure && seen.Add(secure)) yield return secure;
        }
        foreach (IDnsClient client in _clients.Values)
            if (client is CachingDnsClient cache && seen.Add(cache)) yield return cache;
    }

    /// <summary>The history of the traffic metrics: upstream and cache lookup times, cache size and changes. In memory only.</summary>
    public DnsMetricsHistory Metrics { get; }

    /// <summary>Takes a sample of the traffic metrics each <see cref="DnsMetricsHistory.Interval"/> until the server stops.</summary>
    private async Task MetricsLoopAsync()
    {
        using var timer = new PeriodicTimer(Metrics.Interval);
        try
        {
            long lastKeepFresh = Environment.TickCount64;
            while (await timer.WaitForNextTickAsync(_stop.Token).ConfigureAwait(false))
            {
                TakeMetricsSample();
                // The keep-fresh check runs on the metrics beat, but only every KeepFreshCheckInterval.
                long now = Environment.TickCount64;
                if (now - lastKeepFresh >= (long)KeepFreshCheckInterval.TotalMilliseconds - 500)
                {
                    lastKeepFresh = now;
                    RefreshPopularAnswers();
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    /// <summary>
    /// The interval of the keep-fresh check. It must be shorter than <see cref="CachingDnsClient.KeepFreshWindowMilliseconds"/>,
    /// so that each popular answer is seen at least once in the window before its expiry.
    /// </summary>
    public static readonly TimeSpan KeepFreshCheckInterval = TimeSpan.FromSeconds(30);

    /// <summary>Keep often used domains fresh: starts the background refreshes of the popular answers that expire soon.</summary>
    public int RefreshPopularAnswers()
    {
        int started = 0;
        foreach (CachingDnsClient cache in ActiveCaches())
        {
            try
            {
                started += cache.RefreshPopular();
            }
            catch (Exception e)
            {
                _logger.LogWarning(e, "The refresh of the often used answers failed.");
            }
        }
        return started;
    }

    /// <summary>Ends the current metrics interval now. The sampler calls it; tests call it to get a sample at once.</summary>
    public DnsMetricsSample TakeMetricsSample() =>
        Metrics.TakeSample(CacheTotals().Entries, _emergency.DelegationCount + _emergency.AnswerCount);

    /// <summary>The entries, hits, and misses of all answer caches in use.</summary>
    private (int Entries, long Hits, long Misses) CacheTotals()
    {
        int entries = 0;
        long hits = 0, misses = 0;
        foreach (CachingDnsClient cache in ActiveCaches())
        {
            entries += cache.Count;
            hits += cache.Hits;
            misses += cache.Misses;
        }
        return (entries, hits, misses);
    }

    public ModularServerStatistics GetStatistics()
    {
        long[] byStatus = new long[_byStatus.Length];
        for (int i = 0; i < byStatus.Length; i++) byStatus[i] = Interlocked.Read(ref _byStatus[i]);
        long requests = Interlocked.Read(ref _requests);
        foreach (RequestState state in _trackedStates)
        {
            requests += Volatile.Read(ref state.Requests);
            long[] sb = state.ByStatus;
            for (int i = 0; i < byStatus.Length; i++) byStatus[i] += Volatile.Read(ref sb[i]);
        }
        long scriptErrors = 0;
        foreach (LoadedScript script in _generation.All) scriptErrors += Interlocked.Read(ref script.Errors);
        RootClients? root = _root;
        (int cacheEntries, long cacheHits, long cacheMisses) = CacheTotals();
        return new ModularServerStatistics(StartedAt, requests, byStatus, scriptErrors, _log.RecordsWritten, _log.RecordsDropped,
            cacheEntries, cacheHits, cacheMisses, _dns?.OpenTcpConnections ?? 0, Interlocked.Read(ref _polls), Interlocked.Read(ref _reloads),
            _recursive, root?.Resolver.ZoneCount ?? 0, root?.Resolver.StepCacheCount ?? 0, root?.Resolver.StepQueries ?? 0, root?.Resolver.ServerQueries ?? 0,
            root?.Validating.SecureCount ?? 0, root?.Validating.InsecureCount ?? 0, root?.Validating.BogusCount ?? 0, root?.Validating.IndeterminateCount ?? 0);
    }

    // ----- The request path -----

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private RequestState RentState()
    {
        RequestState? state = t_cachedState;
        if (state is not null && !Volatile.Read(ref state.InUse) && ReferenceEquals(state.Owner, this))
        {
            state.InUse = true;
            return state;
        }
        return RentStateSlow();
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private RequestState RentStateSlow()
    {
        RequestState? state;
        if (_statePool.TryDequeue(out state))
        {
            Interlocked.Decrement(ref _statePoolCount);
        }
        else
        {
            bool tracked = Interlocked.Increment(ref _trackedStateCount) <= MaxStatePoolSize;
            if (!tracked) Interlocked.Decrement(ref _trackedStateCount);
            state = new RequestState(this, tracked);
            if (tracked) _trackedStates.Add(state);
        }
        if (t_cachedState is null)
        {
            state.IsThreadCached = true;
            state.InUse = true;
            t_cachedState = state;
        }
        return state;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void ReturnState(RequestState state)
    {
        state.Request.Reset();
        state.Response.ResetBound();
        if (state.IsThreadCached)
        {
            Volatile.Write(ref state.InUse, false);
            return;
        }
        ReturnStateSlow(state);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void ReturnStateSlow(RequestState state)
    {
        if (state.Tracked)
        {
            Interlocked.Increment(ref _statePoolCount);
            _statePool.Enqueue(state);
            return;
        }
        if (Interlocked.Increment(ref _statePoolCount) <= MaxStatePoolSize) _statePool.Enqueue(state);
        else Interlocked.Decrement(ref _statePoolCount);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void ApplyUnhandled(DnsScriptResponse scriptResponse)
    {
        switch (_unhandled)
        {
            case UnhandledServerFailure: scriptResponse.SetServerFailure(); break;
            case UnhandledDrop: scriptResponse.Drop(); break;
            default: scriptResponse.SetRefused(); break;
        }
    }

    /// <summary>
    /// Runs one request through the scripts: <see cref="IDnsScript.OnRequestAsync"/> of each script in order until one
    /// handles the request, then <see cref="IDnsScript.OnResponseAsync"/> of each script.
    /// </summary>
    [SkipLocalsInit]
    public ValueTask<int> HandleAsync(DnsRequestContext context, Memory<byte> request, Memory<byte> response, CancellationToken cancellationToken)
    {
        if (request.Length < DnsHeader.Size) return default;
        ScriptGeneration generation = _generation;
        RequestState state = RentState();
        if (state.Tracked) state.Requests++;
        else Interlocked.Increment(ref _requests);

        DnsScriptRequest scriptRequest = state.Request;
        DnsScriptResponse scriptResponse = state.Response;
        bool captureTimestamp = generation.NeedsTimestamp || (generation.NeedsLogTimestamp && _log.Enabled);

        scriptRequest.InitializePooled(in context.RemoteEndPointRef, in context.LocalEndPointRef, context.Protocol, request, captureTimestamp);
        scriptResponse.InitializeBound(response);

        // A message with the response bit is not a request; an answer to it could start a loop between two servers.
        if (scriptRequest.Header.IsResponse)
        {
            ReturnState(state);
            return default;
        }

        int syncLength = TryRunRequestChainSync(generation, state, cancellationToken, out ValueTask<int> pendingTask);
        return syncLength >= 0 ? new ValueTask<int>(syncLength) : pendingTask;
    }

    [SkipLocalsInit]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private int TryRunRequestChainSync(ScriptGeneration generation, RequestState state, CancellationToken cancellationToken, out ValueTask<int> pendingTask)
    {
        DnsScriptRequest scriptRequest = state.Request;
        DnsScriptResponse scriptResponse = state.Response;
        int responseCapacity = scriptResponse.Buffer.Length;
        ScriptGeneration.FastRequestEntry[]? fastChain = generation.FastRequestChain;
        if (fastChain is not null)
        {
            int count = fastChain.Length;
            int i = 0;
            try
            {
                ref ScriptGeneration.FastRequestEntry chainRef = ref MemoryMarshal.GetArrayDataReference(fastChain);
                // Fast unrolled entry for script 0 (typically Blocking) without ValueTask stack slots on sync hits.
                if (chainRef.IsSync)
                {
                    if (!chainRef.Script.TryOnRequest(scriptRequest, scriptResponse))
                    {
                        ValueTask vt = chainRef.Script.OnRequestAsync(scriptRequest, scriptResponse, cancellationToken);
                        if (!vt.IsCompletedSuccessfully)
                        {
                            pendingTask = ContinueRequestAsync(generation, state, 0, vt, responseCapacity, cancellationToken);
                            return -1;
                        }
                    }
                    if (scriptResponse.Handled) goto RequestChainDone;
                    i = 1;
                }
                for (; i < count; i++)
                {
                    ref ScriptGeneration.FastRequestEntry entry = ref Unsafe.Add(ref chainRef, (nuint)i);
                    if (entry.IsSync)
                    {
                        if (!entry.Script.TryOnRequest(scriptRequest, scriptResponse))
                        {
                            ValueTask vt = entry.Script.OnRequestAsync(scriptRequest, scriptResponse, cancellationToken);
                            if (!vt.IsCompletedSuccessfully)
                            {
                                pendingTask = ContinueRequestAsync(generation, state, i, vt, responseCapacity, cancellationToken);
                                return -1;
                            }
                        }
                    }
                    else
                    {
                        ValueTask vt = entry.Script.OnRequestAsync(scriptRequest, scriptResponse, cancellationToken);
                        if (!vt.IsCompletedSuccessfully)
                        {
                            pendingTask = ContinueRequestAsync(generation, state, i, vt, responseCapacity, cancellationToken);
                            return -1;
                        }
                    }
                    if (scriptResponse.Handled) goto RequestChainDone;
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                ReturnState(state);
                throw;
            }
            catch (Exception e)
            {
                pendingTask = HandleFastRequestException(generation, state, fastChain, i, e, responseCapacity, cancellationToken);
                return -1;
            }
        }
        else if (generation.RequestChain.Length > 0)
        {
            pendingTask = RunInterfaceRequestChain(generation, state, responseCapacity, cancellationToken);
            return -1;
        }

    RequestChainDone:
        if (!scriptResponse.Handled) ApplyUnhandled(scriptResponse);

        if (generation.ResponseChain.Length > 0)
        {
            pendingTask = FinishWithResponseChain(generation, state, responseCapacity, cancellationToken);
            return -1;
        }

        int statusIdx = (int)scriptResponse.Status & 15;
        if (state.Tracked) Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(state.ByStatus), (nuint)statusIdx)++;
        else Interlocked.Increment(ref _byStatus[statusIdx]);
        int length = scriptResponse.Length;
        if ((uint)length > (uint)responseCapacity) length = length < 0 ? 0 : responseCapacity;
        ReturnState(state);
        pendingTask = default;
        return length;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private ValueTask<int> HandleFastRequestException(ScriptGeneration generation, RequestState state, ScriptGeneration.FastRequestEntry[] fastChain, int failedIndex, Exception exception, int responseCapacity, CancellationToken cancellationToken)
    {
        DnsScriptRequest scriptRequest = state.Request;
        DnsScriptResponse scriptResponse = state.Response;
        generation.RequestChain[failedIndex].ReportError(this, "OnRequestAsync", exception);
        // A half-written response of a failed script must not go out.
        scriptResponse.Clear();

        for (int i = failedIndex + 1; i < fastChain.Length; i++)
        {
            try
            {
                ScriptGeneration.FastRequestEntry entry = fastChain[i];
                if (!entry.IsSync || !entry.Script.TryOnRequest(scriptRequest, scriptResponse))
                {
                    ValueTask vt = entry.Script.OnRequestAsync(scriptRequest, scriptResponse, cancellationToken);
                    if (!vt.IsCompletedSuccessfully)
                        return ContinueRequestAsync(generation, state, i, vt, responseCapacity, cancellationToken);
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                ReturnState(state);
                throw;
            }
            catch (Exception e)
            {
                generation.RequestChain[i].ReportError(this, "OnRequestAsync", e);
                scriptResponse.Clear();
            }
            if (scriptResponse.Handled) break;
        }

        if (!scriptResponse.Handled) ApplyUnhandled(scriptResponse);

        if (generation.ResponseChain.Length > 0)
            return FinishWithResponseChain(generation, state, responseCapacity, cancellationToken);

        int statusIdx = (int)scriptResponse.Status & 15;
        if (state.Tracked) Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(state.ByStatus), (nuint)statusIdx)++;
        else Interlocked.Increment(ref _byStatus[statusIdx]);
        int length = scriptResponse.Length;
        if ((uint)length > (uint)responseCapacity) length = length < 0 ? 0 : responseCapacity;
        ReturnState(state);
        return new ValueTask<int>(length);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private ValueTask<int> RunInterfaceRequestChain(ScriptGeneration generation, RequestState state, int responseCapacity, CancellationToken cancellationToken)
    {
        DnsScriptRequest scriptRequest = state.Request;
        DnsScriptResponse scriptResponse = state.Response;
        LoadedScript[] requestChain = generation.RequestChain;
        for (int i = 0; i < requestChain.Length; i++)
        {
            LoadedScript script = requestChain[i];
            try
            {
                ValueTask vt = script.Instance.OnRequestAsync(scriptRequest, scriptResponse, cancellationToken);
                if (!vt.IsCompletedSuccessfully)
                    return ContinueRequestAsync(generation, state, i, vt, responseCapacity, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                ReturnState(state);
                throw;
            }
            catch (Exception e)
            {
                script.ReportError(this, "OnRequestAsync", e);
                scriptResponse.Clear();
            }
            if (scriptResponse.Handled) break;
        }

        if (!scriptResponse.Handled) ApplyUnhandled(scriptResponse);

        if (generation.ResponseChain.Length > 0)
            return FinishWithResponseChain(generation, state, responseCapacity, cancellationToken);

        int statusIdx = (int)scriptResponse.Status & 15;
        if (state.Tracked) Unsafe.Add(ref MemoryMarshal.GetArrayDataReference(state.ByStatus), (nuint)statusIdx)++;
        else Interlocked.Increment(ref _byStatus[statusIdx]);
        int length = scriptResponse.Length;
        if ((uint)length > (uint)responseCapacity) length = length < 0 ? 0 : responseCapacity;
        ReturnState(state);
        return new ValueTask<int>(length);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private ValueTask<int> FinishWithResponseChain(ScriptGeneration generation, RequestState state, int responseCapacity, CancellationToken cancellationToken)
    {
        DnsScriptRequest scriptRequest = state.Request;
        DnsScriptResponse scriptResponse = state.Response;
        LoadedScript[] responseChain = generation.ResponseChain;
        for (int i = 0; i < responseChain.Length; i++)
        {
            LoadedScript script = responseChain[i];
            try
            {
                ValueTask vt = script.Instance.OnResponseAsync(scriptRequest, scriptResponse, cancellationToken);
                if (!vt.IsCompletedSuccessfully)
                    return ContinueResponseAsync(generation, state, i, vt, responseCapacity, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                ReturnState(state);
                throw;
            }
            catch (Exception e)
            {
                script.ReportError(this, "OnResponseAsync", e);
            }
        }

        int statusIdx = (int)scriptResponse.Status & 15;
        if (state.Tracked) state.ByStatus[statusIdx]++;
        else Interlocked.Increment(ref _byStatus[statusIdx]);
        int length = scriptResponse.Length;
        if ((uint)length > (uint)responseCapacity) length = length < 0 ? 0 : responseCapacity;
        ReturnState(state);
        return new ValueTask<int>(length);
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<int> ContinueRequestAsync(ScriptGeneration generation, RequestState state, int index, ValueTask pending, int responseCapacity, CancellationToken cancellationToken)
    {
        DnsScriptRequest scriptRequest = state.Request;
        DnsScriptResponse scriptResponse = state.Response;
        try
        {
            LoadedScript[] requestChain = generation.RequestChain;
            try
            {
                await pending.ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception e)
            {
                requestChain[index].ReportError(this, "OnRequestAsync", e);
                scriptResponse.Clear();
            }

            if (!scriptResponse.Handled)
            {
                for (int i = index + 1; i < requestChain.Length; i++)
                {
                    LoadedScript script = requestChain[i];
                    try
                    {
                        await script.Instance.OnRequestAsync(scriptRequest, scriptResponse, cancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (Exception e)
                    {
                        script.ReportError(this, "OnRequestAsync", e);
                        scriptResponse.Clear();
                    }
                    if (scriptResponse.Handled) break;
                }
            }

            if (!scriptResponse.Handled) ApplyUnhandled(scriptResponse);

            LoadedScript[] responseChain = generation.ResponseChain;
            for (int i = 0; i < responseChain.Length; i++)
            {
                LoadedScript script = responseChain[i];
                try
                {
                    await script.Instance.OnResponseAsync(scriptRequest, scriptResponse, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception e)
                {
                    script.ReportError(this, "OnResponseAsync", e);
                }
            }

            int statusIdx = (int)scriptResponse.Status & 15;
            if (state.Tracked) state.ByStatus[statusIdx]++;
            else Interlocked.Increment(ref _byStatus[statusIdx]);
            return Math.Clamp(scriptResponse.Length, 0, responseCapacity);
        }
        finally
        {
            ReturnState(state);
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<int> ContinueResponseAsync(ScriptGeneration generation, RequestState state, int index, ValueTask pending, int responseCapacity, CancellationToken cancellationToken)
    {
        DnsScriptRequest scriptRequest = state.Request;
        DnsScriptResponse scriptResponse = state.Response;
        try
        {
            LoadedScript[] responseChain = generation.ResponseChain;
            try
            {
                await pending.ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception e)
            {
                responseChain[index].ReportError(this, "OnResponseAsync", e);
            }

            for (int i = index + 1; i < responseChain.Length; i++)
            {
                LoadedScript script = responseChain[i];
                try
                {
                    await script.Instance.OnResponseAsync(scriptRequest, scriptResponse, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception e)
                {
                    script.ReportError(this, "OnResponseAsync", e);
                }
            }

            int statusIdx = (int)scriptResponse.Status & 15;
            if (state.Tracked) state.ByStatus[statusIdx]++;
            else Interlocked.Increment(ref _byStatus[statusIdx]);
            return Math.Clamp(scriptResponse.Length, 0, responseCapacity);
        }
        finally
        {
            ReturnState(state);
        }
    }
}
