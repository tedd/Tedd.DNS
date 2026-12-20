using System.Collections.Concurrent;
using System.Reflection;
using Microsoft.Extensions.Logging;
using Tedd.DNS.Client;

namespace Tedd.DNS.Modular;

/// <summary>The state of one stored script in the running server.</summary>
/// <param name="Loaded">True if at least one plugin class of the script runs.</param>
/// <param name="Types">The plugin classes that run.</param>
/// <param name="Diagnostics">The compiler messages, and a message for each class that failed at startup.</param>
/// <param name="Errors">The number of exceptions that the script has thrown in event methods.</param>
/// <param name="LastError">The most recent exception text.</param>
public sealed record ScriptStatus(string Name, bool Enabled, int Order, bool ReadOnly, bool Loaded, IReadOnlyList<string> Types,
    IReadOnlyList<ScriptDiagnostic> Diagnostics, long Errors, string? LastError);

/// <summary>A diagnostic line that a script wrote with <see cref="IDnsScriptHost.Trace"/>, or that the server wrote about a script.</summary>
public sealed record ScriptTraceEntry(DateTimeOffset Time, string Script, string Message, bool IsError);

/// <summary>One plugin object with the facts the request path needs.</summary>
internal sealed class LoadedScript(string name, string typeName, int order, IDnsScript instance, ScriptHost host)
{
    public readonly string Name = name;
    public readonly string TypeName = typeName;
    public readonly int Order = order;
    public readonly IDnsScript Instance = instance;
    public readonly ScriptHost Host = host;
    public readonly bool HandlesRequest = Overrides(instance.GetType(), nameof(IDnsScript.OnRequestAsync)) || OverridesSyncRequest(instance.GetType());
    public readonly bool HasSyncRequest = OverridesSyncRequest(instance.GetType());
    public readonly bool HandlesResponse = Overrides(instance.GetType(), nameof(IDnsScript.OnResponseAsync));
    public readonly bool HandlesSync = Overrides(instance.GetType(), nameof(IDnsScript.OnSyncAsync));
    public readonly bool HandlesDiscovery = Overrides(instance.GetType(), nameof(IDnsScript.OnDiscoveryAsync));
    public long Errors;
    public volatile string? LastError;
    private long _lastReport;

    /// <summary>
    /// True if the class has its own code for an event. The empty defaults of <see cref="IDnsScript"/> and
    /// <see cref="DnsScript"/> do not count, so the request path skips scripts that have nothing to do.
    /// </summary>
    private static bool Overrides(Type type, string method)
    {
        InterfaceMapping map = type.GetInterfaceMap(typeof(IDnsScript));
        for (int i = 0; i < map.InterfaceMethods.Length; i++)
        {
            if (map.InterfaceMethods[i].Name != method) continue;
            MethodInfo target = map.TargetMethods[i];
            // An interface method without an implementation maps to itself.
            if (target.DeclaringType == typeof(IDnsScript)) return false;
            // A virtual method of DnsScript: find the override that this class really uses.
            if (target.DeclaringType == typeof(DnsScript) && target.IsVirtual)
            {
                MethodInfo? actual = type.GetMethod(target.Name, BindingFlags.Instance | BindingFlags.Public,
                    Array.ConvertAll(target.GetParameters(), p => p.ParameterType));
                return actual is not null && actual.DeclaringType != typeof(DnsScript);
            }
            return true;
        }
        return false;
    }

    private static bool OverridesSyncRequest(Type type)
    {
        if (!typeof(DnsScript).IsAssignableFrom(type)) return false;
        MethodInfo? actual = type.GetMethod(nameof(DnsScript.TryOnRequest), BindingFlags.Instance | BindingFlags.Public,
            [typeof(DnsScriptRequest), typeof(DnsScriptResponse)]);
        return actual is not null && actual.DeclaringType != typeof(DnsScript);
    }

    /// <summary>Counts an exception and reports it, at most one time each second for each script.</summary>
    public void ReportError(ModularDnsServer server, string where, Exception exception)
    {
        Interlocked.Increment(ref Errors);
        LastError = $"{where}: {exception.GetType().Name}: {exception.Message}";
        long now = Environment.TickCount64;
        long last = Interlocked.Read(ref _lastReport);
        if (now - last < 1000 || Interlocked.CompareExchange(ref _lastReport, now, last) != last) return;
        server.AddTrace(Name, $"{where} failed: {exception}", isError: true);
    }
}

/// <summary>The services of the server for one plugin object.</summary>
internal sealed class ScriptHost(ModularDnsServer server, ScriptGeneration generation, string scriptName) : IDnsScriptHost
{
    public readonly ScriptTimers TimerSet = new(server);

    public string ScriptName => scriptName;
    public string NodeName => server.NodeName;
    public IDnsClient Client => server.Client;
    public IDnsClient ForwardClient => server.ForwardClient;
    public IDnsClient GetRootClient(bool? dnssec = null) => server.GetRootClient(dnssec);
    public ValueTask<DnssecResult> ResolveValidatedAsync(DnsName name, DnsRecordType type, CancellationToken cancellationToken = default)
        => server.ResolveValidatedAsync(name, type, cancellationToken);
    public IDnsScriptConfig Config => server.ConfigStore;
    public IDnsQueryLog Log => server.QueryLog;
    public IDnsScriptTimers Timers => TimerSet;
    public ConcurrentDictionary<string, object> Shared => generation.Shared;

    public IDnsClient GetClient(string servers) => server.GetClient(servers);
    public ValueTask<IKeyValueStore> GetStoreAsync(string store, CancellationToken cancellationToken = default) => server.GetStoreAsync(store, cancellationToken);
    public ValueTask<IValueList> GetListAsync(string store, CancellationToken cancellationToken = default) => server.GetListAsync(store, cancellationToken);
    public ValueTask<long> TouchSyncTokenAsync(string name, CancellationToken cancellationToken = default) => server.Io.TouchSyncTokenAsync(name, cancellationToken);
    public void Trace(string message) => server.AddTrace(scriptName, message, isError: false);
}

/// <summary>The timers of one plugin object.</summary>
internal sealed class ScriptTimers(ModularDnsServer server) : IDnsScriptTimers
{
    private readonly ConcurrentDictionary<string, ScriptTimer> _timers = new(StringComparer.Ordinal);
    private volatile bool _disposed;

    /// <summary>Set after the plugin object exists; a timer needs it for the call.</summary>
    public LoadedScript Script = null!;

    public IReadOnlyCollection<IDnsScriptTimer> All => _timers.Values.ToArray();

    public IDnsScriptTimer Add(string name, TimeSpan interval, bool start = true)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        ObjectDisposedException.ThrowIf(_disposed, this);
        var timer = new ScriptTimer(server, Script, name, interval);
        _timers.AddOrUpdate(name, timer, (_, old) =>
        {
            old.Dispose();
            return timer;
        });
        if (start) timer.Start();
        return timer;
    }

    public IDnsScriptTimer? Get(string name) => _timers.GetValueOrDefault(name);

    public bool Remove(string name)
    {
        if (!_timers.TryRemove(name, out ScriptTimer? timer)) return false;
        timer.Dispose();
        return true;
    }

    public void Dispose()
    {
        _disposed = true;
        foreach (ScriptTimer timer in _timers.Values) timer.Dispose();
        _timers.Clear();
    }
}

/// <summary>A one-shot timer that is armed again after each call, so calls of the same timer never overlap.</summary>
internal sealed class ScriptTimer : IDnsScriptTimer
{
    private static readonly TimeSpan MinimumInterval = TimeSpan.FromMilliseconds(10);
    private readonly ModularDnsServer _server;
    private readonly LoadedScript _script;
    private readonly Timer _timer;
    private TimeSpan _interval;
    private volatile bool _running;
    private volatile bool _disposed;
    private long _count;
    /// <summary>The time of the next call (<see cref="Environment.TickCount64"/>).</summary>
    private long _dueAt;

    public ScriptTimer(ModularDnsServer server, LoadedScript script, string name, TimeSpan interval)
    {
        _server = server;
        _script = script;
        Name = name;
        _interval = Clamp(interval);
        _timer = new Timer(static state => _ = ((ScriptTimer)state!).RunAsync(), this, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
    }

    public string Name { get; }
    public bool IsRunning => _running && !_disposed;
    public long Count => Interlocked.Read(ref _count);

    public TimeSpan Interval
    {
        get => _interval;
        set => _interval = Clamp(value);
    }

    private static TimeSpan Clamp(TimeSpan interval) => interval < MinimumInterval ? MinimumInterval : interval;

    public void Start()
    {
        if (_disposed) return;
        _running = true;
        Arm();
    }

    public void Stop()
    {
        _running = false;
        if (!_disposed) _timer.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
    }

    /// <summary>Starts the wait for the next call, one interval from now.</summary>
    private void Arm()
    {
        // The largest TimeSpan has 9.2e14 ms, so the sum fits.
        Volatile.Write(ref _dueAt, Environment.TickCount64 + (long)Math.Ceiling(_interval.TotalMilliseconds));
        ArmStep();
    }

    /// <summary>
    /// Arms the timer for the time that is left, at most the longest time of one timer call (the runtime throws for more
    /// than 49.7 days). An interval of any length is therefore possible: the wait continues in <see cref="RunAsync"/>.
    /// </summary>
    private void ArmStep()
    {
        try
        {
            long left = Volatile.Read(ref _dueAt) - Environment.TickCount64;
            if (_running && !_disposed) _timer.Change(Math.Clamp(left, 0, LongWait.MaxTimerMilliseconds), Timeout.Infinite);
        }
        catch (ObjectDisposedException)
        {
            // The timer was removed during a call.
        }
    }

    private async Task RunAsync()
    {
        if (!IsRunning) return;
        if (Environment.TickCount64 < Volatile.Read(ref _dueAt))
        {
            // One step of a long interval is over; the call is not due.
            ArmStep();
            return;
        }
        try
        {
            await _script.Instance.OnTimerAsync(this, _server.StopToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (_server.StopToken.IsCancellationRequested)
        {
            return;
        }
        catch (Exception e)
        {
            _script.ReportError(_server, $"OnTimerAsync('{Name}')", e);
        }
        Interlocked.Increment(ref _count);
        Arm();
    }

    public void Dispose()
    {
        _disposed = true;
        _running = false;
        _timer.Dispose();
    }
}

/// <summary>
/// One loaded set of scripts. A change of the stored scripts builds a new generation and replaces the old one, so the
/// request path always sees a complete, started set.
/// </summary>
internal sealed class ScriptGeneration
{
    private readonly ModularDnsServer _server;
    private readonly ScriptLoadContext _context = new();
    private readonly List<(DnsScriptSource Source, List<string> Types, List<ScriptDiagnostic> Diagnostics)> _sources = [];

    internal readonly record struct FastRequestEntry(DnsScript Script, bool IsSync);

    public LoadedScript[] All = [];
    public LoadedScript[] RequestChain = [];
    /// <summary>Non-null when every script in <see cref="RequestChain"/> derives from <see cref="DnsScript"/>, enabling direct virtual dispatch.</summary>
    public FastRequestEntry[]? FastRequestChain;
    public LoadedScript[] ResponseChain = [];
    public LoadedScript[] SyncChain = [];
    public LoadedScript[] DiscoveryChain = [];
    /// <summary>True if any loaded script references <see cref="DnsScriptRequest.Timestamp"/> or <see cref="DnsScriptRequest.Elapsed"/>.</summary>
    public bool NeedsTimestamp;
    /// <summary>True if any loaded script writes to the query log (which reads <see cref="DnsScriptRequest.Elapsed"/> when logging is enabled).</summary>
    public bool NeedsLogTimestamp;
    public readonly ConcurrentDictionary<string, object> Shared = new(StringComparer.Ordinal);

    private ScriptGeneration(ModularDnsServer server) => _server = server;

    public static ScriptGeneration Empty(ModularDnsServer server) => new(server);

    /// <summary>Compiles the enabled scripts, creates the plugin objects, and runs their startup methods.</summary>
    public static async Task<ScriptGeneration> LoadAsync(ModularDnsServer server, IReadOnlyList<DnsScriptSource> sources, CancellationToken cancellationToken)
    {
        var generation = new ScriptGeneration(server);
        var loaded = new List<LoadedScript>();
        foreach (DnsScriptSource source in sources.OrderBy(s => s.Order).ThenBy(s => s.Name, StringComparer.Ordinal))
        {
            var types = new List<string>();
            var diagnostics = new List<ScriptDiagnostic>();
            generation._sources.Add((source, types, diagnostics));
            if (!source.Enabled) continue;

            ScriptCompilation compilation;
            try
            {
                compilation = ScriptCompiler.Compile(source.Name, source.Code);
            }
            catch (Exception e)
            {
                diagnostics.Add(new ScriptDiagnostic(ScriptDiagnosticSeverity.Error, "TDNS002", $"The compiler failed: {e.Message}", 1, 1, 1, 1));
                continue;
            }
            diagnostics.AddRange(compilation.Diagnostics);
            if (compilation.Image is null)
            {
                server.AddTrace(source.Name, "The script has errors and is not loaded: " + string.Join("; ", compilation.Diagnostics.Where(d => d.Severity == ScriptDiagnosticSeverity.Error).Take(3)), isError: true);
                continue;
            }

            Assembly assembly = generation._context.LoadFromStream(new MemoryStream(compilation.Image));
            foreach (Type type in assembly.GetExportedTypes().OrderBy(t => t.FullName, StringComparer.Ordinal))
            {
                if (type.IsAbstract || !typeof(IDnsScript).IsAssignableFrom(type)) continue;
                if (type.GetConstructor(Type.EmptyTypes) is null)
                {
                    diagnostics.Add(new ScriptDiagnostic(ScriptDiagnosticSeverity.Error, "TDNS003", $"The class {type.Name} has no public constructor without parameters.", 1, 1, 1, 1));
                    continue;
                }
                try
                {
                    var instance = (IDnsScript)Activator.CreateInstance(type)!;
                    var host = new ScriptHost(server, generation, source.Name);
                    var script = new LoadedScript(source.Name, type.FullName ?? type.Name, source.Order, instance, host);
                    host.TimerSet.Script = script;
                    await instance.StartupAsync(host, cancellationToken).ConfigureAwait(false);
                    loaded.Add(script);
                    types.Add(script.TypeName);
                    if (source.Code.Contains("Timestamp", StringComparison.Ordinal) || source.Code.Contains("Elapsed", StringComparison.Ordinal))
                        generation.NeedsTimestamp = true;
                    if (source.Code.Contains(".Log.Write", StringComparison.Ordinal))
                        generation.NeedsLogTimestamp = true;
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    Exception cause = e is TargetInvocationException { InnerException: { } inner } ? inner : e;
                    diagnostics.Add(new ScriptDiagnostic(ScriptDiagnosticSeverity.Error, "TDNS004", $"The class {type.Name} failed at startup: {cause.GetType().Name}: {cause.Message}", 1, 1, 1, 1));
                    server.AddTrace(source.Name, $"The class {type.Name} failed at startup and is not loaded: {cause}", isError: true);
                }
            }
        }
        generation.All = [.. loaded];
        generation.RequestChain = [.. loaded.Where(s => s.HandlesRequest)];
        if (generation.RequestChain.Length > 0 && Array.TrueForAll(generation.RequestChain, static s => s.Instance is DnsScript))
            generation.FastRequestChain = Array.ConvertAll(generation.RequestChain, static s => new FastRequestEntry((DnsScript)s.Instance, s.HasSyncRequest));
        generation.ResponseChain = [.. loaded.Where(s => s.HandlesResponse)];
        generation.SyncChain = [.. loaded.Where(s => s.HandlesSync)];
        generation.DiscoveryChain = [.. loaded.Where(s => s.HandlesDiscovery)];
        return generation;
    }

    /// <summary>Calls <see cref="IDnsScript.OnDiscoveryAsync"/> of each script. An exception of one script does not stop the others.</summary>
    public async Task DispatchDiscoveryAsync(DnsDiscoveryEvent discoveryEvent, CancellationToken cancellationToken)
    {
        foreach (LoadedScript script in DiscoveryChain)
        {
            try
            {
                await script.Instance.OnDiscoveryAsync(discoveryEvent, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception e)
            {
                script.ReportError(_server, $"OnDiscoveryAsync({discoveryEvent.Protocol}, '{discoveryEvent.HostName}')", e);
            }
        }
    }

    /// <summary>Calls <see cref="IDnsScript.OnSyncAsync"/> of each script. An exception of one script does not stop the others.</summary>
    public async Task DispatchSyncAsync(DnsSyncEvent syncEvent, CancellationToken cancellationToken)
    {
        foreach (LoadedScript script in SyncChain)
        {
            try
            {
                await script.Instance.OnSyncAsync(syncEvent, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception e)
            {
                script.ReportError(_server, $"OnSyncAsync('{syncEvent.Token}')", e);
            }
        }
    }

    public IReadOnlyList<ScriptStatus> GetStatus()
    {
        var result = new List<ScriptStatus>(_sources.Count);
        foreach ((DnsScriptSource source, List<string> types, List<ScriptDiagnostic> diagnostics) in _sources)
        {
            long errors = 0;
            string? lastError = null;
            foreach (LoadedScript script in All)
            {
                if (script.Name != source.Name) continue;
                errors += Interlocked.Read(ref script.Errors);
                lastError = script.LastError ?? lastError;
            }
            result.Add(new ScriptStatus(source.Name, source.Enabled, source.Order, source.ReadOnly, types.Count > 0, types, diagnostics, errors, lastError));
        }
        return result;
    }

    /// <summary>Stops the timers, runs the shutdown methods, and releases the script assemblies.</summary>
    public async Task UnloadAsync(TimeSpan grace)
    {
        foreach (LoadedScript script in All) script.Host.TimerSet.Dispose();
        // Requests that started on this generation may still run in its scripts.
        if (grace > TimeSpan.Zero && All.Length > 0) await Task.Delay(grace).ConfigureAwait(false);
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        foreach (LoadedScript script in All)
        {
            try
            {
                await script.Instance.ShutdownAsync(limit.Token).ConfigureAwait(false);
            }
            catch (Exception e)
            {
                script.ReportError(_server, "ShutdownAsync", e);
            }
        }
        _context.Unload();
    }
}
