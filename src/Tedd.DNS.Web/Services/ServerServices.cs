using System.Reflection;
using System.Text.RegularExpressions;
using Tedd.DNS.Modular;

namespace Tedd.DNS.Web.Services;

/// <summary>
/// Runs the DNS server inside the web process (configuration "Dns:Enabled", default true) and connects the web
/// interface to it. With "Dns:Enabled" false, the web interface only administers the store, and separate
/// Tedd.DNS.ModularServer.Host processes answer the DNS requests.
/// </summary>
public sealed class DnsServerHost(IDnsIoModule io, StoreWatcher watcher, IConfiguration configuration, ILoggerFactory loggerFactory, ILogger<DnsServerHost> logger, StorageStatus? storage = null) : IHostedService
{
    /// <summary>The DNS server of this process, or null if it is off.</summary>
    public ModularDnsServer? Server { get; private set; }

    /// <summary>True if this process is configured to answer DNS requests.</summary>
    public bool IsEnabled => configuration.GetValue("Dns:Enabled", true);

    public IDnsIoModule Io => io;

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        if (storage is { IsAvailable: false }) return;
        // The built-in scripts of this version read the entries of the subscribed lists under their new store names.
        int moved = await SubscribedListService.MoveLegacyStoresAsync(io, cancellationToken);
        if (moved > 0) logger.LogInformation("Moved the entries of {Count} subscribed lists from the stores \"gravity.*\" to \"list.*\".", moved);
        int installed = await BuiltInScripts.InstallAsync(io, cancellationToken);
        if (installed > 0) logger.LogInformation("Stored {Count} new or changed built-in scripts.", installed);
        if (!IsEnabled)
        {
            logger.LogInformation("The DNS server of this process is off (Dns:Enabled = false).");
            return;
        }
        var server = new ModularDnsServer(io, new ModularDnsServerOptions
        {
            NodeName = configuration["Dns:NodeName"] is { Length: > 0 } node ? node : Environment.MachineName,
            LoggerFactory = loggerFactory,
            ListenOverride = configuration["Dns:Listen"] is { Length: > 0 } listen ? listen : null,
            DohListenOverride = configuration["Dns:DohListen"] is { Length: > 0 } doh ? doh : null,
        });
        await server.StartAsync(cancellationToken);
        Server = server;
        if (server.ListenerError is not null)
            logger.LogError("The DNS listeners did not start: {Reason}. Change the listen addresses in the settings.", server.ListenerError);
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        if (Server is { } server)
        {
            Server = null;
            await server.DisposeAsync();
        }
    }

    /// <summary>
    /// Makes a change that this process stored take effect at once: the caches of the web interface and the DNS server of
    /// this process read the synchronization tokens now. Other servers of a cluster find the change at their next poll.
    /// </summary>
    public async Task NotifyChangedAsync(CancellationToken cancellationToken = default)
    {
        await watcher.PollAsync(cancellationToken);
        if (Server is { } server) await server.PollAsync(cancellationToken);
    }
}

/// <summary>
/// The scripts that the web interface brings with it. They give the web interface its function: blocking by groups,
/// local records, forwarding, the query log. They are stored with the prefix "builtin." and the read-only mark. A user
/// can read them, turn them off, and clone them, but not change them; each start of the web interface writes the
/// current version again and keeps the on/off state.
/// </summary>
public static partial class BuiltInScripts
{
    public const string Prefix = "builtin.";

    [GeneratedRegex(@"^//\s*@order\s+(\d+)", RegexOptions.Multiline)]
    private static partial Regex OrderLine();

    /// <summary>The built-in scripts as they are embedded in this program.</summary>
    public static IReadOnlyList<DnsScriptSource> All { get; } = Load();

    private static List<DnsScriptSource> Load()
    {
        Assembly assembly = typeof(BuiltInScripts).Assembly;
        var scripts = new List<DnsScriptSource>();
        foreach (string resource in assembly.GetManifestResourceNames().Where(n => n.Contains(".Scripts.", StringComparison.Ordinal) && n.EndsWith(".cs", StringComparison.Ordinal)))
        {
            using var reader = new StreamReader(assembly.GetManifestResourceStream(resource)!);
            string code = reader.ReadToEnd().ReplaceLineEndings("\n");
            string file = resource[(resource.IndexOf(".Scripts.", StringComparison.Ordinal) + ".Scripts.".Length)..^3];
            Match order = OrderLine().Match(code);
            scripts.Add(new DnsScriptSource(Prefix + file, code, Enabled: true, Order: order.Success ? int.Parse(order.Groups[1].Value) : 100, ReadOnly: true));
        }
        return [.. scripts.OrderBy(s => s.Order)];
    }

    public static bool IsBuiltIn(string name) => name.StartsWith(Prefix, StringComparison.Ordinal);

    /// <summary>
    /// The factor between the run order of a version before 0.2.1 (built-in scripts 5 to 99) and the current one (5000
    /// to 99000). The gaps of 1000 leave room for scripts between two built-in scripts.
    /// </summary>
    public const int OrderScale = 1000;

    /// <summary>The key-value store and the key of the mark that the run order of the stored scripts is scaled.</summary>
    public const string MetaStore = "ui.meta", OrderScaleKey = "scriptOrderScale";

    /// <summary>
    /// Multiplies the run order of each user script by <see cref="OrderScale"/> one time, when the store has built-in
    /// scripts with the run order of an older version, so that each user script keeps its place between them.
    /// </summary>
    /// <remarks>
    /// The original orders go into the mark before the first change ("pending:name=order;..."), and each order is set
    /// from that mark, not multiplied again. A second server of a cluster, or a start after a crash in the middle,
    /// therefore gives the same result. The mark is "1000" at the end.
    /// </remarks>
    /// <returns>The number of user scripts that got a new order.</returns>
    public static async Task<int> ScaleUserScriptOrderAsync(IDnsIoModule io, CancellationToken cancellationToken = default)
    {
        string done = OrderScale.ToString(System.Globalization.CultureInfo.InvariantCulture);
        string? mark = await io.GetValueAsync(MetaStore, OrderScaleKey, cancellationToken);
        if (mark == done) return 0;
        IReadOnlyList<DnsScriptSource> stored = await io.GetScriptsAsync(cancellationToken);
        Dictionary<string, int> original;
        if (mark?.StartsWith("pending:", StringComparison.Ordinal) == true) original = ParseOrders(mark["pending:".Length..]);
        else
        {
            // An older version stored the built-in scripts with the orders 5 to 99. A new store, or a store of this
            // version, has no such script: nothing to scale.
            bool old = stored.Any(s => IsBuiltIn(s.Name) && All.FirstOrDefault(b => b.Name == s.Name) is { } b && s.Order != b.Order && (long)s.Order * OrderScale == b.Order);
            if (!old)
            {
                await io.SetValueAsync(MetaStore, OrderScaleKey, done, cancellationToken);
                return 0;
            }
            original = stored.Where(s => !IsBuiltIn(s.Name)).ToDictionary(s => s.Name, s => s.Order, StringComparer.Ordinal);
            await io.SetValueAsync(MetaStore, OrderScaleKey, "pending:" + string.Join(';', original.Select(p => $"{p.Key}={p.Value.ToString(System.Globalization.CultureInfo.InvariantCulture)}")), cancellationToken);
        }
        int changed = 0;
        foreach (DnsScriptSource script in stored)
        {
            if (!original.TryGetValue(script.Name, out int order)) continue;
            int scaled = ScaleOrder(order);
            if (script.Order == scaled) continue;
            await io.SaveScriptAsync(script with { Order = scaled }, cancellationToken);
            changed++;
        }
        await io.SetValueAsync(MetaStore, OrderScaleKey, done, cancellationToken);
        return changed;
    }

    /// <summary>The run order of a version before 0.2.1 in the current scale.</summary>
    public static int ScaleOrder(int order) => (int)Math.Clamp((long)order * OrderScale, int.MinValue, int.MaxValue);

    private static Dictionary<string, int> ParseOrders(string text)
    {
        var result = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (string part in text.Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            int equals = part.LastIndexOf('=');
            if (equals > 0 && int.TryParse(part.AsSpan(equals + 1), System.Globalization.NumberStyles.AllowLeadingSign, System.Globalization.CultureInfo.InvariantCulture, out int order))
                result[part[..equals]] = order;
        }
        return result;
    }

    /// <summary>Stores each built-in script that is absent or differs from the embedded version. The on/off state of a stored script is kept.</summary>
    /// <returns>The number of scripts written.</returns>
    public static async Task<int> InstallAsync(IDnsIoModule io, CancellationToken cancellationToken = default)
    {
        // Before the built-in scripts get their new orders: the scale step recognizes an old store by their old orders.
        await ScaleUserScriptOrderAsync(io, cancellationToken);
        IReadOnlyList<DnsScriptSource> stored = await io.GetScriptsAsync(cancellationToken);
        int written = 0;
        foreach (DnsScriptSource script in All)
        {
            DnsScriptSource? existing = stored.FirstOrDefault(s => s.Name == script.Name);
            if (existing is not null && existing.Code.ReplaceLineEndings("\n") == script.Code && existing.Order == script.Order && existing.ReadOnly) continue;
            await io.SaveScriptAsync(script with { Enabled = existing?.Enabled ?? true }, cancellationToken);
            written++;
        }
        // A built-in script that a newer version no longer has would run for ever: remove it.
        foreach (DnsScriptSource old in stored.Where(s => IsBuiltIn(s.Name) && All.All(b => b.Name != s.Name)))
        {
            await io.DeleteScriptAsync(old.Name, cancellationToken);
            written++;
        }
        return written;
    }
}

/// <summary>A stored script with its state in the DNS server of this process.</summary>
/// <param name="Status">Null if this process runs no DNS server, or the server has not loaded the script yet.</param>
public sealed record ScriptInfo(DnsScriptSource Source, ScriptStatus? Status)
{
    public bool IsBuiltIn => Source.ReadOnly || BuiltInScripts.IsBuiltIn(Source.Name);
}

/// <summary>The script operations of the web interface, with the rules for built-in scripts.</summary>
public sealed class ScriptService(IDnsIoModule io, DnsServerHost host)
{
    /// <summary>The highest run order that the web interface accepts.</summary>
    public const int MaxOrder = 100_000_000;

    /// <summary>A starting point for a new script.</summary>
    public const string Template = """
        // A script is a C# class that derives from DnsScript. The server creates one object of it; fields are
        // shared by all requests. Lower "Order" numbers run first; the built-in scripts use 5000 to 99000.
        //
        // The server calls OnRequestAsync of each script in order, until one script gives an answer (a Set... method
        // of the response). A script that returns without an answer passes the request to the next script.
        // Many requests run at the same time: protect a field that requests change (a lock, Interlocked, or a
        // concurrent collection). The built-in scripts are examples: open one and read its comments.
        public sealed class MyScript : DnsScript
        {
            // Runs one time when the script is loaded, before the first request. Read settings, stores, and lists here.
            public override ValueTask StartupAsync(CancellationToken cancellationToken)
            {
                // Host.Trace writes a line to the page Tools > Script trace.
                Host.Trace("MyScript started.");
                return default;
            }

            // Runs for each request that no earlier script answered.
            public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
            {
                // QuestionName is the asked name in lower case without the last period, for example "www.blocked.example".
                // Answer "blocked.example" and its subdomains with NXDOMAIN; leave all other names to the next script.
                // The status (here BlockedExact) is shown in the query log.
                if (request.QuestionName.EndsWith("blocked.example")) response.SetNxDomain(DnsQueryStatus.BlockedExact);
                return default;
            }
        }

        """;

    public async Task<List<ScriptInfo>> GetAllAsync(CancellationToken cancellationToken = default)
    {
        IReadOnlyList<DnsScriptSource> sources = await io.GetScriptsAsync(cancellationToken);
        IReadOnlyList<ScriptStatus> status = host.Server?.GetScriptStatus() ?? [];
        return [.. sources.OrderBy(s => s.Order).ThenBy(s => s.Name, StringComparer.Ordinal).Select(s => new ScriptInfo(s, status.FirstOrDefault(x => x.Name == s.Name)))];
    }

    public async Task<ScriptInfo?> GetAsync(string name, CancellationToken cancellationToken = default) =>
        (await GetAllAsync(cancellationToken)).FirstOrDefault(s => s.Source.Name == name);

    /// <summary>Compiles the code without a change of the store and returns the compiler messages.</summary>
    public static IReadOnlyList<ScriptDiagnostic> Check(string name, string code) => ScriptCompiler.Compile(name, code, emit: false).Diagnostics;

    /// <summary>Checks a script name. Returns null if it is valid, else the reason.</summary>
    public static string? ValidateName(string name)
    {
        if (!DnsStoreNames.IsValid(name)) return "Use 1 to 128 characters from A-Z, a-z, 0-9, '.', '_', '-'. The first character must not be '.'.";
        return BuiltInScripts.IsBuiltIn(name) ? $"Names that start with '{BuiltInScripts.Prefix}' are reserved for built-in scripts." : null;
    }

    /// <summary>Stores a user script and makes the DNS server of this process load it.</summary>
    /// <exception cref="InvalidOperationException">The name belongs to a built-in script, or is not valid.</exception>
    public async Task SaveAsync(string name, string code, bool enabled, int order, CancellationToken cancellationToken = default)
    {
        if (ValidateName(name) is { } error) throw new InvalidOperationException(error);
        DnsScriptSource? existing = (await io.GetScriptsAsync(cancellationToken)).FirstOrDefault(s => s.Name == name);
        if (existing is { ReadOnly: true }) throw new InvalidOperationException("A built-in script cannot be changed. Clone it, then change the clone.");
        await io.SaveScriptAsync(new DnsScriptSource(name, code, enabled, order), cancellationToken);
        await host.NotifyChangedAsync(cancellationToken);
    }

    /// <summary>Turns a script on or off. This is permitted for built-in scripts too.</summary>
    public async Task SetEnabledAsync(string name, bool enabled, CancellationToken cancellationToken = default)
    {
        DnsScriptSource? existing = (await io.GetScriptsAsync(cancellationToken)).FirstOrDefault(s => s.Name == name);
        if (existing is null || existing.Enabled == enabled) return;
        await io.SaveScriptAsync(existing with { Enabled = enabled }, cancellationToken);
        await host.NotifyChangedAsync(cancellationToken);
    }

    /// <summary>Copies a script to a new name. The copy is a user script, and it is off until the user turns it on.</summary>
    public async Task<DnsScriptSource> CloneAsync(string name, string newName, CancellationToken cancellationToken = default)
    {
        if (ValidateName(newName) is { } error) throw new InvalidOperationException(error);
        IReadOnlyList<DnsScriptSource> scripts = await io.GetScriptsAsync(cancellationToken);
        DnsScriptSource source = scripts.FirstOrDefault(s => s.Name == name) ?? throw new InvalidOperationException($"The script '{name}' does not exist.");
        if (scripts.Any(s => s.Name == newName)) throw new InvalidOperationException($"A script with the name '{newName}' exists.");
        var clone = new DnsScriptSource(newName, source.Code, Enabled: false, Order: source.Order, ReadOnly: false);
        await io.SaveScriptAsync(clone, cancellationToken);
        await host.NotifyChangedAsync(cancellationToken);
        return clone;
    }

    /// <exception cref="InvalidOperationException">The script is built-in.</exception>
    public async Task DeleteAsync(string name, CancellationToken cancellationToken = default)
    {
        DnsScriptSource? existing = (await io.GetScriptsAsync(cancellationToken)).FirstOrDefault(s => s.Name == name);
        if (existing is null) return;
        if (existing.ReadOnly || BuiltInScripts.IsBuiltIn(name)) throw new InvalidOperationException("A built-in script cannot be deleted. Turn it off instead.");
        await io.DeleteScriptAsync(name, cancellationToken);
        await host.NotifyChangedAsync(cancellationToken);
    }
}
