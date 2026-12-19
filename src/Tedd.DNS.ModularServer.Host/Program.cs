using System.Globalization;
using Microsoft.Extensions.Logging;
using Tedd.DNS.Modular;

// The modular DNS server as a console program.
//
//   Tedd.DNS.ModularServer.Host
//   Tedd.DNS.ModularServer.Host --module sqlite --config "Data Source=dns.db"
//   Tedd.DNS.ModularServer.Host --module filesystem --config /var/lib/tedd-dns --listen "127.0.0.1:5335"
//
// Defaults to the SQLite storage module at data/tedd-dns.db. Listen addresses, upstream servers, scripts,
// and data come from the store. Options given here change the store (--set, --import-script)
// or replace a stored value for this process only (--listen, --doh).

string? module = Environment.GetEnvironmentVariable("TEDD_DNS_MODULE");
string? configuration = Environment.GetEnvironmentVariable("TEDD_DNS_CONFIG");
string? listen = Environment.GetEnvironmentVariable("TEDD_DNS_LISTEN");
string? doh = Environment.GetEnvironmentVariable("TEDD_DNS_DOH");
string node = Environment.GetEnvironmentVariable("TEDD_DNS_NODE") ?? Environment.MachineName;
int statsSeconds = 60;
var settings = new List<(string Key, string? Value)>();
var imports = new List<string>();
LogLevel logLevel = LogLevel.Information;

for (int i = 0; i < args.Length; i++)
{
    string Next() => ++i < args.Length ? args[i] : throw new ArgumentException($"The option {args[i - 1]} needs a value.");
    try
    {
        switch (args[i].ToLowerInvariant())
        {
            case "--module" or "-m": module = Next(); break;
            case "--config" or "-c": configuration = Next(); break;
            case "--listen" or "-l": listen = Next(); break;
            case "--doh": doh = Next(); break;
            case "--node": node = Next(); break;
            case "--stats": statsSeconds = int.Parse(Next(), CultureInfo.InvariantCulture); break;
            case "--verbose" or "-v": logLevel = LogLevel.Debug; break;
            case "--quiet" or "-q": logLevel = LogLevel.Warning; break;
            case "--import-script": imports.Add(Next()); break;
            case "--set":
                string pair = Next();
                int equals = pair.IndexOf('=');
                if (equals <= 0) throw new ArgumentException("Use --set key=value. An empty value removes the key.");
                settings.Add((pair[..equals], equals == pair.Length - 1 ? null : pair[(equals + 1)..]));
                break;
            case "--help" or "-h" or "-?":
                PrintUsage();
                return 0;
            default:
                throw new ArgumentException($"Unknown option '{args[i]}'.");
        }
    }
    catch (Exception e) when (e is ArgumentException or FormatException)
    {
        Console.Error.WriteLine(e.Message);
        PrintUsage();
        return 2;
    }
}

DnsIoModules.Register("memory", () => new MemoryIoModule());
DnsIoModules.RegisterFromDirectory(AppContext.BaseDirectory);

if (string.IsNullOrWhiteSpace(module))
    module = "sqlite";

if (string.IsNullOrWhiteSpace(configuration))
{
    string dataDirectory = Path.Combine(Directory.GetCurrentDirectory(), "data");
    configuration = module.ToLowerInvariant() switch
    {
        "sqlite" => Path.Combine(dataDirectory, "tedd-dns.db"),
        "filesystem" or "file" or "fs" => dataDirectory,
        "memory" => "",
        _ => null,
    };
    if (configuration is null)
    {
        Console.Error.WriteLine($"The storage module '{module}' requires a configuration string (--config or TEDD_DNS_CONFIG).");
        PrintUsage();
        return 2;
    }
}

using ILoggerFactory loggerFactory = LoggerFactory.Create(builder => builder
    .SetMinimumLevel(logLevel)
    .AddSimpleConsole(console =>
    {
        console.SingleLine = true;
        console.TimestampFormat = "HH:mm:ss ";
    }));
ILogger logger = loggerFactory.CreateLogger("Host");

IDnsIoModule io;
try
{
    io = await DnsIoModules.OpenAsync(module, configuration ?? "");
}
catch (Exception e)
{
    Console.Error.WriteLine($"The storage module '{module}' did not open: {e.Message}");
    return 1;
}

await using (io)
{
    foreach ((string key, string? value) in settings)
    {
        await io.SetConfigAsync(key, value);
        logger.LogInformation("Stored configuration value {Key}.", key);
    }
    foreach (string file in imports)
    {
        string name = Path.GetFileNameWithoutExtension(file);
        string code = await File.ReadAllTextAsync(file);
        ScriptCompilation check = ScriptCompiler.Compile(name, code, emit: false);
        foreach (ScriptDiagnostic diagnostic in check.Diagnostics) logger.LogWarning("{File}{Diagnostic}", file, diagnostic);
        await io.SaveScriptAsync(new DnsScriptSource(name, code));
        logger.LogInformation("Stored script {Name} from {File}.", name, file);
    }
    if (await ModularDnsServer.InstallDefaultScriptAsync(io))
        logger.LogInformation("The store had no script. The default script 'forward' was stored: it forwards each request to the upstream servers.");

    await using var server = new ModularDnsServer(io, new ModularDnsServerOptions
    {
        NodeName = node,
        LoggerFactory = loggerFactory,
        ListenOverride = string.IsNullOrWhiteSpace(listen) ? null : listen,
        DohListenOverride = string.IsNullOrWhiteSpace(doh) ? null : doh,
    });
    await server.StartAsync();

    foreach (ScriptStatus status in server.GetScriptStatus())
    {
        if (!status.Enabled) logger.LogInformation("Script {Name}: disabled.", status.Name);
        else if (status.Loaded) logger.LogInformation("Script {Name}: loaded ({Types}).", status.Name, string.Join(", ", status.Types));
        else logger.LogError("Script {Name}: not loaded. {Diagnostics}", status.Name, string.Join(" ", status.Diagnostics));
    }
    if (server.ListenerError is not null)
    {
        Console.Error.WriteLine($"The listeners did not start: {server.ListenerError}");
        return 1;
    }

    using var stop = new CancellationTokenSource();
    Console.CancelKeyPress += (_, e) =>
    {
        e.Cancel = true;
        stop.Cancel();
    };
    AppDomain.CurrentDomain.ProcessExit += (_, _) => stop.Cancel();
    Console.WriteLine("Press Ctrl+C to stop.");

    try
    {
        while (true)
        {
            await Task.Delay(statsSeconds > 0 ? TimeSpan.FromSeconds(statsSeconds) : Timeout.InfiniteTimeSpan, stop.Token);
            ModularServerStatistics s = server.GetStatistics();
            logger.LogInformation("requests {Requests}, forwarded {Forwarded}, cached {Cached}, local {Local}, blocked {Blocked}, refused {Refused}, errors {Errors}, script errors {ScriptErrors}, log {Written} written / {Dropped} dropped, cache {Entries} entries",
                s.Requests, s[DnsQueryStatus.Forwarded] + s[DnsQueryStatus.Allowed], s[DnsQueryStatus.Cached], s[DnsQueryStatus.Local], s.Blocked,
                s[DnsQueryStatus.Refused], s[DnsQueryStatus.Error], s.ScriptErrors, s.LogRecordsWritten, s.LogRecordsDropped, s.CacheEntries);
        }
    }
    catch (OperationCanceledException)
    {
    }
    logger.LogInformation("Stopping.");
    await server.StopAsync();
}
return 0;

static void PrintUsage()
{
    Console.WriteLine("""
        Usage: Tedd.DNS.ModularServer.Host [options]

          -m, --module <name>      Storage module: sqlite (default), filesystem, sqlserver, mysql, postgresql, memory.
                                   Environment variable: TEDD_DNS_MODULE.
          -c, --config <text>      The database file or connection string, or the directory (filesystem).
                                   Default: data/tedd-dns.db (sqlite) or data (filesystem).
                                   Environment variable: TEDD_DNS_CONFIG.
          -l, --listen <list>      Listen endpoints for this process, in place of the stored value "server.listen".
                                   Examples: "*", "127.0.0.1:5335", "[::1]:5335", "tls://*:853", "if:eth0".
                                   Environment variable: TEDD_DNS_LISTEN.
              --doh <list>         DNS-over-HTTPS endpoints for this process, in place of the stored value "server.doh".
              --node <name>        The name of this server in a cluster. Default: the machine name.
              --set key=value      Store a configuration value before start. An empty value removes the key. Repeatable.
              --import-script <f>  Store a C# script file before start. The script name is the file name. Repeatable.
              --stats <seconds>    Interval of the statistics line. 0 turns it off. Default 60.
          -v, --verbose / -q, --quiet
        """);
}
