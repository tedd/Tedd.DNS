using System.Net;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Configuration;
using Tedd.DNS;
using Tedd.DNS.Client;
using Tedd.DNS.Client.Doh;
using Tedd.DNS.Server;
using Tedd.DNS.Server.Doh;
using Tedd.DNS.SimpleDnsServer;

// Configuration sources in rising priority: appsettings.json, environment variables with the prefix SIMPLEDNS_,
// and the command line. Examples:
//   Tedd.DNS.SimpleDnsServer --Listen:0=*:53 --Upstreams:0=9.9.9.9
//   SIMPLEDNS_Listen__0=192.168.1.2:53
IConfiguration configuration = new ConfigurationBuilder()
    .SetBasePath(AppContext.BaseDirectory)
    .AddJsonFile("appsettings.json", optional: true)
    .AddEnvironmentVariables("SIMPLEDNS_")
    .AddCommandLine(args)
    .Build();

string[] listen = configuration.GetSection("Listen").Get<string[]>() ?? ["127.0.0.1:5335"];
string[] upstreams = configuration.GetSection("Upstreams").Get<string[]>() ?? [];
string[] dohListen = configuration.GetSection("DohListen").Get<string[]>() ?? [];
int statsInterval = configuration.GetValue("StatsIntervalSeconds", 60);

// ---- Upstream client: plain servers in one multi-server client, DNS over HTTPS servers one client each. ----
var clients = new List<IDnsClient>();
var plain = new DnsClientOptions();
foreach (string upstream in upstreams)
{
    if (upstream.StartsWith("https://", StringComparison.OrdinalIgnoreCase) || upstream.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
        clients.Add(new DohDnsClient(upstream));
    else plain.Servers.Add(DnsServerAddress.Parse(upstream));
}
if (upstreams.Length == 0)
{
    foreach (IPAddress address in DnsClient.GetSystemDnsServers()) plain.Servers.Add(new DnsServerAddress(new IPEndPoint(address, 53)));
}
if (plain.Servers.Count > 0) clients.Insert(0, new DnsClient(plain));
if (clients.Count == 0)
{
    Console.Error.WriteLine("No upstream DNS servers are configured and the system has none.");
    return 1;
}
IDnsClient upstreamClient = clients.Count == 1 ? clients[0] : new FailoverDnsClient(clients.ToArray());
CachingDnsClient? cache = null;
if (configuration.GetValue("Cache:Enabled", true))
{
    long staleSeconds = configuration.GetValue("Cache:StaleSeconds", 259_200L);
    cache = new CachingDnsClient(upstreamClient, new DnsCacheOptions
    {
        MaxEntries = configuration.GetValue("Cache:MaxEntries", 100_000),
        StaleSeconds = staleSeconds,
        // Serve stale: without its own window, each expired answer that the grace period keeps is sent at once.
        QuickReplyStaleSeconds = configuration.GetValue("Cache:QuickReply", true) ? configuration.GetValue("Cache:QuickReplySeconds", staleSeconds) : 0,
        RefreshAgeSeconds = configuration.GetValue("Cache:RefreshAgeSeconds", 3_600L),
        KeepFreshCount = configuration.GetValue("Cache:KeepFreshCount", 1_000),
    });
    upstreamClient = cache;
    // Keep often used domains fresh: every 30 seconds, refresh the popular answers that expire in a minute.
    CachingDnsClient keepFresh = cache;
    _ = Task.Run(async () =>
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(30));
        while (await timer.WaitForNextTickAsync()) keepFresh.RefreshPopular();
    });
}

// ---- Local records. ----
var records = new List<DnsRecord>();
foreach (string line in configuration.GetSection("Records").Get<string[]>() ?? []) AddRecord(line, "configuration");
string recordsFile = configuration["RecordsFile"] ?? "";
if (recordsFile.Length > 0)
{
    foreach (string line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, recordsFile)))
    {
        string trimmed = line.Trim();
        if (trimmed.Length == 0 || trimmed[0] is ';' or '#') continue;
        AddRecord(trimmed, recordsFile);
    }
}

void AddRecord(string line, string source)
{
    try
    {
        records.Add(DnsRecord.Parse(line));
    }
    catch (DnsFormatException e)
    {
        Console.Error.WriteLine($"Ignored record '{line}' from {source}: {e.Message}");
    }
}

// ---- Servers. ----
var handler = new SimpleDnsHandler(upstreamClient, records);
bool needsCertificate = dohListen.Length > 0 || listen.Any(l => l.StartsWith("tls://", StringComparison.OrdinalIgnoreCase));
X509Certificate2? certificate = null;
if (needsCertificate)
{
    string hostName = configuration["Certificate:HostName"] ?? "localhost";
    certificate = DnsCertificate.LoadOrCreate(
        Path.Combine(AppContext.BaseDirectory, configuration["Certificate:Path"] ?? "simpledns.pfx"),
        configuration["Certificate:Password"], hostName, ipAddresses: [IPAddress.Loopback, IPAddress.IPv6Loopback]);
    Console.WriteLine($"TLS certificate: {certificate.Subject}, valid to {certificate.NotAfter:yyyy-MM-dd}, SHA-256 {certificate.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256)}");
}

var options = new DnsServerOptions { ErrorHandler = (e, what) => Console.Error.WriteLine($"{what}: {e.Message}") };
foreach (string entry in listen) options.Endpoints.AddRange(DnsListenEndpoint.Parse(entry, certificate));

await using var server = new DnsServer(handler, options);
try
{
    server.Start();
}
catch (DnsBindException e)
{
    Console.Error.WriteLine($"{e.Message}. Port 53 needs administrator or root rights, and only one process can own a port.");
    return 2;
}
foreach (IPEndPoint endPoint in server.LocalEndPoints.Distinct()) Console.WriteLine($"DNS on {endPoint}");

DohServer? doh = null;
if (dohListen.Length > 0)
{
    var dohOptions = new DohServerOptions { Certificate = certificate };
    foreach (string entry in dohListen) dohOptions.Endpoints.Add(IPEndPoint.Parse(entry));
    doh = new DohServer(handler, dohOptions);
    await doh.StartAsync();
    foreach (string url in doh.Urls) Console.WriteLine($"DNS over HTTPS on {url}{dohOptions.Path}");
}

Console.WriteLine($"Upstreams: {(upstreams.Length == 0 ? "system (" + string.Join(", ", plain.Servers) + ")" : string.Join(", ", upstreams))}. Local names: {handler.LocalNameCount}. Cache: {(cache is null ? "off" : "on")}.");
Console.WriteLine("Press Ctrl+C to stop.");

using var stop = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    stop.Cancel();
};
AppDomain.CurrentDomain.ProcessExit += (_, _) => stop.Cancel();

try
{
    if (statsInterval <= 0) await Task.Delay(Timeout.Infinite, stop.Token);
    using var timer = new PeriodicTimer(TimeSpan.FromSeconds(Math.Max(1, statsInterval)));
    while (await timer.WaitForNextTickAsync(stop.Token))
    {
        Console.WriteLine($"{DateTime.Now:HH:mm:ss} requests {server.RequestsReceived}, responses {server.ResponsesSent}, dropped {server.RequestsDropped}, " +
                          $"local {handler.LocalAnswers}, forwarded {handler.ForwardedAnswers}, failed {handler.FailedForwards}" +
                          (cache is null ? "" : $", cache {cache.Count} entries, {cache.Hits} hits, {cache.Misses} misses"));
    }
}
catch (OperationCanceledException)
{
}

Console.WriteLine("Stopping.");
if (doh is not null) await doh.DisposeAsync();
await server.StopAsync();
await upstreamClient.DisposeAsync();
return 0;
