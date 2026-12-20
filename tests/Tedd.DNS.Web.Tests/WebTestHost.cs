using System.Net;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;

namespace Tedd.DNS.Web.Tests;

/// <summary>
/// The services of the web interface on an in-memory store, with the DNS server of the process on a loopback port and
/// an upstream server that answers each A question with 10.5.5.5. No test uses the network outside this computer.
/// </summary>
internal sealed class WebTestHost : IAsyncDisposable
{
    public static readonly NetEndPoint DefaultClient = new(IPAddress.Parse("192.0.2.10"), 40000);
    private static readonly NetEndPoint Local = new(IPAddress.Parse("192.0.2.1"), 53);

    private readonly DnsServer _upstream;
    public int UpstreamRequests;

    public MemoryIoModule Io { get; } = new();
    public StoreWatcher Watcher { get; }
    public DnsServerHost Host { get; }
    public DnsData Data { get; }
    public SettingsService Settings { get; }
    public QueryLogIndex Log { get; }
    public ScriptService Scripts { get; }
    public ModularDnsServer Server => Host.Server!;
    public IPEndPoint UpstreamEndPoint => _upstream.LocalEndPoints[0];

    private WebTestHost()
    {
        _upstream = new DnsServer(new DelegateDnsHandler(request =>
        {
            Interlocked.Increment(ref UpstreamRequests);
            DnsMessage response = DnsMessage.CreateResponse(request);
            if (request.Questions[0].Type == DnsRecordType.A) response.AddAnswer(IPAddress.Parse("10.5.5.5"), 300);
            return response;
        }), new DnsListenEndpoint(IPAddress.Loopback, 0, DnsListenProtocols.Udp));
        _upstream.Start();

        IConfiguration configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Dns:Listen"] = "udp://127.0.0.1:0",
            ["Dns:NodeName"] = "test",
        }).Build();
        Watcher = new StoreWatcher(Io, configuration, NullLogger<StoreWatcher>.Instance);
        Host = new DnsServerHost(Io, Watcher, configuration, NullLoggerFactory.Instance, NullLogger<DnsServerHost>.Instance);
        Data = new DnsData(Io, Host);
        Settings = new SettingsService(Io, Watcher, new EphemeralDataProtectionProvider());
        Log = new QueryLogIndex(Io, Host, configuration, NullLogger<QueryLogIndex>.Instance);
        Scripts = new ScriptService(Io, Host);
    }

    public static Task<WebTestHost> StartAsync(params (string Key, string Value)[] config) => StartAsync(null, config);

    /// <param name="prepare">Runs before the DNS server starts: for data that must be in the store when the scripts start.</param>
    public static async Task<WebTestHost> StartAsync(Func<WebTestHost, Task>? prepare, params (string Key, string Value)[] config)
    {
        var host = new WebTestHost();
        // The servers of this test are upstream servers: the default mode resolves from the root servers.
        await host.Io.SetConfigAsync(DnsConfigKeys.Resolution, DnsConfigKeys.ResolutionForward);
        await host.Io.SetConfigAsync(DnsConfigKeys.Upstreams, host.UpstreamEndPoint.ToString());
        // The cache would hide the second request for a name from the upstream counter.
        await host.Io.SetConfigAsync(DnsConfigKeys.CacheEnabled, "false");
        foreach ((string key, string value) in config) await host.Io.SetConfigAsync(key, value);
        await host.Watcher.PollAsync();
        await host.Settings.GetAllAsync();
        if (prepare is not null) await prepare(host);
        await host.Host.StartAsync(CancellationToken.None);
        Assert.IsNull(host.Server.ListenerError, host.Server.ListenerError);
        foreach (ScriptStatus status in host.Server.GetScriptStatus())
            Assert.IsTrue(status.Loaded, $"{status.Name}: {string.Join("; ", status.Diagnostics)}");
        await host.Data.RebuildRuntimeAsync();
        return host;
    }

    /// <summary>Sends one question through the script chain. Null means that the server sent no response.</summary>
    public async Task<DnsMessage?> AskAsync(string name, DnsRecordType type = DnsRecordType.A, string? client = null)
    {
        byte[] request = DnsMessage.CreateQuery(name, type).ToArray();
        byte[] response = new byte[4096];
        NetEndPoint remote = client is null ? DefaultClient : new NetEndPoint(IPAddress.Parse(client), 40000);
        int length = await Server.HandleAsync(DnsRequestContext.Create(remote, Local, DnsTransportProtocol.Udp), request, response, CancellationToken.None);
        return length == 0 ? null : DnsMessage.Parse(response.AsSpan(0, length));
    }

    public async Task<string> AddressAsync(string name, DnsRecordType type = DnsRecordType.A, string? client = null)
    {
        DnsMessage? message = await AskAsync(name, type, client);
        Assert.IsNotNull(message);
        return string.Join(",", message.Answers.Select(a => a.Data switch
        {
            ARecordData a4 => a4.Address.ToString(),
            AaaaRecordData a6 => a6.Address.ToString(),
            _ => a.Data.ToString(),
        }));
    }

    public async Task<DomainRule> AddRuleAsync(string domain, DomainKind kind = DomainKind.Deny, DomainMatch match = DomainMatch.Exact, params string[] groups)
    {
        var rule = new DomainRule { Domain = DnsData.NormalizeDomainRule(domain, match, out _)!, Kind = kind, Match = match, GroupIds = groups.Length == 0 ? [DnsGroup.DefaultId] : [.. groups] };
        await Data.Domains.SaveAsync(rule);
        await Data.RebuildRuntimeAsync();
        return rule;
    }

    public async ValueTask DisposeAsync()
    {
        await Host.StopAsync(CancellationToken.None);
        await _upstream.DisposeAsync();
        await Io.DisposeAsync();
    }
}
