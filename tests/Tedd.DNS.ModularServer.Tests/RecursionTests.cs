using System.Net;
using Tedd.DNS.Network.Tests.Infrastructure;
using static Tedd.DNS.ModularServer.Tests.TestHost;

namespace Tedd.DNS.ModularServer.Tests;

/// <summary>The resolution mode "recursive", the root servers in the store, and the root client of scripts.</summary>
[TestClass]
public sealed class RecursionTests
{
    private const string Root = "10.9.0.1", Com = "10.9.1.1", Example = "10.9.2.1";

    private static FakeAuthorities CreateInternet() => new FakeAuthorities()
        .Serve(Root, new FakeZone(".")
            .Add("com. 172800 IN NS a.gtld.test.")
            .Add("test. 172800 IN NS a.gtld.test.")
            .Add($"a.gtld.test. 172800 IN A {Com}"))
        .Serve(Com, new FakeZone("com.")
            .Add("com. 172800 IN NS a.gtld.test.")
            .Add("example.com. 172800 IN NS ns.example.com.")
            .Add($"ns.example.com. 172800 IN A {Example}"))
        .Serve(Example, new FakeZone("example.com.")
            .Add("example.com. 3600 IN NS ns.example.com.")
            .Add("www.example.com. 300 IN A 192.0.2.77"));

    /// <summary>A store with the given configuration and the default forward script, and a server whose name servers are the fake internet.</summary>
    private static async Task<ModularDnsServer> StartAsync(FakeAuthorities internet, MemoryIoModule io, params (string Key, string Value)[] config)
    {
        foreach ((string key, string value) in config) await io.SetConfigAsync(key, value);
        if ((await io.GetScriptsAsync()).Count == 0) await ModularDnsServer.InstallDefaultScriptAsync(io);
        var server = new ModularDnsServer(io, new ModularDnsServerOptions
        {
            StartListeners = false,
            SyncIntervalOverride = TimeSpan.FromHours(1),
            RecursionTransportFactory = internet.CreateTransport,
        });
        await server.StartAsync();
        return server;
    }

    [TestMethod]
    public async Task RecursiveMode_IsTheDefault()
    {
        await using ModularDnsServer server = await StartAsync(CreateInternet(), new MemoryIoModule());
        Assert.IsTrue(server.IsRecursive);
        Assert.AreSame(server.GetRootClient(), server.Client);
        Assert.AreNotSame(server.ForwardClient, server.Client, "The upstream servers stay available to scripts.");
        Assert.HasCount(13, server.RootServers, "Without a stored list, the IPv4 addresses of the root servers of IANA.");
    }

    [TestMethod]
    public async Task RecursiveMode_ResolvesFromTheStoredRootServers_AndCaches()
    {
        FakeAuthorities internet = CreateInternet();
        var io = new MemoryIoModule();
        await using ModularDnsServer server = await StartAsync(internet, io,
            (DnsConfigKeys.Resolution, "recursive"), (DnsConfigKeys.RootServers, Root));

        Assert.IsTrue(server.IsRecursive);
        Assert.AreEqual("192.0.2.77", AddressOf(await AskAsync(server, "www.example.com")));
        int sent = internet.Log.Count;
        Assert.AreEqual("192.0.2.77", AddressOf(await AskAsync(server, "www.example.com")));
        Assert.HasCount(sent, internet.Log, "The second answer comes from the response cache.");

        ModularServerStatistics statistics = server.GetStatistics();
        Assert.IsTrue(statistics.Recursive);
        Assert.IsGreaterThan(1, statistics.RecursionZones);
        Assert.IsGreaterThan(0, statistics.StepCacheEntries);
    }

    [TestMethod]
    public async Task EmergencyMode_AllLevels_AnswersAfterAFlushWhenTheServersAreDown()
    {
        FakeAuthorities internet = CreateInternet();
        var io = new MemoryIoModule();
        await using ModularDnsServer server = await StartAsync(internet, io,
            (DnsConfigKeys.Resolution, "recursive"), (DnsConfigKeys.RootServers, Root),
            (DnsConfigKeys.EmergencyEnabled, "true"), (DnsConfigKeys.EmergencyLevel, "all"));
        Assert.AreEqual("192.0.2.77", AddressOf(await AskAsync(server, "www.example.com")));
        Assert.IsTrue(server.Emergency.TryGetDelegation(DnsName.Parse("example.com"), out _));

        // A flush empties the answer cache and the delegations, but not the emergency cache.
        server.FlushCache(DnsNamePattern.Parse("*"));
        internet.Down.Add(IPAddress.Parse(Example));
        Assert.AreEqual("192.0.2.77", AddressOf(await AskAsync(server, "www.example.com")));
        Assert.AreEqual(1, server.Emergency.AnswersSent);

        // Off empties the emergency cache.
        await io.SetConfigAsync(DnsConfigKeys.EmergencyEnabled, "false");
        await server.PollAsync();
        Assert.AreEqual(0, server.Emergency.DelegationCount);
        Assert.AreEqual(0, server.Emergency.AnswerCount);
    }

    [TestMethod]
    public async Task EmergencyMode_Level_IsReadFromTheStore()
    {
        var io = new MemoryIoModule();
        await using ModularDnsServer server = await StartAsync(CreateInternet(), io, (DnsConfigKeys.EmergencyEnabled, "true"));
        Assert.IsTrue(server.Emergency.Options.Enabled);
        Assert.AreEqual(1, server.Emergency.Options.Level);
        Assert.IsFalse(server.Emergency.Options.Force);

        await io.SetConfigAsync(DnsConfigKeys.EmergencyLevel, "2");
        await io.SetConfigAsync(DnsConfigKeys.EmergencyForce, "true");
        await server.PollAsync();
        Assert.AreEqual(2, server.Emergency.Options.Level);
        Assert.IsTrue(server.Emergency.Options.Force);
    }

    [TestMethod]
    public async Task ModeChange_InTheStore_AppliesAtTheNextPoll()
    {
        FakeAuthorities internet = CreateInternet();
        var io = new MemoryIoModule();
        await using ModularDnsServer server = await StartAsync(internet, io,
            (DnsConfigKeys.Resolution, "forward"), (DnsConfigKeys.RootServers, Root));
        Assert.IsFalse(server.IsRecursive);
        Assert.AreSame(server.ForwardClient, server.Client);

        await io.SetConfigAsync(DnsConfigKeys.Resolution, "recursive");
        await server.PollAsync();

        Assert.IsTrue(server.IsRecursive);
        Assert.AreSame(server.GetRootClient(), server.Client);

        await io.SetConfigAsync(DnsConfigKeys.Resolution, "forward");
        await server.PollAsync();

        Assert.IsFalse(server.IsRecursive);
        Assert.AreSame(server.ForwardClient, server.Client);
    }

    [TestMethod]
    public async Task InvalidRootList_KeepsTheForwardMode()
    {
        await using ModularDnsServer server = await StartAsync(CreateInternet(), new MemoryIoModule(),
            (DnsConfigKeys.Resolution, "recursive"), (DnsConfigKeys.RootServers, "not-an-address"));
        Assert.IsFalse(server.IsRecursive);
        Assert.AreSame(server.ForwardClient, server.Client);
    }

    [TestMethod]
    public async Task Script_SendsSomeNamesToTheRootServers_InForwardMode()
    {
        FakeAuthorities internet = CreateInternet();
        var io = new MemoryIoModule();
        await io.SaveScriptAsync(new DnsScriptSource("split", """
            public sealed class Split : DnsScript
            {
                public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
                {
                    if (!request.QuestionName.EndsWith("example.com", StringComparison.Ordinal)) return default;
                    if (!ReferenceEquals(Host.GetClient("root"), Host.GetRootClient())) throw new InvalidOperationException("root");
                    return ForwardAsync(response, cancellationToken);
                }

                private async ValueTask ForwardAsync(DnsScriptResponse response, CancellationToken cancellationToken) =>
                    await response.ForwardAsync(Host.GetRootClient(dnssec: false), cancellationToken: cancellationToken);
            }
            """, Order: 10));
        await using ModularDnsServer server = await StartAsync(internet, io,
            (DnsConfigKeys.Resolution, "forward"), (DnsConfigKeys.RootServers, Root));
        AssertAllLoaded(server);

        Assert.AreEqual("192.0.2.77", AddressOf(await AskAsync(server, "www.example.com")));
        Assert.IsFalse(server.IsRecursive);
        Assert.AreEqual(1, internet.Count(Example, "www.example.com", DnsRecordType.A));
    }

    [TestMethod]
    public async Task FlushCache_EmptiesTheStepCaches()
    {
        FakeAuthorities internet = CreateInternet();
        await using ModularDnsServer server = await StartAsync(internet, new MemoryIoModule(),
            (DnsConfigKeys.Resolution, "recursive"), (DnsConfigKeys.RootServers, Root));
        await AskAsync(server, "www.example.com");

        Assert.IsGreaterThan(0, server.FlushCache(DnsNamePattern.All));

        ModularServerStatistics statistics = server.GetStatistics();
        Assert.AreEqual(0, statistics.CacheEntries);
        Assert.AreEqual(0, statistics.StepCacheEntries);
        Assert.AreEqual(1, statistics.RecursionZones);
    }
}
