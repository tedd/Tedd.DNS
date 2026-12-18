using System.Net;
using Tedd.DNS.Network.Tests.Infrastructure;
using static Tedd.DNS.Network.Tests.RecursiveResolverTests;

namespace Tedd.DNS.Network.Tests;

/// <summary>
/// Emergency mode: the kept name servers of the top-level domains (level 1), of the domains (level 2), and the kept
/// answers (all levels), against fake root, top-level, and domain servers in memory. Each test resolves once, moves the
/// clock past every TTL, takes one tier of servers down, and resolves again.
/// </summary>
[TestClass]
public sealed class EmergencyModeTests
{
    private static readonly IPAddress ExpectedWww = IPAddress.Parse("192.0.2.1");

    private sealed class ManualTime : TimeProvider
    {
        private long _ticks = TimeSpan.FromDays(1).Ticks;
        public void Advance(TimeSpan by) => Interlocked.Add(ref _ticks, by.Ticks);
        public override long GetTimestamp() => Interlocked.Read(ref _ticks);
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
    }

    private sealed class Setup : IAsyncDisposable
    {
        public readonly FakeAuthorities Internet = CreateInternet();
        public readonly ManualTime Time = new();
        public readonly DnsEmergencyCache Emergency;
        public readonly RecursiveDnsClient Resolver;
        public readonly EmergencyDnsClient Client;

        public Setup(bool enabled, int level, bool force = false)
        {
            Emergency = new DnsEmergencyCache(new DnsEmergencyOptions { Enabled = enabled, Level = level, Force = force });
            var options = new RecursiveDnsClientOptions { TransportFactory = Internet.CreateTransport, TimeProvider = Time, Emergency = Emergency };
            options.RootServers.Add(new IPEndPoint(IPAddress.Parse(Root), 53));
            Resolver = new RecursiveDnsClient(options);
            Client = new EmergencyDnsClient(Resolver, Emergency, 1);
        }

        /// <summary>Resolves once, then moves the clock past every TTL and every step cache entry.</summary>
        public async Task WarmAndExpireAsync()
        {
            DnsMessage first = await QueryAsync("www.example.com");
            CollectionAssert.AreEqual(new[] { ExpectedWww }, Addresses(first));
            Time.Advance(TimeSpan.FromDays(3));
        }

        public Task<DnsMessage> QueryAsync(string name) => Client.QueryAsync(DnsMessage.CreateQuery(DnsName.Parse(name), DnsRecordType.A)).AsTask();

        public void Down(params string[] addresses)
        {
            foreach (string address in addresses) Internet.Down.Add(IPAddress.Parse(address));
        }

        public async ValueTask DisposeAsync() => await Resolver.DisposeAsync();
    }

    private static IPAddress[] Addresses(DnsMessage response) => [.. response.Answers.Select(r => r.Data).OfType<ARecordData>().Select(a => a.Address)];

    [TestMethod]
    public async Task Level1_RootDown_UsesTheKeptServersOfTheTopLevelDomain()
    {
        await using var setup = new Setup(enabled: true, level: 1);
        await setup.WarmAndExpireAsync();
        setup.Down(Root);

        DnsMessage response = await setup.QueryAsync("www.example.com");

        CollectionAssert.AreEqual(new[] { ExpectedWww }, Addresses(response));
        Assert.AreEqual(1, setup.Emergency.DelegationsUsed);
        // Level 1 keeps the top-level domains only.
        Assert.IsTrue(setup.Emergency.TryGetDelegation(DnsName.Parse("com"), out _));
        Assert.IsFalse(setup.Emergency.TryGetDelegation(DnsName.Parse("example.com"), out _));
        Assert.AreEqual(0, setup.Emergency.AnswerCount);
    }

    [TestMethod]
    public async Task Level1_TopLevelServersDown_Fails()
    {
        await using var setup = new Setup(enabled: true, level: 1);
        await setup.WarmAndExpireAsync();
        setup.Down(Com, Com2);

        await Assert.ThrowsExactlyAsync<DnsTimeoutException>(() => setup.QueryAsync("www.example.com"));
    }

    [TestMethod]
    public async Task Level2_TopLevelServersDown_UsesTheKeptServersOfTheDomain()
    {
        await using var setup = new Setup(enabled: true, level: 2);
        await setup.WarmAndExpireAsync();
        setup.Down(Com, Com2);

        // Another name of the same domain: the kept servers of the domain answer, not a kept answer.
        DnsMessage response = await setup.QueryAsync("mail.example.com");

        CollectionAssert.AreEqual(new[] { IPAddress.Parse("192.0.2.2") }, Addresses(response));
        Assert.IsGreaterThanOrEqualTo(1L, setup.Emergency.DelegationsUsed);
        Assert.AreEqual(0, setup.Emergency.AnswersSent);
    }

    [TestMethod]
    public async Task Level2_RootAndTopLevelServersDown_UsesTheKeptServersOfTheDomain()
    {
        await using var setup = new Setup(enabled: true, level: 2);
        await setup.WarmAndExpireAsync();
        setup.Down(Root, Com, Com2);

        DnsMessage response = await setup.QueryAsync("www.example.com");

        CollectionAssert.AreEqual(new[] { ExpectedWww }, Addresses(response));
    }

    [TestMethod]
    public async Task Level2_DomainServersDown_Fails()
    {
        await using var setup = new Setup(enabled: true, level: 2);
        await setup.WarmAndExpireAsync();
        setup.Down(Example);

        await Assert.ThrowsExactlyAsync<DnsTimeoutException>(() => setup.QueryAsync("www.example.com"));
    }

    [TestMethod]
    public async Task AllLevels_DomainServersDown_SendsTheKeptAnswerWithAShortTtl()
    {
        await using var setup = new Setup(enabled: true, level: DnsEmergencyOptions.AllLevels);
        await setup.WarmAndExpireAsync();
        setup.Down(Example);

        DnsMessage response = await setup.QueryAsync("www.example.com");

        CollectionAssert.AreEqual(new[] { ExpectedWww }, Addresses(response));
        Assert.IsTrue(response.Answers.TrueForAll(r => r.Ttl <= DnsEmergencyCache.AnswerTtl));
        Assert.AreEqual(1, setup.Emergency.AnswersSent);
        // A name that was never resolved has no kept answer.
        await Assert.ThrowsExactlyAsync<DnsTimeoutException>(() => setup.QueryAsync("mail.example.com"));
    }

    [TestMethod]
    public async Task Off_KeepsNothing_AndFails()
    {
        await using var setup = new Setup(enabled: false, level: DnsEmergencyOptions.AllLevels);
        await setup.WarmAndExpireAsync();
        setup.Down(Root);

        Assert.AreEqual(0, setup.Emergency.DelegationCount);
        Assert.AreEqual(0, setup.Emergency.AnswerCount);
        await Assert.ThrowsExactlyAsync<DnsTimeoutException>(() => setup.QueryAsync("www.example.com"));
    }

    [TestMethod]
    public async Task Forced_Level2_AsksNeitherTheRootNorTheTopLevelServers()
    {
        await using var setup = new Setup(enabled: true, level: 2, force: true);
        await setup.WarmAndExpireAsync();
        int root = setup.Internet.CountTo(Root), com = setup.Internet.CountTo(Com) + setup.Internet.CountTo(Com2);

        DnsMessage response = await setup.QueryAsync("mail.example.com");

        CollectionAssert.AreEqual(new[] { IPAddress.Parse("192.0.2.2") }, Addresses(response));
        Assert.AreEqual(root, setup.Internet.CountTo(Root));
        Assert.AreEqual(com, setup.Internet.CountTo(Com) + setup.Internet.CountTo(Com2));
    }

    [TestMethod]
    public async Task Forced_AllLevels_AnswersWithoutAQuestion()
    {
        await using var setup = new Setup(enabled: true, level: DnsEmergencyOptions.AllLevels, force: true);
        await setup.WarmAndExpireAsync();
        int before = setup.Internet.Log.Count;

        DnsMessage response = await setup.QueryAsync("www.example.com");

        CollectionAssert.AreEqual(new[] { ExpectedWww }, Addresses(response));
        Assert.HasCount(before, setup.Internet.Log);
    }

    [TestMethod]
    public async Task ApplyOptions_RemovesWhatTheNewLevelDoesNotKeep()
    {
        await using var setup = new Setup(enabled: true, level: DnsEmergencyOptions.AllLevels);
        await setup.WarmAndExpireAsync();
        Assert.IsTrue(setup.Emergency.TryGetDelegation(DnsName.Parse("example.com"), out _));
        Assert.AreEqual(1, setup.Emergency.AnswerCount);

        setup.Emergency.Options.Level = 1;
        setup.Emergency.ApplyOptions();
        Assert.AreEqual(0, setup.Emergency.AnswerCount);
        Assert.IsTrue(setup.Emergency.TryGetDelegation(DnsName.Parse("com"), out _));
        Assert.IsFalse(setup.Emergency.TryGetDelegation(DnsName.Parse("example.com"), out _));

        setup.Emergency.Options.Enabled = false;
        setup.Emergency.ApplyOptions();
        Assert.AreEqual(0, setup.Emergency.DelegationCount);
    }

    /// <summary>A top-level domain that delegates the domains below a second label itself, as "uk" delegates "example.co.uk".</summary>
    [TestMethod]
    [DataRow(1, false)]
    [DataRow(2, true)]
    public async Task Level2_KeepsTheDomainsThatTheTopLevelServersDelegate_BelowASecondLabel(int level, bool answered)
    {
        const string RootServer = "10.8.0.1", Uk = "10.8.1.1", ExampleCoUk = "10.8.2.1";
        FakeAuthorities internet = new FakeAuthorities()
            .Serve(RootServer, new FakeZone(".")
                .Add("uk. 172800 IN NS a.nic.uk.")
                .Add($"a.nic.uk. 172800 IN A {Uk}"))
            .Serve(Uk, new FakeZone("uk.")
                .Add("uk. 172800 IN NS a.nic.uk.")
                .Add("example.co.uk. 172800 IN NS ns.example.co.uk.")
                .Add($"ns.example.co.uk. 172800 IN A {ExampleCoUk}"))
            .Serve(ExampleCoUk, new FakeZone("example.co.uk.")
                .Add("example.co.uk. 3600 IN NS ns.example.co.uk.")
                .Add("www.example.co.uk. 300 IN A 192.0.2.44"));
        var time = new ManualTime();
        var emergency = new DnsEmergencyCache(new DnsEmergencyOptions { Enabled = true, Level = level });
        var options = new RecursiveDnsClientOptions { TransportFactory = internet.CreateTransport, TimeProvider = time, Emergency = emergency };
        options.RootServers.Add(new IPEndPoint(IPAddress.Parse(RootServer), 53));
        await using var resolver = new RecursiveDnsClient(options);
        DnsMessage query = DnsMessage.CreateQuery(DnsName.Parse("www.example.co.uk"), DnsRecordType.A);
        CollectionAssert.AreEqual(new[] { IPAddress.Parse("192.0.2.44") }, Addresses(await resolver.QueryAsync(query)));
        time.Advance(TimeSpan.FromDays(3));
        internet.Down.Add(IPAddress.Parse(Uk));

        Assert.AreEqual(answered, emergency.TryGetDelegation(DnsName.Parse("example.co.uk"), out _));
        if (answered) CollectionAssert.AreEqual(new[] { IPAddress.Parse("192.0.2.44") }, Addresses(await resolver.QueryAsync(query)));
        else await Assert.ThrowsExactlyAsync<DnsTimeoutException>(() => resolver.QueryAsync(query).AsTask());
    }

    /// <summary>The forward mode: an upstream client that fails after one answer.</summary>
    private sealed class FlakyUpstream : IDnsClient
    {
        public bool Down;
        public int Queries;

        public ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
        {
            Queries++;
            if (Down) throw new DnsTimeoutException("upstream");
            DnsMessage request = DnsMessage.Parse(query.Span);
            DnsMessage response = DnsMessage.CreateResponse(request);
            response.Answers.Add(DnsRecord.Parse("www.example.com. 3600 IN A 192.0.2.1"));
            return ValueTask.FromResult(response.Write(responseBuffer.Span));
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    [TestMethod]
    [DataRow(1, false)]
    [DataRow(2, false)]
    [DataRow(DnsEmergencyOptions.AllLevels, true)]
    public async Task Forward_OnlyAllLevelsKeepsAnswers(int level, bool answered)
    {
        var upstream = new FlakyUpstream();
        var cache = new DnsEmergencyCache(new DnsEmergencyOptions { Enabled = true, Level = level });
        await using var client = new EmergencyDnsClient(upstream, cache, 1);
        DnsMessage query = DnsMessage.CreateQuery(DnsName.Parse("www.example.com"), DnsRecordType.A);
        await client.QueryAsync(query);
        upstream.Down = true;

        if (answered)
        {
            DnsMessage response = await client.QueryAsync(query);
            CollectionAssert.AreEqual(new[] { ExpectedWww }, Addresses(response));
            Assert.AreEqual(query.Id, response.Id);
        }
        else await Assert.ThrowsExactlyAsync<DnsTimeoutException>(() => client.QueryAsync(query).AsTask());
    }

    [TestMethod]
    public void EmergencyCache_BlobBucketIs8Bytes_AndStoreReplaceApplyOptionsWork()
    {
        Type? bucketType = typeof(DnsEmergencyCache).GetNestedType("BlobBucket", System.Reflection.BindingFlags.NonPublic);
        Assert.IsNotNull(bucketType);
        Assert.AreEqual(8, System.Runtime.InteropServices.Marshal.SizeOf(bucketType), "Expected 8-byte BlobBucket (Hash + Slot).");

        var cache = new DnsEmergencyCache(new DnsEmergencyOptions { Enabled = true, Level = DnsEmergencyOptions.AllLevels });
        DnsName root = DnsName.Root;
        DnsName tld = DnsName.Parse("com");
        DnsName[] ns1 = [DnsName.Parse("ns1.example.com")];
        DnsName[] ns2 = [DnsName.Parse("ns1.example.com"), DnsName.Parse("ns2.example.com")];
        IPEndPoint[] ep1 = [new IPEndPoint(IPAddress.Parse("192.0.2.10"), 53)];
        IPEndPoint[] ep2 = [new IPEndPoint(IPAddress.Parse("192.0.2.20"), 53), new IPEndPoint(IPAddress.Parse("2001:db8::20"), 53)];

        for (int i = 0; i < 500; i++)
        {
            DnsName zone1 = DnsName.Parse($"tld{i}");
            DnsName zone2 = DnsName.Parse($"d{i}.com");
            cache.StoreDelegation(zone1, root, ns1, ep1);
            cache.StoreDelegation(zone2, tld, ns1, ep1);

            DnsMessage q = DnsMessage.CreateQuery(DnsName.Parse($"h{i}.example.com"), DnsRecordType.A);
            DnsMessage r = DnsMessage.CreateResponse(q).AddAnswer(IPAddress.Parse("192.0.2.1"), 300);
            cache.StoreAnswer(1, q.ToArray(), r.ToArray());
        }
        Assert.AreEqual(1000, cache.DelegationCount);
        Assert.AreEqual(500, cache.AnswerCount);

        // Overwrite with larger payloads and verify updated values.
        for (int i = 0; i < 250; i++)
        {
            cache.StoreDelegation(DnsName.Parse($"tld{i}"), root, ns2, ep2);
            DnsMessage q = DnsMessage.CreateQuery(DnsName.Parse($"h{i}.example.com"), DnsRecordType.A);
            DnsMessage r = DnsMessage.CreateResponse(q).AddAnswer(IPAddress.Parse("192.0.2.2"), 300).AddAnswer(IPAddress.Parse("192.0.2.3"), 300);
            cache.StoreAnswer(1, q.ToArray(), r.ToArray());
        }
        Assert.AreEqual(1000, cache.DelegationCount);
        Assert.AreEqual(500, cache.AnswerCount);

        Assert.IsTrue(cache.TryGetDelegation(DnsName.Parse("tld0"), out DnsEmergencyDelegation? updated));
        Assert.HasCount(2, updated.Addresses);
        byte[] buf = new byte[512];
        int len = cache.TryGetAnswer(1, DnsMessage.CreateQuery(DnsName.Parse("h0.example.com"), DnsRecordType.A).ToArray(), buf);
        Assert.IsGreaterThan(0, len);
        Assert.HasCount(2, DnsMessage.Parse(buf.AsSpan(0, len)).Answers);

        // Drop to level 1: depth-2 delegations and all answers must be removed, depth-1 kept.
        cache.Options.Level = 1;
        cache.ApplyOptions();
        Assert.AreEqual(500, cache.DelegationCount);
        Assert.AreEqual(0, cache.AnswerCount);
        Assert.IsTrue(cache.TryGetDelegation(DnsName.Parse("tld0"), out _));
        Assert.IsFalse(cache.TryGetDelegation(DnsName.Parse("d0.com"), out _));
    }
}
