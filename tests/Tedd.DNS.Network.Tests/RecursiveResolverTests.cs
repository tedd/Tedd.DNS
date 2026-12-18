using System.Net;
using Tedd.DNS.Network.Tests.Infrastructure;

namespace Tedd.DNS.Network.Tests;

/// <summary>The recursive resolver against fake root, top-level, and zone servers in memory.</summary>
[TestClass]
public sealed class RecursiveResolverTests
{
    internal const string Root = "10.0.0.1", Com = "10.0.1.1", Com2 = "10.0.1.2", Net = "10.0.2.1", Example = "10.0.3.1", ExampleNet = "10.0.4.1", Org = "10.0.5.1", ExampleOrg = "10.0.6.1";

    internal static FakeAuthorities CreateInternet()
    {
        FakeZone root = new FakeZone(".")
            .Add(". 518400 IN NS a.root.test.")
            .Add("com. 172800 IN NS a.gtld.test.")
            .Add("com. 172800 IN NS b.gtld.test.")
            .Add("net. 172800 IN NS a.net.test.")
            .Add("org. 172800 IN NS a.org.test.");
        // The glue of the top-level servers is in the root zone under "test".
        root.Add("test. 172800 IN NS a.root.test.");
        var test = new FakeZone("test.")
            .Add("test. 3600 IN NS a.root.test.");
        root.Add($"a.root.test. 3600 IN A {Root}").Add($"a.gtld.test. 3600 IN A {Com}").Add($"b.gtld.test. 3600 IN A {Com2}")
            .Add($"a.net.test. 3600 IN A {Net}").Add($"a.org.test. 3600 IN A {Org}");
        test.Add($"a.root.test. 3600 IN A {Root}").Add($"a.gtld.test. 3600 IN A {Com}").Add($"b.gtld.test. 3600 IN A {Com2}")
            .Add($"a.net.test. 3600 IN A {Net}").Add($"a.org.test. 3600 IN A {Org}");

        FakeZone com = new FakeZone("com.")
            .Add("com. 172800 IN NS a.gtld.test.")
            .Add("example.com. 172800 IN NS ns1.example.com.")
            .Add($"ns1.example.com. 172800 IN A {Example}");
        FakeZone net = new FakeZone("net.")
            .Add("net. 172800 IN NS a.net.test.")
            .Add("example.net. 172800 IN NS ns.example.net.")
            .Add($"ns.example.net. 172800 IN A {ExampleNet}");
        FakeZone org = new FakeZone("org.")
            .Add("org. 172800 IN NS a.org.test.")
            // Glueless: the name server is in another zone.
            .Add("example.org. 172800 IN NS ns1.example.com.");
        FakeZone example = new FakeZone("example.com.")
            .Add("example.com. 3600 IN NS ns1.example.com.")
            .Add($"ns1.example.com. 3600 IN A {Example}")
            .Add("www.example.com. 300 IN A 192.0.2.1")
            .Add("mail.example.com. 300 IN A 192.0.2.2")
            .Add("a.b.c.example.com. 300 IN A 192.0.2.3")
            .Add("alias.example.com. 300 IN CNAME cdn.example.net.")
            .Add("loop1.example.com. 300 IN CNAME loop2.example.com.")
            .Add("loop2.example.com. 300 IN CNAME loop1.example.com.");
        FakeZone exampleNet = new FakeZone("example.net.")
            .Add("example.net. 3600 IN NS ns.example.net.")
            .Add("cdn.example.net. 300 IN A 192.0.2.50");
        FakeZone exampleOrg = new FakeZone("example.org.")
            .Add("example.org. 3600 IN NS ns1.example.com.")
            .Add("www.example.org. 300 IN A 192.0.2.80");

        return new FakeAuthorities()
            .Serve(Root, root, test)
            .Serve(Com, com).Serve(Com2, com)
            .Serve(Net, net)
            .Serve(Org, org)
            .Serve(Example, example, exampleOrg)
            .Serve(ExampleNet, exampleNet);
    }

    private static RecursiveDnsClient CreateResolver(FakeAuthorities internet, Action<RecursiveDnsClientOptions>? configure = null)
    {
        var options = new RecursiveDnsClientOptions { TransportFactory = internet.CreateTransport };
        options.RootServers.Add(new IPEndPoint(IPAddress.Parse(Root), 53));
        configure?.Invoke(options);
        return new RecursiveDnsClient(options);
    }

    private static Task<DnsMessage> QueryAsync(IDnsClient client, string name, DnsRecordType type, bool dnssecOk = false, bool checkingDisabled = false)
    {
        DnsMessage query = DnsMessage.CreateQuery(DnsName.Parse(name), type, dnssecOk: dnssecOk);
        query.CheckingDisabled = checkingDisabled;
        return client.QueryAsync(query).AsTask();
    }

    private static IPAddress[] Addresses(DnsMessage response)
        => [.. response.Answers.Select(r => r.Data).OfType<ARecordData>().Select(a => a.Address)];

    [TestMethod]
    public async Task Resolves_FromTheRoot_WithMinimisedQuestions()
    {
        FakeAuthorities internet = CreateInternet();
        await using RecursiveDnsClient resolver = CreateResolver(internet);

        DnsMessage response = await QueryAsync(resolver, "www.example.com", DnsRecordType.A);

        Assert.AreEqual(DnsResponseCode.NoError, response.ResponseCode);
        Assert.IsTrue(response.RecursionAvailable);
        Assert.IsFalse(response.IsAuthoritative);
        CollectionAssert.AreEqual(new[] { IPAddress.Parse("192.0.2.1") }, Addresses(response));
        // The root server sees only "com", the com server only "example.com"; the zone server gets the full question.
        Assert.AreEqual(1, internet.Count(Root, "com", DnsRecordType.NS));
        Assert.AreEqual(0, internet.Log.Count(q => q.Server.Equals(IPAddress.Parse(Root)) && q.Name.LabelCount > 1));
        Assert.AreEqual(1, internet.Log.Count(q => q.Name == DnsName.Parse("example.com") && q.Type == DnsRecordType.NS));
        Assert.AreEqual(0, internet.Log.Count(q => q.Name == DnsName.Parse("www.example.com") && !q.Server.Equals(IPAddress.Parse(Example))));
        Assert.AreEqual(1, internet.Count(Example, "www.example.com", DnsRecordType.A));
    }

    [TestMethod]
    public async Task SecondName_InTheSameZone_ReusesTheDelegations()
    {
        FakeAuthorities internet = CreateInternet();
        await using RecursiveDnsClient resolver = CreateResolver(internet);
        await QueryAsync(resolver, "www.example.com", DnsRecordType.A);
        int toRoot = internet.CountTo(Root), toCom = internet.CountTo(Com) + internet.CountTo(Com2);

        DnsMessage response = await QueryAsync(resolver, "mail.example.com", DnsRecordType.A);

        CollectionAssert.AreEqual(new[] { IPAddress.Parse("192.0.2.2") }, Addresses(response));
        Assert.AreEqual(toRoot, internet.CountTo(Root), "The root servers are not asked again.");
        Assert.AreEqual(toCom, internet.CountTo(Com) + internet.CountTo(Com2), "The com servers are not asked again.");
    }

    [TestMethod]
    public async Task SameQuestion_IsAnsweredFromTheStepCache()
    {
        FakeAuthorities internet = CreateInternet();
        await using RecursiveDnsClient resolver = CreateResolver(internet);
        await QueryAsync(resolver, "www.example.com", DnsRecordType.A);
        int sent = internet.Log.Count;

        DnsMessage response = await QueryAsync(resolver, "www.example.com", DnsRecordType.A);

        CollectionAssert.AreEqual(new[] { IPAddress.Parse("192.0.2.1") }, Addresses(response));
        Assert.HasCount(sent, internet.Log);
        Assert.IsGreaterThan(resolver.ServerQueries, resolver.StepQueries);
        Assert.IsGreaterThan(0, resolver.StepCacheCount);
    }

    [TestMethod]
    public async Task TopLevelDelegation_IsSharedBetweenSecondLevelNames()
    {
        FakeAuthorities internet = CreateInternet();
        await using RecursiveDnsClient resolver = CreateResolver(internet);
        await QueryAsync(resolver, "www.example.com", DnsRecordType.A);
        await QueryAsync(resolver, "cdn.example.net", DnsRecordType.A);

        // "net" was learned from the root; a later name in another com domain needs no root query.
        await QueryAsync(resolver, "www.example.org", DnsRecordType.A);
        Assert.AreEqual(1, internet.Count(Root, "com", DnsRecordType.NS));
        Assert.AreEqual(1, internet.Count(Root, "net", DnsRecordType.NS));
    }

    [TestMethod]
    public async Task DeepName_IsMinimisedOnlyUpToTheLimit()
    {
        FakeAuthorities internet = CreateInternet();
        await using RecursiveDnsClient resolver = CreateResolver(internet);

        DnsMessage response = await QueryAsync(resolver, "a.b.c.example.com", DnsRecordType.A);

        CollectionAssert.AreEqual(new[] { IPAddress.Parse("192.0.2.3") }, Addresses(response));
        Assert.AreEqual(1, internet.Count(Example, "c.example.com", DnsRecordType.NS), "Three labels are minimised.");
        Assert.AreEqual(0, internet.Log.Count(q => q.Name == DnsName.Parse("b.c.example.com")), "Four labels are not: the full name follows.");
        Assert.AreEqual(1, internet.Count(Example, "a.b.c.example.com", DnsRecordType.A));
    }

    [TestMethod]
    public async Task MinimisationOff_SendsTheFullNameToTheRoot()
    {
        FakeAuthorities internet = CreateInternet();
        await using RecursiveDnsClient resolver = CreateResolver(internet, o => o.MinimiseLabels = 0);

        await QueryAsync(resolver, "www.example.com", DnsRecordType.A);

        Assert.AreEqual(1, internet.Count(Root, "www.example.com", DnsRecordType.A));
    }

    [TestMethod]
    public async Task Cname_ToAnotherZone_IsFollowed()
    {
        FakeAuthorities internet = CreateInternet();
        await using RecursiveDnsClient resolver = CreateResolver(internet);

        DnsMessage response = await QueryAsync(resolver, "alias.example.com", DnsRecordType.A);

        Assert.AreEqual(DnsResponseCode.NoError, response.ResponseCode);
        Assert.HasCount(2, response.Answers);
        Assert.AreEqual(DnsRecordType.CNAME, response.Answers[0].Type);
        CollectionAssert.AreEqual(new[] { IPAddress.Parse("192.0.2.50") }, Addresses(response));
    }

    [TestMethod]
    public async Task CnameLoop_Fails()
    {
        FakeAuthorities internet = CreateInternet();
        await using RecursiveDnsClient resolver = CreateResolver(internet);

        await Assert.ThrowsExactlyAsync<DnsClientException>(() => QueryAsync(resolver, "loop1.example.com", DnsRecordType.A));
        Assert.AreEqual(1, resolver.Failures);
    }

    [TestMethod]
    public async Task GluelessDelegation_LooksUpTheNameServer()
    {
        FakeAuthorities internet = CreateInternet();
        await using RecursiveDnsClient resolver = CreateResolver(internet);

        DnsMessage response = await QueryAsync(resolver, "www.example.org", DnsRecordType.A);

        CollectionAssert.AreEqual(new[] { IPAddress.Parse("192.0.2.80") }, Addresses(response));
        Assert.AreEqual(1, internet.Count(Example, "ns1.example.com", DnsRecordType.A));
    }

    [TestMethod]
    public async Task MissingName_IsNxDomain_WithTheSoa()
    {
        FakeAuthorities internet = CreateInternet();
        await using RecursiveDnsClient resolver = CreateResolver(internet);

        DnsMessage response = await QueryAsync(resolver, "nothing.example.com", DnsRecordType.A);

        Assert.AreEqual(DnsResponseCode.NameError, response.ResponseCode);
        Assert.IsEmpty(response.Answers);
        Assert.IsTrue(response.Authorities.Exists(r => r.Type == DnsRecordType.SOA && r.Name == DnsName.Parse("example.com")));
    }

    [TestMethod]
    public async Task MissingType_IsNoData()
    {
        FakeAuthorities internet = CreateInternet();
        await using RecursiveDnsClient resolver = CreateResolver(internet);

        DnsMessage response = await QueryAsync(resolver, "www.example.com", DnsRecordType.MX);

        Assert.AreEqual(DnsResponseCode.NoError, response.ResponseCode);
        Assert.IsEmpty(response.Answers);
        Assert.IsTrue(response.Authorities.Exists(r => r.Type == DnsRecordType.SOA));
    }

    [TestMethod]
    public async Task Ds_IsAskedAtTheParentZone()
    {
        FakeAuthorities internet = CreateInternet();
        await using RecursiveDnsClient resolver = CreateResolver(internet);
        await QueryAsync(resolver, "www.example.com", DnsRecordType.A);

        await QueryAsync(resolver, "example.com", DnsRecordType.DS);

        Assert.AreEqual(1, internet.Log.Count(q => q.Name == DnsName.Parse("example.com") && q.Type == DnsRecordType.DS && (q.Server.Equals(IPAddress.Parse(Com)) || q.Server.Equals(IPAddress.Parse(Com2)))));
        Assert.AreEqual(0, internet.Count(Example, "example.com", DnsRecordType.DS));
    }

    [TestMethod]
    public async Task ServerDown_TheNextServerOfTheZoneAnswers()
    {
        FakeAuthorities internet = CreateInternet();
        internet.Down.Add(IPAddress.Parse(Com));
        await using RecursiveDnsClient resolver = CreateResolver(internet);

        DnsMessage first = await QueryAsync(resolver, "www.example.com", DnsRecordType.A);
        DnsMessage second = await QueryAsync(resolver, "nothing.example.net", DnsRecordType.A);

        CollectionAssert.AreEqual(new[] { IPAddress.Parse("192.0.2.1") }, Addresses(first));
        Assert.AreEqual(DnsResponseCode.NameError, second.ResponseCode);
    }

    [TestMethod]
    public async Task AllServersDown_Fails()
    {
        FakeAuthorities internet = CreateInternet();
        internet.Down.Add(IPAddress.Parse(Root));
        await using RecursiveDnsClient resolver = CreateResolver(internet);

        await Assert.ThrowsExactlyAsync<DnsTimeoutException>(() => QueryAsync(resolver, "www.example.com", DnsRecordType.A));
    }

    [TestMethod]
    public async Task StaleStep_IsUsedWhenTheServersFail()
    {
        FakeAuthorities internet = CreateInternet();
        var time = new ManualTime();
        await using RecursiveDnsClient resolver = CreateResolver(internet, o =>
        {
            o.TimeProvider = time;
            o.StepCache = new DnsCacheOptions { StaleSeconds = 86_400 };
        });
        await QueryAsync(resolver, "www.example.com", DnsRecordType.A);
        time.Advance(TimeSpan.FromHours(2));
        internet.Down.Add(IPAddress.Parse(Example));

        DnsMessage response = await QueryAsync(resolver, "www.example.com", DnsRecordType.A);

        CollectionAssert.AreEqual(new[] { IPAddress.Parse("192.0.2.1") }, Addresses(response));
    }

    [TestMethod]
    public async Task Remove_EmptiesTheStepCachesAndDelegations()
    {
        FakeAuthorities internet = CreateInternet();
        await using RecursiveDnsClient resolver = CreateResolver(internet);
        await QueryAsync(resolver, "www.example.com", DnsRecordType.A);
        Assert.IsGreaterThan(1, resolver.ZoneCount);

        int removed = resolver.Remove(DnsNamePattern.All);

        Assert.IsGreaterThan(0, removed);
        Assert.AreEqual(1, resolver.ZoneCount);
        Assert.AreEqual(0, resolver.StepCacheCount);
        await QueryAsync(resolver, "www.example.com", DnsRecordType.A);
        Assert.AreEqual(2, internet.Count(Root, "com", DnsRecordType.NS));
    }

    [TestMethod]
    public async Task WithoutDo_NoDnssecRecords_WithDo_TheyPassThrough()
    {
        (FakeAuthorities internet, _) = CreateSignedInternet();
        await using RecursiveDnsClient resolver = CreateResolver(internet);

        DnsMessage plain = await QueryAsync(resolver, "www.example.com", DnsRecordType.A);
        DnsMessage signed = await QueryAsync(resolver, "www.example.com", DnsRecordType.A, dnssecOk: true);

        Assert.IsFalse(plain.Answers.Exists(r => r.Type == DnsRecordType.RRSIG));
        Assert.IsTrue(signed.Answers.Exists(r => r.Type == DnsRecordType.RRSIG));
    }

    // ----- DNSSEC -----

    private static readonly Lazy<DnssecSigningKey> s_rootKey = new(() => DnssecSigningKey.Generate(keySigningKey: true));
    private static readonly Lazy<DnssecSigningKey> s_comKey = new(() => DnssecSigningKey.Generate(keySigningKey: true));
    private static readonly Lazy<DnssecSigningKey> s_exampleKey = new(() => DnssecSigningKey.Generate(keySigningKey: true));
    private static readonly Lazy<DnssecSigningKey> s_otherKey = new(() => DnssecSigningKey.Generate(keySigningKey: true));

    /// <summary>The fake internet with root, com, and example.com signed; net and example.net are not signed.</summary>
    private static (FakeAuthorities Internet, DsRecordData TrustAnchor) CreateSignedInternet(bool wrongExampleKey = false)
    {
        FakeAuthorities internet = CreateInternet();
        FakeZone root = Zone(internet, Root, ".");
        FakeZone com = Zone(internet, Com, "com.");
        FakeZone example = Zone(internet, Example, "example.com.");
        root.Key = s_rootKey.Value;
        com.Key = s_comKey.Value;
        example.Key = wrongExampleKey ? s_otherKey.Value : s_exampleKey.Value;
        root.AddDs(com);
        com.AddDs(example, s_exampleKey.Value);
        return (internet, Dnssec.CreateDs(DnsName.Root, s_rootKey.Value.PublicKey));
    }

    private static FakeZone Zone(FakeAuthorities internet, string server, string apex)
    {
        var field = typeof(FakeAuthorities).GetField("_servers", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!;
        var servers = (System.Collections.Concurrent.ConcurrentDictionary<IPAddress, List<FakeZone>>)field.GetValue(internet)!;
        return servers[IPAddress.Parse(server)].Single(z => z.Apex == DnsName.Parse(apex));
    }

    [TestMethod]
    public async Task Validation_SignedName_IsSecure_WithTheAdBit()
    {
        (FakeAuthorities internet, DsRecordData anchor) = CreateSignedInternet();
        await using RecursiveDnsClient resolver = CreateResolver(internet);
        var validating = new ValidatingDnsClient(resolver, [anchor]);

        DnsMessage response = await QueryAsync(validating, "www.example.com", DnsRecordType.A, dnssecOk: true);

        Assert.AreEqual(DnsResponseCode.NoError, response.ResponseCode, response.ToString());
        Assert.IsTrue(response.AuthenticData);
        Assert.AreEqual(1, validating.SecureCount);
        CollectionAssert.AreEqual(new[] { IPAddress.Parse("192.0.2.1") }, Addresses(response));
    }

    [TestMethod]
    public async Task Validation_WithoutDo_HasNoSignatures()
    {
        (FakeAuthorities internet, DsRecordData anchor) = CreateSignedInternet();
        await using RecursiveDnsClient resolver = CreateResolver(internet);
        var validating = new ValidatingDnsClient(resolver, [anchor]);

        DnsMessage response = await QueryAsync(validating, "www.example.com", DnsRecordType.A);

        Assert.AreEqual(DnsResponseCode.NoError, response.ResponseCode);
        Assert.IsFalse(response.AuthenticData);
        Assert.IsFalse(response.Answers.Exists(r => r.Type == DnsRecordType.RRSIG));
        Assert.AreEqual(1, validating.SecureCount);
    }

    [TestMethod]
    public async Task Validation_SignedNxDomain_IsSecure()
    {
        (FakeAuthorities internet, DsRecordData anchor) = CreateSignedInternet();
        await using RecursiveDnsClient resolver = CreateResolver(internet);
        var validating = new ValidatingDnsClient(resolver, [anchor]);

        DnsMessage response = await QueryAsync(validating, "nothing.example.com", DnsRecordType.A, dnssecOk: true);

        Assert.AreEqual(DnsResponseCode.NameError, response.ResponseCode, response.ToString());
        Assert.IsTrue(response.AuthenticData);
    }

    [TestMethod]
    public async Task Validation_UnsignedZone_IsInsecure_WithoutTheAdBit()
    {
        (FakeAuthorities internet, DsRecordData anchor) = CreateSignedInternet();
        await using RecursiveDnsClient resolver = CreateResolver(internet);
        var validating = new ValidatingDnsClient(resolver, [anchor]);

        DnsMessage response = await QueryAsync(validating, "cdn.example.net", DnsRecordType.A, dnssecOk: true);

        Assert.AreEqual(DnsResponseCode.NoError, response.ResponseCode, response.ToString());
        Assert.IsFalse(response.AuthenticData);
        Assert.AreEqual(1, validating.InsecureCount);
        CollectionAssert.AreEqual(new[] { IPAddress.Parse("192.0.2.50") }, Addresses(response));
    }

    [TestMethod]
    public async Task Validation_KeyThatDoesNotMatchTheDs_IsBogus_ServerFailure()
    {
        (FakeAuthorities internet, DsRecordData anchor) = CreateSignedInternet(wrongExampleKey: true);
        await using RecursiveDnsClient resolver = CreateResolver(internet);
        var validating = new ValidatingDnsClient(resolver, [anchor]);

        DnsMessage response = await QueryAsync(validating, "www.example.com", DnsRecordType.A, dnssecOk: true);

        Assert.AreEqual(DnsResponseCode.ServerFailure, response.ResponseCode);
        Assert.IsEmpty(response.Answers);
        Assert.IsTrue(response.Edns!.GetOption(EdnsOptionCode.ExtendedError)!.TryGetExtendedError(out ushort code, out _));
        Assert.AreEqual(ValidatingDnsClient.ExtendedErrorBogus, code);
        Assert.AreEqual(1, validating.BogusCount);
    }

    [TestMethod]
    public async Task Validation_CheckingDisabled_ReturnsTheBogusAnswer()
    {
        (FakeAuthorities internet, DsRecordData anchor) = CreateSignedInternet(wrongExampleKey: true);
        await using RecursiveDnsClient resolver = CreateResolver(internet);
        var validating = new ValidatingDnsClient(resolver, [anchor]);

        DnsMessage response = await QueryAsync(validating, "www.example.com", DnsRecordType.A, dnssecOk: true, checkingDisabled: true);

        Assert.AreEqual(DnsResponseCode.NoError, response.ResponseCode);
        CollectionAssert.AreEqual(new[] { IPAddress.Parse("192.0.2.1") }, Addresses(response));
    }

    [TestMethod]
    public async Task Validation_ResolveAsync_GivesTheStatusToTheCaller()
    {
        (FakeAuthorities internet, DsRecordData anchor) = CreateSignedInternet(wrongExampleKey: true);
        await using RecursiveDnsClient resolver = CreateResolver(internet);
        var validating = new ValidatingDnsClient(resolver, [anchor]);

        DnssecResult bogus = await validating.ResolveAsync(DnsName.Parse("www.example.com"), DnsRecordType.A);
        DnssecResult insecure = await validating.ResolveAsync(DnsName.Parse("cdn.example.net"), DnsRecordType.A);

        Assert.AreEqual(DnssecStatus.Bogus, bogus.Status);
        Assert.HasCount(1, Addresses(bogus.Response), "The caller gets the answer and decides.");
        Assert.AreEqual(DnssecStatus.Insecure, insecure.Status);
    }

    [TestMethod]
    public void RootHints_Parse()
    {
        List<IPEndPoint> list = RootServerHints.Parse("198.41.0.4, [2001:503:ba3e::2:30]:53\n# comment\n192.0.2.1:5353 198.41.0.4");
        Assert.HasCount(3, list);
        Assert.AreEqual(5353, list[2].Port);
        Assert.HasCount(26, RootServerHints.Parse(RootServerHints.DefaultText));
        Assert.AreEqual("a.root-servers.net", RootServerHints.NameOf(IPAddress.Parse("198.41.0.4")));
        Assert.ThrowsExactly<FormatException>(() => RootServerHints.Parse("root.example"));
    }

    [TestMethod]
    public void NoIPv4Root_WithoutIPv6_IsRejected()
    {
        var options = new RecursiveDnsClientOptions();
        options.RootServers.Add(new IPEndPoint(IPAddress.Parse("2001:503:ba3e::2:30"), 53));
        Assert.ThrowsExactly<ArgumentException>(() => new RecursiveDnsClient(options));
    }

    [TestMethod]
    public async Task DnssecValidator_KeyCache_BackedByChunkedByteStore_AndCachesValidatedKeys()
    {
        (FakeAuthorities internet, DsRecordData anchor) = CreateSignedInternet(wrongExampleKey: false);
        await using RecursiveDnsClient resolver = CreateResolver(internet);
        var validator = new DnssecValidator(resolver, [anchor]);

        // Verify _keyCache is backed by ChunkedByteStore rather than ConcurrentDictionary<DnsName, KeySet>.
        object? keyCache = typeof(DnssecValidator).GetField("_keyCache", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!.GetValue(validator);
        Assert.IsNotNull(keyCache);
        bool usesChunkedStore = keyCache.GetType().GetFields(System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)
            .Any(f => f.FieldType == typeof(ChunkedByteStore));
        Assert.IsTrue(usesChunkedStore, $"Expected DnssecValidator._keyCache to be backed by ChunkedByteStore, got {keyCache.GetType().Name}.");

        DnssecResult first = await validator.QueryAsync("www.example.com", DnsRecordType.A);
        Assert.AreEqual(DnssecStatus.Secure, first.Status);
        Assert.IsGreaterThanOrEqualTo(3, validator.CachedKeyCount);

        // Second validation should reuse cached DNSKEYs without new DNSKEY queries.
        int dnskeyQueriesBefore = internet.Log.Count(q => q.Type == DnsRecordType.DNSKEY);
        DnssecResult second = await validator.QueryAsync("mail.example.com", DnsRecordType.A);
        Assert.AreEqual(DnssecStatus.Secure, second.Status);
        Assert.AreEqual(dnskeyQueriesBefore, internet.Log.Count(q => q.Type == DnsRecordType.DNSKEY));

        validator.ClearCache();
        Assert.AreEqual(0, validator.CachedKeyCount);
    }

    [TestMethod]
    public async Task MultiServerZone_FailsOverAcrossServers_AndPrefersWorkingServer()
    {
        FakeAuthorities internet = CreateInternet();
        internet.Down.Add(IPAddress.Parse(Com));
        await using RecursiveDnsClient resolver = CreateResolver(internet, o => o.StepCache = null);

        // First query fails over from Com (down) to Com2 (healthy).
        DnsMessage first = await QueryAsync(resolver, "www.example.com", DnsRecordType.A);
        CollectionAssert.AreEqual(new[] { IPAddress.Parse("192.0.2.1") }, Addresses(first));
        Assert.IsGreaterThanOrEqualTo(1, internet.Count(Com2, "example.com", DnsRecordType.NS));

        // Subsequent queries should prefer Com2 (much lower recorded RTT than Com's penalty).
        int comBefore = internet.Log.Count(q => q.Server.Equals(IPAddress.Parse(Com)));
        DnsMessage second = await QueryAsync(resolver, "mail.example.com", DnsRecordType.A);
        CollectionAssert.AreEqual(new[] { IPAddress.Parse("192.0.2.2") }, Addresses(second));
        Assert.AreEqual(comBefore, internet.Log.Count(q => q.Server.Equals(IPAddress.Parse(Com))), "Expected resolver to prefer the faster server without retrying the failed one.");
    }

    /// <summary>A clock that moves only when the test moves it.</summary>
    private sealed class ManualTime : TimeProvider
    {
        private long _ticks = TimeSpan.FromDays(1).Ticks;
        public void Advance(TimeSpan by) => Interlocked.Add(ref _ticks, by.Ticks);
        public override long GetTimestamp() => Interlocked.Read(ref _ticks);
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
    }
}
