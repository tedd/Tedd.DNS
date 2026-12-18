using System.Net;

namespace Tedd.DNS.ModularServer.Tests;

/// <summary><see cref="DnsScriptResponse.ForwardAsync"/> with the grace period and quick reply of the response cache.</summary>
[TestClass]
public sealed class ScriptForwardCacheTests
{
    public TestContext TestContext { get; set; } = null!;

    private sealed class ManualClock : TimeProvider
    {
        private long _milliseconds = 1_000_000;
        public override long TimestampFrequency => 1000;
        public override long GetTimestamp() => Interlocked.Read(ref _milliseconds);
        public void Advance(TimeSpan time) => Interlocked.Add(ref _milliseconds, (long)time.TotalMilliseconds);
    }

    /// <summary>Answers with 192.0.2.x, where x counts the calls; or fails.</summary>
    private sealed class Upstream : IDnsClient
    {
        private int _calls;
        public bool Fail;
        public TaskCompletionSource? Gate;
        public int Calls => Volatile.Read(ref _calls);

        public async ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
        {
            int call = Interlocked.Increment(ref _calls);
            if (Gate is { } gate) await gate.Task.WaitAsync(cancellationToken);
            if (Fail) throw new DnsTimeoutException("fake");
            return DnsResponses.WriteAddresses(query.Span, responseBuffer.Span, [192, 0, 2, (byte)call], 4, 60);
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private static async Task<(DnsQueryStatus Status, string? Address, bool Ok)> ForwardAsync(IDnsClient client)
    {
        DnsMessage query = DnsMessage.CreateQuery(DnsName.Parse("script.test"), DnsRecordType.A);
        query.Id = 0x1234;
        byte[] data = new byte[DnsMessage.MaxLength];
        int length = query.Write(data);
        var endPoint = new NetEndPoint(new NetAddress(IPAddress.Loopback), 53);
        var request = new DnsScriptRequest();
        request.Initialize(endPoint, endPoint, DnsTransportProtocol.Udp, data.AsMemory(0, length));
        var response = new DnsScriptResponse();
        response.Initialize(request, new byte[DnsMessage.MaxLength]);
        bool ok = await response.ForwardAsync(client);
        DnsMessage message = DnsMessage.Parse(response.Data.Span);
        Assert.AreEqual((ushort)0x1234, message.Id);
        string? address = message.Answers.Count == 0 ? null : ((ARecordData)message.Answers[0].Data).Address.ToString();
        return (response.Status, address, ok);
    }

    [TestMethod]
    public async Task AnUpstreamFailure_InTheGracePeriod_GivesTheStaleAnswerWithStatusCached()
    {
        var clock = new ManualClock();
        var upstream = new Upstream();
        await using var cache = new CachingDnsClient(upstream, new DnsCacheOptions { StaleSeconds = 86_400 }, true, clock);

        Assert.AreEqual((DnsQueryStatus.Forwarded, "192.0.2.1", true), await ForwardAsync(cache));
        Assert.AreEqual((DnsQueryStatus.Cached, "192.0.2.1", true), await ForwardAsync(cache));
        clock.Advance(TimeSpan.FromSeconds(61));
        Assert.AreEqual((DnsQueryStatus.Forwarded, "192.0.2.2", true), await ForwardAsync(cache), "Expired: upstream first.");

        clock.Advance(TimeSpan.FromSeconds(61));
        upstream.Fail = true;
        Assert.AreEqual((DnsQueryStatus.Cached, "192.0.2.2", true), await ForwardAsync(cache));
        Assert.AreEqual(1, cache.StaleHits);
    }

    [TestMethod]
    public async Task AnAnswerFromTheCache_ThroughAScript_CountsAsAHit()
    {
        var upstream = new Upstream();
        await using var cache = new CachingDnsClient(upstream, new DnsCacheOptions());

        Assert.AreEqual((DnsQueryStatus.Forwarded, "192.0.2.1", true), await ForwardAsync(cache));
        Assert.AreEqual((DnsQueryStatus.Cached, "192.0.2.1", true), await ForwardAsync(cache));
        Assert.AreEqual((DnsQueryStatus.Cached, "192.0.2.1", true), await ForwardAsync(cache));
        Assert.AreEqual(2, cache.Hits, "The script path reads the cache with TryGetCached; each answer from it is a hit.");
        Assert.AreEqual(1, cache.Misses);
    }

    [TestMethod]
    public async Task WithoutAStaleAnswer_AnUpstreamFailureIsAServerFailure()
    {
        var upstream = new Upstream { Fail = true };
        await using var cache = new CachingDnsClient(upstream, new DnsCacheOptions { StaleSeconds = 86_400 });

        DnsMessage query = DnsMessage.CreateQuery(DnsName.Parse("script.test"), DnsRecordType.A);
        byte[] data = new byte[DnsMessage.MaxLength];
        int length = query.Write(data);
        var endPoint = new NetEndPoint(new NetAddress(IPAddress.Loopback), 53);
        var request = new DnsScriptRequest();
        request.Initialize(endPoint, endPoint, DnsTransportProtocol.Udp, data.AsMemory(0, length));
        var response = new DnsScriptResponse();
        response.Initialize(request, new byte[DnsMessage.MaxLength]);

        Assert.IsFalse(await response.ForwardAsync(cache));
        Assert.AreEqual(DnsResponseCode.ServerFailure, response.ResponseCode);
    }

    [TestMethod]
    public async Task QuickReply_TheScriptDoesNotWaitForTheRefresh()
    {
        var clock = new ManualClock();
        var upstream = new Upstream();
        await using var cache = new CachingDnsClient(upstream, new DnsCacheOptions { QuickReplyStaleSeconds = 3_600 }, true, clock);

        await ForwardAsync(cache);
        clock.Advance(TimeSpan.FromSeconds(61));
        upstream.Gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var quick = await ForwardAsync(cache).WaitAsync(TimeSpan.FromSeconds(5), TestContext.CancellationToken);
        Assert.AreEqual((DnsQueryStatus.Cached, "192.0.2.1", true), quick);
        upstream.Gate.SetResult();
        for (int i = 0; i < 500 && cache.Refreshes == 0; i++) await Task.Delay(10, TestContext.CancellationToken);
        Assert.AreEqual((DnsQueryStatus.Cached, "192.0.2.2", true), await ForwardAsync(cache));
    }
}
