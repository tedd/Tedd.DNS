using System.Net;

namespace Tedd.DNS.Llmnr.Tests;

[TestClass]
public sealed class LlmnrHostHandlerTests
{
    private static readonly NetEndPoint Remote = new(new IPEndPoint(IPAddress.Loopback, 40000));
    private static readonly NetEndPoint Local = new(new IPEndPoint(IPAddress.Loopback, LlmnrConstants.Port));

    private static async Task<DnsMessage?> AskAsync(LlmnrHostHandler handler, string name, DnsRecordType type, DnsClass cls = DnsClass.IN, bool conflict = false, int respBufferSize = LlmnrConstants.DefaultUdpBufferSize)
    {
        byte[] queryBuf = new byte[LlmnrMessage.MaxQueryLength];
        byte[] respBuf = new byte[respBufferSize];
        int qLen = LlmnrMessage.WriteQuery(queryBuf, LlmnrMessage.NextId(), DnsName.Parse(name), type, cls, conflict);
        LlmnrHeader.TryRead(queryBuf, out LlmnrHeader qHeader);
        int rLen = await handler.HandleAsync(
            LlmnrRequestContext.Create(Remote, Local, DnsTransportProtocol.Udp, qHeader),
            queryBuf.AsMemory(0, qLen),
            respBuf,
            CancellationToken.None);
        return rLen == 0 ? null : DnsMessage.Parse(respBuf.AsSpan(0, rLen));
    }

    [TestMethod]
    public async Task ForwardReverseNoDataUnknownAndConflictBehavior()
    {
        var handler = new LlmnrHostHandler()
            .AddHost("nas", [IPAddress.Parse("192.168.1.10"), IPAddress.Parse("fd00::10")], ttl: 45);

        DnsName? conflictSeen = null;
        handler.OnConflict = (_, name) => conflictSeen = name;

        // Case-insensitive A query.
        DnsMessage? aReply = await AskAsync(handler, "NAS", DnsRecordType.A);
        Assert.IsNotNull(aReply);
        Assert.HasCount(1, aReply.Answers);
        Assert.AreEqual(45u, aReply.Answers[0].Ttl);
        Assert.AreEqual("192.168.1.10", ((ARecordData)aReply.Answers[0].Data).Address.ToString());

        // AAAA query.
        DnsMessage? aaaaReply = await AskAsync(handler, "nas", DnsRecordType.AAAA);
        Assert.IsNotNull(aaaaReply);
        Assert.HasCount(1, aaaaReply.Answers);
        Assert.AreEqual("fd00::10", ((AaaaRecordData)aaaaReply.Answers[0].Data).Address.ToString());

        // ANY query returns both A and AAAA.
        DnsMessage? anyReply = await AskAsync(handler, "nas", DnsRecordType.ANY);
        Assert.IsNotNull(anyReply);
        Assert.HasCount(2, anyReply.Answers);

        // Class ANY accepted, class CH ignored.
        Assert.IsNotNull(await AskAsync(handler, "nas", DnsRecordType.A, DnsClass.Any));
        Assert.IsNull(await AskAsync(handler, "nas", DnsRecordType.A, DnsClass.CH));

        // Auto-reverse IPv4 & IPv6 PTR.
        DnsMessage? ptrV4 = await AskAsync(handler, LlmnrMessage.GetReverseName(IPAddress.Parse("192.168.1.10")).ToString(), DnsRecordType.PTR);
        Assert.IsNotNull(ptrV4);
        Assert.HasCount(1, ptrV4.Answers);
        Assert.AreEqual("nas", ((NameRecordData)ptrV4.Answers[0].Data).Target.ToString());

        DnsMessage? ptrV6 = await AskAsync(handler, LlmnrMessage.GetReverseName(IPAddress.Parse("fd00::10")).ToString(), DnsRecordType.PTR);
        Assert.IsNotNull(ptrV6);
        Assert.HasCount(1, ptrV6.Answers);
        Assert.AreEqual("nas", ((NameRecordData)ptrV6.Answers[0].Data).Target.ToString());

        // Existing name, unsupported record type -> NOERROR with 0 answers (NODATA).
        DnsMessage? noData = await AskAsync(handler, "nas", DnsRecordType.TXT);
        Assert.IsNotNull(noData);
        Assert.AreEqual(DnsResponseCode.NoError, noData.ResponseCode);
        Assert.IsEmpty(noData.Answers);

        // Unknown name -> silent.
        Assert.IsNull(await AskAsync(handler, "unknown", DnsRecordType.A));

        // Conflict query (C=1) -> silent, invokes OnConflict only for registered hosts.
        Assert.IsNull(await AskAsync(handler, "unknown", DnsRecordType.A, conflict: true));
        Assert.IsNull(conflictSeen);
        Assert.IsNull(await AskAsync(handler, "nas", DnsRecordType.A, conflict: true));
        Assert.AreEqual("nas", conflictSeen?.ToString());
    }

    [TestMethod]
    public async Task MultipleHostsMultipleAddressesSharedIpAndMutation()
    {
        var handler = new LlmnrHostHandler();
        handler.AddHost("srv1.", [IPAddress.Parse("10.0.0.1"), IPAddress.Parse("10.0.0.2"), IPAddress.Parse("::ffff:10.0.0.3")]);
        handler.AddHost("srv2", IPAddress.Parse("10.0.0.1"));

        // All 3 IPv4 addresses (including mapped IPv4) returned.
        DnsMessage? srv1 = await AskAsync(handler, "srv1", DnsRecordType.A);
        Assert.IsNotNull(srv1);
        Assert.HasCount(3, srv1.Answers);

        // Shared IP returns both PTR targets.
        DnsMessage? sharedPtr = await AskAsync(handler, LlmnrMessage.GetReverseName(IPAddress.Parse("10.0.0.1")).ToString(), DnsRecordType.PTR);
        Assert.IsNotNull(sharedPtr);
        string[] targets = [.. sharedPtr.Answers.Select(a => ((NameRecordData)a.Data).Target.ToString()).Order(StringComparer.Ordinal)];
        CollectionAssert.AreEqual(new[] { "srv1", "srv2" }, targets);

        // AutoReverse = false disables PTR answers.
        handler.AutoReverse = false;
        Assert.IsNull(await AskAsync(handler, LlmnrMessage.GetReverseName(IPAddress.Parse("10.0.0.1")).ToString(), DnsRecordType.PTR));
        handler.AutoReverse = true;

        // Update replaces old addresses.
        handler.AddHost("srv1", IPAddress.Parse("10.0.0.99"), ttl: 120);
        DnsMessage? updated = await AskAsync(handler, "srv1", DnsRecordType.A);
        Assert.IsNotNull(updated);
        Assert.HasCount(1, updated.Answers);
        Assert.AreEqual("10.0.0.99", ((ARecordData)updated.Answers[0].Data).Address.ToString());
        Assert.AreEqual(120u, updated.Answers[0].Ttl);

        // RemoveHost removes forward and reverse.
        Assert.IsTrue(handler.RemoveHost("SRV1."));
        Assert.IsFalse(handler.RemoveHost("srv1"));
        Assert.IsNull(await AskAsync(handler, "srv1", DnsRecordType.A));
        Assert.IsNull(await AskAsync(handler, LlmnrMessage.GetReverseName(IPAddress.Parse("10.0.0.99")).ToString(), DnsRecordType.PTR));

        // Clear removes everything.
        handler.Clear();
        Assert.IsNull(await AskAsync(handler, "srv2", DnsRecordType.A));
    }

    [TestMethod]
    public async Task LargeHostTableAndTruncationAndMalformedInput()
    {
        var handler = new LlmnrHostHandler();
        for (int i = 0; i < 64; i++)
            handler.AddHost($"host-{i}", IPAddress.Parse($"10.1.0.{i + 1}"));

        // Look up first, middle, and last hosts + reverse.
        foreach (int idx in new[] { 0, 31, 63 })
        {
            DnsMessage? r = await AskAsync(handler, $"host-{idx}", DnsRecordType.A);
            Assert.IsNotNull(r);
            Assert.AreEqual($"10.1.0.{idx + 1}", ((ARecordData)r.Answers[0].Data).Address.ToString());

            DnsMessage? p = await AskAsync(handler, LlmnrMessage.GetReverseName(IPAddress.Parse($"10.1.0.{idx + 1}")).ToString(), DnsRecordType.PTR);
            Assert.IsNotNull(p);
            Assert.AreEqual($"host-{idx}", ((NameRecordData)p.Answers[0].Data).Target.ToString());
        }

        // Many addresses into a small buffer sets TC=1 without crashing.
        IPAddress[] many = [.. Enumerable.Range(1, 20).Select(i => IPAddress.Parse($"192.168.99.{i}"))];
        handler.AddHost("many", many);
        DnsMessage? truncated = await AskAsync(handler, "many", DnsRecordType.A, respBufferSize: 128);
        Assert.IsNotNull(truncated);
        Assert.IsTrue(truncated.IsTruncated);
        Assert.IsLessThan(20, truncated.Answers.Count);

        // Malformed buffer returns 0 safely.
        byte[] garbage = [0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 63, 65];
        LlmnrHeader.TryRead(garbage, out LlmnrHeader gh);
        int malformedLen = await handler.HandleAsync(
            LlmnrRequestContext.Create(Remote, Local, DnsTransportProtocol.Udp, gh),
            garbage,
            new byte[256],
            CancellationToken.None);
        Assert.AreEqual(0, malformedLen);
    }

    [TestMethod]
    public async Task ConcurrentReadsAndWritesAreThreadSafe()
    {
        var handler = new LlmnrHostHandler();
        for (int i = 0; i < 16; i++)
            handler.AddHost($"node{i}", IPAddress.Parse($"10.2.0.{i + 1}"));

        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(300));
        Task writer = Task.Run(() =>
        {
            int n = 0;
            while (!cts.IsCancellationRequested)
            {
                handler.AddHost($"dyn{n % 8}", IPAddress.Parse($"10.3.0.{(n % 200) + 1}"));
                if (n % 3 == 0) handler.RemoveHost($"dyn{(n + 4) % 8}");
                n++;
            }
        });

        Task[] readers = [.. Enumerable.Range(0, 4).Select(id => Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                DnsMessage? reply = await AskAsync(handler, $"node{id}", DnsRecordType.A);
                Assert.IsNotNull(reply);
                Assert.HasCount(1, reply.Answers);
            }
        }))];

        await Task.WhenAll([writer, .. readers]);
    }
}
