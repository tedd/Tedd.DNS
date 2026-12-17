using System.Net;

namespace Tedd.DNS.Mdns.Tests;

[TestClass]
public sealed class MdnsProtocolTests
{
    [TestMethod]
    public void WriteQueryProducesValidRfc6762QueryWithOptionalQuBit()
    {
        Span<byte> buffer = stackalloc byte[512];
        int len = MdnsProtocol.WriteQuery(buffer, DnsName.Parse("nas.local"), DnsRecordType.A, unicastResponse: true);

        Assert.IsTrue(DnsMessageReader.TryCreate(buffer[..len], out DnsMessageReader reader));
        Assert.AreEqual((ushort)0, reader.Header.Id);
        Assert.IsFalse(reader.Header.IsResponse);
        Assert.AreEqual((ushort)1, reader.Header.QuestionCount);

        Assert.IsTrue(reader.TryReadQuestion(out DnsQuestionView q));
        Assert.AreEqual("nas.local", q.GetName().ToString());
        Assert.AreEqual(DnsRecordType.A, q.Type);
        Assert.IsTrue(MdnsProtocol.IsUnicastResponse(q.Class));
        Assert.AreEqual(DnsClass.IN, MdnsProtocol.StripClassFlags(q.Class));
    }

    [TestMethod]
    public void WriteMultiQuestionQueryEncodesAllQuestions()
    {
        Span<byte> buffer = stackalloc byte[512];
        int len = MdnsProtocol.WriteQuery(buffer,
        [
            (DnsName.Parse("nas.local"), DnsRecordType.A, false),
            (DnsName.Parse("nas.local"), DnsRecordType.AAAA, true),
        ]);

        DnsMessage msg = DnsMessage.Parse(buffer[..len]);
        Assert.HasCount(2, msg.Questions);
        Assert.AreEqual(DnsRecordType.A, msg.Questions[0].Type);
        Assert.IsFalse(MdnsProtocol.IsUnicastResponse(msg.Questions[0].Class));
        Assert.AreEqual(DnsRecordType.AAAA, msg.Questions[1].Type);
        Assert.IsTrue(MdnsProtocol.IsUnicastResponse(msg.Questions[1].Class));
    }

    [TestMethod]
    public async Task ResponderAnswersHostAndReversePtrWithCorrectCacheFlushBits()
    {
        var responder = new MdnsRecordResponder();
        responder.AddHost("nas.local", IPAddress.Parse("192.168.1.10"), ttl: 120);
        responder.AddHost("nas.local", IPAddress.Parse("fd00::10"), ttl: 120);

        byte[] query = new byte[512];
        byte[] response = new byte[4096];
        var ctx = MdnsRequestContext.Create(
            new NetEndPoint(IPAddress.Parse("192.168.1.50"), 5353),
            new NetEndPoint(IPAddress.Any, 5353),
            new NetEndPoint(MdnsProtocol.IPv4EndPoint));

        // Standard mDNS A query
        int qLen = MdnsProtocol.WriteQuery(query, DnsName.Parse("nas.local"), DnsRecordType.A);
        int rLen = await responder.HandleAsync(ctx, query.AsMemory(0, qLen), response, CancellationToken.None);
        Assert.IsGreaterThan(0, rLen);

        Assert.IsTrue(MdnsProtocol.MatchesQuestion(response.AsSpan(0, rLen), DnsName.Parse("nas.local").Wire, DnsRecordType.A));
        DnsMessage reply = DnsMessage.Parse(response.AsSpan(0, rLen));
        Assert.AreEqual((ushort)0, reply.Id);
        Assert.IsTrue(reply.IsAuthoritative);
        Assert.IsEmpty(reply.Questions);
        Assert.HasCount(1, reply.Answers);
        Assert.AreEqual("192.168.1.10", ((ARecordData)reply.Answers[0].Data).Address.ToString());
        Assert.IsTrue(MdnsProtocol.IsCacheFlush((ushort)reply.Answers[0].Class), "Unique A record must carry the cache-flush bit.");

        // Reverse PTR query (shared record: cache-flush bit must NOT be set)
        DnsName revName = DnsClientExtensions.GetReverseName(IPAddress.Parse("192.168.1.10"));
        qLen = MdnsProtocol.WriteQuery(query, revName, DnsRecordType.PTR);
        rLen = await responder.HandleAsync(ctx, query.AsMemory(0, qLen), response, CancellationToken.None);
        Assert.IsGreaterThan(0, rLen);

        DnsMessage ptrReply = DnsMessage.Parse(response.AsSpan(0, rLen));
        Assert.HasCount(1, ptrReply.Answers);
        Assert.AreEqual("nas.local", ((NameRecordData)ptrReply.Answers[0].Data).Target.ToString());
        Assert.IsFalse(MdnsProtocol.IsCacheFlush((ushort)ptrReply.Answers[0].Class), "Shared PTR record must not set the cache-flush bit.");
    }

    [TestMethod]
    public async Task ResponderHonorsKnownAnswerSuppression()
    {
        var responder = new MdnsRecordResponder();
        responder.AddHost("nas.local", IPAddress.Parse("192.168.1.10"), ttl: 120);

        byte[] query = new byte[512];
        byte[] response = new byte[4096];
        var ctx = MdnsRequestContext.Create(
            new NetEndPoint(IPAddress.Parse("192.168.1.50"), 5353),
            new NetEndPoint(IPAddress.Any, 5353),
            new NetEndPoint(MdnsProtocol.IPv4EndPoint));

        // Build a query that already includes nas.local A 192.168.1.10 with TTL 100 (>= 120 / 2 = 60).
        var writer = new DnsMessageWriter(query, id: 0, rawFlags: 0);
        writer.TryAddQuestion(DnsName.Parse("nas.local"), DnsRecordType.A);
        writer.TryAddRecord(DnsSection.Answer, new DnsRecord(DnsName.Parse("nas.local"), 100, new ARecordData(IPAddress.Parse("192.168.1.10"))));
        int qLen = writer.Complete();

        int rLen = await responder.HandleAsync(ctx, query.AsMemory(0, qLen), response, CancellationToken.None);
        Assert.AreEqual(0, rLen, "Answer already known with TTL >= half ours must be suppressed.");

        // If known-answer TTL is < half ours (e.g. 30 < 60), responder MUST answer.
        var writer2 = new DnsMessageWriter(query, id: 0, rawFlags: 0);
        writer2.TryAddQuestion(DnsName.Parse("nas.local"), DnsRecordType.A);
        writer2.TryAddRecord(DnsSection.Answer, new DnsRecord(DnsName.Parse("nas.local"), 30, new ARecordData(IPAddress.Parse("192.168.1.10"))));
        qLen = writer2.Complete();

        rLen = await responder.HandleAsync(ctx, query.AsMemory(0, qLen), response, CancellationToken.None);
        Assert.IsGreaterThan(0, rLen, "Known answer with TTL < half ours must be refreshed.");
    }

    [TestMethod]
    public async Task ResponderFormatsLegacyUnicastQueryPerRfc6762()
    {
        var responder = new MdnsRecordResponder();
        responder.AddHost("nas.local", IPAddress.Parse("192.168.1.10"), ttl: 120);

        byte[] query = new byte[512];
        byte[] response = new byte[4096];
        var writer = new DnsMessageWriter(query, id: 0x4242, rawFlags: 0x0100);
        writer.TryAddQuestion(DnsName.Parse("nas.local"), DnsRecordType.A);
        int qLen = writer.Complete();

        var ctx = MdnsRequestContext.Create(
            new NetEndPoint(IPAddress.Parse("192.168.1.50"), 49152),
            new NetEndPoint(IPAddress.Any, 5353),
            new NetEndPoint(MdnsProtocol.IPv4EndPoint),
            isLegacyUnicast: true);

        int rLen = await responder.HandleAsync(ctx, query.AsMemory(0, qLen), response, CancellationToken.None);
        Assert.IsGreaterThan(0, rLen);

        DnsMessage reply = DnsMessage.Parse(response.AsSpan(0, rLen));
        Assert.AreEqual((ushort)0x4242, reply.Id);
        Assert.HasCount(1, reply.Questions);
        Assert.HasCount(1, reply.Answers);
        Assert.IsLessThanOrEqualTo(10u, reply.Answers[0].Ttl, "Legacy unicast responses must cap TTL at 10 seconds.");
        Assert.IsFalse(MdnsProtocol.IsCacheFlush((ushort)reply.Answers[0].Class), "Legacy unicast responses must not set cache-flush.");
    }

    [TestMethod]
    public void WriteAnnouncementAndGoodbyePacketsContainAllRecordsWithExpectedTtl()
    {
        var responder = new MdnsRecordResponder();
        responder.AddHost("nas.local", IPAddress.Parse("192.168.1.10"), ttl: 120);

        byte[] announceBuf = new byte[4096];
        int aLen = responder.WriteAnnouncement(announceBuf);
        DnsMessage announce = DnsMessage.Parse(announceBuf.AsSpan(0, aLen));
        Assert.IsTrue(announce.IsResponse);
        Assert.IsTrue(announce.IsAuthoritative);
        Assert.HasCount(2, announce.Answers);
        Assert.IsTrue(announce.Answers.All(r => r.Ttl == 120));

        byte[] goodbyeBuf = new byte[4096];
        int gLen = responder.WriteGoodbye(goodbyeBuf);
        DnsMessage goodbye = DnsMessage.Parse(goodbyeBuf.AsSpan(0, gLen));
        Assert.HasCount(2, goodbye.Answers);
        Assert.IsTrue(goodbye.Answers.All(r => r.Ttl == 0));
    }
}
