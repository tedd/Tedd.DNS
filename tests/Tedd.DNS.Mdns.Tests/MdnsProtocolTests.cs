using System.Buffers.Binary;
using System.Net;

namespace Tedd.DNS.Mdns.Tests;

[TestClass]
public sealed class MdnsProtocolTests
{
    [TestMethod]
    public void ClassFlagHelpersSetInspectAndStripBitsCorrectly()
    {
        Assert.IsFalse(MdnsProtocol.IsUnicastResponse(DnsClass.IN));
        DnsClass qu = MdnsProtocol.WithUnicastResponse(DnsClass.IN);
        Assert.IsTrue(MdnsProtocol.IsUnicastResponse(qu));
        Assert.AreEqual((ushort)0x8001, (ushort)qu);
        Assert.AreEqual(DnsClass.IN, MdnsProtocol.StripClassFlags(qu));
        Assert.AreEqual(DnsClass.IN, MdnsProtocol.StripClassFlags((ushort)0x8001));

        Assert.IsFalse(MdnsProtocol.IsCacheFlush((ushort)DnsClass.IN));
        DnsClass flush = MdnsProtocol.WithCacheFlush(DnsClass.IN);
        Assert.IsTrue(MdnsProtocol.IsCacheFlush((ushort)flush));
        Assert.AreEqual(DnsClass.IN, MdnsProtocol.StripClassFlags(flush));
    }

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
    public void WriteQueryRejectsTooSmallBufferAndEmptyQuestions()
    {
        Assert.ThrowsExactly<ArgumentException>(() =>
        {
            Span<byte> tiny = stackalloc byte[16];
            MdnsProtocol.WriteQuery(tiny, DnsName.Parse("very-long-hostname-for-test.local"), DnsRecordType.A);
        });
        Assert.ThrowsExactly<ArgumentException>(() =>
        {
            Span<byte> buf = stackalloc byte[256];
            MdnsProtocol.WriteQuery(buf, ReadOnlySpan<(DnsName, DnsRecordType, bool)>.Empty);
        });
    }

    [TestMethod]
    public void WriteMultiQuestionQueryEncodesAllQuestions()
    {
        Span<byte> buffer = stackalloc byte[512];
        int len = MdnsProtocol.WriteQuery(buffer,
        [
            (DnsName.Parse("nas.local"), DnsRecordType.A, false),
            (DnsName.Parse("nas.local"), DnsRecordType.AAAA, true),
            (DnsName.Parse("_http._tcp.local"), DnsRecordType.PTR, false),
        ]);

        DnsMessage msg = DnsMessage.Parse(buffer[..len]);
        Assert.HasCount(3, msg.Questions);
        Assert.AreEqual(DnsRecordType.A, msg.Questions[0].Type);
        Assert.IsFalse(MdnsProtocol.IsUnicastResponse(msg.Questions[0].Class));
        Assert.AreEqual(DnsRecordType.AAAA, msg.Questions[1].Type);
        Assert.IsTrue(MdnsProtocol.IsUnicastResponse(msg.Questions[1].Class));
        Assert.AreEqual(DnsRecordType.PTR, msg.Questions[2].Type);
    }

    [TestMethod]
    public void TryReadFirstQuestionHandlesValidAndMalformedPackets()
    {
        Span<byte> packet = stackalloc byte[256];
        int len = MdnsProtocol.WriteQuery(packet, DnsName.Parse("Device.Local"), DnsRecordType.AAAA, unicastResponse: true);

        Span<byte> wire = stackalloc byte[DnsName.MaxWireLength];
        Assert.IsTrue(MdnsProtocol.TryReadFirstQuestion(packet[..len], wire, out int wireLen, out DnsRecordType type));
        Assert.AreEqual(DnsRecordType.AAAA, type);
        Assert.AreEqual("device.local", DnsName.FromWireUnchecked(wire[..wireLen].ToArray()).ToLowerInvariant().ToString());

        // Empty / truncated / 0-question packets return false.
        Assert.IsFalse(MdnsProtocol.TryReadFirstQuestion(ReadOnlySpan<byte>.Empty, wire, out _, out _));
        Assert.IsFalse(MdnsProtocol.TryReadFirstQuestion(packet[..6], wire, out _, out _));
        Span<byte> zeroQ = stackalloc byte[DnsHeader.Size];
        zeroQ.Clear();
        Assert.IsFalse(MdnsProtocol.TryReadFirstQuestion(zeroQ, wire, out _, out _));
    }

    [TestMethod]
    public void MatchesQuestionHandlesCaseInsensitivityAdditionalSectionCacheFlushCnameAnyAndRejectsInvalid()
    {
        byte[] buf = new byte[1024];
        var header = new DnsHeader { Id = 0, Flags = DnsHeaderFlags.Response | DnsHeaderFlags.AuthoritativeAnswer };
        var writer = new DnsMessageWriter(buf, 0, header.RawFlags);
        // Answer: PTR with cache-flush clear, plus CNAME; Additional: A with cache-flush set.
        writer.TryAddRecord(DnsSection.Answer, new DnsRecord(DnsName.Parse("_http._tcp.local"), 120, new NameRecordData(DnsRecordType.PTR, DnsName.Parse("app._http._tcp.local"))));
        writer.TryAddRecord(DnsSection.Answer, new DnsRecord(DnsName.Parse("alias.local"), 120, new NameRecordData(DnsRecordType.CNAME, DnsName.Parse("NAS.LOCAL"))));
        writer.BeginRecord(DnsSection.Additional, DnsName.Parse("NAS.LOCAL").Wire, DnsRecordType.A, MdnsProtocol.WithCacheFlush(DnsClass.IN), 120);
        new ARecordData(IPAddress.Parse("192.168.1.10")).Write(ref writer.Data);
        writer.TryEndRecord();
        int len = writer.Complete();

        ReadOnlySpan<byte> span = buf.AsSpan(0, len);
        Assert.IsTrue(MdnsProtocol.MatchesQuestion(span, DnsName.Parse("nas.local").Wire, DnsRecordType.A), "Case-insensitive Additional A with cache-flush must match.");
        Assert.IsTrue(MdnsProtocol.MatchesQuestion(span, DnsName.Parse("nas.local").Wire, DnsRecordType.ANY), "ANY must match A.");
        Assert.IsTrue(MdnsProtocol.MatchesQuestion(span, DnsName.Parse("alias.local").Wire, DnsRecordType.A), "CNAME must match A query.");
        Assert.IsTrue(MdnsProtocol.MatchesQuestion(span, DnsName.Parse("_http._tcp.local").Wire, DnsRecordType.PTR));

        Assert.IsFalse(MdnsProtocol.MatchesQuestion(span, DnsName.Parse("nas.local").Wire, DnsRecordType.AAAA), "Wrong type must not match.");
        Assert.IsFalse(MdnsProtocol.MatchesQuestion(span, DnsName.Parse("other.local").Wire, DnsRecordType.A), "Wrong name must not match.");

        // Query packet (QR=0) must not match.
        int qLen = MdnsProtocol.WriteQuery(buf, DnsName.Parse("nas.local"), DnsRecordType.A);
        Assert.IsFalse(MdnsProtocol.MatchesQuestion(buf.AsSpan(0, qLen), DnsName.Parse("nas.local").Wire, DnsRecordType.A));

        // Error RCODE (NXDOMAIN) must not match.
        var errHeader = new DnsHeader { Id = 0, Flags = DnsHeaderFlags.Response, ResponseCode = DnsResponseCode.NameError };
        var errWriter = new DnsMessageWriter(buf, 0, errHeader.RawFlags);
        errWriter.TryAddRecord(DnsSection.Answer, new DnsRecord(DnsName.Parse("nas.local"), 120, new ARecordData(IPAddress.Parse("192.168.1.10"))));
        int errLen = errWriter.Complete();
        Assert.IsFalse(MdnsProtocol.MatchesQuestion(buf.AsSpan(0, errLen), DnsName.Parse("nas.local").Wire, DnsRecordType.A));

        // Malformed / too-short packet must not match.
        Assert.IsFalse(MdnsProtocol.MatchesQuestion(buf.AsSpan(0, 4), DnsName.Parse("nas.local").Wire, DnsRecordType.A));
    }

    [TestMethod]
    public async Task ResponderAnswersHostAndReversePtrWithCorrectCacheFlushBits()
    {
        var responder = new MdnsRecordResponder();
        responder.AddHost("nas.local", IPAddress.Parse("192.168.1.10"), ttl: 120);
        responder.AddHost("nas.local", IPAddress.Parse("fd00::10"), ttl: 120);
        // Duplicate add should be ignored.
        responder.AddHost("nas.local", IPAddress.Parse("192.168.1.10"), ttl: 120);
        // IPv4-mapped IPv6 address maps to IPv4 A + in-addr.arpa.
        responder.AddHost("mapped.local", IPAddress.Parse("::ffff:192.168.1.11"), ttl: 60);
        // Host without reverse PTR.
        responder.AddHost("norev.local", IPAddress.Parse("192.168.1.12"), ttl: 60, addReversePtr: false);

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

        // IPv6 reverse PTR
        DnsName rev6 = DnsClientExtensions.GetReverseName(IPAddress.Parse("fd00::10"));
        qLen = MdnsProtocol.WriteQuery(query, rev6, DnsRecordType.PTR);
        rLen = await responder.HandleAsync(ctx, query.AsMemory(0, qLen), response, CancellationToken.None);
        Assert.IsGreaterThan(0, rLen);
        Assert.AreEqual("nas.local", ((NameRecordData)DnsMessage.Parse(response.AsSpan(0, rLen)).Answers[0].Data).Target.ToString());

        // IPv4-mapped IPv6 stored as A
        qLen = MdnsProtocol.WriteQuery(query, DnsName.Parse("mapped.local"), DnsRecordType.A);
        rLen = await responder.HandleAsync(ctx, query.AsMemory(0, qLen), response, CancellationToken.None);
        Assert.IsGreaterThan(0, rLen);
        Assert.AreEqual("192.168.1.11", ((ARecordData)DnsMessage.Parse(response.AsSpan(0, rLen)).Answers[0].Data).Address.ToString());

        // addReversePtr: false has no PTR
        qLen = MdnsProtocol.WriteQuery(query, DnsClientExtensions.GetReverseName(IPAddress.Parse("192.168.1.12")), DnsRecordType.PTR);
        rLen = await responder.HandleAsync(ctx, query.AsMemory(0, qLen), response, CancellationToken.None);
        Assert.AreEqual(0, rLen);
    }

    [TestMethod]
    public async Task ResponderAnswersMultiQuestionAnyAndIncludesServiceAdditionals()
    {
        var responder = new MdnsRecordResponder();
        responder.AddService(new MdnsServiceDefinition
        {
            InstanceName = "My.NAS",
            ServiceType = "_smb._tcp.local",
            HostName = "nas.local",
            Port = 445,
            Addresses = [IPAddress.Parse("192.168.1.10"), IPAddress.Parse("fd00::10")],
        });

        byte[] query = new byte[512];
        byte[] response = new byte[4096];
        var ctx = MdnsRequestContext.Create(
            new NetEndPoint(IPAddress.Parse("192.168.1.50"), 5353),
            new NetEndPoint(IPAddress.Any, 5353),
            new NetEndPoint(MdnsProtocol.IPv4EndPoint));

        // Service PTR query must include SRV, TXT, A, and AAAA in Additional (RFC 6763 §12).
        int qLen = MdnsProtocol.WriteQuery(query, DnsName.Parse("_smb._tcp.local"), DnsRecordType.PTR);
        int rLen = await responder.HandleAsync(ctx, query.AsMemory(0, qLen), response, CancellationToken.None);
        Assert.IsGreaterThan(0, rLen);
        DnsMessage ptrReply = DnsMessage.Parse(response.AsSpan(0, rLen));
        Assert.HasCount(1, ptrReply.Answers);
        Assert.IsTrue(ptrReply.Additionals.Any(r => r.Type == DnsRecordType.SRV));
        Assert.IsTrue(ptrReply.Additionals.Any(r => r.Type == DnsRecordType.TXT));
        Assert.IsTrue(ptrReply.Additionals.Any(r => r.Type == DnsRecordType.A));
        Assert.IsTrue(ptrReply.Additionals.Any(r => r.Type == DnsRecordType.AAAA));

        // Multi-question query for A + AAAA returns both in Answers.
        qLen = MdnsProtocol.WriteQuery(query,
        [
            (DnsName.Parse("nas.local"), DnsRecordType.A, false),
            (DnsName.Parse("nas.local"), DnsRecordType.AAAA, false),
        ]);
        rLen = await responder.HandleAsync(ctx, query.AsMemory(0, qLen), response, CancellationToken.None);
        DnsMessage multiReply = DnsMessage.Parse(response.AsSpan(0, rLen));
        Assert.HasCount(2, multiReply.Answers);

        // QTYPE = ANY + QCLASS = ANY (255) returns both A and AAAA.
        qLen = MdnsProtocol.WriteQuery(query, DnsName.Parse("nas.local"), DnsRecordType.ANY, unicastResponse: false, cls: (DnsClass)255);
        rLen = await responder.HandleAsync(ctx, query.AsMemory(0, qLen), response, CancellationToken.None);
        DnsMessage anyReply = DnsMessage.Parse(response.AsSpan(0, rLen));
        Assert.HasCount(2, anyReply.Answers);
    }

    [TestMethod]
    public async Task ResponderIgnoresResponsesMalformedNonQueryAndNonInClass()
    {
        var responder = new MdnsRecordResponder();
        responder.AddHost("nas.local", IPAddress.Parse("192.168.1.10"), ttl: 120);

        byte[] packet = new byte[512];
        byte[] response = new byte[4096];
        var ctx = MdnsRequestContext.Create(
            new NetEndPoint(IPAddress.Parse("192.168.1.50"), 5353),
            new NetEndPoint(IPAddress.Any, 5353),
            new NetEndPoint(MdnsProtocol.IPv4EndPoint));

        // Response packet (QR=1) ignored.
        int aLen = responder.WriteAnnouncement(packet);
        Assert.AreEqual(0, await responder.HandleAsync(ctx, packet.AsMemory(0, aLen), response, CancellationToken.None));

        // Non-Query opcode (Update) ignored.
        var updHeader = new DnsHeader { OpCode = DnsOpCode.Update };
        var updWriter = new DnsMessageWriter(packet, 0, updHeader.RawFlags);
        updWriter.TryAddQuestion(DnsName.Parse("nas.local"), DnsRecordType.A);
        int uLen = updWriter.Complete();
        Assert.AreEqual(0, await responder.HandleAsync(ctx, packet.AsMemory(0, uLen), response, CancellationToken.None));

        // Chaos class ignored.
        int chLen = MdnsProtocol.WriteQuery(packet, DnsName.Parse("nas.local"), DnsRecordType.A, false, DnsClass.CH);
        Assert.AreEqual(0, await responder.HandleAsync(ctx, packet.AsMemory(0, chLen), response, CancellationToken.None));

        // Truncated/malformed ignored.
        Assert.AreEqual(0, await responder.HandleAsync(ctx, packet.AsMemory(0, 4), response, CancellationToken.None));
    }

    [TestMethod]
    public async Task ResponderHonorsKnownAnswerSuppressionBoundariesAndPartialMatches()
    {
        var responder = new MdnsRecordResponder();
        responder.AddHost("nas.local", IPAddress.Parse("192.168.1.10"), ttl: 120);
        responder.AddHost("nas.local", IPAddress.Parse("192.168.1.11"), ttl: 120);
        responder.AddHost("nas.local", IPAddress.Parse("fd00::10"), ttl: 120);

        byte[] query = new byte[512];
        byte[] response = new byte[4096];
        var ctx = MdnsRequestContext.Create(
            new NetEndPoint(IPAddress.Parse("192.168.1.50"), 5353),
            new NetEndPoint(IPAddress.Any, 5353),
            new NetEndPoint(MdnsProtocol.IPv4EndPoint));

        // Known-answer has .10 at exact half TTL (60 == 120/2): .10 suppressed, .11 still answered!
        var writer = new DnsMessageWriter(query, id: 0, rawFlags: 0);
        writer.TryAddQuestion(DnsName.Parse("nas.local"), DnsRecordType.A);
        writer.TryAddRecord(DnsSection.Answer, new DnsRecord(DnsName.Parse("nas.local"), 60, new ARecordData(IPAddress.Parse("192.168.1.10"))));
        int qLen = writer.Complete();

        int rLen = await responder.HandleAsync(ctx, query.AsMemory(0, qLen), response, CancellationToken.None);
        Assert.IsGreaterThan(0, rLen);
        DnsMessage partial = DnsMessage.Parse(response.AsSpan(0, rLen));
        Assert.HasCount(1, partial.Answers);
        Assert.AreEqual("192.168.1.11", ((ARecordData)partial.Answers[0].Data).Address.ToString());

        // Known-answer has .10 at TTL 59 (< 60): both .10 and .11 answered.
        var writer2 = new DnsMessageWriter(query, id: 0, rawFlags: 0);
        writer2.TryAddQuestion(DnsName.Parse("nas.local"), DnsRecordType.A);
        writer2.TryAddRecord(DnsSection.Answer, new DnsRecord(DnsName.Parse("nas.local"), 59, new ARecordData(IPAddress.Parse("192.168.1.10"))));
        qLen = writer2.Complete();
        rLen = await responder.HandleAsync(ctx, query.AsMemory(0, qLen), response, CancellationToken.None);
        Assert.HasCount(2, DnsMessage.Parse(response.AsSpan(0, rLen)).Answers);

        // Known-answer for AAAA suppresses AAAA.
        var writer3 = new DnsMessageWriter(query, id: 0, rawFlags: 0);
        writer3.TryAddQuestion(DnsName.Parse("nas.local"), DnsRecordType.AAAA);
        writer3.TryAddRecord(DnsSection.Answer, new DnsRecord(DnsName.Parse("nas.local"), 100, new AaaaRecordData(IPAddress.Parse("fd00::10"))));
        qLen = writer3.Complete();
        Assert.AreEqual(0, await responder.HandleAsync(ctx, query.AsMemory(0, qLen), response, CancellationToken.None));

        // Known-answer for PTR suppresses PTR.
        DnsName rev = DnsClientExtensions.GetReverseName(IPAddress.Parse("192.168.1.10"));
        var writer4 = new DnsMessageWriter(query, id: 0, rawFlags: 0);
        writer4.TryAddQuestion(rev, DnsRecordType.PTR);
        writer4.TryAddRecord(DnsSection.Answer, new DnsRecord(rev, 100, new NameRecordData(DnsRecordType.PTR, DnsName.Parse("nas.local"))));
        qLen = writer4.Complete();
        Assert.AreEqual(0, await responder.HandleAsync(ctx, query.AsMemory(0, qLen), response, CancellationToken.None));
    }

    [TestMethod]
    public async Task ResponderFormatsLegacyUnicastQueryPerRfc6762()
    {
        var responder = new MdnsRecordResponder();
        responder.AddHost("nas.local", IPAddress.Parse("192.168.1.10"), ttl: 120);
        responder.AddHost("short.local", IPAddress.Parse("192.168.1.11"), ttl: 5);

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
        Assert.AreEqual(10u, reply.Answers[0].Ttl, "Legacy unicast responses must cap TTL at 10 seconds.");
        Assert.IsFalse(MdnsProtocol.IsCacheFlush((ushort)reply.Answers[0].Class), "Legacy unicast responses must not set cache-flush.");

        // TTL < 10s stays untouched.
        var writer2 = new DnsMessageWriter(query, id: 0x1111, rawFlags: 0x0100);
        writer2.TryAddQuestion(DnsName.Parse("short.local"), DnsRecordType.A);
        qLen = writer2.Complete();
        rLen = await responder.HandleAsync(ctx, query.AsMemory(0, qLen), response, CancellationToken.None);
        Assert.AreEqual(5u, DnsMessage.Parse(response.AsSpan(0, rLen)).Answers[0].Ttl);
    }

    [TestMethod]
    public async Task ResponderHandlesLargeRecordSetAndRemoveClear()
    {
        var responder = new MdnsRecordResponder();
        // > 256 entries exercises the heap fallback for matchedFlags.
        for (int i = 0; i < 300; i++)
            responder.AddHost($"host{i}.local", IPAddress.Parse($"10.0.{i / 256}.{i % 256}"), ttl: 120, addReversePtr: false);

        Assert.AreEqual(300, responder.Count);

        byte[] query = new byte[512];
        byte[] response = new byte[4096];
        var ctx = MdnsRequestContext.Create(
            new NetEndPoint(IPAddress.Parse("10.0.0.1"), 5353),
            new NetEndPoint(IPAddress.Any, 5353),
            new NetEndPoint(MdnsProtocol.IPv4EndPoint));

        int qLen = MdnsProtocol.WriteQuery(query, DnsName.Parse("host299.local"), DnsRecordType.A);
        int rLen = await responder.HandleAsync(ctx, query.AsMemory(0, qLen), response, CancellationToken.None);
        Assert.IsGreaterThan(0, rLen);
        Assert.AreEqual("10.0.1.43", ((ARecordData)DnsMessage.Parse(response.AsSpan(0, rLen)).Answers[0].Data).Address.ToString());

        responder.RemoveRecords(DnsName.Parse("host299.local"));
        Assert.AreEqual(299, responder.Count);
        Assert.AreEqual(0, await responder.HandleAsync(ctx, query.AsMemory(0, qLen), response, CancellationToken.None));

        responder.Clear();
        Assert.AreEqual(0, responder.Count);
        Assert.AreEqual(0, responder.WriteAnnouncement(response));
        Assert.AreEqual(0, responder.WriteGoodbye(response));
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
        Assert.IsTrue(goodbye.Answers.All(r => !MdnsProtocol.IsCacheFlush((ushort)r.Class)));
    }
}
