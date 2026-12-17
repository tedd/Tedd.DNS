using System.Net;

namespace Tedd.DNS.Llmnr.Tests;

[TestClass]
public sealed class LlmnrWireTests
{
    [TestMethod]
    public void HeaderFlagsRoundTripAccordingToRfc4795()
    {
        var header = new LlmnrHeader
        {
            Id = 0x1234,
            IsResponse = true,
            OpCode = DnsOpCode.Query,
            IsConflict = true,
            IsTruncated = true,
            IsTentative = true,
            ResponseCode = DnsResponseCode.NoError,
            QuestionCount = 1,
            AnswerCount = 2,
            AuthorityCount = 0,
            AdditionalCount = 1,
        };

        Span<byte> buf = stackalloc byte[LlmnrHeader.Size];
        header.Write(buf);

        Assert.IsTrue(LlmnrHeader.TryRead(buf, out LlmnrHeader parsed));
        Assert.AreEqual((ushort)0x1234, parsed.Id);
        Assert.IsTrue(parsed.IsResponse);
        Assert.AreEqual(DnsOpCode.Query, parsed.OpCode);
        Assert.IsTrue(parsed.IsConflict);
        Assert.IsTrue(parsed.IsTruncated);
        Assert.IsTrue(parsed.IsTentative);
        Assert.AreEqual(DnsResponseCode.NoError, parsed.ResponseCode);
        Assert.AreEqual((ushort)1, parsed.QuestionCount);
        Assert.AreEqual((ushort)2, parsed.AnswerCount);
        Assert.AreEqual((ushort)0, parsed.AuthorityCount);
        Assert.AreEqual((ushort)1, parsed.AdditionalCount);
        Assert.IsTrue(parsed.IsValidResponse);
        Assert.IsFalse(parsed.IsValidQuery);

        // Verify exact bit positions per RFC 4795 §2.1.1: QR=0x8000, C=0x0400, TC=0x0200, T=0x0100.
        Assert.AreEqual((ushort)0x8700, parsed.RawFlags);
    }

    [TestMethod]
    public void QueryValidationEnforcesRfc4795Rules()
    {
        Span<byte> buf = stackalloc byte[LlmnrMessage.MaxQueryLength];
        int len = LlmnrMessage.WriteQuery(buf, 0xABCD, DnsName.Parse("workstation"), DnsRecordType.A);

        Assert.IsTrue(LlmnrMessage.TryValidateQuery(buf[..len], out LlmnrHeader header));
        Assert.AreEqual((ushort)0xABCD, header.Id);
        Assert.IsTrue(header.IsValidQuery);

        // Short buffer rejected.
        Assert.IsFalse(LlmnrMessage.TryValidateQuery(buf[..11], out _));

        // QR=1 rejected as query.
        LlmnrHeader bad = header;
        bad.IsResponse = true;
        bad.Write(buf);
        Assert.IsFalse(LlmnrMessage.TryValidateQuery(buf[..len], out _));

        // TC=1 rejected as query.
        bad = header;
        bad.IsTruncated = true;
        bad.Write(buf);
        Assert.IsFalse(LlmnrMessage.TryValidateQuery(buf[..len], out _));

        // T=1 rejected as query.
        bad = header;
        bad.IsTentative = true;
        bad.Write(buf);
        Assert.IsFalse(LlmnrMessage.TryValidateQuery(buf[..len], out _));

        // Non-zero Opcode rejected.
        bad = header;
        bad.OpCode = DnsOpCode.Update;
        bad.Write(buf);
        Assert.IsFalse(LlmnrMessage.TryValidateQuery(buf[..len], out _));

        // Non-zero RCODE rejected.
        bad = header;
        bad.ResponseCode = DnsResponseCode.NameError;
        bad.Write(buf);
        Assert.IsFalse(LlmnrMessage.TryValidateQuery(buf[..len], out _));

        // QDCOUNT != 1 rejected.
        bad = header;
        bad.QuestionCount = 2;
        bad.Write(buf);
        Assert.IsFalse(LlmnrMessage.TryValidateQuery(buf[..len], out _));

        // ANCOUNT != 0 rejected.
        bad = header;
        bad.AnswerCount = 1;
        bad.Write(buf);
        Assert.IsFalse(LlmnrMessage.TryValidateQuery(buf[..len], out _));

        // C=1 (conflict notification) IS a valid query per RFC 4795 §4.2.
        bad = header;
        bad.IsConflict = true;
        bad.Write(buf);
        Assert.IsTrue(LlmnrMessage.TryValidateQuery(buf[..len], out LlmnrHeader conflictHeader));
        Assert.IsTrue(conflictHeader.IsConflict);
    }

    [TestMethod]
    public async Task HostHandlerAnswersForwardReverseNoDataAndStaysSilentForUnknown()
    {
        var handler = new LlmnrHostHandler()
            .AddHost("nas", [IPAddress.Parse("192.168.1.10"), IPAddress.Parse("fd00::10")], ttl: 45);

        DnsName? conflictSeen = null;
        handler.OnConflict = (_, name) => conflictSeen = name;

        var remote = new NetEndPoint(new IPEndPoint(IPAddress.Loopback, 40000));
        var local = new NetEndPoint(new IPEndPoint(IPAddress.Loopback, LlmnrConstants.Port));
        byte[] queryBuf = new byte[LlmnrMessage.MaxQueryLength];
        byte[] respBuf = new byte[LlmnrConstants.DefaultUdpBufferSize];

        // Case-insensitive A query.
        int qLen = LlmnrMessage.WriteQuery(queryBuf, 1001, DnsName.Parse("NAS"), DnsRecordType.A);
        LlmnrHeader.TryRead(queryBuf, out LlmnrHeader qHeader);
        int rLen = await handler.HandleAsync(LlmnrRequestContext.Create(remote, local, DnsTransportProtocol.Udp, qHeader), queryBuf.AsMemory(0, qLen), respBuf, CancellationToken.None);
        Assert.IsGreaterThan(0, rLen);
        DnsMessage reply = DnsMessage.Parse(respBuf.AsSpan(0, rLen));
        Assert.HasCount(1, reply.Answers);
        Assert.AreEqual(45u, reply.Answers[0].Ttl);
        Assert.AreEqual("192.168.1.10", ((ARecordData)reply.Answers[0].Data).Address.ToString());

        // AAAA query.
        qLen = LlmnrMessage.WriteQuery(queryBuf, 1002, DnsName.Parse("nas"), DnsRecordType.AAAA);
        LlmnrHeader.TryRead(queryBuf, out qHeader);
        rLen = await handler.HandleAsync(LlmnrRequestContext.Create(remote, local, DnsTransportProtocol.Udp, qHeader), queryBuf.AsMemory(0, qLen), respBuf, CancellationToken.None);
        reply = DnsMessage.Parse(respBuf.AsSpan(0, rLen));
        Assert.HasCount(1, reply.Answers);
        Assert.AreEqual("fd00::10", ((AaaaRecordData)reply.Answers[0].Data).Address.ToString());

        // Auto-reverse IPv4 PTR.
        qLen = LlmnrMessage.WriteQuery(queryBuf, 1003, LlmnrMessage.GetReverseName(IPAddress.Parse("192.168.1.10")), DnsRecordType.PTR);
        LlmnrHeader.TryRead(queryBuf, out qHeader);
        rLen = await handler.HandleAsync(LlmnrRequestContext.Create(remote, local, DnsTransportProtocol.Udp, qHeader), queryBuf.AsMemory(0, qLen), respBuf, CancellationToken.None);
        reply = DnsMessage.Parse(respBuf.AsSpan(0, rLen));
        Assert.HasCount(1, reply.Answers);
        Assert.AreEqual("nas", ((NameRecordData)reply.Answers[0].Data).Target.ToString());

        // Auto-reverse IPv6 PTR.
        qLen = LlmnrMessage.WriteQuery(queryBuf, 1004, LlmnrMessage.GetReverseName(IPAddress.Parse("fd00::10")), DnsRecordType.PTR);
        LlmnrHeader.TryRead(queryBuf, out qHeader);
        rLen = await handler.HandleAsync(LlmnrRequestContext.Create(remote, local, DnsTransportProtocol.Udp, qHeader), queryBuf.AsMemory(0, qLen), respBuf, CancellationToken.None);
        reply = DnsMessage.Parse(respBuf.AsSpan(0, rLen));
        Assert.HasCount(1, reply.Answers);
        Assert.AreEqual("nas", ((NameRecordData)reply.Answers[0].Data).Target.ToString());

        // Existing name, unsupported record type -> NOERROR with 0 answers (NODATA).
        qLen = LlmnrMessage.WriteQuery(queryBuf, 1005, DnsName.Parse("nas"), DnsRecordType.TXT);
        LlmnrHeader.TryRead(queryBuf, out qHeader);
        rLen = await handler.HandleAsync(LlmnrRequestContext.Create(remote, local, DnsTransportProtocol.Udp, qHeader), queryBuf.AsMemory(0, qLen), respBuf, CancellationToken.None);
        Assert.IsGreaterThan(0, rLen);
        reply = DnsMessage.Parse(respBuf.AsSpan(0, rLen));
        Assert.AreEqual(DnsResponseCode.NoError, reply.ResponseCode);
        Assert.IsEmpty(reply.Answers);

        // Unknown name -> silent (0 bytes).
        qLen = LlmnrMessage.WriteQuery(queryBuf, 1006, DnsName.Parse("unknown"), DnsRecordType.A);
        LlmnrHeader.TryRead(queryBuf, out qHeader);
        rLen = await handler.HandleAsync(LlmnrRequestContext.Create(remote, local, DnsTransportProtocol.Udp, qHeader), queryBuf.AsMemory(0, qLen), respBuf, CancellationToken.None);
        Assert.AreEqual(0, rLen);

        // Conflict query (C=1) -> silent, invokes OnConflict.
        qLen = LlmnrMessage.WriteQuery(queryBuf, 1007, DnsName.Parse("nas"), DnsRecordType.A, conflict: true);
        LlmnrHeader.TryRead(queryBuf, out qHeader);
        rLen = await handler.HandleAsync(LlmnrRequestContext.Create(remote, local, DnsTransportProtocol.Udp, qHeader), queryBuf.AsMemory(0, qLen), respBuf, CancellationToken.None);
        Assert.AreEqual(0, rLen);
        Assert.AreEqual("nas", conflictSeen?.ToString());
    }
}
