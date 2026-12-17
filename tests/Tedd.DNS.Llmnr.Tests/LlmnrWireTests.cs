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
    public void HeaderSupportsAllOpCodesRCodesAndBufferSizes()
    {
        Span<byte> buf = stackalloc byte[LlmnrHeader.Size];
        for (int len = 0; len < LlmnrHeader.Size; len++)
            Assert.IsFalse(LlmnrHeader.TryRead(buf[..len], out _));

        for (int op = 0; op < 16; op++)
        {
            for (int rcode = 0; rcode < 16; rcode++)
            {
                var h = new LlmnrHeader
                {
                    Id = (ushort)((op << 8) | rcode),
                    OpCode = (DnsOpCode)op,
                    ResponseCode = (DnsResponseCode)rcode,
                    Flags = LlmnrHeaderFlags.Response | LlmnrHeaderFlags.Conflict,
                    QuestionCount = 1,
                };
                h.Write(buf);
                Assert.IsTrue(LlmnrHeader.TryRead(buf, out LlmnrHeader read));
                Assert.AreEqual((DnsOpCode)op, read.OpCode);
                Assert.AreEqual((DnsResponseCode)rcode, read.ResponseCode);
                Assert.AreEqual(LlmnrHeaderFlags.Response | LlmnrHeaderFlags.Conflict, read.Flags);
                Assert.AreEqual(op == 0, read.IsValidResponse);
            }
        }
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

        bad = header;
        bad.QuestionCount = 0;
        bad.Write(buf);
        Assert.IsFalse(LlmnrMessage.TryValidateQuery(buf[..len], out _));

        // ANCOUNT != 0 rejected.
        bad = header;
        bad.AnswerCount = 1;
        bad.Write(buf);
        Assert.IsFalse(LlmnrMessage.TryValidateQuery(buf[..len], out _));

        // NSCOUNT != 0 rejected.
        bad = header;
        bad.AuthorityCount = 1;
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
    public void ResponseValidationChecksIdAndHeader()
    {
        byte[] queryBuf = new byte[LlmnrMessage.MaxQueryLength];
        int qLen = LlmnrMessage.WriteQuery(queryBuf, 0x4242, DnsName.Parse("host1"), DnsRecordType.A);
        Assert.IsTrue(LlmnrHeader.TryRead(queryBuf, out LlmnrHeader qHeader));

        byte[] respBuf = new byte[256];
        DnsMessageWriter writer = LlmnrMessage.CreateResponseWriter(respBuf, qHeader, conflict: true, tentative: false);
        Assert.IsTrue(writer.TryAddQuestion(DnsName.Parse("host1"), DnsRecordType.A));
        int rLen = writer.Complete();

        Assert.IsTrue(LlmnrMessage.TryValidateResponse(respBuf.AsSpan(0, rLen), 0x4242, out LlmnrHeader rHeader));
        Assert.IsTrue(rHeader.IsResponse);
        Assert.IsTrue(rHeader.IsConflict);
        Assert.IsFalse(rHeader.IsTentative);

        // Wrong ID rejected.
        Assert.IsFalse(LlmnrMessage.TryValidateResponse(respBuf.AsSpan(0, rLen), 0x4243, out _));
        // Query rejected as response.
        Assert.IsFalse(LlmnrMessage.TryValidateResponse(queryBuf.AsSpan(0, qLen), 0x4242, out _));
        // Too short rejected.
        Assert.IsFalse(LlmnrMessage.TryValidateResponse(respBuf.AsSpan(0, 8), 0x4242, out _));
    }

    [TestMethod]
    public void WriteQueryThrowsWhenBufferTooSmall()
    {
        byte[] tiny = new byte[14];
        bool threw = false;
        try
        {
            LlmnrMessage.WriteQuery(tiny, 1, DnsName.Parse("verylonghostname"), DnsRecordType.A);
        }
        catch (ArgumentException)
        {
            threw = true;
        }
        Assert.IsTrue(threw);
    }

    [TestMethod]
    public void CreateResponseCopiesQuestionsAndFlags()
    {
        var req = new DnsMessage { Id = 0x7788 };
        req.Questions.Add(new DnsQuestion(DnsName.Parse("box"), DnsRecordType.AAAA));

        DnsMessage reply = LlmnrMessage.CreateResponse(req, conflict: true, tentative: true, responseCode: DnsResponseCode.NoError);
        Assert.AreEqual((ushort)0x7788, reply.Id);
        Assert.IsTrue(reply.IsResponse);
        Assert.HasCount(1, reply.Questions);
        Assert.AreEqual("box", reply.Questions[0].Name.ToString());

        byte[] wire = reply.ToArray();
        Assert.IsTrue(LlmnrHeader.TryRead(wire, out LlmnrHeader h));
        Assert.IsTrue(h.IsResponse);
        Assert.IsTrue(h.IsConflict);
        Assert.IsTrue(h.IsTentative);
    }

    [TestMethod]
    public void GetReverseNameHandlesIPv4IPv6AndMappedAddresses()
    {
        Assert.AreEqual("10.1.168.192.in-addr.arpa", LlmnrMessage.GetReverseName(IPAddress.Parse("192.168.1.10")).ToString());
        Assert.AreEqual("0.0.0.0.in-addr.arpa", LlmnrMessage.GetReverseName(IPAddress.Any).ToString());
        Assert.AreEqual("255.255.255.255.in-addr.arpa", LlmnrMessage.GetReverseName(IPAddress.Broadcast).ToString());
        Assert.AreEqual("10.1.168.192.in-addr.arpa", LlmnrMessage.GetReverseName(IPAddress.Parse("::ffff:192.168.1.10")).ToString());
        Assert.AreEqual(
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
            LlmnrMessage.GetReverseName(IPAddress.IPv6Loopback).ToString());
        Assert.AreEqual(
            "4.3.3.7.0.7.3.0.e.2.a.8.0.0.0.0.0.0.0.0.3.a.5.8.8.b.d.0.1.0.0.2.ip6.arpa",
            LlmnrMessage.GetReverseName(IPAddress.Parse("2001:db8:85a3::8a2e:370:7334")).ToString());
    }
}
