using System.Buffers.Binary;
using System.Net;

namespace Tedd.DNS.Core.Tests;

[TestClass]
public sealed class DnsResponsesTests
{
    private static readonly byte[] s_question = H.Cat(H.Wire("www.example.com"), H.Hex("0001 0001"));

    private static byte[] Request(ushort rawFlags = 0x0100, bool edns = false, bool dnssecOk = false, string name = "www.example.com",
        DnsRecordType type = DnsRecordType.A)
        => M.Build((ref DnsMessageWriter w) =>
        {
            Assert.IsTrue(w.TryAddQuestion(DnsName.Parse(name), type));
            if (edns) Assert.IsTrue(w.TryAddOpt(4096, 0, dnssecOk, H.Hex("000A0008 0102030405060708")));
        }, rawFlags: rawFlags);

    private static byte[] Empty(byte[] request, DnsResponseCode code, int size = 512, DnsHeaderFlags flags = DnsHeaderFlags.RecursionAvailable)
    {
        byte[] buffer = new byte[size];
        int length = DnsResponses.WriteEmpty(request, buffer, code, flags);
        return buffer.AsSpan(0, length).ToArray();
    }

    // ---- WriteEmpty ----

    [TestMethod]
    public void WriteEmpty_IsTheHeaderAndTheQuestion()
    {
        byte[] response = Empty(Request(), DnsResponseCode.NameError);
        // QR, RD (from the request), RA (the default flag), RCODE 3.
        H.AssertBytes(H.Cat(H.Hex("1234 8183 0001 0000 0000 0000"), s_question), response);

        DnsMessage message = DnsMessage.Parse(response);
        Assert.IsTrue(message.IsResponse);
        Assert.IsTrue(message.RecursionDesired);
        Assert.IsTrue(message.RecursionAvailable);
        Assert.AreEqual(DnsResponseCode.NameError, message.ResponseCode);
        Assert.AreEqual(new DnsQuestion("www.example.com", DnsRecordType.A), message.Questions[0]);
        Assert.IsNull(message.Edns);
        Assert.IsTrue(DnsMessageInfo.IsResponseTo(Request(), response));
    }

    [TestMethod]
    [DataRow(DnsResponseCode.NoError)]
    [DataRow(DnsResponseCode.ServerFailure)]
    [DataRow(DnsResponseCode.NameError)]
    [DataRow(DnsResponseCode.NotImplemented)]
    [DataRow(DnsResponseCode.Refused)]
    [DataRow(DnsResponseCode.NotAuth)]
    public void WriteEmpty_ResponseCodesBelow16_NeedNoOptRecord(DnsResponseCode code)
    {
        byte[] response = Empty(Request(), code);
        Assert.AreEqual(code, DnsMessageInfo.GetResponseCode(response));
        Assert.AreEqual(0, (int)M.Header(response).AdditionalCount);
        Assert.HasCount(DnsHeader.Size + s_question.Length, response);
    }

    [TestMethod]
    [DataRow((ushort)0x0000, (ushort)0x8080, DisplayName = "No bits in the request")]
    [DataRow((ushort)0x0100, (ushort)0x8180, DisplayName = "RD is copied")]
    [DataRow((ushort)0x0010, (ushort)0x8090, DisplayName = "CD is copied")]
    [DataRow((ushort)0x0110, (ushort)0x8190, DisplayName = "RD and CD are copied")]
    [DataRow((ushort)0x0620, (ushort)0x8080, DisplayName = "AA, TC, and AD are not copied")]
    [DataRow((ushort)0x8100, (ushort)0x8180, DisplayName = "QR in the request changes nothing")]
    [DataRow((ushort)0x000F, (ushort)0x8080, DisplayName = "The response code of the request is not copied")]
    [DataRow((ushort)0x2000, (ushort)0xA080, DisplayName = "Opcode NOTIFY is copied")]
    [DataRow((ushort)0x2900, (ushort)0xA980, DisplayName = "Opcode UPDATE and RD are copied")]
    [DataRow((ushort)0x7800, (ushort)0xF880, DisplayName = "Opcode 15 is copied")]
    public void WriteEmpty_HeaderBits(ushort requestFlags, ushort responseFlags)
    {
        byte[] response = Empty(Request(requestFlags), DnsResponseCode.NoError);
        Assert.AreEqual(responseFlags, M.Header(response).RawFlags);
        Assert.AreEqual((ushort)0x1234, M.Header(response).Id);
    }

    [TestMethod]
    public void WriteEmpty_Flags_ReplaceTheDefault()
    {
        Assert.AreEqual((ushort)0x8500, M.Header(Empty(Request(), DnsResponseCode.NoError, flags: DnsHeaderFlags.AuthoritativeAnswer)).RawFlags);
        Assert.AreEqual((ushort)0x8100, M.Header(Empty(Request(), DnsResponseCode.NoError, flags: DnsHeaderFlags.None)).RawFlags);
        Assert.AreEqual((ushort)0x85A5, M.Header(Empty(Request(), DnsResponseCode.Refused,
            flags: DnsHeaderFlags.AuthoritativeAnswer | DnsHeaderFlags.RecursionAvailable | DnsHeaderFlags.AuthenticData)).RawFlags);
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void WriteEmpty_RequestWithEdns_GetsAnOptRecordWithTheSameDoBit(bool dnssecOk)
    {
        byte[] response = Empty(Request(edns: true, dnssecOk: dnssecOk), DnsResponseCode.Refused);
        H.AssertBytes(H.Cat(H.Hex("1234 8185 0001 0000 0000 0001"), s_question, H.Hex("00 0029 04D0"), H.Hex(dnssecOk ? "00008000" : "00000000"), H.Hex("0000")), response);

        DnsMessage message = DnsMessage.Parse(response);
        Assert.IsNotNull(message.Edns);
        Assert.AreEqual(DnsEdns.DefaultUdpPayloadSize, message.Edns.UdpPayloadSize);
        Assert.AreEqual(dnssecOk, message.Edns.DnssecOk);
        // The options of the request, here a cookie, are not echoed.
        Assert.IsEmpty(message.Edns.Options);
        Assert.AreEqual(DnsResponseCode.Refused, message.ResponseCode);
    }

    [TestMethod]
    [DataRow(DnsResponseCode.BadVersion, false)]
    [DataRow(DnsResponseCode.BadVersion, true)]
    [DataRow(DnsResponseCode.BadCookie, false)]
    [DataRow(DnsResponseCode.BadCookie, true)]
    [DataRow((DnsResponseCode)4095, true)]
    public void WriteEmpty_ExtendedResponseCode_IsSplitOverHeaderAndOptRecord(DnsResponseCode code, bool requestHasEdns)
    {
        // A code above 15 needs an OPT record, also if the request has none.
        byte[] response = Empty(Request(edns: requestHasEdns), code);
        Assert.AreEqual((int)code & 0xF, (int)M.Header(response).ResponseCode);
        Assert.AreEqual(1, (int)M.Header(response).AdditionalCount);
        Assert.IsTrue(DnsMessageInfo.TryGetEdns(response, out DnsEdnsView edns));
        Assert.AreEqual((int)code >> 4, (int)edns.ExtendedRCode);
        Assert.AreEqual(code, DnsMessageInfo.GetResponseCode(response));
        Assert.AreEqual(code, DnsMessage.Parse(response).ResponseCode);
    }

    [TestMethod]
    public void WriteEmpty_FormatError_LeavesTheQuestionOut()
    {
        byte[] response = Empty(Request(), DnsResponseCode.FormatError);
        H.AssertBytes(H.Hex("1234 8181 0000 0000 0000 0000"), response);

        // The OPT record is still answered.
        response = Empty(Request(edns: true, dnssecOk: true), DnsResponseCode.FormatError);
        H.AssertBytes(H.Hex("1234 8181 0000 0000 0000 0001 00 0029 04D0 00008000 0000"), response);
    }

    [TestMethod]
    public void WriteEmpty_AllQuestionsAreCopied()
    {
        byte[] request = M.Build((ref DnsMessageWriter w) =>
        {
            w.TryAddQuestion(DnsName.Parse("a.example.com"), DnsRecordType.A);
            w.TryAddQuestion(DnsName.Parse("B.Example.com"), DnsRecordType.AAAA, DnsClass.CH);
            w.TryAddQuestion(DnsName.Root, DnsRecordType.NS);
        }, rawFlags: 0);
        DnsMessage message = DnsMessage.Parse(Empty(request, DnsResponseCode.NotImplemented));
        Assert.HasCount(3, message.Questions);
        Assert.AreEqual(new DnsQuestion("a.example.com", DnsRecordType.A), message.Questions[0]);
        Assert.AreEqual(new DnsQuestion("b.example.com", DnsRecordType.AAAA, DnsClass.CH), message.Questions[1]);
        Assert.AreEqual(new DnsQuestion(DnsName.Root, DnsRecordType.NS), message.Questions[2]);
    }

    [TestMethod]
    public void WriteEmpty_KeepsTheLetterCaseOfTheQuestion()
    {
        // A resolver that mixes the case of its query (0x20) compares the question of the response octet for octet.
        byte[] request = Request(name: "wWw.ExAmPlE.cOm");
        byte[] response = Empty(request, DnsResponseCode.NoError);
        H.AssertBytes(request.AsSpan(DnsHeader.Size), response.AsSpan(DnsHeader.Size));
        Assert.AreEqual("wWw.ExAmPlE.cOm", DnsMessage.Parse(response).Questions[0].Name.ToString());
    }

    [TestMethod]
    public void WriteEmpty_RequestOrBufferWithoutRoomForAHeader_GivesZero()
    {
        byte[] buffer = new byte[512];
        Assert.AreEqual(0, DnsResponses.WriteEmpty([], buffer, DnsResponseCode.ServerFailure));
        Assert.AreEqual(0, DnsResponses.WriteEmpty(new byte[11], buffer, DnsResponseCode.ServerFailure));
        Assert.AreEqual(0, DnsResponses.WriteEmpty(Request(), new byte[11], DnsResponseCode.ServerFailure));
        Assert.AreEqual(0, DnsResponses.WriteEmpty(Request(), [], DnsResponseCode.ServerFailure));
        Assert.AreEqual(DnsHeader.Size, DnsResponses.WriteEmpty(new byte[12], buffer, DnsResponseCode.ServerFailure));
    }

    [TestMethod]
    public void WriteEmpty_QuestionThatDoesNotFit_IsLeftOutWithTheTcBit()
    {
        byte[] request = Request();
        int full = DnsHeader.Size + s_question.Length;

        Assert.HasCount(full, Empty(request, DnsResponseCode.Refused, size: full));
        byte[] shorter = Empty(request, DnsResponseCode.Refused, size: full - 1);
        H.AssertBytes(H.Hex("1234 8385 0000 0000 0000 0000"), shorter);
        H.AssertBytes(H.Hex("1234 8385 0000 0000 0000 0000"), Empty(request, DnsResponseCode.Refused, size: 12));
    }

    [TestMethod]
    public void WriteEmpty_OptRecord_HasRoomBeforeTheQuestion()
    {
        // The OPT record holds the upper bits of the response code. If the buffer cannot hold both, the question is
        // left out and not the OPT record: BADVERS without its OPT record would read as NOERROR.
        byte[] request = Request(edns: true);
        int full = DnsHeader.Size + s_question.Length + 11;

        byte[] response = Empty(request, DnsResponseCode.BadVersion, size: full);
        Assert.HasCount(full, response);
        Assert.AreEqual(DnsResponseCode.BadVersion, DnsMessageInfo.GetResponseCode(response));
        Assert.HasCount(1, DnsMessage.Parse(response).Questions);

        foreach (int size in new[] { full - 1, full - 11, DnsHeader.Size + 11 })
        {
            response = Empty(request, DnsResponseCode.BadVersion, size: size);
            H.AssertBytes(H.Hex("1234 8380 0000 0000 0000 0001 00 0029 04D0 01000000 0000"), response, $"Buffer of {size} octets.");
            Assert.AreEqual(DnsResponseCode.BadVersion, DnsMessageInfo.GetResponseCode(response));
        }

        // Without room for the OPT record only the header is left.
        H.AssertBytes(H.Hex("1234 8380 0000 0000 0000 0000"), Empty(request, DnsResponseCode.BadVersion, size: DnsHeader.Size + 10));

        // The same for a request with many questions and a buffer that they fill.
        byte[] many = M.Build((ref DnsMessageWriter w) =>
        {
            for (int i = 0; i < 300; i++) w.TryAddQuestion(DnsName.Parse($"q{i}.example.com"), DnsRecordType.A);
        }, size: 8192, rawFlags: 0);
        Assert.AreEqual(300, (int)M.Header(many).QuestionCount);
        response = Empty(many, DnsResponseCode.BadCookie, size: 512);
        Assert.IsLessThanOrEqualTo(512, response.Length);
        Assert.AreEqual(DnsResponseCode.BadCookie, DnsMessageInfo.GetResponseCode(response));
        DnsMessage parsed = DnsMessage.Parse(response);
        Assert.IsTrue(parsed.IsTruncated);
        Assert.IsGreaterThan(20, parsed.Questions.Count);
        Assert.IsLessThan(300, parsed.Questions.Count);
    }

    [TestMethod]
    public void WriteEmpty_RequestWithAMalformedSecondQuestion_KeepsWhatCanBeRead()
    {
        byte[] request = H.Cat(H.Hex("1234 0100 0002 0000 0000 0000"), s_question, H.Hex("C0FF 0001 0001"));
        byte[] response = Empty(request, DnsResponseCode.ServerFailure);
        DnsMessage message = DnsMessage.Parse(response);
        Assert.AreEqual(DnsResponseCode.ServerFailure, message.ResponseCode);
        Assert.IsLessThanOrEqualTo(1, message.Questions.Count);
    }

    // ---- WriteAddresses ----

    private static byte[] Addresses(byte[] request, byte[] addresses, int addressLength, uint ttl = 300, int size = 512,
        DnsHeaderFlags flags = DnsHeaderFlags.RecursionAvailable)
    {
        byte[] buffer = new byte[size];
        int length = DnsResponses.WriteAddresses(request, buffer, addresses, addressLength, ttl, flags);
        return buffer.AsSpan(0, length).ToArray();
    }

    [TestMethod]
    public void WriteAddresses_IPv4()
    {
        byte[] response = Addresses(Request(), H.Hex("C0000201 C0000202"), 4, ttl: 60);
        H.AssertBytes(H.Cat(H.Hex("1234 8180 0001 0002 0000 0000"), s_question,
            H.Hex("C00C 0001 0001 0000003C 0004 C0000201"),
            H.Hex("C00C 0001 0001 0000003C 0004 C0000202")), response);

        DnsMessage message = DnsMessage.Parse(response);
        Assert.AreEqual(DnsResponseCode.NoError, message.ResponseCode);
        Assert.HasCount(2, message.Answers);
        Assert.AreEqual("www.example.com.\t60\tIN\tA\t192.0.2.1", message.Answers[0].ToString());
        Assert.AreEqual("www.example.com.\t60\tIN\tA\t192.0.2.2", message.Answers[1].ToString());
        Assert.IsTrue(DnsMessageInfo.IsResponseTo(Request(), response));
    }

    [TestMethod]
    public void WriteAddresses_IPv6()
    {
        byte[] request = Request(type: DnsRecordType.AAAA);
        byte[] response = Addresses(request, H.Hex("20010DB8000000000000000000000001 20010DB8000000000000000000000002 20010DB8000000000000000000000003"), 16, ttl: uint.MaxValue);
        DnsMessage message = DnsMessage.Parse(response);
        Assert.HasCount(3, message.Answers);
        for (int i = 0; i < 3; i++)
        {
            Assert.AreEqual(DnsRecordType.AAAA, message.Answers[i].Type);
            Assert.AreEqual(uint.MaxValue, message.Answers[i].Ttl);
            Assert.AreEqual(IPAddress.Parse($"2001:db8::{i + 1}"), Assert.IsInstanceOfType<AaaaRecordData>(message.Answers[i].Data).Address);
            Assert.AreEqual(message.Questions[0].Name, message.Answers[i].Name);
        }
    }

    [TestMethod]
    public void WriteAddresses_NoAddresses_IsAnEmptyNoErrorResponse()
    {
        byte[] response = Addresses(Request(), [], 4);
        H.AssertBytes(H.Cat(H.Hex("1234 8180 0001 0000 0000 0000"), s_question), response);
    }

    [TestMethod]
    public void WriteAddresses_OctetsThatAreNotACompleteAddress_AreIgnored()
    {
        Assert.HasCount(1, DnsMessage.Parse(Addresses(Request(), H.Hex("C0000201 C00002"), 4)).Answers);
        Assert.IsEmpty(DnsMessage.Parse(Addresses(Request(), H.Hex("C00002"), 4)).Answers);
        Assert.HasCount(1, DnsMessage.Parse(Addresses(Request(), new byte[31], 16)).Answers);
    }

    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(5)]
    [DataRow(8)]
    [DataRow(15)]
    [DataRow(32)]
    [DataRow(-4)]
    public void WriteAddresses_AddressLengthOtherThan4Or16_Throws(int addressLength)
    {
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => DnsResponses.WriteAddresses(Request(), new byte[512], new byte[32], addressLength, 60));
    }

    [TestMethod]
    public void WriteAddresses_RequestWithoutAReadableQuestion_GivesZero()
    {
        byte[] buffer = new byte[512];
        byte[] address = [192, 0, 2, 1];
        Assert.AreEqual(0, DnsResponses.WriteAddresses([], buffer, address, 4, 60));
        Assert.AreEqual(0, DnsResponses.WriteAddresses(new byte[11], buffer, address, 4, 60));
        Assert.AreEqual(0, DnsResponses.WriteAddresses(H.Hex("1234 0100 0000 0000 0000 0000"), buffer, address, 4, 60), "No question.");
        Assert.AreEqual(0, DnsResponses.WriteAddresses(H.Hex("1234 0100 0001 0000 0000 0000"), buffer, address, 4, 60), "The question is missing.");
        Assert.AreEqual(0, DnsResponses.WriteAddresses(H.Hex("1234 0100 0001 0000 0000 0000 C00C 0001 0001"), buffer, address, 4, 60), "A pointer loop.");
        Assert.AreEqual(0, DnsResponses.WriteAddresses(Request().AsSpan(0, Request().Length - 1), buffer, address, 4, 60), "Cut off.");
    }

    [TestMethod]
    public void WriteAddresses_HeaderBitsAndFlags()
    {
        byte[] response = Addresses(Request(0x0110), H.Hex("C0000201"), 4, flags: DnsHeaderFlags.AuthoritativeAnswer);
        // QR, AA, RD and CD from the request.
        Assert.AreEqual((ushort)0x8510, M.Header(response).RawFlags);
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void WriteAddresses_RequestWithEdns_GetsAnOptRecordAfterTheAnswers(bool dnssecOk)
    {
        byte[] response = Addresses(Request(edns: true, dnssecOk: dnssecOk), H.Hex("C0000201"), 4);
        DnsMessage message = DnsMessage.Parse(response);
        Assert.HasCount(1, message.Answers);
        Assert.IsNotNull(message.Edns);
        Assert.AreEqual(dnssecOk, message.Edns.DnssecOk);
        Assert.AreEqual(DnsEdns.DefaultUdpPayloadSize, message.Edns.UdpPayloadSize);
        H.AssertBytes(H.Cat(H.Hex("00 0029 04D0"), H.Hex(dnssecOk ? "00008000" : "00000000"), H.Hex("0000")), response.AsSpan(response.Length - 11));
    }

    [TestMethod]
    public void WriteAddresses_AnswersThatDoNotFit_AreLeftOutWithTheTcBit_AndTheOptRecordStays()
    {
        byte[] addresses = new byte[4 * 100];
        for (int i = 0; i < 100; i++) addresses[4 * i + 3] = (byte)i;
        byte[] request = Request(edns: true, dnssecOk: true);

        // Header, question, and OPT record are 56 octets; an answer is 16 octets.
        int fixedLength = DnsHeader.Size + s_question.Length + 11;
        byte[] response = Addresses(request, addresses, 4, size: fixedLength + 16 * 5 + 15);
        DnsMessage message = DnsMessage.Parse(response);
        Assert.HasCount(5, message.Answers);
        Assert.IsTrue(message.IsTruncated);
        Assert.IsNotNull(message.Edns);
        Assert.IsTrue(message.Edns.DnssecOk);
        Assert.HasCount(fixedLength + 16 * 5, response);
        Assert.AreEqual("0.0.0.4", message.Answers[4].Data.ToString());

        // All 100 fit a larger buffer, and then the TC bit is not set.
        message = DnsMessage.Parse(Addresses(request, addresses, 4, size: 4096));
        Assert.HasCount(100, message.Answers);
        Assert.IsFalse(message.IsTruncated);
    }

    [TestMethod]
    public void WriteAddresses_KeepsTheLetterCaseOfTheQuestion()
    {
        byte[] request = Request(name: "wWw.ExAmPlE.cOm");
        byte[] response = Addresses(request, H.Hex("C0000201"), 4);
        H.AssertBytes(request.AsSpan(DnsHeader.Size), response.AsSpan(DnsHeader.Size, request.Length - DnsHeader.Size));
    }

    [TestMethod]
    public void WriteAddresses_CompressedQuestionName_IsExpanded()
    {
        // A second question that points to the first is unusual but valid; the response uses the first question.
        byte[] request = H.Cat(H.Hex("1234 0100 0001 0000 0000 0000"), H.Wire("example.com"), H.Hex("0001 0001"));
        DnsMessage message = DnsMessage.Parse(Addresses(request, H.Hex("C0000201"), 4));
        Assert.AreEqual("example.com", message.Answers[0].Name.ToString());
    }

    // ---- TruncateForUdp ----

    private static byte[] Truncate(byte[] response, int maxLength)
    {
        byte[] buffer = (byte[])response.Clone();
        int length = DnsResponses.TruncateForUdp(buffer, buffer.Length, maxLength);
        return buffer.AsSpan(0, length).ToArray();
    }

    [TestMethod]
    public void TruncateForUdp_ResponseThatFits_IsNotChanged()
    {
        byte[] response = DnsMessageTests.FullResponse().ToArray();
        H.AssertBytes(response, Truncate(response, response.Length));
        H.AssertBytes(response, Truncate(response, response.Length + 1));
        H.AssertBytes(response, Truncate(response, 65535));
        H.AssertBytes(response, Truncate(response, int.MaxValue));
    }

    [TestMethod]
    public void TruncateForUdp_ResponseThatIsTooLong_IsCutToHeaderAndQuestionWithTheTcBit()
    {
        DnsMessage full = DnsMessageTests.FullResponse();
        byte[] response = full.ToArray();
        int questionEnd = DnsHeader.Size + s_question.Length;

        foreach (int max in new[] { response.Length - 1, 512 - 300, questionEnd + 1, questionEnd })
        {
            byte[] truncated = Truncate(response, max);
            Assert.HasCount(questionEnd, truncated, $"Limit {max}.");
            DnsMessage message = DnsMessage.Parse(truncated);
            Assert.IsTrue(message.IsTruncated);
            Assert.AreEqual(full.Id, message.Id);
            Assert.AreEqual(full.Flags | DnsHeaderFlags.Truncated, message.Flags);
            Assert.HasCount(1, message.Questions);
            Assert.AreEqual(full.Questions[0], message.Questions[0]);
            Assert.IsEmpty(message.Answers);
            Assert.IsEmpty(message.Authorities);
            Assert.IsEmpty(message.Additionals);
            Assert.IsNull(message.Edns);
        }
    }

    [TestMethod]
    [DataRow(0)]
    [DataRow(-1)]
    [DataRow(11)]
    [DataRow(12)]
    [DataRow(13)]
    [DataRow(32, DisplayName = "One octet less than header and question")]
    public void TruncateForUdp_LimitBelowHeaderAndQuestion_LeavesTheHeader(int max)
    {
        byte[] response = DnsMessageTests.FullResponse().ToArray();
        Assert.AreEqual(33, DnsHeader.Size + s_question.Length);
        byte[] truncated = Truncate(response, max);
        // The identifier of the full response is C0DE; its flags with the TC bit are 87A0.
        H.AssertBytes(H.Hex("C0DE 87A0 0000 0000 0000 0000"), truncated);
    }

    [TestMethod]
    public void TruncateForUdp_LengthBelowAHeader_IsReturnedAsItIs()
    {
        byte[] buffer = new byte[11];
        Assert.AreEqual(11, DnsResponses.TruncateForUdp(buffer, 11, 5));
        Assert.AreEqual(0, DnsResponses.TruncateForUdp([], 0, 0));
        Assert.AreEqual(0, DnsResponses.TruncateForUdp(new byte[20], 0, -1));
    }

    [TestMethod]
    public void TruncateForUdp_UsesTheLengthAndNotTheBufferSize()
    {
        byte[] response = DnsMessageTests.FullResponse().ToArray();
        byte[] buffer = new byte[4096];
        response.CopyTo(buffer, 0);
        Assert.AreEqual(response.Length, DnsResponses.TruncateForUdp(buffer, response.Length, response.Length));
        Assert.AreEqual(33, DnsResponses.TruncateForUdp(buffer, response.Length, 100));
        Assert.IsTrue(DnsMessage.Parse(buffer.AsSpan(0, 33)).IsTruncated);
    }

    [TestMethod]
    public void TruncateForUdp_MalformedQuestion_LeavesTheHeader()
    {
        byte[] response = H.Cat(H.Hex("1234 8180 0001 0001 0000 0000 C00C 0001 0001"), new byte[100]);
        H.AssertBytes(H.Hex("1234 8380 0000 0000 0000 0000"), Truncate(response, 50));
    }

    [TestMethod]
    public void TruncateForUdp_AllQuestionsAreKept()
    {
        byte[] response = M.Build((ref DnsMessageWriter w) =>
        {
            w.TryAddQuestion(DnsName.Parse("a.example.com"), DnsRecordType.A);
            w.TryAddQuestion(DnsName.Parse("b.example.com"), DnsRecordType.A);
            for (int i = 0; i < 20; i++) w.TryAddRecord(DnsSection.Answer, DnsRecord.Parse($"a.example.com. 60 IN A 192.0.2.{i}"));
        });
        DnsMessage message = DnsMessage.Parse(Truncate(response, 100));
        Assert.HasCount(2, message.Questions);
        Assert.AreEqual("b.example.com", message.Questions[1].Name.ToString());
        Assert.IsTrue(message.IsTruncated);
        Assert.IsEmpty(message.Answers);
    }

    [TestMethod]
    [DataRow("C000", DisplayName = "A pointer to the identifier")]
    [DataRow("C002", DisplayName = "A pointer to the flags")]
    [DataRow("C006", DisplayName = "A pointer to the answer count")]
    [DataRow("0161 C006", DisplayName = "A label and a pointer to the answer count")]
    public void TruncateForUdp_QuestionNameThatDependsOnOctetsThatChange_NeverGivesAMalformedMessage(string name)
    {
        // A response from the network can have a question name that points into the header. The header changes when the
        // response is truncated (the counts are cleared, the TC bit is set), and the name can run on into the records that
        // are cut off. The result is well formed in every case: with the question if it can still be read, or without it.
        for (int id = 0; id < 0x10000; id += 0x0101)
        {
            for (int answers = 0; answers < 70; answers += 3)
            {
                byte[] response = H.Cat(H.Hex("0000 8180 0001 0000 0000 0000"), H.Hex(name), H.Hex("0001 0001"), new byte[80]);
                BinaryPrimitives.WriteUInt16BigEndian(response, (ushort)id);
                BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(6), (ushort)answers);
                foreach (int max in new[] { 12, 20, 40, 97 })
                {
                    byte[] truncated = Truncate(response, max);
                    Assert.IsTrue(DnsMessage.TryParse(truncated, out DnsMessage? message), $"Identifier {id:X4}, {answers} answers, limit {max}: {H.Hex(truncated)}");
                    Assert.IsTrue(message.IsTruncated);
                    Assert.AreEqual((ushort)id, message.Id);
                    Assert.IsLessThanOrEqualTo(Math.Max(max, DnsHeader.Size), truncated.Length);
                    Assert.IsEmpty(message.Answers);
                }
            }
        }
    }

    // ---- DnsMessageInfo.TryGetEdnsPayloadSize ----

    [TestMethod]
    public void TryGetEdnsPayloadSize_GivesTheSizeAndItsOffset()
    {
        byte[] request = Request(edns: true);
        Assert.IsTrue(DnsMessageInfo.TryGetEdnsPayloadSize(request, out ushort size, out int offset));
        Assert.AreEqual((ushort)4096, size);
        // Header, question, the root owner (1 octet), and the type (2 octets).
        Assert.AreEqual(DnsHeader.Size + s_question.Length + 3, offset);
        Assert.AreEqual((ushort)4096, BinaryPrimitives.ReadUInt16BigEndian(request.AsSpan(offset)));

        // A forwarder changes the size in place.
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(offset), 1232);
        Assert.IsTrue(DnsMessageInfo.TryGetEdns(request, out DnsEdnsView edns));
        Assert.AreEqual((ushort)1232, edns.UdpPayloadSize);
        Assert.AreEqual(1232, DnsMessageInfo.GetMaxUdpResponseSize(request));
        Assert.AreEqual((ushort)1232, DnsMessage.Parse(request).Edns!.UdpPayloadSize);
        Assert.IsTrue(DnsMessageInfo.TryGetEdnsPayloadSize(request, out size, out int again));
        Assert.AreEqual((ushort)1232, size);
        Assert.AreEqual(offset, again);
    }

    [TestMethod]
    public void TryGetEdnsPayloadSize_WithoutAnOptRecord_IsFalse()
    {
        Assert.IsFalse(DnsMessageInfo.TryGetEdnsPayloadSize(Request(), out ushort size, out int offset));
        Assert.AreEqual((ushort)0, size);
        Assert.AreEqual(0, offset);
        Assert.IsFalse(DnsMessageInfo.TryGetEdnsPayloadSize([], out _, out _));
        Assert.IsFalse(DnsMessageInfo.TryGetEdnsPayloadSize(new byte[11], out _, out _));
        Assert.IsFalse(DnsMessageInfo.TryGetEdnsPayloadSize(new byte[12], out _, out _));

        // A full response without EDNS.
        DnsMessage message = DnsMessageTests.FullResponse();
        message.Edns = null;
        Assert.IsFalse(DnsMessageInfo.TryGetEdnsPayloadSize(message.ToArray(), out _, out _));
    }

    [TestMethod]
    public void TryGetEdnsPayloadSize_OptRecordAfterOtherRecords_AndWithACompressedOwner()
    {
        byte[] response = DnsMessageTests.FullResponse().ToArray();
        Assert.IsTrue(DnsMessageInfo.TryGetEdnsPayloadSize(response, out ushort size, out int offset));
        Assert.AreEqual((ushort)4096, size);
        Assert.AreEqual((ushort)4096, BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(offset)));
        Assert.AreEqual((ushort)41, BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(offset - 2)), "The type field is before the class field.");

        // An OPT record that is not the last record, and one whose owner is a pointer to a root name.
        byte[] message = M.Build((ref DnsMessageWriter w) =>
        {
            w.TryAddQuestion(DnsName.Root, DnsRecordType.NS);
            w.TryAddOpt(1400);
            w.TryAddRecord(DnsSection.Additional, DnsName.Parse("a.example"), DnsRecordType.A, DnsClass.IN, 1, [1, 2, 3, 4]);
        });
        Assert.IsTrue(DnsMessageInfo.TryGetEdnsPayloadSize(message, out size, out offset));
        Assert.AreEqual((ushort)1400, size);
        Assert.AreEqual(DnsHeader.Size + 5 + 3, offset);

        byte[] pointer = H.Hex("1234 0100 0001 0000 0000 0001 00 0002 0001 C00C 0029 0FA0 00000000 0000");
        Assert.IsTrue(DnsMessageInfo.TryGetEdnsPayloadSize(pointer, out size, out offset));
        Assert.AreEqual((ushort)4000, size);
        Assert.AreEqual(DnsHeader.Size + 5 + 4, offset);
    }

    [TestMethod]
    public void TryGetEdnsPayloadSize_OptRecordOutsideTheAdditionalSection_IsIgnored()
    {
        byte[] inAnswer = H.Hex("1234 8180 0000 0001 0000 0000 00 0029 04D0 00000000 0000");
        Assert.IsFalse(DnsMessageInfo.TryGetEdnsPayloadSize(inAnswer, out _, out _));
        byte[] inAuthority = H.Hex("1234 8180 0000 0000 0001 0000 00 0029 04D0 00000000 0000");
        Assert.IsFalse(DnsMessageInfo.TryGetEdnsPayloadSize(inAuthority, out _, out _));
        byte[] inAdditional = H.Hex("1234 8180 0000 0000 0000 0001 00 0029 04D0 00000000 0000");
        Assert.IsTrue(DnsMessageInfo.TryGetEdnsPayloadSize(inAdditional, out ushort size, out int offset));
        Assert.AreEqual((ushort)1232, size);
        Assert.AreEqual(15, offset);
    }

    [TestMethod]
    public void TryGetEdnsPayloadSize_FirstOfTwoOptRecords_AndMalformedMessages()
    {
        byte[] two = H.Hex("1234 8180 0000 0000 0000 0002 00 0029 04D0 00000000 0000 00 0029 1000 00000000 0000");
        Assert.IsTrue(DnsMessageInfo.TryGetEdnsPayloadSize(two, out ushort size, out int offset));
        Assert.AreEqual((ushort)1232, size);
        Assert.AreEqual(15, offset);

        // The record before the OPT record is cut off, or the OPT record itself is.
        byte[] request = Request(edns: true);
        for (int length = 0; length < request.Length; length++)
            Assert.IsFalse(DnsMessageInfo.TryGetEdnsPayloadSize(request.AsSpan(0, length), out _, out _), $"Cut to {length} octets.");
        Assert.IsFalse(DnsMessageInfo.TryGetEdnsPayloadSize(H.Hex("1234 8180 0000 0000 0000 0001 C00C 0029 04D0 00000000 0000"), out _, out _), "The owner is a pointer loop.");
    }
}
