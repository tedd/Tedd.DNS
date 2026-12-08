namespace Tedd.DNS.Core.Tests;

[TestClass]
public sealed class DnsMessageInfoTests
{
    private static DnsMessage Response(string question = "www.example.com", DnsRecordType type = DnsRecordType.A)
    {
        var message = new DnsMessage { Id = 0x1234, IsResponse = true, RecursionDesired = true, RecursionAvailable = true };
        message.Questions.Add(new DnsQuestion(question, type));
        return message;
    }

    // ---- TryGetQuestion ----

    [TestMethod]
    public void TryGetQuestion_ReturnsTheFirstQuestion()
    {
        byte[] message = M.Query("Www.Example.com", DnsRecordType.MX, cls: DnsClass.CH);
        Assert.IsTrue(DnsMessageInfo.TryGetQuestion(message, out DnsQuestionView question));
        Assert.AreEqual(DnsRecordType.MX, question.Type);
        Assert.AreEqual(DnsClass.CH, question.Class);
        Assert.AreEqual("Www.Example.com", question.GetName().ToString());
        Assert.AreEqual(12, question.NameOffset);
    }

    [TestMethod]
    [DataRow("", DisplayName = "empty")]
    [DataRow("0001 0100 0000 0000 0000 0000", DisplayName = "no question")]
    [DataRow("0001 0100 0001 0000 0000 0000 03 6162", DisplayName = "truncated question")]
    [DataRow("0001 0100 0001 0000 0000", DisplayName = "short header")]
    public void TryGetQuestion_NoQuestion_ReturnsFalse(string hex)
    {
        Assert.IsFalse(DnsMessageInfo.TryGetQuestion(H.Hex(hex), out _));
    }

    // ---- TryGetEdns ----

    [TestMethod]
    public void TryGetEdns_NoOpt_ReturnsFalse()
    {
        Assert.IsFalse(DnsMessageInfo.TryGetEdns(M.Query("example.com"), out _));
        DnsMessage message = Response();
        message.Additionals.Add(DnsRecord.Parse("ns.example.com. 60 IN A 192.0.2.1"));
        Assert.IsFalse(DnsMessageInfo.TryGetEdns(message.ToArray(), out _));
        Assert.IsFalse(DnsMessageInfo.TryGetEdns([], out _));
        Assert.IsFalse(DnsMessageInfo.TryGetEdns(new byte[11], out _));
    }

    [TestMethod]
    public void TryGetEdns_FindsOptAfterOtherRecords()
    {
        DnsMessage message = Response();
        message.Answers.Add(DnsRecord.Parse("www.example.com. 60 IN A 192.0.2.1"));
        message.Authorities.Add(DnsRecord.Parse("example.com. 60 IN NS ns.example.com."));
        message.Additionals.Add(DnsRecord.Parse("ns.example.com. 60 IN A 192.0.2.53"));
        message.Edns = new DnsEdns { UdpPayloadSize = 4096, DnssecOk = true, Version = 0 };
        message.Edns.Options.Add(EdnsOption.Nsid("srv1"u8));
        message.Edns.Options.Add(EdnsOption.Padding(3));
        byte[] wire = message.ToArray();

        Assert.IsTrue(DnsMessageInfo.TryGetEdns(wire, out DnsEdnsView edns));
        Assert.AreEqual((ushort)4096, edns.UdpPayloadSize);
        Assert.IsTrue(edns.DnssecOk);
        Assert.AreEqual((byte)0, edns.Version);
        Assert.AreEqual((byte)0, edns.ExtendedRCode);
        Assert.AreEqual((ushort)0x8000, edns.Flags);
        H.AssertBytes(H.Hex("0003 0004 73727631  000C 0003 000000"), edns.Options);
        Assert.IsTrue(edns.TryGetOption(EdnsOptionCode.Nsid, out ReadOnlySpan<byte> nsid));
        H.AssertBytes("srv1"u8, nsid);
        Assert.IsTrue(edns.TryGetOption(EdnsOptionCode.Padding, out ReadOnlySpan<byte> padding));
        Assert.AreEqual(3, padding.Length);
        Assert.IsFalse(edns.TryGetOption(EdnsOptionCode.Cookie, out _));
    }

    [TestMethod]
    public void TryGetEdns_OptOutsideTheAdditionalSection_IsIgnored()
    {
        // The only OPT record is in the answer section.
        byte[] message = H.Hex("0001 8000 0000 0001 0000 0000  00 0029 1000 00000000 0000");
        Assert.IsFalse(DnsMessageInfo.TryGetEdns(message, out _));
        Assert.AreEqual(512, DnsMessageInfo.GetMaxUdpResponseSize(message));
        // An OPT record in the answer section and a different one in the additional section.
        message = H.Hex("0001 8000 0000 0001 0000 0001  00 0029 1000 00000000 0000  00 0029 0800 00000000 0000");
        Assert.IsTrue(DnsMessageInfo.TryGetEdns(message, out DnsEdnsView edns));
        Assert.AreEqual((ushort)2048, edns.UdpPayloadSize);
    }

    [TestMethod]
    public void TryGetEdns_MalformedBeforeTheOpt_ReturnsFalse()
    {
        byte[] message = H.Hex("0001 8000 0000 0001 0000 0001  00 0001 0001 00000000 0009 01020304  00 0029 1000 00000000 0000");
        Assert.IsFalse(DnsMessageInfo.TryGetEdns(message, out _));
    }

    [TestMethod]
    public void EdnsView_TryGetOption_ToleratesATruncatedOptionList()
    {
        // The second option claims 16 octets but only 2 follow.
        byte[] options = H.Hex("0003 0002 6869  000A 0010 0102");
        byte[] message = M.Build((ref DnsMessageWriter w) => w.TryAddOpt(1232, options: options));
        Assert.IsTrue(DnsMessageInfo.TryGetEdns(message, out DnsEdnsView edns));
        Assert.IsTrue(edns.TryGetOption(EdnsOptionCode.Nsid, out ReadOnlySpan<byte> nsid));
        H.AssertBytes("hi"u8, nsid);
        Assert.IsFalse(edns.TryGetOption(EdnsOptionCode.Cookie, out _));
        Assert.IsFalse(edns.TryGetOption(EdnsOptionCode.Padding, out _));
        // The object model rejects the same message.
        Assert.IsFalse(DnsMessage.TryParse(message, out _));
    }

    [TestMethod]
    public void EdnsView_TryGetOption_EmptyValue_And_FirstOfDuplicates()
    {
        byte[] options = H.Hex("000B 0000  0003 0001 41  0003 0001 42  00");
        byte[] message = M.Build((ref DnsMessageWriter w) => w.TryAddOpt(1232, options: options));
        Assert.IsTrue(DnsMessageInfo.TryGetEdns(message, out DnsEdnsView edns));
        Assert.IsTrue(edns.TryGetOption(EdnsOptionCode.TcpKeepalive, out ReadOnlySpan<byte> keepalive));
        Assert.AreEqual(0, keepalive.Length);
        Assert.IsTrue(edns.TryGetOption(EdnsOptionCode.Nsid, out ReadOnlySpan<byte> nsid));
        H.AssertBytes("A"u8, nsid);
    }

    // ---- GetMaxUdpResponseSize ----

    [TestMethod]
    [DataRow(-1, 512, DisplayName = "no EDNS")]
    [DataRow(4096, 4096)]
    [DataRow(1232, 1232)]
    [DataRow(512, 512)]
    [DataRow(511, 512, DisplayName = "below the classic size")]
    [DataRow(0, 512, DisplayName = "zero")]
    [DataRow(65535, 65535)]
    public void GetMaxUdpResponseSize(int payloadSize, int expected)
    {
        byte[] request = M.Build((ref DnsMessageWriter w) =>
        {
            w.TryAddQuestion(DnsName.Parse("example.com"), DnsRecordType.A);
            if (payloadSize >= 0) w.TryAddOpt((ushort)payloadSize);
        }, rawFlags: 0x0100);
        Assert.AreEqual(expected, DnsMessageInfo.GetMaxUdpResponseSize(request));
    }

    [TestMethod]
    public void GetMaxUdpResponseSize_Garbage_Is512()
    {
        Assert.AreEqual(512, DnsMessageInfo.GetMaxUdpResponseSize([]));
        Assert.AreEqual(512, DnsMessageInfo.GetMaxUdpResponseSize(new byte[5]));
        Assert.AreEqual(512, DnsMessageInfo.GetMaxUdpResponseSize(H.Hex("0001 0000 0001 0000 0000 0001 FF")));
        Assert.AreEqual(DnsMessageInfo.ClassicUdpSize, DnsMessageInfo.GetMaxUdpResponseSize(new byte[12]));
    }

    // ---- GetResponseCode ----

    [TestMethod]
    [DataRow(DnsResponseCode.NoError)]
    [DataRow(DnsResponseCode.FormatError)]
    [DataRow(DnsResponseCode.ServerFailure)]
    [DataRow(DnsResponseCode.NameError)]
    [DataRow(DnsResponseCode.Refused)]
    [DataRow(DnsResponseCode.NotZone)]
    [DataRow((DnsResponseCode)15)]
    public void GetResponseCode_HeaderOnly(DnsResponseCode code)
    {
        var header = new DnsHeader { Id = 1, Flags = DnsHeaderFlags.Response, ResponseCode = code };
        byte[] message = M.Build((ref DnsMessageWriter w) => { }, rawFlags: header.RawFlags);
        Assert.AreEqual(code, DnsMessageInfo.GetResponseCode(message));
        // An OPT record without an extended code does not change it.
        message = M.Build((ref DnsMessageWriter w) => w.TryAddOpt(1232), rawFlags: header.RawFlags);
        Assert.AreEqual(code, DnsMessageInfo.GetResponseCode(message));
    }

    [TestMethod]
    [DataRow(DnsResponseCode.BadVersion, 0, 1)]
    [DataRow(DnsResponseCode.BadKey, 1, 1)]
    [DataRow(DnsResponseCode.BadCookie, 7, 1)]
    [DataRow((DnsResponseCode)4095, 15, 255)]
    [DataRow((DnsResponseCode)0x123, 3, 0x12)]
    public void GetResponseCode_Extended(DnsResponseCode code, int low, int high)
    {
        var header = new DnsHeader { Id = 1, Flags = DnsHeaderFlags.Response, ResponseCode = (DnsResponseCode)low };
        byte[] message = M.Build((ref DnsMessageWriter w) =>
        {
            w.TryAddQuestion(DnsName.Parse("example.com"), DnsRecordType.A);
            w.TryAddAddress(DnsSection.Answer, H.Wire("example.com"), 1, [1, 2, 3, 4]);
            w.TryAddOpt(1232, extendedRCode: (byte)high);
        }, rawFlags: header.RawFlags);
        Assert.AreEqual(code, DnsMessageInfo.GetResponseCode(message));
        Assert.AreEqual((DnsResponseCode)low, M.Header(message).ResponseCode);
    }

    [TestMethod]
    public void GetResponseCode_ShortBuffer_IsFormatError()
    {
        Assert.AreEqual(DnsResponseCode.FormatError, DnsMessageInfo.GetResponseCode([]));
        Assert.AreEqual(DnsResponseCode.FormatError, DnsMessageInfo.GetResponseCode(new byte[11]));
    }

    [TestMethod]
    public void GetResponseCode_AdditionalCountWithoutOpt_UsesTheHeader()
    {
        byte[] message = H.Hex("0001 8003 0000 0000 0000 0001");
        Assert.AreEqual(DnsResponseCode.NameError, DnsMessageInfo.GetResponseCode(message));
    }

    // ---- GetMinimumTtl ----

    [TestMethod]
    public void GetMinimumTtl_LowestOfAnswerAndAuthority()
    {
        DnsMessage message = Response();
        message.Answers.Add(DnsRecord.Parse("www.example.com. 300 IN A 192.0.2.1"));
        message.Answers.Add(DnsRecord.Parse("www.example.com. 120 IN A 192.0.2.2"));
        message.Authorities.Add(DnsRecord.Parse("example.com. 600 IN NS ns.example.com."));
        Assert.AreEqual(120u, DnsMessageInfo.GetMinimumTtl(message.ToArray()));
        message.Authorities.Add(DnsRecord.Parse("example.com. 45 IN NS ns2.example.com."));
        Assert.AreEqual(45u, DnsMessageInfo.GetMinimumTtl(message.ToArray()));
    }

    [TestMethod]
    public void GetMinimumTtl_IgnoresAdditionalAndOpt()
    {
        DnsMessage message = Response();
        message.Answers.Add(DnsRecord.Parse("www.example.com. 300 IN A 192.0.2.1"));
        message.Additionals.Add(DnsRecord.Parse("ns.example.com. 5 IN A 192.0.2.53"));
        message.Edns = new DnsEdns();
        Assert.AreEqual(300u, DnsMessageInfo.GetMinimumTtl(message.ToArray()));
    }

    [TestMethod]
    public void GetMinimumTtl_LimitedToMaximum()
    {
        DnsMessage message = Response();
        message.Answers.Add(DnsRecord.Parse("www.example.com. 604800 IN A 192.0.2.1"));
        byte[] wire = message.ToArray();
        Assert.AreEqual(86400u, DnsMessageInfo.GetMinimumTtl(wire));
        Assert.AreEqual(30u, DnsMessageInfo.GetMinimumTtl(wire, maximum: 30));
        Assert.AreEqual(604800u, DnsMessageInfo.GetMinimumTtl(wire, maximum: uint.MaxValue));
        Assert.AreEqual(0u, DnsMessageInfo.GetMinimumTtl(wire, maximum: 0));
    }

    [TestMethod]
    public void GetMinimumTtl_ZeroTtl()
    {
        DnsMessage message = Response();
        message.Answers.Add(DnsRecord.Parse("www.example.com. 300 IN A 192.0.2.1"));
        message.Answers.Add(DnsRecord.Parse("www.example.com. 0 IN A 192.0.2.2"));
        Assert.AreEqual(0u, DnsMessageInfo.GetMinimumTtl(message.ToArray()));
    }

    [TestMethod]
    public void GetMinimumTtl_NoRecords_IsZero()
    {
        Assert.AreEqual(0u, DnsMessageInfo.GetMinimumTtl(M.Query("example.com")));
        Assert.AreEqual(0u, DnsMessageInfo.GetMinimumTtl([]));
        Assert.AreEqual(0u, DnsMessageInfo.GetMinimumTtl(new byte[11]));
        DnsMessage onlyAdditional = Response();
        onlyAdditional.Additionals.Add(DnsRecord.Parse("ns.example.com. 5 IN A 192.0.2.53"));
        onlyAdditional.Edns = new DnsEdns();
        Assert.AreEqual(0u, DnsMessageInfo.GetMinimumTtl(onlyAdditional.ToArray()));
    }

    [TestMethod]
    [DataRow(3600u, 300u, 300u, DisplayName = "SOA minimum below its TTL")]
    [DataRow(120u, 300u, 120u, DisplayName = "SOA TTL below its minimum")]
    [DataRow(900u, 900u, 900u, DisplayName = "equal")]
    [DataRow(3600u, 0u, 0u, DisplayName = "minimum of zero")]
    public void GetMinimumTtl_NegativeResponse_UsesSoaMinimum(uint soaTtl, uint soaMinimum, uint expected)
    {
        DnsMessage message = Response("nonexistent.example.com");
        message.ResponseCode = DnsResponseCode.NameError;
        message.Authorities.Add(DnsRecord.Parse($"example.com. {soaTtl} IN SOA ns1.example.com. hostmaster.example.com. 2024010101 7200 3600 1209600 {soaMinimum}"));
        byte[] wire = message.ToArray();
        Assert.AreEqual(expected, DnsMessageInfo.GetMinimumTtl(wire));
        Assert.AreEqual(DnsResponseCode.NameError, DnsMessageInfo.GetResponseCode(wire));
        // The same for NODATA: NOERROR with an SOA in the authority section.
        message.ResponseCode = DnsResponseCode.NoError;
        Assert.AreEqual(expected, DnsMessageInfo.GetMinimumTtl(message.ToArray()));
    }

    [TestMethod]
    public void GetMinimumTtl_SoaInTheAnswerSection_UsesItsTtl()
    {
        DnsMessage message = Response("example.com", DnsRecordType.SOA);
        message.Answers.Add(DnsRecord.Parse("example.com. 3600 IN SOA ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 60"));
        Assert.AreEqual(3600u, DnsMessageInfo.GetMinimumTtl(message.ToArray()));
    }

    [TestMethod]
    public void GetMinimumTtl_ShortSoaData_DoesNotThrow()
    {
        // An SOA record in the authority section with 3 octets of data.
        byte[] message = H.Hex("0001 8003 0000 0000 0001 0000  00 0006 0001 00000078 0003 000000");
        Assert.AreEqual(120u, DnsMessageInfo.GetMinimumTtl(message));
    }

    // ---- IsResponseTo ----

    private static byte[] ResponseTo(byte[] query, Action<DnsMessage>? change = null)
    {
        DnsMessage response = DnsMessage.CreateResponse(DnsMessage.Parse(query));
        response.Answers.Add(new DnsRecord(response.Questions[0].Name, 60, new ARecordData(System.Net.IPAddress.Loopback)));
        change?.Invoke(response);
        return response.ToArray();
    }

    [TestMethod]
    public void IsResponseTo_MatchingResponse()
    {
        byte[] query = M.Query("www.example.com");
        Assert.IsTrue(DnsMessageInfo.IsResponseTo(query, ResponseTo(query)));
    }

    [TestMethod]
    public void IsResponseTo_IdMismatch()
    {
        byte[] query = M.Query("www.example.com", id: 0x1111);
        byte[] response = ResponseTo(query, r => r.Id = 0x1112);
        Assert.IsFalse(DnsMessageInfo.IsResponseTo(query, response));
    }

    [TestMethod]
    public void IsResponseTo_NotAResponse()
    {
        byte[] query = M.Query("www.example.com");
        Assert.IsFalse(DnsMessageInfo.IsResponseTo(query, query), "A query is not a response to itself.");
        Assert.IsFalse(DnsMessageInfo.IsResponseTo(query, ResponseTo(query, r => r.IsResponse = false)));
    }

    [TestMethod]
    [DataRow("www.example.org", DisplayName = "different name, same length")]
    [DataRow("www.example.com.au", DisplayName = "longer name")]
    [DataRow("example.com", DisplayName = "parent name")]
    [DataRow("wwx.example.com", DisplayName = "one letter differs")]
    [DataRow(".", DisplayName = "root")]
    public void IsResponseTo_QuestionNameMismatch(string other)
    {
        byte[] query = M.Query("www.example.com");
        byte[] response = ResponseTo(query, r => r.Questions[0] = r.Questions[0] with { Name = other });
        Assert.IsFalse(DnsMessageInfo.IsResponseTo(query, response));
    }

    [TestMethod]
    public void IsResponseTo_QuestionTypeOrClassMismatch()
    {
        byte[] query = M.Query("www.example.com", DnsRecordType.A);
        Assert.IsFalse(DnsMessageInfo.IsResponseTo(query, ResponseTo(query, r => r.Questions[0] = r.Questions[0] with { Type = DnsRecordType.AAAA })));
        Assert.IsFalse(DnsMessageInfo.IsResponseTo(query, ResponseTo(query, r => r.Questions[0] = r.Questions[0] with { Class = DnsClass.CH })));
    }

    [TestMethod]
    [DataRow("WWW.EXAMPLE.COM")]
    [DataRow("wWw.eXaMpLe.CoM")]
    [DataRow("www.example.com")]
    public void IsResponseTo_CaseDifference_IsAccepted(string responseName)
    {
        byte[] query = M.Query("www.Example.com");
        byte[] response = ResponseTo(query, r => r.Questions[0] = r.Questions[0] with { Name = responseName });
        Assert.IsTrue(DnsMessageInfo.IsResponseTo(query, response));
    }

    [TestMethod]
    public void IsResponseTo_ResponseWithoutQuestion_IsAcceptedOnTheId()
    {
        byte[] query = M.Query("www.example.com", id: 0x2222);
        byte[] response = M.Build((ref DnsMessageWriter w) => { }, id: 0x2222, rawFlags: 0x8002);
        Assert.IsTrue(DnsMessageInfo.IsResponseTo(query, response));
        byte[] otherId = M.Build((ref DnsMessageWriter w) => { }, id: 0x2223, rawFlags: 0x8002);
        Assert.IsFalse(DnsMessageInfo.IsResponseTo(query, otherId));
    }

    [TestMethod]
    public void IsResponseTo_HandBuiltResponse_WithDifferentCase()
    {
        byte[] query = M.Query("example.com", id: 0x3333);
        byte[] response = H.Cat(H.Hex("3333 8000 0001 0000 0000 0000"), H.Wire("EXAMPLE.com"), H.Hex("0001 0001"));
        Assert.IsTrue(DnsMessageInfo.IsResponseTo(query, response));
        // The comparison covers the label structure, not only the octets.
        byte[] other = H.Cat(H.Hex("3333 8000 0001 0000 0000 0000"), H.Hex("0B 6578616D706C652E636F6D 00"), H.Hex("0001 0001"));
        Assert.IsFalse(DnsMessageInfo.IsResponseTo(query, other));
    }

    [TestMethod]
    [DataRow("", DisplayName = "empty")]
    [DataRow("1234 8180 0001", DisplayName = "short header")]
    [DataRow("1234 8180 0001 0000 0000 0000", DisplayName = "question count without question")]
    [DataRow("1234 8180 0001 0000 0000 0000 03777777", DisplayName = "question name truncated")]
    [DataRow("1234 8180 0001 0000 0000 0000 03777777 076578616D706C65 03636F6D 00 0001", DisplayName = "question fixed part truncated")]
    [DataRow("1234 8180 0001 0000 0000 0000 C00C 0001 0001", DisplayName = "question name is a pointer loop")]
    [DataRow("1234 8180 0001 0000 0000 0000 41 0001 0001", DisplayName = "reserved label type")]
    public void IsResponseTo_MalformedResponse_ReturnsFalse(string hex)
    {
        byte[] query = M.Query("www.example.com", id: 0x1234);
        byte[] response = H.Hex(hex);
        Assert.IsFalse(DnsMessageInfo.IsResponseTo(query, response));
        // The other way round: a malformed query never matches a valid response.
        if (response.Length >= 12 && response[5] == 1)
            Assert.IsFalse(DnsMessageInfo.IsResponseTo(response, ResponseTo(query)));
    }

    [TestMethod]
    public void IsResponseTo_ShortQuery_ReturnsFalse()
    {
        byte[] query = M.Query("www.example.com");
        byte[] response = ResponseTo(query);
        Assert.IsFalse(DnsMessageInfo.IsResponseTo([], response));
        Assert.IsFalse(DnsMessageInfo.IsResponseTo(query.AsSpan(0, 11), response));
    }
}
