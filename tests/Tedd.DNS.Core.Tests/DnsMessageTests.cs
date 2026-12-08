using System.Net;

namespace Tedd.DNS.Core.Tests;

[TestClass]
public sealed class DnsMessageTests
{
    internal static void AssertEquivalent(DnsMessage expected, DnsMessage actual)
    {
        Assert.AreEqual(expected.Id, actual.Id);
        Assert.AreEqual(expected.Flags, actual.Flags);
        Assert.AreEqual(expected.OpCode, actual.OpCode);
        Assert.AreEqual(expected.ResponseCode, actual.ResponseCode);
        Assert.HasCount(expected.Questions.Count, actual.Questions);
        for (int i = 0; i < expected.Questions.Count; i++) Assert.AreEqual(expected.Questions[i], actual.Questions[i]);
        AssertSection(expected.Answers, actual.Answers);
        AssertSection(expected.Authorities, actual.Authorities);
        AssertSection(expected.Additionals, actual.Additionals);
        Assert.AreEqual(expected.Edns is null, actual.Edns is null);
        if (expected.Edns is not null)
        {
            Assert.AreEqual(expected.Edns.UdpPayloadSize, actual.Edns!.UdpPayloadSize);
            Assert.AreEqual(expected.Edns.Version, actual.Edns.Version);
            Assert.AreEqual(expected.Edns.DnssecOk, actual.Edns.DnssecOk);
            Assert.HasCount(expected.Edns.Options.Count, actual.Edns.Options);
            for (int i = 0; i < expected.Edns.Options.Count; i++)
            {
                Assert.AreEqual(expected.Edns.Options[i].Code, actual.Edns.Options[i].Code);
                H.AssertBytes(expected.Edns.Options[i].Data, actual.Edns.Options[i].Data);
            }
        }
    }

    private static void AssertSection(List<DnsRecord> expected, List<DnsRecord> actual)
    {
        Assert.HasCount(expected.Count, actual);
        for (int i = 0; i < expected.Count; i++)
        {
            Assert.AreEqual(expected[i].Name, actual[i].Name);
            Assert.AreEqual(expected[i].Type, actual[i].Type);
            Assert.AreEqual(expected[i].Class, actual[i].Class);
            Assert.AreEqual(expected[i].Ttl, actual[i].Ttl);
            Assert.AreEqual(expected[i].Data, actual[i].Data);
            H.AssertBytes(expected[i].Data.ToArray(), actual[i].Data.ToArray());
        }
    }

    internal static DnsMessage FullResponse()
    {
        var message = new DnsMessage
        {
            Id = 0xC0DE,
            IsResponse = true,
            IsAuthoritative = true,
            RecursionDesired = true,
            RecursionAvailable = true,
            AuthenticData = true,
            OpCode = DnsOpCode.Query,
        };
        message.Questions.Add(new DnsQuestion("www.example.com", DnsRecordType.A));
        message.Answers.Add(DnsRecord.Parse("www.example.com. 300 IN CNAME host.example.com."));
        message.Answers.Add(DnsRecord.Parse("host.example.com. 60 IN A 192.0.2.1"));
        message.Answers.Add(DnsRecord.Parse("host.example.com. 60 IN AAAA 2001:db8::1"));
        message.Answers.Add(DnsRecord.Parse("host.example.com. 60 IN RRSIG A 13 3 60 20300101000000 20200101000000 12345 example.com. AAECAwQFBgcICQoLDA0ODw=="));
        message.Authorities.Add(DnsRecord.Parse("example.com. 86400 IN NS ns1.example.com."));
        message.Authorities.Add(DnsRecord.Parse("example.com. 86400 IN NS ns2.example.com."));
        message.Additionals.Add(DnsRecord.Parse("ns1.example.com. 3600 IN A 192.0.2.53"));
        message.Additionals.Add(DnsRecord.Parse("ns2.example.com. 3600 IN AAAA 2001:db8::53"));
        message.Edns = new DnsEdns { UdpPayloadSize = 4096, DnssecOk = true };
        message.Edns.Options.Add(EdnsOption.Cookie([1, 2, 3, 4, 5, 6, 7, 8], [9, 10, 11, 12, 13, 14, 15, 16]));
        message.Edns.Options.Add(EdnsOption.ClientSubnet(IPAddress.Parse("198.51.100.77"), 24));
        message.Edns.Options.Add(EdnsOption.ExtendedError(18, "blocked by policy"));
        message.Edns.Options.Add(EdnsOption.Nsid("ns1"u8));
        message.Edns.Options.Add(EdnsOption.TcpKeepalive(300));
        message.Edns.Options.Add(EdnsOption.Padding(7));
        return message;
    }

    // ---- Construction ----

    [TestMethod]
    public void CreateQuery_Defaults()
    {
        DnsMessage query = DnsMessage.CreateQuery("example.com", DnsRecordType.MX);
        Assert.IsFalse(query.IsResponse);
        Assert.IsTrue(query.RecursionDesired);
        Assert.AreEqual(DnsHeaderFlags.RecursionDesired, query.Flags);
        Assert.AreEqual(DnsOpCode.Query, query.OpCode);
        Assert.AreEqual(DnsResponseCode.NoError, query.ResponseCode);
        Assert.HasCount(1, query.Questions);
        Assert.AreEqual(new DnsQuestion("example.com", DnsRecordType.MX, DnsClass.IN), query.Questions[0]);
        Assert.IsNotNull(query.Edns);
        Assert.AreEqual((ushort)1232, query.Edns.UdpPayloadSize);
        Assert.AreEqual(DnsEdns.DefaultUdpPayloadSize, query.Edns.UdpPayloadSize);
        Assert.IsFalse(query.Edns.DnssecOk);
        Assert.IsEmpty(query.Answers);
        Assert.IsEmpty(query.Authorities);
        Assert.IsEmpty(query.Additionals);
    }

    [TestMethod]
    public void CreateQuery_Options()
    {
        Assert.IsNull(DnsMessage.CreateQuery("example.com", DnsRecordType.A, edns: false).Edns);
        DnsMessage dnssec = DnsMessage.CreateQuery("example.com", DnsRecordType.A, DnsClass.CH, edns: false, dnssecOk: true);
        Assert.IsNotNull(dnssec.Edns);
        Assert.IsTrue(dnssec.Edns.DnssecOk);
        Assert.AreEqual(DnsClass.CH, dnssec.Questions[0].Class);
    }

    [TestMethod]
    public void CreateQuery_IdsAreRandom()
    {
        var ids = new HashSet<ushort>();
        for (int i = 0; i < 64; i++) ids.Add(DnsMessage.CreateQuery("example.com", DnsRecordType.A).Id);
        Assert.IsGreaterThan(32, ids.Count);
    }

    [TestMethod]
    public void CreateQuery_WireFormat()
    {
        DnsMessage query = DnsMessage.CreateQuery("example.com", DnsRecordType.A, edns: false);
        query.Id = 0x0102;
        H.AssertBytes(H.Hex("0102 0100 0001 0000 0000 0000 076578616D706C65 03636F6D 00 0001 0001"), query.ToArray());
        query.Edns = new DnsEdns();
        H.AssertBytes(H.Hex("0102 0100 0001 0000 0000 0001 076578616D706C65 03636F6D 00 0001 0001  00 0029 04D0 00000000 0000"), query.ToArray());
    }

    [TestMethod]
    [DataRow(DnsHeaderFlags.Response)]
    [DataRow(DnsHeaderFlags.AuthoritativeAnswer)]
    [DataRow(DnsHeaderFlags.Truncated)]
    [DataRow(DnsHeaderFlags.RecursionDesired)]
    [DataRow(DnsHeaderFlags.RecursionAvailable)]
    [DataRow(DnsHeaderFlags.AuthenticData)]
    [DataRow(DnsHeaderFlags.CheckingDisabled)]
    public void FlagProperties_MapToHeaderFlags(DnsHeaderFlags flag)
    {
        var message = new DnsMessage();
        switch (flag)
        {
            case DnsHeaderFlags.Response: message.IsResponse = true; break;
            case DnsHeaderFlags.AuthoritativeAnswer: message.IsAuthoritative = true; break;
            case DnsHeaderFlags.Truncated: message.IsTruncated = true; break;
            case DnsHeaderFlags.RecursionDesired: message.RecursionDesired = true; break;
            case DnsHeaderFlags.RecursionAvailable: message.RecursionAvailable = true; break;
            case DnsHeaderFlags.AuthenticData: message.AuthenticData = true; break;
            case DnsHeaderFlags.CheckingDisabled: message.CheckingDisabled = true; break;
        }
        Assert.AreEqual(flag, message.Flags);
        DnsMessage parsed = DnsMessage.Parse(message.ToArray());
        Assert.AreEqual(flag, parsed.Flags);
        Assert.AreEqual(flag == DnsHeaderFlags.Response, parsed.IsResponse);
        Assert.AreEqual(flag == DnsHeaderFlags.AuthoritativeAnswer, parsed.IsAuthoritative);
        Assert.AreEqual(flag == DnsHeaderFlags.Truncated, parsed.IsTruncated);
        Assert.AreEqual(flag == DnsHeaderFlags.RecursionDesired, parsed.RecursionDesired);
        Assert.AreEqual(flag == DnsHeaderFlags.RecursionAvailable, parsed.RecursionAvailable);
        Assert.AreEqual(flag == DnsHeaderFlags.AuthenticData, parsed.AuthenticData);
        Assert.AreEqual(flag == DnsHeaderFlags.CheckingDisabled, parsed.CheckingDisabled);

        message.Flags = (DnsHeaderFlags)0x87F0;
        switch (flag)
        {
            case DnsHeaderFlags.Response: message.IsResponse = false; break;
            case DnsHeaderFlags.AuthoritativeAnswer: message.IsAuthoritative = false; break;
            case DnsHeaderFlags.Truncated: message.IsTruncated = false; break;
            case DnsHeaderFlags.RecursionDesired: message.RecursionDesired = false; break;
            case DnsHeaderFlags.RecursionAvailable: message.RecursionAvailable = false; break;
            case DnsHeaderFlags.AuthenticData: message.AuthenticData = false; break;
            case DnsHeaderFlags.CheckingDisabled: message.CheckingDisabled = false; break;
        }
        Assert.AreEqual((DnsHeaderFlags)0x87F0 & ~flag, message.Flags);
    }

    // ---- Round trip ----

    [TestMethod]
    [DataRow(true)]
    [DataRow(false)]
    public void RoundTrip_AllSections_AndEdnsOptions(bool compress)
    {
        DnsMessage message = FullResponse();
        byte[] wire = message.ToArray(compress);
        DnsMessage parsed = DnsMessage.Parse(wire);
        AssertEquivalent(message, parsed);
        Assert.HasCount(8, parsed.AllRecords.ToList());
        // A second generation is identical octet for octet.
        H.AssertBytes(wire, parsed.ToArray(compress));

        DnsHeader header = M.Header(wire);
        Assert.AreEqual((ushort)1, header.QuestionCount);
        Assert.AreEqual((ushort)4, header.AnswerCount);
        Assert.AreEqual((ushort)2, header.AuthorityCount);
        Assert.AreEqual((ushort)3, header.AdditionalCount);
    }

    [TestMethod]
    public void RoundTrip_CompressionMakesTheMessageSmaller()
    {
        DnsMessage message = FullResponse();
        Assert.IsLessThan(message.ToArray(compress: false).Length, message.ToArray(compress: true).Length);
    }

    [TestMethod]
    [DataRow(DnsOpCode.Query)]
    [DataRow(DnsOpCode.InverseQuery)]
    [DataRow(DnsOpCode.Status)]
    [DataRow(DnsOpCode.Notify)]
    [DataRow(DnsOpCode.Update)]
    [DataRow(DnsOpCode.StatefulOperations)]
    [DataRow((DnsOpCode)15)]
    public void RoundTrip_OpCode(DnsOpCode opCode)
    {
        var message = new DnsMessage { Id = 9, OpCode = opCode, ResponseCode = DnsResponseCode.NotImplemented, IsResponse = true };
        DnsMessage parsed = DnsMessage.Parse(message.ToArray());
        Assert.AreEqual(opCode, parsed.OpCode);
        Assert.AreEqual(DnsResponseCode.NotImplemented, parsed.ResponseCode);
        Assert.IsTrue(parsed.IsResponse);
        Assert.IsNull(parsed.Edns);
    }

    [TestMethod]
    public void RoundTrip_SeveralQuestions_AndClasses()
    {
        var message = new DnsMessage { Id = 3 };
        message.Questions.Add(new DnsQuestion("a.example", DnsRecordType.A));
        message.Questions.Add(new DnsQuestion("b.a.example", DnsRecordType.TXT, DnsClass.CH));
        message.Questions.Add(new DnsQuestion(DnsName.Root, DnsRecordType.NS, DnsClass.Any));
        message.Answers.Add(new DnsRecord("b.a.example", 1, new TextRecordData("x"), DnsClass.CH));
        message.Answers.Add(new DnsRecord("b.a.example", 2, new UnknownRecordData((DnsRecordType)65280, [1, 2, 3]), (DnsClass)4660));
        DnsMessage parsed = DnsMessage.Parse(message.ToArray());
        AssertEquivalent(message, parsed);
        Assert.AreEqual(DnsClass.CH, parsed.Answers[0].Class);
        Assert.AreEqual((DnsClass)4660, parsed.Answers[1].Class);
    }

    [TestMethod]
    public void RoundTrip_Empty()
    {
        var message = new DnsMessage();
        byte[] wire = message.ToArray();
        H.AssertBytes(new byte[12], wire);
        AssertEquivalent(message, DnsMessage.Parse(wire));
    }

    // ---- EDNS in the object model ----

    [TestMethod]
    public void Parse_OptRecord_BecomesEdns_NotAnAdditionalRecord()
    {
        DnsMessage message = DnsMessage.CreateQuery("example.com", DnsRecordType.A, dnssecOk: true);
        message.Edns!.UdpPayloadSize = 1400;
        message.Edns.Version = 1;
        message.Additionals.Add(DnsRecord.Parse("extra.example. 1 IN A 192.0.2.9"));
        byte[] wire = message.ToArray();
        Assert.AreEqual((ushort)2, M.Header(wire).AdditionalCount);
        // The OPT record is the last record.
        H.AssertBytes(H.Hex("00 0029 0578 00 01 8000 0000"), wire.AsSpan(wire.Length - 11));

        DnsMessage parsed = DnsMessage.Parse(wire);
        Assert.HasCount(1, parsed.Additionals);
        Assert.IsNotNull(parsed.Edns);
        Assert.AreEqual((ushort)1400, parsed.Edns.UdpPayloadSize);
        Assert.AreEqual((byte)1, parsed.Edns.Version);
        Assert.IsTrue(parsed.Edns.DnssecOk);
        Assert.AreEqual((byte)0, parsed.Edns.ExtendedRCode);
        Assert.IsEmpty(parsed.Edns.Options);
    }

    [TestMethod]
    public void Parse_SecondOptRecord_IsIgnored_FirstWins()
    {
        byte[] wire = H.Hex("0001 0000 0000 0000 0000 0002  00 0029 1000 00000000 0000  00 0029 0200 01000000 0000");
        DnsMessage parsed = DnsMessage.Parse(wire);
        Assert.AreEqual((ushort)4096, parsed.Edns!.UdpPayloadSize);
        Assert.AreEqual(DnsResponseCode.NoError, parsed.ResponseCode);
        Assert.IsEmpty(parsed.Additionals);
    }

    [TestMethod]
    public void Parse_OptRecordInTheAnswerSection_IsNotEdns()
    {
        byte[] wire = H.Hex("0001 8000 0000 0001 0000 0000  00 0029 1000 01000000 0000");
        DnsMessage parsed = DnsMessage.Parse(wire);
        Assert.IsNull(parsed.Edns);
        Assert.IsEmpty(parsed.Answers);
        Assert.AreEqual(DnsResponseCode.NoError, parsed.ResponseCode);
    }

    [TestMethod]
    [DataRow("0003 0005 6869", DisplayName = "option length exceeds the data")]
    [DataRow("0003", DisplayName = "option header truncated")]
    [DataRow("0003 0000 00", DisplayName = "one octet after the last option")]
    public void Parse_MalformedEdnsOptions_Throws(string optionsHex)
    {
        byte[] options = H.Hex(optionsHex);
        byte[] wire = M.Build((ref DnsMessageWriter w) => w.TryAddOpt(1232, options: options));
        Assert.ThrowsExactly<DnsFormatException>(() => DnsMessage.Parse(wire));
        Assert.IsFalse(DnsMessage.TryParse(wire, out DnsMessage? message));
        Assert.IsNull(message);
    }

    // ---- Extended response codes ----

    [TestMethod]
    [DataRow(DnsResponseCode.BadVersion, 0x00, 1)]
    [DataRow(DnsResponseCode.BadKey, 0x01, 1)]
    [DataRow(DnsResponseCode.BadCookie, 0x07, 1)]
    [DataRow((DnsResponseCode)4095, 0x0F, 255)]
    [DataRow((DnsResponseCode)0x7A5, 0x05, 0x7A)]
    public void ExtendedRCode_RoundTrip(DnsResponseCode code, int headerBits, int optBits)
    {
        foreach (bool withEdns in new[] { false, true })
        {
            var message = new DnsMessage { Id = 1, IsResponse = true, ResponseCode = code };
            message.Questions.Add(new DnsQuestion("example.com", DnsRecordType.A));
            if (withEdns) message.Edns = new DnsEdns { UdpPayloadSize = 4096 };
            byte[] wire = message.ToArray();

            DnsHeader header = M.Header(wire);
            Assert.AreEqual((DnsResponseCode)headerBits, header.ResponseCode);
            Assert.AreEqual((ushort)1, header.AdditionalCount, "An OPT record must carry the upper bits.");
            Assert.IsTrue(DnsMessageInfo.TryGetEdns(wire, out DnsEdnsView view));
            Assert.AreEqual((byte)optBits, view.ExtendedRCode);
            Assert.AreEqual(code, DnsMessageInfo.GetResponseCode(wire));

            DnsMessage parsed = DnsMessage.Parse(wire);
            Assert.AreEqual(code, parsed.ResponseCode);
            Assert.IsNotNull(parsed.Edns);
            Assert.AreEqual((byte)optBits, parsed.Edns.ExtendedRCode);
            Assert.AreEqual(withEdns ? (ushort)4096 : DnsEdns.DefaultUdpPayloadSize, parsed.Edns.UdpPayloadSize);
            // Serialising the parsed message again gives the same octets.
            H.AssertBytes(wire, parsed.ToArray());
        }
    }

    [TestMethod]
    public void PlainRCode_NeedsNoOptRecord()
    {
        var message = new DnsMessage { Id = 1, IsResponse = true, ResponseCode = DnsResponseCode.Refused };
        byte[] wire = message.ToArray();
        Assert.HasCount(12, wire);
        Assert.AreEqual(DnsResponseCode.Refused, DnsMessage.Parse(wire).ResponseCode);
    }

    [TestMethod]
    public void ChangingTheResponseCode_AfterParse_ReplacesTheExtendedBits()
    {
        var message = new DnsMessage { Id = 1, IsResponse = true, ResponseCode = DnsResponseCode.BadCookie, Edns = new DnsEdns() };
        DnsMessage parsed = DnsMessage.Parse(message.ToArray());
        parsed.ResponseCode = DnsResponseCode.NoError;
        DnsMessage again = DnsMessage.Parse(parsed.ToArray());
        Assert.AreEqual(DnsResponseCode.NoError, again.ResponseCode);
        Assert.AreEqual((byte)0, again.Edns!.ExtendedRCode);
    }

    // ---- CreateResponse ----

    [TestMethod]
    public void CreateResponse_CopiesTheRequestSkeleton()
    {
        DnsMessage request = DnsMessage.CreateQuery("www.example.com", DnsRecordType.AAAA, dnssecOk: true);
        request.Id = 0x4242;
        request.OpCode = DnsOpCode.Query;
        request.CheckingDisabled = true;
        request.AuthenticData = true;
        request.Edns!.UdpPayloadSize = 4096;
        request.Edns.Options.Add(EdnsOption.Cookie([1, 2, 3, 4, 5, 6, 7, 8]));

        DnsMessage response = DnsMessage.CreateResponse(request);
        Assert.AreEqual((ushort)0x4242, response.Id);
        Assert.IsTrue(response.IsResponse);
        Assert.IsTrue(response.RecursionDesired);
        Assert.IsTrue(response.CheckingDisabled);
        Assert.IsFalse(response.AuthenticData);
        Assert.IsFalse(response.IsAuthoritative);
        Assert.IsFalse(response.RecursionAvailable);
        Assert.IsFalse(response.IsTruncated);
        Assert.AreEqual(DnsResponseCode.NoError, response.ResponseCode);
        Assert.HasCount(1, response.Questions);
        Assert.AreEqual(request.Questions[0], response.Questions[0]);
        Assert.IsEmpty(response.Answers);
        Assert.IsNotNull(response.Edns);
        Assert.AreNotSame(request.Edns, response.Edns);
        Assert.IsTrue(response.Edns.DnssecOk);
        Assert.AreEqual(DnsEdns.DefaultUdpPayloadSize, response.Edns.UdpPayloadSize);
        Assert.IsEmpty(response.Edns.Options);

        Assert.IsTrue(DnsMessageInfo.IsResponseTo(request.ToArray(), response.ToArray()));
    }

    [TestMethod]
    public void CreateResponse_WithoutEdns_AndWithResponseCode()
    {
        DnsMessage request = DnsMessage.CreateQuery("www.example.com", DnsRecordType.A, edns: false);
        request.RecursionDesired = false;
        request.OpCode = DnsOpCode.Notify;
        DnsMessage response = DnsMessage.CreateResponse(request, DnsResponseCode.Refused);
        Assert.IsNull(response.Edns);
        Assert.IsFalse(response.RecursionDesired);
        Assert.AreEqual(DnsOpCode.Notify, response.OpCode);
        Assert.AreEqual(DnsResponseCode.Refused, response.ResponseCode);
        Assert.AreEqual(DnsResponseCode.Refused, DnsMessage.Parse(response.ToArray()).ResponseCode);
    }

    [TestMethod]
    public void AddAnswer_UsesTheFirstQuestionName()
    {
        DnsMessage response = DnsMessage.CreateResponse(DnsMessage.CreateQuery("host.example", DnsRecordType.A));
        DnsMessage same = response.AddAnswer(IPAddress.Parse("192.0.2.7")).AddAnswer(IPAddress.Parse("2001:db8::7"), ttl: 5);
        Assert.AreSame(response, same);
        Assert.HasCount(2, response.Answers);
        Assert.AreEqual("host.example.\t300\tIN\tA\t192.0.2.7", response.Answers[0].ToString());
        Assert.AreEqual("host.example.\t5\tIN\tAAAA\t2001:db8::7", response.Answers[1].ToString());
    }

    // ---- Truncation ----

    private static DnsMessage BigResponse(int answers = 60)
    {
        var message = new DnsMessage { Id = 0x7E57, IsResponse = true, RecursionDesired = true, RecursionAvailable = true };
        message.Questions.Add(new DnsQuestion("many.example.com", DnsRecordType.A));
        for (int i = 0; i < answers; i++) message.Answers.Add(new DnsRecord("many.example.com", 60, new ARecordData(new IPAddress(new byte[] { 192, 0, 2, (byte)i }))));
        message.Authorities.Add(DnsRecord.Parse("example.com. 60 IN NS ns1.example.com."));
        message.Additionals.Add(DnsRecord.Parse("ns1.example.com. 60 IN A 192.0.2.53"));
        message.Edns = new DnsEdns { UdpPayloadSize = 1232, DnssecOk = true };
        message.Edns.Options.Add(EdnsOption.Nsid("server-one"u8));
        return message;
    }

    [TestMethod]
    public void Write_SmallBuffer_SetsTc_KeepsOpt_AndTheOutputParses()
    {
        DnsMessage message = BigResponse();
        byte[] full = message.ToArray();
        Assert.IsGreaterThan(512, full.Length);

        byte[] buffer = new byte[512];
        int length = message.Write(buffer);
        Assert.IsLessThanOrEqualTo(512, length);
        Assert.IsFalse(message.IsTruncated, "Write must not change the message object.");

        DnsMessage parsed = DnsMessage.Parse(buffer.AsSpan(0, length));
        Assert.IsTrue(parsed.IsTruncated);
        Assert.HasCount(1, parsed.Questions);
        Assert.IsGreaterThan(10, parsed.Answers.Count);
        Assert.IsLessThan(60, parsed.Answers.Count);
        Assert.IsEmpty(parsed.Authorities);
        Assert.IsEmpty(parsed.Additionals);
        Assert.IsNotNull(parsed.Edns, "The OPT record must survive truncation.");
        Assert.IsTrue(parsed.Edns.DnssecOk);
        Assert.AreEqual((ushort)1232, parsed.Edns.UdpPayloadSize);
        H.AssertBytes("server-one"u8, parsed.Edns.GetOption(EdnsOptionCode.Nsid)!.Data);
        // The kept answers are the first ones, in order.
        for (int i = 0; i < parsed.Answers.Count; i++) Assert.AreEqual(message.Answers[i].ToString(), parsed.Answers[i].ToString());
        // As many answers as possible were kept: one more would not have fit.
        Assert.IsGreaterThan(512 - 16, length);
    }

    [TestMethod]
    public void Write_EveryBufferSize_GivesAParseableMessage()
    {
        DnsMessage message = BigResponse(20);
        byte[] full = message.ToArray();
        int questionEnd = 12 + 18 + 4;
        int optLength = 11 + 4 + 10;
        for (int size = 12; size <= full.Length + 3; size++)
        {
            byte[] buffer = new byte[size];
            int length = message.Write(buffer);
            Assert.IsLessThanOrEqualTo(size, length);
            Assert.IsTrue(DnsMessage.TryParse(buffer.AsSpan(0, length), out DnsMessage? parsed), $"size {size}");
            Assert.AreEqual((ushort)0x7E57, parsed.Id);
            // TC reports a missing question, answer, or authority record. A missing additional record does not set it.
            bool complete = parsed.Questions.Count == 1 && parsed.Answers.Count == 20 && parsed.Authorities.Count == 1;
            Assert.AreEqual(!complete, parsed.IsTruncated, $"size {size}");
            if (size < full.Length) Assert.IsLessThan(22, parsed.Answers.Count + parsed.Authorities.Count + parsed.Additionals.Count, $"size {size}");
            if (size >= questionEnd + optLength)
            {
                Assert.HasCount(1, parsed.Questions, $"size {size}");
                Assert.IsNotNull(parsed.Edns, $"size {size}");
                Assert.HasCount(1, parsed.Edns.Options);
            }
            if (size >= full.Length) H.AssertBytes(full, buffer.AsSpan(0, length));
            // Records are dropped only from the end.
            int kept = parsed.Answers.Count + parsed.Authorities.Count + parsed.Additionals.Count;
            if (parsed.Authorities.Count > 0) Assert.HasCount(20, parsed.Answers);
            if (parsed.Additionals.Count > 0) Assert.HasCount(1, parsed.Authorities);
            Assert.IsLessThanOrEqualTo(22, kept);
        }
    }

    [TestMethod]
    public void Write_OnlyAdditionalDropped_DoesNotSetTc()
    {
        var message = new DnsMessage { Id = 1, IsResponse = true };
        message.Questions.Add(new DnsQuestion("example.com", DnsRecordType.NS));
        message.Answers.Add(DnsRecord.Parse("example.com. 60 IN NS ns1.example.com."));
        message.Additionals.Add(DnsRecord.Parse("ns1.example.com. 60 IN A 192.0.2.53"));
        message.Additionals.Add(DnsRecord.Parse("ns1.example.com. 60 IN AAAA 2001:db8::53"));
        byte[] full = message.ToArray();

        byte[] buffer = new byte[full.Length - 1];
        int length = message.Write(buffer);
        DnsMessage parsed = DnsMessage.Parse(buffer.AsSpan(0, length));
        Assert.IsFalse(parsed.IsTruncated);
        Assert.HasCount(1, parsed.Answers);
        Assert.HasCount(1, parsed.Additionals);
    }

    [TestMethod]
    public void Write_BufferSmallerThanHeader_Throws()
    {
        Assert.ThrowsExactly<ArgumentException>(() => new DnsMessage().Write(new byte[11]));
    }

    [TestMethod]
    public void Write_ReturnsTheSameOctetsAsToArray()
    {
        DnsMessage message = FullResponse();
        byte[] buffer = new byte[2000];
        int length = message.Write(buffer);
        H.AssertBytes(message.ToArray(), buffer.AsSpan(0, length));
        length = message.Write(buffer, compress: false);
        H.AssertBytes(message.ToArray(compress: false), buffer.AsSpan(0, length));
    }

    [TestMethod]
    public void ToArray_MessageOver65535Octets_Throws()
    {
        var message = new DnsMessage { Id = 1, IsResponse = true };
        message.Questions.Add(new DnsQuestion("big.example", DnsRecordType.TXT));
        string text = new('x', 1000);
        for (int i = 0; i < 70; i++) message.Answers.Add(new DnsRecord("big.example", 60, new TextRecordData(text)));
        Assert.ThrowsExactly<InvalidOperationException>(() => message.ToArray());
        // Write still gives a valid, truncated message.
        byte[] buffer = new byte[DnsMessage.MaxLength];
        int length = message.Write(buffer);
        DnsMessage parsed = DnsMessage.Parse(buffer.AsSpan(0, length));
        Assert.IsTrue(parsed.IsTruncated);
        Assert.IsGreaterThan(50, parsed.Answers.Count);
        Assert.IsLessThan(70, parsed.Answers.Count);
    }

    [TestMethod]
    public void ToArray_TruncatedFlagSetByTheCaller_IsNotAnError()
    {
        var message = new DnsMessage { Id = 1, IsResponse = true, IsTruncated = true };
        Assert.IsTrue(DnsMessage.Parse(message.ToArray()).IsTruncated);
    }

    [TestMethod]
    public void ToArray_LargeMessage_BelowTheLimit()
    {
        var message = new DnsMessage { Id = 1, IsResponse = true };
        message.Questions.Add(new DnsQuestion("big.example", DnsRecordType.TXT));
        string text = new('x', 1000);
        for (int i = 0; i < 60; i++) message.Answers.Add(new DnsRecord("big.example", 60, new TextRecordData(text)));
        byte[] wire = message.ToArray();
        Assert.IsGreaterThan(60000, wire.Length);
        Assert.IsLessThanOrEqualTo(65535, wire.Length);
        DnsMessage parsed = DnsMessage.Parse(wire);
        Assert.HasCount(60, parsed.Answers);
        Assert.AreEqual(text, ((TextRecordData)parsed.Answers[59].Data).Text);
    }

    // ---- Parse errors ----

    [TestMethod]
    [DataRow("", DisplayName = "empty")]
    [DataRow("00", DisplayName = "one octet")]
    [DataRow("0001 0000 0001 0000 0000", DisplayName = "short header")]
    [DataRow("0001 0000 0001 0000 0000 0000", DisplayName = "missing question")]
    [DataRow("0001 0000 FFFF FFFF FFFF FFFF", DisplayName = "maximum counts, no data")]
    [DataRow("FFFF FFFF FFFF FFFF FFFF FFFF FFFF FFFF FFFF FFFF", DisplayName = "all ones")]
    [DataRow("0001 8000 0000 0001 0000 0000 00 0001 0001 00000001 0004 010203", DisplayName = "record data truncated")]
    [DataRow("4745 5420 2F20 4854 5450 2F31 2E31 0D0A 486F 7374 3A20 78", DisplayName = "an HTTP request")]
    public void TryParse_Garbage_ReturnsFalse(string hex)
    {
        byte[] data = H.Hex(hex);
        Assert.IsFalse(DnsMessage.TryParse(data, out DnsMessage? message));
        Assert.IsNull(message);
        Assert.ThrowsExactly<DnsFormatException>(() => DnsMessage.Parse(data));
    }

    [TestMethod]
    public void Parse_MalformedRecordData_IsKeptAsUnknown()
    {
        byte[] wire = H.Hex("0001 8000 0000 0002 0000 0000  00 0001 0001 00000001 0003 010203  00 001C 0001 00000001 0004 01020304");
        DnsMessage parsed = DnsMessage.Parse(wire);
        Assert.HasCount(2, parsed.Answers);
        foreach (DnsRecord record in parsed.Answers)
        {
            var unknown = Assert.IsInstanceOfType<UnknownRecordData>(record.Data);
            Assert.IsTrue(unknown.IsMalformed);
        }
        Assert.AreEqual(DnsRecordType.A, parsed.Answers[0].Type);
        Assert.AreEqual(DnsRecordType.AAAA, parsed.Answers[1].Type);
        // The message can still be written, octet for octet.
        H.AssertBytes(wire, parsed.ToArray());
    }

    [TestMethod]
    public void Parse_OctetsAfterTheLastRecord_AreIgnored()
    {
        byte[] wire = H.Cat(FullResponse().ToArray(), H.Hex("00112233"));
        AssertEquivalent(FullResponse(), DnsMessage.Parse(wire));
    }

    [TestMethod]
    public void Parse_OwnsItsMemory()
    {
        byte[] wire = FullResponse().ToArray();
        DnsMessage parsed = DnsMessage.Parse(wire);
        Array.Clear(wire);
        AssertEquivalent(FullResponse(), parsed);
    }

    // ---- Text ----

    [TestMethod]
    public void ToString_ContainsEverySection()
    {
        string text = FullResponse().ToString();
        StringAssert.Contains(text, "opcode: QUERY");
        StringAssert.Contains(text, "status: NOERROR");
        StringAssert.Contains(text, "id: 49374");
        StringAssert.Contains(text, "flags: qr aa rd ra ad;");
        StringAssert.Contains(text, "QUERY: 1, ANSWER: 4, AUTHORITY: 2, ADDITIONAL: 3");
        StringAssert.Contains(text, "OPT PSEUDOSECTION");
        StringAssert.Contains(text, "udp: 4096");
        StringAssert.Contains(text, "flags: do");
        StringAssert.Contains(text, "QUESTION SECTION");
        StringAssert.Contains(text, ";www.example.com.\tIN\tA");
        StringAssert.Contains(text, "ANSWER SECTION");
        StringAssert.Contains(text, "www.example.com.\t300\tIN\tCNAME\thost.example.com.");
        StringAssert.Contains(text, "AUTHORITY SECTION");
        StringAssert.Contains(text, "ADDITIONAL SECTION");
        StringAssert.Contains(text, "CLIENT-SUBNET: 198.51.100.0/24/0");
        StringAssert.Contains(text, "EDE: 18 (blocked by policy)");
    }

    [TestMethod]
    public void ToString_DoesNotThrow_ForUnusualMessages()
    {
        var messages = new List<DnsMessage>
        {
            new(),
            new() { OpCode = (DnsOpCode)13, ResponseCode = (DnsResponseCode)3000, Flags = (DnsHeaderFlags)0xFFFF },
            DnsMessage.CreateQuery(DnsName.Root, (DnsRecordType)65000, (DnsClass)65000),
            DnsMessage.Parse(H.Hex("0001 8000 0000 0002 0000 0000  00 0001 0001 00000001 0003 010203  00 FF00 FFFF FFFFFFFF 0000")),
        };
        var odd = new DnsMessage { Edns = new DnsEdns { Version = 255, UdpPayloadSize = 0 } };
        odd.Edns.Options.Add(new EdnsOption((EdnsOptionCode)65001, [1, 2, 3]));
        odd.Edns.Options.Add(new EdnsOption(EdnsOptionCode.ClientSubnet, [0xFF]));
        odd.Edns.Options.Add(new EdnsOption(EdnsOptionCode.ExtendedError, [0xFF]));
        odd.Edns.Options.Add(new EdnsOption(EdnsOptionCode.ExtendedError, [0, 1, 0xFF, 0xFE]));
        odd.Edns.Options.Add(new EdnsOption(EdnsOptionCode.Cookie, []));
        messages.Add(odd);
        foreach (DnsMessage message in messages)
        {
            string text = message.ToString();
            Assert.IsGreaterThan(20, text.Length);
            StringAssert.StartsWith(text, ";; ->>HEADER<<-");
        }
        StringAssert.Contains(messages[1].ToString(), "RCODE3000");
        StringAssert.Contains(odd.ToString(), "OPT65001: 010203");
    }

    [TestMethod]
    public void Question_ToString()
    {
        Assert.AreEqual("example.com.\tIN\tAAAA", new DnsQuestion("example.com", DnsRecordType.AAAA).ToString());
        Assert.AreEqual(".\tCH\tTYPE65280", new DnsQuestion(DnsName.Root, (DnsRecordType)65280, DnsClass.CH).ToString());
        Assert.AreEqual(DnsClass.IN, new DnsQuestion("a", DnsRecordType.A).Class);
    }

    [TestMethod]
    public void Question_Equality_IgnoresNameCase()
    {
        Assert.AreEqual(new DnsQuestion("Example.COM", DnsRecordType.A), new DnsQuestion("example.com", DnsRecordType.A));
        Assert.AreNotEqual(new DnsQuestion("example.com", DnsRecordType.A), new DnsQuestion("example.com", DnsRecordType.AAAA));
        Assert.AreNotEqual(new DnsQuestion("example.com", DnsRecordType.A), new DnsQuestion("example.com", DnsRecordType.A, DnsClass.CH));
        Assert.AreEqual(new DnsQuestion("Example.COM", DnsRecordType.A).GetHashCode(), new DnsQuestion("example.com", DnsRecordType.A).GetHashCode());
    }
}

[TestClass]
public sealed class DnsRecordTests
{
    [TestMethod]
    [DataRow("a.example. A 192.0.2.1", 3600u, DnsClass.IN, DisplayName = "no ttl, no class")]
    [DataRow("a.example. 60 A 192.0.2.1", 60u, DnsClass.IN, DisplayName = "ttl only")]
    [DataRow("a.example. IN A 192.0.2.1", 3600u, DnsClass.IN, DisplayName = "class only")]
    [DataRow("a.example. 60 IN A 192.0.2.1", 60u, DnsClass.IN, DisplayName = "ttl then class")]
    [DataRow("a.example. IN 60 A 192.0.2.1", 60u, DnsClass.IN, DisplayName = "class then ttl")]
    [DataRow("a.example. CH 5 A 192.0.2.1", 5u, DnsClass.CH, DisplayName = "CH class then ttl")]
    [DataRow("a.example. 5 hs A 192.0.2.1", 5u, DnsClass.HS, DisplayName = "lower-case class")]
    [DataRow("a.example. 0 CLASS32 A 192.0.2.1", 0u, (DnsClass)32, DisplayName = "generic class")]
    [DataRow("a.example. 4294967295 IN a 192.0.2.1", 4294967295u, DnsClass.IN, DisplayName = "maximum ttl, lower-case type")]
    [DataRow("a.example.\t60\tIN\tA\t192.0.2.1", 60u, DnsClass.IN, DisplayName = "tabs")]
    [DataRow("  a.example.   60   IN   A   192.0.2.1  ; comment", 60u, DnsClass.IN, DisplayName = "spaces and a comment")]
    [DataRow("a.example. 60 IN A ( 192.0.2.1 )", 60u, DnsClass.IN, DisplayName = "parentheses")]
    [DataRow("a.example 60 IN TYPE1 192.0.2.1", 60u, DnsClass.IN, DisplayName = "TYPE1, no trailing dot")]
    [DataRow("a.example. 60 IN A \\# 4 C0000201", 60u, DnsClass.IN, DisplayName = "generic data of a known type")]
    public void Parse_OptionalTtlAndClass(string text, uint ttl, DnsClass cls)
    {
        DnsRecord record = DnsRecord.Parse(text);
        Assert.AreEqual(DnsName.Parse("a.example"), record.Name);
        Assert.AreEqual(ttl, record.Ttl);
        Assert.AreEqual(cls, record.Class);
        Assert.AreEqual(DnsRecordType.A, record.Type);
        Assert.AreEqual("192.0.2.1", record.Data.ToString());
        Assert.IsInstanceOfType<ARecordData>(record.Data);
        Assert.AreEqual($"a.example.\t{ttl}\t{cls.ToMnemonic()}\tA\t192.0.2.1", record.ToString());
        // The text form parses back to the same record.
        DnsRecord again = DnsRecord.Parse(record.ToString());
        Assert.AreEqual(record.ToString(), again.ToString());
    }

    [TestMethod]
    public void Parse_DefaultTtlParameter()
    {
        Assert.AreEqual(7u, DnsRecord.Parse("a.example. A 192.0.2.1", defaultTtl: 7).Ttl);
        Assert.AreEqual(9u, DnsRecord.Parse("a.example. 9 A 192.0.2.1", defaultTtl: 7).Ttl);
    }

    [TestMethod]
    public void Parse_MultiLineRecord()
    {
        DnsRecord record = DnsRecord.Parse("""
            example.com. 3600 IN SOA ns1.example.com. hostmaster.example.com. (
                2024010101 ; serial
                7200       ; refresh
                3600       ; retry
                1209600    ; expire
                300 )      ; minimum
            """);
        var soa = Assert.IsInstanceOfType<SoaRecordData>(record.Data);
        Assert.AreEqual(2024010101u, soa.Serial);
        Assert.AreEqual(300u, soa.Minimum);
    }

    [TestMethod]
    [DataRow("", DisplayName = "empty")]
    [DataRow("a.example.", DisplayName = "name only")]
    [DataRow("a.example. 60", DisplayName = "no type")]
    [DataRow("a.example. 60 IN", DisplayName = "no type after class")]
    [DataRow("a.example. 60 IN BOGUS 1.2.3.4", DisplayName = "unknown type")]
    [DataRow("a.example. 60 IN A", DisplayName = "no data")]
    [DataRow("a.example. 60 IN A 192.0.2.1 extra", DisplayName = "text after the data")]
    [DataRow("a.example. 60 IN A 192.0.2.256", DisplayName = "invalid address")]
    [DataRow("a.example. 60 IN A 2001:db8::1", DisplayName = "wrong address family")]
    [DataRow("a.example. 60 IN AAAA 192.0.2.1", DisplayName = "wrong address family for AAAA")]
    [DataRow("a..example. 60 IN A 192.0.2.1", DisplayName = "invalid owner name")]
    [DataRow("a.example. -5 IN A 192.0.2.1", DisplayName = "negative ttl")]
    [DataRow("a.example. 4294967296 IN A 192.0.2.1", DisplayName = "ttl overflow")]
    [DataRow("a.example. 60 IN MX ten mail.example.", DisplayName = "non-numeric preference")]
    [DataRow("a.example. 60 IN MX 70000 mail.example.", DisplayName = "preference overflow")]
    [DataRow("a.example. 60 IN MX 10", DisplayName = "missing exchange")]
    [DataRow("a.example. 60 IN TXT \"unterminated", DisplayName = "unterminated quotation")]
    [DataRow("a.example. 60 IN TXT", DisplayName = "TXT without strings")]
    [DataRow("a.example. 60 IN A \\# 5 C0000201", DisplayName = "generic length mismatch")]
    [DataRow("a.example. 60 IN A \\# 4 C00002ZZ", DisplayName = "generic data is not hex")]
    [DataRow("a.example. 60 IN TYPE65280 some text", DisplayName = "unknown type without the generic form")]
    [DataRow("a.example. 60 IN DS 1 2 3 XYZ", DisplayName = "invalid hex")]
    [DataRow("a.example. 60 IN DNSKEY 256 3 8 !!!!", DisplayName = "invalid base64")]
    public void Parse_Invalid_ThrowsDnsFormatException(string text)
    {
        Assert.ThrowsExactly<DnsFormatException>(() => DnsRecord.Parse(text));
    }

    [TestMethod]
    public void Constructor_And_Properties()
    {
        var data = new ARecordData(IPAddress.Parse("192.0.2.1"));
        var record = new DnsRecord("Host.Example", 30, data);
        Assert.AreEqual(DnsClass.IN, record.Class);
        Assert.AreEqual(DnsRecordType.A, record.Type);
        Assert.AreSame(data, record.Data);
        record.Ttl = 31;
        record.Class = DnsClass.CH;
        record.Name = "other.example";
        record.Data = new TextRecordData("t");
        Assert.AreEqual("other.example.\t31\tCH\tTXT\t\"t\"", record.ToString());
        Assert.AreEqual(DnsRecordType.TXT, record.Type);
        Assert.ThrowsExactly<ArgumentNullException>(() => new DnsRecord("a", 1, null!));
    }
}
