using System.Net;

namespace Tedd.DNS.Core.Tests;

internal delegate void WriterAction(ref DnsMessageWriter writer);

/// <summary>Helpers that build and inspect messages with the allocation-free reader and writer.</summary>
internal static class M
{
    public static byte[] Build(WriterAction fill, int size = 4096, ushort id = 0x1234, ushort rawFlags = 0x8180, bool compress = true)
    {
        byte[] buffer = new byte[size];
        var writer = new DnsMessageWriter(buffer, id, rawFlags, compress);
        fill(ref writer);
        int length = writer.Complete();
        return buffer.AsSpan(0, length).ToArray();
    }

    /// <summary>A plain query for one question.</summary>
    public static byte[] Query(string name, DnsRecordType type = DnsRecordType.A, ushort id = 0x1234, DnsClass cls = DnsClass.IN)
        => Build((ref DnsMessageWriter w) => Assert.IsTrue(w.TryAddQuestion(DnsName.Parse(name), type, cls)), id: id, rawFlags: 0x0100);

    public sealed record RecordInfo(DnsSection Section, string Name, DnsRecordType Type, ushort RawClass, uint Ttl, string DataHex, string Text);

    /// <summary>Reads every record of a message and asserts that the message is well formed.</summary>
    public static List<RecordInfo> Records(byte[] message)
    {
        var list = new List<RecordInfo>();
        Assert.IsTrue(DnsMessageReader.TryCreate(message, out DnsMessageReader reader));
        while (reader.TryReadRecord(out DnsRecordView r))
            list.Add(new RecordInfo(r.Section, r.GetName().ToString(), r.Type, r.RawClass, r.Ttl, H.Hex(r.Data), r.ToRecord().ToString()));
        Assert.IsFalse(reader.IsMalformed, "The message is malformed.");
        return list;
    }

    public static DnsHeader Header(byte[] message)
    {
        Assert.IsTrue(DnsHeader.TryRead(message, out DnsHeader header));
        return header;
    }
}

[TestClass]
public sealed class DnsMessageWriterTests
{
    private static readonly byte[] s_example = H.Wire("example.com");
    private static readonly byte[] s_www = H.Wire("www.example.com");

    [TestMethod]
    public void Constructor_BufferSmallerThanHeader_Throws()
    {
        Assert.ThrowsExactly<ArgumentException>(() =>
        {
            var writer = new DnsMessageWriter(new byte[11], 1, 0);
            writer.Complete();
        });
    }

    [TestMethod]
    public void EmptyMessage_IsJustTheHeader()
    {
        byte[] message = M.Build((ref DnsMessageWriter w) =>
        {
            Assert.AreEqual(12, w.Length);
            Assert.IsFalse(w.IsTruncated);
        }, size: 12, id: 0xABCD, rawFlags: 0x8583);
        H.AssertBytes(H.Hex("ABCD 8583 0000 0000 0000 0000"), message);
    }

    [TestMethod]
    public void Complete_OverwritesStaleBufferContent()
    {
        byte[] buffer = new byte[64];
        Array.Fill(buffer, (byte)0xFF);
        var writer = new DnsMessageWriter(buffer, 7, 0x0100);
        Assert.IsTrue(writer.TryAddQuestion(DnsName.Parse("a"), DnsRecordType.A));
        int length = writer.Complete();
        H.AssertBytes(H.Hex("0007 0100 0001 0000 0000 0000 0161 00 0001 0001"), buffer.AsSpan(0, length));
    }

    [TestMethod]
    public void AllSections_WriteAndReadBack()
    {
        byte[] message = M.Build((ref DnsMessageWriter w) =>
        {
            Assert.IsTrue(w.TryAddQuestion(s_www, DnsRecordType.A));
            Assert.IsTrue(w.TryAddNameRecord(DnsSection.Answer, s_www, DnsRecordType.CNAME, 300, H.Wire("host.example.com")));
            Assert.IsTrue(w.TryAddAddress(DnsSection.Answer, H.Wire("host.example.com"), 60, [192, 0, 2, 1]));
            Assert.IsTrue(w.TryAddAddress(DnsSection.Answer, H.Wire("host.example.com"), 61, IPAddress.Parse("2001:db8::1").GetAddressBytes()));
            Assert.IsTrue(w.TryAddNameRecord(DnsSection.Authority, s_example, DnsRecordType.NS, 86400, H.Wire("ns1.example.com")));
            Assert.IsTrue(w.TryAddRecord(DnsSection.Additional, H.Wire("ns1.example.com"), DnsRecordType.A, DnsClass.IN, 3600, [192, 0, 2, 53]));
            Assert.IsTrue(w.TryAddRecord(DnsSection.Additional, DnsName.Parse("ns1.example.com"), DnsRecordType.TXT, DnsClass.CH, 5, [2, (byte)'h', (byte)'i']));
            Assert.IsTrue(w.TryAddOpt(1232, dnssecOk: true));
            Assert.IsFalse(w.IsTruncated);
        }, id: 0xBEEF, rawFlags: 0x8580);

        DnsHeader header = M.Header(message);
        Assert.AreEqual((ushort)0xBEEF, header.Id);
        Assert.AreEqual((ushort)0x8580, header.RawFlags);
        Assert.AreEqual((ushort)1, header.QuestionCount);
        Assert.AreEqual((ushort)3, header.AnswerCount);
        Assert.AreEqual((ushort)1, header.AuthorityCount);
        Assert.AreEqual((ushort)3, header.AdditionalCount);

        Assert.IsTrue(DnsMessageReader.TryCreate(message, out DnsMessageReader reader));
        Assert.AreEqual(12, reader.Position);
        Assert.AreEqual(header, reader.Header);
        Assert.AreEqual(message.Length, reader.Message.Length);
        Assert.IsTrue(reader.TryReadQuestion(out DnsQuestionView q));
        Assert.AreEqual(12, q.NameOffset);
        Assert.AreEqual(DnsRecordType.A, q.Type);
        Assert.AreEqual(DnsClass.IN, q.Class);
        Assert.AreEqual("www.example.com", q.GetName().ToString());
        Assert.IsTrue(q.NameEquals(s_www));
        Assert.IsTrue(q.NameEquals(H.Wire("WWW.EXAMPLE.COM")));
        Assert.IsFalse(q.NameEquals(s_example));
        Span<byte> nameBuffer = stackalloc byte[255];
        Assert.IsTrue(q.TryGetName(nameBuffer, out int written));
        H.AssertBytes(s_www, nameBuffer[..written]);
        Assert.AreEqual(new DnsQuestion(DnsName.Parse("www.example.com"), DnsRecordType.A), q.ToQuestion());
        Assert.AreEqual(12 + 17 + 4, reader.Position);
        Assert.IsFalse(reader.TryReadQuestion(out _));
        Assert.IsFalse(reader.IsMalformed);

        // CNAME
        Assert.IsTrue(reader.TryReadRecord(out DnsRecordView r));
        Assert.AreEqual(DnsSection.Answer, r.Section);
        Assert.AreEqual(DnsRecordType.CNAME, r.Type);
        Assert.AreEqual(DnsClass.IN, r.Class);
        Assert.AreEqual((ushort)1, r.RawClass);
        Assert.AreEqual(300u, r.Ttl);
        Assert.AreEqual("www.example.com", r.GetName().ToString());
        Assert.IsTrue(r.NameEquals(s_www));
        Assert.IsTrue(r.TryGetName(nameBuffer, out written));
        H.AssertBytes(s_www, nameBuffer[..written]);
        // The owner is a pointer to the question and the target is "host" plus a pointer to "example.com".
        Assert.AreEqual(7, r.DataLength);
        H.AssertBytes(H.Hex("04686F7374 C010"), r.Data);
        Assert.IsTrue(r.TryGetNameInData(0, nameBuffer, out written, out int consumed));
        Assert.AreEqual(7, consumed);
        H.AssertBytes(H.Wire("host.example.com"), nameBuffer[..written]);
        Assert.IsFalse(r.TryGetNameInData(7, nameBuffer, out _, out _));
        Assert.IsFalse(r.TryGetNameInData(-1, nameBuffer, out _, out _));
        Assert.IsFalse(r.TryGetIPv4(out _));
        Assert.IsFalse(r.TryGetIPv6(out _));
        Assert.AreEqual(message.Length, r.Message.Length);
        DnsWireReader dataReader = r.GetDataReader();
        Assert.AreEqual(r.DataOffset, dataReader.Position);
        Assert.AreEqual(7, dataReader.Remaining);
        Assert.AreEqual("host.example.com", dataReader.ReadName().ToString());
        DnsRecord cname = r.ToRecord();
        Assert.AreEqual("www.example.com.\t300\tIN\tCNAME\thost.example.com.", cname.ToString());

        // A
        Assert.IsTrue(reader.TryReadRecord(out r));
        Assert.AreEqual(DnsSection.Answer, r.Section);
        Assert.AreEqual(DnsRecordType.A, r.Type);
        Assert.AreEqual(60u, r.Ttl);
        Assert.AreEqual("host.example.com", r.GetName().ToString());
        Assert.IsTrue(r.TryGetIPv4(out ReadOnlySpan<byte> v4));
        H.AssertBytes([192, 0, 2, 1], v4);
        Assert.IsFalse(r.TryGetIPv6(out _));

        // AAAA
        Assert.IsTrue(reader.TryReadRecord(out r));
        Assert.AreEqual(DnsRecordType.AAAA, r.Type);
        Assert.AreEqual(61u, r.Ttl);
        Assert.IsTrue(r.TryGetIPv6(out ReadOnlySpan<byte> v6));
        H.AssertBytes(IPAddress.Parse("2001:db8::1").GetAddressBytes(), v6);
        Assert.IsFalse(r.TryGetIPv4(out _));

        // NS
        Assert.IsTrue(reader.TryReadRecord(out r));
        Assert.AreEqual(DnsSection.Authority, r.Section);
        Assert.AreEqual(DnsRecordType.NS, r.Type);
        Assert.AreEqual("example.com", r.GetName().ToString());
        Assert.AreEqual("ns1.example.com.", r.ToRecord().Data.ToString());

        // Additional A
        Assert.IsTrue(reader.TryReadRecord(out r));
        Assert.AreEqual(DnsSection.Additional, r.Section);
        Assert.AreEqual("ns1.example.com", r.GetName().ToString());
        Assert.AreEqual(3600u, r.Ttl);

        // Additional TXT in class CH
        Assert.IsTrue(reader.TryReadRecord(out r));
        Assert.AreEqual(DnsSection.Additional, r.Section);
        Assert.AreEqual(DnsClass.CH, r.Class);
        Assert.AreEqual("ns1.example.com.\t5\tCH\tTXT\t\"hi\"", r.ToRecord().ToString());

        // OPT
        Assert.IsTrue(reader.TryReadRecord(out r));
        Assert.AreEqual(DnsSection.Additional, r.Section);
        Assert.AreEqual(DnsRecordType.OPT, r.Type);
        Assert.AreEqual((ushort)1232, r.RawClass);
        Assert.AreEqual(0x00008000u, r.Ttl);
        Assert.AreEqual(0, r.DataLength);
        Assert.IsTrue(r.GetName().IsRoot);

        Assert.AreEqual(message.Length, reader.Position);
        Assert.IsFalse(reader.TryReadRecord(out _));
        Assert.IsFalse(reader.IsMalformed);
    }

    [TestMethod]
    public void Uncompressed_Writer_WritesNoPointers()
    {
        WriterAction fill = (ref DnsMessageWriter w) =>
        {
            w.TryAddQuestion(s_www, DnsRecordType.MX);
            w.BeginRecord(DnsSection.Answer, s_www, DnsRecordType.MX, DnsClass.IN, 60);
            w.Data.WriteUInt16(10);
            w.Data.WriteName(H.Wire("mail.example.com"));
            Assert.IsTrue(w.TryEndRecord());
        };
        byte[] compressed = M.Build(fill);
        byte[] plain = M.Build(fill, compress: false);
        Assert.IsLessThan(plain.Length, compressed.Length);
        Assert.HasCount(12 + 17 + 4 + 17 + 10 + 2 + 18, plain);
        Assert.HasCount(12 + 17 + 4 + 2 + 10 + 2 + 5 + 2, compressed);
        Assert.AreEqual(M.Records(plain)[0].Text, M.Records(compressed)[0].Text);
        Assert.AreEqual("www.example.com.\t60\tIN\tMX\t10 mail.example.com.", M.Records(plain)[0].Text);
    }

    [TestMethod]
    public void BeginRecord_Data_TryEndRecord_PatchesTheDataLength()
    {
        byte[] message = M.Build((ref DnsMessageWriter w) =>
        {
            w.BeginRecord(DnsSection.Answer, s_example, DnsRecordType.TXT, DnsClass.IN, 1);
            w.Data.WriteCharString("first"u8);
            w.Data.WriteCharString("second"u8);
            Assert.IsTrue(w.TryEndRecord());
            w.BeginRecord(DnsSection.Answer, s_example, DnsRecordType.NULL, DnsClass.IN, 2);
            Assert.IsTrue(w.TryEndRecord());      // empty RDATA
        });
        List<M.RecordInfo> records = M.Records(message);
        Assert.HasCount(2, records);
        Assert.AreEqual("05666972737406" + "7365636F6E64", records[0].DataHex);
        Assert.AreEqual("", records[1].DataHex);
        Assert.AreEqual((ushort)2, M.Header(message).AnswerCount);
    }

    [TestMethod]
    public void TryAddNameRecord_DnameTargetIsNotCompressed()
    {
        byte[] message = M.Build((ref DnsMessageWriter w) =>
        {
            Assert.IsTrue(w.TryAddQuestion(s_example, DnsRecordType.ANY));
            Assert.IsTrue(w.TryAddNameRecord(DnsSection.Answer, s_example, DnsRecordType.NS, 1, H.Wire("ns.example.com")));
            Assert.IsTrue(w.TryAddNameRecord(DnsSection.Answer, s_example, DnsRecordType.DNAME, 1, H.Wire("other.example.com")));
            Assert.IsTrue(w.TryAddNameRecord(DnsSection.Answer, s_example, DnsRecordType.PTR, 1, H.Wire("ptr.example.com")));
        });
        List<M.RecordInfo> records = M.Records(message);
        Assert.AreEqual("026E73C00C", records[0].DataHex);
        Assert.AreEqual(H.Hex(H.Wire("other.example.com")), records[1].DataHex);
        Assert.AreEqual("03707472C00C", records[2].DataHex);
    }

    [TestMethod]
    public void TryAddAddress_InvalidLength_Throws()
    {
        Assert.ThrowsExactly<ArgumentException>(() =>
        {
            var writer = new DnsMessageWriter(new byte[512], 1, 0);
            writer.TryAddAddress(DnsSection.Answer, [0], 1, new byte[5]);
        });
    }

    [TestMethod]
    public void TryAddRecord_ObjectModel()
    {
        DnsRecord soa = DnsRecord.Parse("example.com. 3600 IN SOA ns1.example.com. hostmaster.example.com. 2024010101 7200 3600 1209600 300");
        DnsRecord chaos = DnsRecord.Parse("version.bind. 0 CH TXT \"1.0\"");
        byte[] message = M.Build((ref DnsMessageWriter w) =>
        {
            Assert.IsTrue(w.TryAddQuestion(s_example, DnsRecordType.SOA));
            Assert.IsTrue(w.TryAddRecord(DnsSection.Answer, soa));
            Assert.IsTrue(w.TryAddRecord(DnsSection.Additional, chaos));
        });
        List<M.RecordInfo> records = M.Records(message);
        Assert.AreEqual(soa.ToString(), records[0].Text);
        Assert.AreEqual(chaos.ToString(), records[1].Text);
        Assert.AreEqual((ushort)3, records[1].RawClass);
        // MNAME and RNAME are compressed against the question name.
        Assert.StartsWith("036E7331C00C" + "0A686F73746D6173746572C00C", records[0].DataHex);
    }

    // ---- Section order ----

    [TestMethod]
    public void QuestionAfterRecord_Throws()
    {
        Assert.ThrowsExactly<InvalidOperationException>(() =>
        {
            var writer = new DnsMessageWriter(new byte[512], 1, 0);
            writer.TryAddAddress(DnsSection.Answer, [0], 1, [1, 2, 3, 4]);
            writer.TryAddQuestion(DnsName.Root, DnsRecordType.A);
        });
    }

    [TestMethod]
    [DataRow(DnsSection.Authority, DnsSection.Answer)]
    [DataRow(DnsSection.Additional, DnsSection.Answer)]
    [DataRow(DnsSection.Additional, DnsSection.Authority)]
    [DataRow(DnsSection.Answer, DnsSection.Question)]
    [DataRow(DnsSection.Question, DnsSection.Question)]
    public void SectionsOutOfOrder_Throw(DnsSection first, DnsSection second)
    {
        Assert.ThrowsExactly<InvalidOperationException>(() =>
        {
            var writer = new DnsMessageWriter(new byte[512], 1, 0);
            if (first != DnsSection.Question) writer.TryAddAddress(first, [0], 1, [1, 2, 3, 4]);
            writer.TryAddAddress(second, [0], 1, [1, 2, 3, 4]);
        });
    }

    [TestMethod]
    public void OptThenAnswer_Throws()
    {
        Assert.ThrowsExactly<InvalidOperationException>(() =>
        {
            var writer = new DnsMessageWriter(new byte[512], 1, 0);
            writer.TryAddOpt(1232);
            writer.TryAddAddress(DnsSection.Answer, [0], 1, [1, 2, 3, 4]);
        });
    }

    [TestMethod]
    [DataRow(DnsSection.Answer, DnsSection.Answer)]
    [DataRow(DnsSection.Answer, DnsSection.Authority)]
    [DataRow(DnsSection.Answer, DnsSection.Additional)]
    [DataRow(DnsSection.Authority, DnsSection.Authority)]
    [DataRow(DnsSection.Authority, DnsSection.Additional)]
    [DataRow(DnsSection.Additional, DnsSection.Additional)]
    public void SectionsInOrder_Accepted_SkippingIsAllowed(DnsSection first, DnsSection second)
    {
        byte[] message = M.Build((ref DnsMessageWriter w) =>
        {
            Assert.IsTrue(w.TryAddAddress(first, [0], 1, [1, 2, 3, 4]));
            Assert.IsTrue(w.TryAddAddress(second, [0], 1, [5, 6, 7, 8]));
        });
        List<M.RecordInfo> records = M.Records(message);
        Assert.AreEqual(first, records[0].Section);
        Assert.AreEqual(second, records[1].Section);
        DnsHeader header = M.Header(message);
        Assert.AreEqual(2, header.AnswerCount + header.AuthorityCount + header.AdditionalCount);
    }

    // ---- Records that do not fit ----

    private static int LengthWith(int answers)
        => M.Build((ref DnsMessageWriter w) =>
        {
            w.TryAddQuestion(s_www, DnsRecordType.TXT);
            for (int i = 0; i < answers; i++) w.TryAddRecord(DnsSection.Answer, s_www, DnsRecordType.TXT, DnsClass.IN, 60, H.Cat([(byte)20], new byte[20]));
        }).Length;

    [TestMethod]
    [DataRow(DnsSection.Answer, true)]
    [DataRow(DnsSection.Authority, true)]
    [DataRow(DnsSection.Additional, false)]
    public void RecordThatDoesNotFit_IsRemovedEntirely_AndTcDependsOnSection(DnsSection section, bool expectTruncated)
    {
        int one = LengthWith(1), two = LengthWith(2);
        int recordLength = two - one;
        Assert.AreEqual(2 + 10 + 21, recordLength);
        byte[] rdata = H.Cat([(byte)20], new byte[20]);

        // Every buffer size from "one record fits exactly" to "one octet short of two records".
        for (int size = one; size < two; size++)
        {
            byte[] buffer = new byte[size];
            Array.Fill(buffer, (byte)0xEE);
            var writer = new DnsMessageWriter(buffer, 0x4242, 0x8180);
            Assert.IsTrue(writer.TryAddQuestion(s_www, DnsRecordType.TXT));
            Assert.IsTrue(writer.TryAddRecord(DnsSection.Answer, s_www, DnsRecordType.TXT, DnsClass.IN, 60, rdata));
            Assert.AreEqual(one, writer.Length);
            Assert.IsFalse(writer.TryAddRecord(section, s_www, DnsRecordType.TXT, DnsClass.IN, 60, rdata), $"size {size}");
            Assert.AreEqual(one, writer.Length, "The partial record must be removed.");
            Assert.AreEqual(expectTruncated, writer.IsTruncated);
            // A failed record does not block a smaller one that fits.
            bool smallFits = size - one >= 2 + 10;
            Assert.AreEqual(smallFits, writer.TryAddRecord(section, s_www, DnsRecordType.NULL, DnsClass.IN, 60, []));
            int length = writer.Complete();
            Assert.AreEqual(one + (smallFits ? 12 : 0), length);

            byte[] message = buffer.AsSpan(0, length).ToArray();
            DnsHeader header = M.Header(message);
            Assert.AreEqual(expectTruncated, header.IsTruncated, $"size {size}");
            Assert.AreEqual((ushort)(0x8180 | (expectTruncated ? 0x0200 : 0)), header.RawFlags);
            Assert.AreEqual(1 + (smallFits ? 1 : 0), header.AnswerCount + header.AuthorityCount + header.AdditionalCount);
            List<M.RecordInfo> records = M.Records(message);
            Assert.HasCount(1 + (smallFits ? 1 : 0), records);
            Assert.IsTrue(DnsMessage.TryParse(message, out DnsMessage? parsed));
            Assert.AreEqual(expectTruncated, parsed.IsTruncated);
        }
    }

    [TestMethod]
    public void QuestionThatDoesNotFit_IsRemoved_AndTcIsSet()
    {
        for (int size = 12; size < 12 + 17 + 4; size++)
        {
            byte[] buffer = new byte[size];
            var writer = new DnsMessageWriter(buffer, 1, 0x8000);
            Assert.IsFalse(writer.TryAddQuestion(s_www, DnsRecordType.A), $"size {size}");
            Assert.AreEqual(12, writer.Length);
            Assert.IsTrue(writer.IsTruncated);
            Assert.AreEqual(12, writer.Complete());
            H.AssertBytes(H.Hex("0001 8200 0000 0000 0000 0000"), buffer.AsSpan(0, 12));
        }
        byte[] exact = new byte[12 + 17 + 4];
        var fits = new DnsMessageWriter(exact, 1, 0x8000);
        Assert.IsTrue(fits.TryAddQuestion(s_www, DnsRecordType.A));
        Assert.IsFalse(fits.IsTruncated);
        Assert.AreEqual(exact.Length, fits.Complete());
    }

    [TestMethod]
    public void ManualRecord_ThatOverflowsInTheData_IsRemoved()
    {
        byte[] buffer = new byte[12 + 13 + 10 + 8];
        var writer = new DnsMessageWriter(buffer, 1, 0x8000);
        writer.BeginRecord(DnsSection.Answer, s_example, DnsRecordType.TXT, DnsClass.IN, 60);
        writer.Data.WriteCharString(new byte[7]);       // fits exactly
        Assert.IsTrue(writer.TryEndRecord());
        int length = writer.Length;
        writer.BeginRecord(DnsSection.Answer, s_example, DnsRecordType.TXT, DnsClass.IN, 60);
        writer.Data.WriteCharString(new byte[300]);     // not a valid character-string
        Assert.IsFalse(writer.TryEndRecord());
        Assert.AreEqual(length, writer.Length);
        Assert.IsTrue(writer.IsTruncated);
        Assert.AreEqual((ushort)1, writer.Header.AnswerCount);
    }

    [TestMethod]
    public void TruncatedFlagInTheRequestedFlags_IsKept()
    {
        byte[] message = M.Build((ref DnsMessageWriter w) => { }, rawFlags: 0x8200);
        Assert.IsTrue(M.Header(message).IsTruncated);
    }

    // ---- Reserve and Release ----

    [TestMethod]
    public void Reserve_KeepsRoomForTheOptRecord()
    {
        const int size = 198;
        byte[] buffer = new byte[size];
        var writer = new DnsMessageWriter(buffer, 1, 0x8000);
        writer.Reserve(11);
        Assert.IsTrue(writer.TryAddQuestion(s_www, DnsRecordType.A));
        int added = 0;
        while (writer.TryAddAddress(DnsSection.Answer, s_www, 60, [192, 0, 2, (byte)added])) added++;
        Assert.IsGreaterThan(3, added);
        Assert.IsTrue(writer.IsTruncated);
        Assert.IsLessThanOrEqualTo(size - 11, writer.Length);
        // Without the release the OPT record does not fit either.
        Assert.IsGreaterThan(size - 11 - 16, writer.Length);
        Assert.IsFalse(writer.TryAddOpt(1232));
        writer.Release(11);
        Assert.IsTrue(writer.TryAddOpt(1232));
        int length = writer.Complete();
        Assert.IsLessThanOrEqualTo(size, length);

        byte[] message = buffer.AsSpan(0, length).ToArray();
        DnsHeader header = M.Header(message);
        Assert.IsTrue(header.IsTruncated);
        Assert.AreEqual(added, header.AnswerCount);
        Assert.AreEqual((ushort)1, header.AdditionalCount);
        Assert.IsTrue(DnsMessageInfo.TryGetEdns(message, out DnsEdnsView edns));
        Assert.AreEqual((ushort)1232, edns.UdpPayloadSize);
        Assert.HasCount(added + 1, M.Records(message));
    }

    [TestMethod]
    public void Reserve_MoreThanTheBuffer_BlocksAllWrites_UntilReleased()
    {
        byte[] buffer = new byte[64];
        var writer = new DnsMessageWriter(buffer, 1, 0);
        writer.Reserve(1000);
        Assert.IsFalse(writer.TryAddQuestion(DnsName.Root, DnsRecordType.A));
        writer.Release(1000);
        Assert.IsTrue(writer.TryAddQuestion(DnsName.Root, DnsRecordType.A));
        Assert.AreEqual(17, writer.Complete());
    }

    // ---- CreateResponse and Header ----

    [TestMethod]
    public void CreateResponse_CopiesIdOpcodeRdCd_SetsQr()
    {
        var request = new DnsHeader { Id = 0x7777, OpCode = DnsOpCode.Notify };
        request.Flags = DnsHeaderFlags.RecursionDesired | DnsHeaderFlags.CheckingDisabled | DnsHeaderFlags.AuthenticData
                        | DnsHeaderFlags.Truncated | DnsHeaderFlags.AuthoritativeAnswer | DnsHeaderFlags.Reserved;
        byte[] buffer = new byte[64];
        DnsMessageWriter writer = DnsMessageWriter.CreateResponse(buffer, request, DnsResponseCode.Refused);
        int length = writer.Complete();
        Assert.AreEqual(12, length);
        DnsHeader response = M.Header(buffer);
        Assert.AreEqual((ushort)0x7777, response.Id);
        Assert.AreEqual(DnsOpCode.Notify, response.OpCode);
        Assert.AreEqual(DnsResponseCode.Refused, response.ResponseCode);
        Assert.AreEqual(DnsHeaderFlags.Response | DnsHeaderFlags.RecursionDesired | DnsHeaderFlags.CheckingDisabled | DnsHeaderFlags.RecursionAvailable, response.Flags);
    }

    [TestMethod]
    public void CreateResponse_CustomFlags()
    {
        var request = new DnsHeader { Id = 5 };
        byte[] buffer = new byte[64];
        DnsMessageWriter writer = DnsMessageWriter.CreateResponse(buffer, request, DnsResponseCode.NameError, DnsHeaderFlags.AuthoritativeAnswer);
        writer.Complete();
        DnsHeader response = M.Header(buffer);
        Assert.AreEqual(DnsHeaderFlags.Response | DnsHeaderFlags.AuthoritativeAnswer, response.Flags);
        Assert.AreEqual(DnsResponseCode.NameError, response.ResponseCode);
        Assert.AreEqual(DnsOpCode.Query, response.OpCode);
    }

    [TestMethod]
    public void Header_CanBeChangedBeforeComplete()
    {
        byte[] buffer = new byte[64];
        var writer = new DnsMessageWriter(buffer, 1, 0);
        writer.Header.Flags |= DnsHeaderFlags.Response | DnsHeaderFlags.AuthenticData;
        writer.Header.ResponseCode = DnsResponseCode.ServerFailure;
        writer.Header.Id = 0x9999;
        writer.Complete();
        H.AssertBytes(H.Hex("9999 8022 0000 0000 0000 0000"), buffer.AsSpan(0, 12));
    }

    // ---- TryAddOpt ----

    [TestMethod]
    public void TryAddOpt_WireFormat()
    {
        byte[] options = H.Hex("000A 0008 0102030405060708");
        byte[] message = M.Build((ref DnsMessageWriter w) => Assert.IsTrue(w.TryAddOpt(4096, extendedRCode: 1, dnssecOk: true, options, version: 2)), rawFlags: 0);
        H.AssertBytes(H.Hex("1234 0000 0000 0000 0000 0001  00 0029 1000 01 02 8000 000C 000A 0008 0102030405060708"), message);

        Assert.IsTrue(DnsMessageInfo.TryGetEdns(message, out DnsEdnsView edns));
        Assert.AreEqual((ushort)4096, edns.UdpPayloadSize);
        Assert.AreEqual((byte)1, edns.ExtendedRCode);
        Assert.AreEqual((byte)2, edns.Version);
        Assert.AreEqual((ushort)0x8000, edns.Flags);
        Assert.IsTrue(edns.DnssecOk);
        H.AssertBytes(options, edns.Options);
    }

    [TestMethod]
    public void TryAddOpt_Defaults()
    {
        byte[] message = M.Build((ref DnsMessageWriter w) => Assert.IsTrue(w.TryAddOpt(1232)), rawFlags: 0);
        H.AssertBytes(H.Hex("1234 0000 0000 0000 0000 0001  00 0029 04D0 00000000 0000"), message);
        Assert.IsTrue(DnsMessageInfo.TryGetEdns(message, out DnsEdnsView edns));
        Assert.IsFalse(edns.DnssecOk);
        Assert.AreEqual(0, edns.Options.Length);
    }

    [TestMethod]
    public void TryAddOpt_DoesNotFit_NoTcBit()
    {
        byte[] buffer = new byte[12 + 10];
        var writer = new DnsMessageWriter(buffer, 1, 0);
        Assert.IsFalse(writer.TryAddOpt(1232));
        Assert.IsFalse(writer.IsTruncated);
        Assert.AreEqual(12, writer.Complete());
        Assert.AreEqual((ushort)0, M.Header(buffer).AdditionalCount);
    }

    // ---- TryCopyQuestions ----

    [TestMethod]
    public void TryCopyQuestions_OneQuestion()
    {
        byte[] request = M.Query("WwW.Example.COM", DnsRecordType.AAAA, cls: DnsClass.CH);
        byte[] response = M.Build((ref DnsMessageWriter w) => Assert.IsTrue(w.TryCopyQuestions(request)));
        // The case of the request is preserved.
        H.AssertBytes(request.AsSpan(12), response.AsSpan(12));
        Assert.IsTrue(DnsMessageInfo.TryGetQuestion(response, out DnsQuestionView q));
        Assert.AreEqual(DnsRecordType.AAAA, q.Type);
        Assert.AreEqual(DnsClass.CH, q.Class);
        Assert.AreEqual("WwW.Example.COM", q.GetName().ToString());
    }

    [TestMethod]
    public void TryCopyQuestions_NoQuestion()
    {
        byte[] request = M.Build((ref DnsMessageWriter w) => { });
        byte[] response = M.Build((ref DnsMessageWriter w) => Assert.IsTrue(w.TryCopyQuestions(request)));
        Assert.HasCount(12, response);
    }

    [TestMethod]
    public void TryCopyQuestions_SeveralQuestions_WithCompressedNames()
    {
        // The second question name is a pointer into the first, the third is a label and a pointer.
        byte[] request = H.Cat(
            H.Hex("0001 0100 0003 0000 0000 0000"),
            H.Wire("a.example"), H.Hex("0001 0001"),
            H.Hex("C00E 0002 0001"),
            H.Hex("0162 C00C 001C 0001"));
        byte[] response = M.Build((ref DnsMessageWriter w) => Assert.IsTrue(w.TryCopyQuestions(request)), compress: false);
        Assert.AreEqual((ushort)3, M.Header(response).QuestionCount);
        Assert.IsTrue(DnsMessageReader.TryCreate(response, out DnsMessageReader reader));
        Assert.IsTrue(reader.TryReadQuestion(out DnsQuestionView q));
        Assert.AreEqual("a.example\tA", $"{q.GetName()}\t{q.Type}");
        Assert.IsTrue(reader.TryReadQuestion(out q));
        Assert.AreEqual("example\tNS", $"{q.GetName()}\t{q.Type}");
        Assert.IsTrue(reader.TryReadQuestion(out q));
        Assert.AreEqual("b.a.example\tAAAA", $"{q.GetName()}\t{q.Type}");
        Assert.IsFalse(reader.TryReadQuestion(out _));
        Assert.IsFalse(reader.IsMalformed);
        // Uncompressed output: 12 + (11 + 4) + (9 + 4) + (13 + 4).
        Assert.HasCount(12 + 15 + 13 + 17, response);
    }

    [TestMethod]
    [DataRow("", DisplayName = "empty")]
    [DataRow("0001 0100 0001 0000 0000", DisplayName = "short header")]
    [DataRow("0001 0100 0001 0000 0000 0000", DisplayName = "question missing")]
    [DataRow("0001 0100 0001 0000 0000 0000 0161 00 0001", DisplayName = "question truncated")]
    [DataRow("0001 0100 0001 0000 0000 0000 0561 00 0001 0001", DisplayName = "label runs past the end")]
    [DataRow("0001 0100 0001 0000 0000 0000 C00C 0001 0001", DisplayName = "name is a pointer to itself")]
    [DataRow("0001 0100 0001 0000 0000 0000 C020 0001 0001 0000000000000000000000000000000000000000", DisplayName = "name is a forward pointer")]
    [DataRow("0001 0100 0002 0000 0000 0000 0161 00 0001 0001", DisplayName = "second question missing")]
    public void TryCopyQuestions_MalformedRequest_ReturnsFalse(string hex)
    {
        byte[] request = H.Hex(hex);
        byte[] buffer = new byte[512];
        var writer = new DnsMessageWriter(buffer, 1, 0x8000);
        Assert.IsFalse(writer.TryCopyQuestions(request));
    }

    [TestMethod]
    public void TryCopyQuestions_DoesNotFit_ReturnsFalse()
    {
        byte[] request = M.Query("www.example.com");
        byte[] buffer = new byte[20];
        var writer = new DnsMessageWriter(buffer, 1, 0x8000);
        Assert.IsFalse(writer.TryCopyQuestions(request));
        Assert.IsTrue(writer.IsTruncated);
        Assert.AreEqual(12, writer.Length);
    }

    // ---- TryCopyRecord ----

    /// <summary>A response with compression pointers inside the RDATA of several record types.</summary>
    private static byte[] SourceWithCompressedData()
    {
        var message = new DnsMessage { Id = 1, IsResponse = true };
        message.Questions.Add(new DnsQuestion("example.com", DnsRecordType.ANY));
        foreach (string line in new[]
        {
            "example.com. 300 IN MX 10 mail.example.com.",
            "example.com. 300 IN MX 20 MAIL2.Example.Com.",
            "example.com. 3600 IN SOA ns1.example.com. hostmaster.example.com. 2024010101 7200 3600 1209600 300",
            "www.example.com. 60 IN CNAME host.example.com.",
            "_sip._tcp.example.com. 60 IN SRV 10 60 5060 sip.example.com.",
            "example.com. 86400 IN NS ns1.example.com.",
            "1.2.0.192.in-addr.arpa. 60 IN PTR host.example.com.",
            "example.com. 60 IN TXT \"v=spf1 -all\" \"second string\"",
            "host.example.com. 60 IN A 192.0.2.1",
            "host.example.com. 60 IN AAAA 2001:db8::1",
            "example.com. 60 IN DNAME example.net.",
            "example.com. 60 IN RP admin.example.com. info.example.com.",
            "example.com. 60 IN AFSDB 1 afs.example.com.",
            "example.com. 60 IN KX 5 kx.example.com.",
            "example.com. 60 IN NAPTR 100 10 \"u\" \"E2U+sip\" \"!^.*$!sip:info@example.com!\" replacement.example.com.",
            "example.com. 60 IN NSEC host.example.com. A MX RRSIG NSEC",
            "example.com. 60 IN RRSIG A 13 2 60 20300101000000 20200101000000 12345 example.com. AAECAwQFBgcICQoLDA0ODw==",
            "example.com. 60 IN HTTPS 1 svc.example.com. alpn=\"h2,h3\" port=8443",
            "example.com. 60 IN CAA 0 issue \"ca.example.net\"",
            "example.com. 60 IN MINFO rmail.example.com. email.example.com.",
            "example.com. 60 IN PX 10 map822.example.com. mapx400.example.com.",
            "example.com. 60 IN LP 10 l64.example.com.",
            "example.com. 60 IN TYPE65280 \\# 4 C00CC00C",
        })
            message.Answers.Add(DnsRecord.Parse(line));
        message.Authorities.Add(DnsRecord.Parse("example.com. 86400 IN NS ns2.example.com."));
        message.Additionals.Add(DnsRecord.Parse("ns2.example.com. 86400 IN A 192.0.2.54"));
        return message.ToArray();
    }

    [TestMethod]
    public void TryCopyRecord_SourceReallyHasPointersInsideRdata()
    {
        byte[] source = SourceWithCompressedData();
        List<M.RecordInfo> records = M.Records(source);
        // MX 10 mail.example.com: preference, "mail", pointer to the question name at offset 12.
        Assert.AreEqual("000A" + "046D61696C" + "C00C", records[0].DataHex);
        // CNAME host.example.com: "host" and a pointer.
        Assert.AreEqual("04686F7374" + "C00C", records[3].DataHex);
        // SOA starts with "ns1" and a pointer.
        Assert.StartsWith("036E7331C00C", records[2].DataHex);
    }

    [TestMethod]
    public void TryCopyRecord_DecodesToIdenticalData_InADifferentLayout()
    {
        byte[] source = SourceWithCompressedData();
        DnsMessage expected = DnsMessage.Parse(source);

        foreach (bool compress in new[] { true, false })
        {
            // The copy has a different question and some records in front, so every offset is different.
            byte[] buffer = new byte[4096];
            var writer = new DnsMessageWriter(buffer, 2, 0x8000, compress);
            Assert.IsTrue(writer.TryAddQuestion(H.Wire("unrelated.query.test"), DnsRecordType.TXT));
            Assert.IsTrue(writer.TryAddNameRecord(DnsSection.Answer, H.Wire("pad.test"), DnsRecordType.CNAME, 1, H.Wire("com")));
            Assert.IsTrue(DnsMessageReader.TryCreate(source, out DnsMessageReader reader));
            int copied = 0;
            while (reader.TryReadRecord(out DnsRecordView record))
            {
                Assert.IsTrue(writer.TryCopyRecord(record), $"Record {copied} ({record.Type})");
                copied++;
            }
            Assert.IsFalse(reader.IsMalformed);
            Assert.AreEqual(expected.Answers.Count + 2, copied);
            byte[] copy = buffer.AsSpan(0, writer.Complete()).ToArray();

            DnsMessage actual = DnsMessage.Parse(copy);
            Assert.HasCount(expected.Answers.Count + 1, actual.Answers);
            Assert.HasCount(1, actual.Authorities);
            Assert.HasCount(1, actual.Additionals);
            for (int i = 0; i < expected.Answers.Count; i++)
            {
                DnsRecord e = expected.Answers[i], a = actual.Answers[i + 1];
                Assert.AreEqual(e.ToString(), a.ToString(), $"compress={compress}");
                H.AssertBytes(e.Data.ToArray(), a.Data.ToArray(), $"{e.Type} compress={compress}");
                Assert.AreEqual(e.Data, a.Data);
            }
            Assert.AreEqual(expected.Authorities[0].ToString(), actual.Authorities[0].ToString());
            Assert.AreEqual(expected.Additionals[0].ToString(), actual.Additionals[0].ToString());
        }
    }

    [TestMethod]
    public void TryCopyRecord_SectionAndTtlOverride()
    {
        byte[] source = SourceWithCompressedData();
        byte[] buffer = new byte[4096];
        var writer = new DnsMessageWriter(buffer, 2, 0x8000);
        Assert.IsTrue(DnsMessageReader.TryCreate(source, out DnsMessageReader reader));
        Assert.IsTrue(reader.TryReadRecord(out DnsRecordView mx));
        Assert.IsTrue(writer.TryCopyRecord(DnsSection.Additional, mx, 7));
        byte[] copy = buffer.AsSpan(0, writer.Complete()).ToArray();
        List<M.RecordInfo> records = M.Records(copy);
        Assert.HasCount(1, records);
        Assert.AreEqual(DnsSection.Additional, records[0].Section);
        Assert.AreEqual("example.com.\t7\tIN\tMX\t10 mail.example.com.", records[0].Text);
    }

    [TestMethod]
    public void TryCopyRecord_CompressedSrvTarget_IsExpanded()
    {
        // RFC 2782 forbids compression of the SRV target, but a receiver can still see it.
        byte[] source = H.Cat(
            H.Hex("0001 8000 0001 0001 0000 0000"),
            H.Wire("example.com"), H.Hex("0021 0001"),
            H.Hex("C00C 0021 0001 0000003C 000C  000A 003C 13C4  03736970 C00C"));
        List<M.RecordInfo> sourceRecords = M.Records(source);
        Assert.AreEqual("example.com.\t60\tIN\tSRV\t10 60 5060 sip.example.com.", sourceRecords[0].Text);

        byte[] buffer = new byte[512];
        var writer = new DnsMessageWriter(buffer, 2, 0x8000);
        Assert.IsTrue(writer.TryAddQuestion(H.Wire("other.test"), DnsRecordType.SRV));
        Assert.IsTrue(DnsMessageReader.TryCreate(source, out DnsMessageReader reader));
        Assert.IsTrue(reader.TryReadRecord(out DnsRecordView srv));
        Assert.IsTrue(writer.TryCopyRecord(srv));
        byte[] copy = buffer.AsSpan(0, writer.Complete()).ToArray();
        List<M.RecordInfo> records = M.Records(copy);
        Assert.AreEqual(sourceRecords[0].Text, records[0].Text);
        // The copy holds the target in full, without a pointer.
        Assert.AreEqual("000A003C13C4" + H.Hex(H.Wire("sip.example.com")), records[0].DataHex);
    }

    [TestMethod]
    public void TryCopyRecord_OptRecord_IsCopiedVerbatim()
    {
        byte[] options = H.Hex("0003 0002 6869");
        byte[] source = M.Build((ref DnsMessageWriter w) => w.TryAddOpt(4096, 1, true, options, 0));
        byte[] buffer = new byte[512];
        var writer = new DnsMessageWriter(buffer, 2, 0x8000);
        Assert.IsTrue(DnsMessageReader.TryCreate(source, out DnsMessageReader reader));
        Assert.IsTrue(reader.TryReadRecord(out DnsRecordView opt));
        Assert.IsTrue(writer.TryCopyRecord(opt));
        byte[] copy = buffer.AsSpan(0, writer.Complete()).ToArray();
        H.AssertBytes(source.AsSpan(12), copy.AsSpan(12));
        Assert.IsTrue(DnsMessageInfo.TryGetEdns(copy, out DnsEdnsView edns));
        Assert.AreEqual((ushort)4096, edns.UdpPayloadSize);
        Assert.AreEqual((byte)1, edns.ExtendedRCode);
        Assert.IsTrue(edns.DnssecOk);
        H.AssertBytes(options, edns.Options);
    }

    [TestMethod]
    [DataRow("C00C 000F 0001 0000003C 0004  000A C021", DisplayName = "MX exchange is a pointer to itself")]
    [DataRow("C00C 000F 0001 0000003C 0001  00", DisplayName = "MX data shorter than the preference")]
    [DataRow("C00C 000F 0001 0000003C 0002  000A", DisplayName = "MX without an exchange")]
    [DataRow("C00C 0005 0001 0000003C 0003  056162 ", DisplayName = "CNAME target runs past the data")]
    [DataRow("C00C 0006 0001 0000003C 0003  0161 00", DisplayName = "SOA without RNAME")]
    [DataRow("C00C 0023 0001 0000003C 0005  0001 0001 FF", DisplayName = "NAPTR flags run past the data")]
    [DataRow("C00C 0021 0001 0000003C 0004  0001 0002", DisplayName = "SRV shorter than its fixed fields")]
    public void TryCopyRecord_MalformedNameInData_ReturnsFalse_AndLeavesTheWriterUsable(string recordHex)
    {
        byte[] source = H.Cat(H.Hex("0001 8000 0001 0001 0000 0000"), H.Wire("a"), H.Hex("00FF 0001"), H.Hex(recordHex));
        Assert.IsTrue(DnsMessageReader.TryCreate(source, out DnsMessageReader reader));
        Assert.IsTrue(reader.TryReadRecord(out DnsRecordView record));

        byte[] buffer = new byte[512];
        var writer = new DnsMessageWriter(buffer, 2, 0x8000);
        Assert.IsTrue(writer.TryAddQuestion(H.Wire("a"), DnsRecordType.ANY));
        int before = writer.Length;
        Assert.IsFalse(writer.TryCopyRecord(record));
        Assert.AreEqual(before, writer.Length);
        Assert.AreEqual((ushort)0, writer.Header.AnswerCount);
        Assert.IsTrue(writer.TryAddAddress(DnsSection.Answer, H.Wire("a"), 1, [1, 2, 3, 4]));
        byte[] copy = buffer.AsSpan(0, writer.Complete()).ToArray();
        Assert.HasCount(1, M.Records(copy));
    }

    [TestMethod]
    public void TryCopyRecord_DoesNotFit_ReturnsFalse_AndSetsTc()
    {
        byte[] source = SourceWithCompressedData();
        Assert.IsTrue(DnsMessageReader.TryCreate(source, out DnsMessageReader reader));
        Assert.IsTrue(reader.TryReadRecord(out DnsRecordView mx));
        byte[] buffer = new byte[12 + 20];
        var writer = new DnsMessageWriter(buffer, 2, 0x8000);
        Assert.IsFalse(writer.TryCopyRecord(mx));
        Assert.AreEqual(12, writer.Length);
        Assert.IsTrue(writer.IsTruncated);
    }
}

[TestClass]
public sealed class DnsMessageReaderTests
{
    [TestMethod]
    [DataRow(0)]
    [DataRow(11)]
    public void TryCreate_ShortBuffer_ReturnsFalse(int length)
    {
        Assert.IsFalse(DnsMessageReader.TryCreate(new byte[length], out _));
    }

    [TestMethod]
    public void HeaderOnly_HasNothingToRead()
    {
        Assert.IsTrue(DnsMessageReader.TryCreate(new byte[12], out DnsMessageReader reader));
        Assert.IsFalse(reader.TryReadQuestion(out _));
        Assert.IsFalse(reader.TryReadRecord(out _));
        Assert.IsFalse(reader.IsMalformed);
        Assert.AreEqual(12, reader.Position);
    }

    [TestMethod]
    public void TryReadRecord_SkipsUnreadQuestions()
    {
        byte[] message = H.Cat(
            H.Hex("0001 8000 0002 0001 0000 0000"),
            H.Wire("a.example"), H.Hex("0001 0001"),
            H.Wire("b.example"), H.Hex("0001 0001"),
            H.Hex("C00C 0001 0001 00000005 0004 01020304"));
        Assert.IsTrue(DnsMessageReader.TryCreate(message, out DnsMessageReader reader));
        Assert.IsTrue(reader.TryReadRecord(out DnsRecordView record));
        Assert.AreEqual("a.example", record.GetName().ToString());
        Assert.AreEqual(5u, record.Ttl);
        Assert.IsFalse(reader.TryReadQuestion(out _), "All questions were skipped.");
        Assert.IsFalse(reader.TryReadRecord(out _));
        Assert.IsFalse(reader.IsMalformed);
    }

    [TestMethod]
    public void Sections_FollowTheHeaderCounts()
    {
        byte[] record = H.Hex("00 0001 0001 00000001 0004 01020304");
        byte[] message = H.Cat(H.Hex("0001 8000 0000 0002 0001 0003"), record, record, record, record, record, record);
        Assert.IsTrue(DnsMessageReader.TryCreate(message, out DnsMessageReader reader));
        var sections = new List<DnsSection>();
        while (reader.TryReadRecord(out DnsRecordView r)) sections.Add(r.Section);
        CollectionAssert.AreEqual(new[]
        {
            DnsSection.Answer, DnsSection.Answer, DnsSection.Authority, DnsSection.Additional, DnsSection.Additional, DnsSection.Additional,
        }, sections);
        Assert.IsFalse(reader.IsMalformed);
    }

    [TestMethod]
    public void OctetsAfterTheLastRecord_AreIgnored()
    {
        byte[] message = H.Cat(M.Query("a.example"), H.Hex("DEADBEEF"));
        Assert.IsTrue(DnsMessageReader.TryCreate(message, out DnsMessageReader reader));
        Assert.IsTrue(reader.TryReadQuestion(out _));
        Assert.IsFalse(reader.TryReadRecord(out _));
        Assert.IsFalse(reader.IsMalformed);
        Assert.AreEqual(message.Length - 4, reader.Position);
    }

    [TestMethod]
    [DataRow("0001 0000 0001 0000 0000 0000", DisplayName = "question count without a question")]
    [DataRow("0001 0000 0001 0000 0000 0000 0161 00 0001 00", DisplayName = "question fixed part truncated")]
    [DataRow("0001 0000 0001 0000 0000 0000 0161", DisplayName = "question name not terminated")]
    [DataRow("0001 0000 0001 0000 0000 0000 4161 00 0001 0001", DisplayName = "question name with a reserved label type")]
    [DataRow("0001 0000 0001 0000 0000 0000 C00C 0001 0001", DisplayName = "question name is a pointer to itself")]
    [DataRow("0001 0000 0001 0000 0000 0000 C0FF 0001 0001", DisplayName = "question name is a pointer past the end")]
    [DataRow("0001 0000 0001 0000 0000 0000 0161 C00C 0001 0001", DisplayName = "question name loops back to itself")]
    [DataRow("0001 0000 0001 0000 0000 0000 C012 0001 0001 C00C 0001 0001", DisplayName = "question name is a forward pointer into a loop")]
    public void MalformedQuestion_SetsIsMalformed(string hex)
    {
        byte[] message = H.Hex(hex);
        Assert.IsTrue(DnsMessageReader.TryCreate(message, out DnsMessageReader reader));
        Assert.IsFalse(reader.TryReadQuestion(out _));
        Assert.IsTrue(reader.IsMalformed);
        // The state is sticky.
        Assert.IsFalse(reader.TryReadQuestion(out _));
        Assert.IsFalse(reader.TryReadRecord(out _));
        Assert.IsTrue(reader.IsMalformed);

        Assert.IsTrue(DnsMessageReader.TryCreate(message, out DnsMessageReader second));
        Assert.IsFalse(second.TryReadRecord(out _));
        Assert.IsTrue(second.IsMalformed);
        Assert.IsFalse(DnsMessageInfo.TryGetQuestion(message, out _));
        Assert.IsFalse(DnsMessage.TryParse(message, out _));
    }

    [TestMethod]
    [DataRow("0001 8000 0000 0001 0000 0000", DisplayName = "answer count without a record")]
    [DataRow("0001 8000 0000 0001 0000 0000 00 0001 0001 00000001 00", DisplayName = "record fixed part truncated")]
    [DataRow("0001 8000 0000 0001 0000 0000 00 0001 0001 00000001 0005 01020304", DisplayName = "data length exceeds the message")]
    [DataRow("0001 8000 0000 0001 0000 0000 00 0001 0001 00000001 FFFF", DisplayName = "maximum data length without data")]
    [DataRow("0001 8000 0000 0001 0000 0000 8100 0001 0001 00000001 0000", DisplayName = "owner with a reserved label type")]
    [DataRow("0001 8000 0000 0001 0000 0000 C00C 0001 0001 00000001 0000", DisplayName = "owner is a pointer to itself")]
    [DataRow("0001 8000 0000 0001 0000 0000 C00E C00C 0001 0001 00000001 0000", DisplayName = "owner is a two-pointer loop")]
    [DataRow("0001 8000 0000 0001 0000 0000 0161 C00C 0001 0001 00000001 0000", DisplayName = "owner is a label and a pointer back to it")]
    [DataRow("0001 8000 0000 0001 0000 0000 C018 0001 0001 00000001 0001 00", DisplayName = "owner is a forward pointer into its own data")]
    [DataRow("0001 8000 0000 0002 0000 0000 00 0001 0001 00000001 0000", DisplayName = "second record missing")]
    [DataRow("0001 8000 0000 0000 0000 0001 00 0029 04D0 00000000 0004 0000", DisplayName = "OPT data length exceeds the message")]
    public void MalformedRecord_SetsIsMalformed(string hex)
    {
        byte[] message = H.Hex(hex);
        Assert.IsTrue(DnsMessageReader.TryCreate(message, out DnsMessageReader reader));
        while (reader.TryReadRecord(out _)) { }
        Assert.IsTrue(reader.IsMalformed);
        Assert.IsFalse(reader.TryReadRecord(out _));
        Assert.IsFalse(DnsMessage.TryParse(message, out _));
        Assert.ThrowsExactly<DnsFormatException>(() => DnsMessage.Parse(message));
    }

    [TestMethod]
    public void OwnerName_LongerThan255Octets_AfterDecompression_IsMalformed()
    {
        // The question name has 191 octets. The record owner adds 64 octets and a pointer: 255 octets, the maximum.
        byte[] tail = H.Cat(H.Label(63), H.Label(63), H.Label(61), [0]);
        byte[] ok = H.Cat(H.Hex("0001 8000 0001 0001 0000 0000"), tail, H.Hex("0001 0001"),
            H.Label(63, (byte)'p'), H.Hex("C00C 0001 0001 00000001 0004 01020304"));
        Assert.IsTrue(DnsMessageReader.TryCreate(ok, out DnsMessageReader reader));
        Assert.IsTrue(reader.TryReadRecord(out DnsRecordView record));
        Assert.AreEqual(255, record.GetName().WireLength);
        Assert.IsTrue(DnsMessage.TryParse(ok, out DnsMessage? parsed));
        Assert.AreEqual(255, parsed.Answers[0].Name.WireLength);

        byte[] over = H.Cat(H.Hex("0001 8000 0001 0001 0000 0000"), tail, H.Hex("0001 0001"),
            H.Label(1, (byte)'q'), H.Label(62, (byte)'p'), H.Hex("C00C 0001 0001 00000001 0004 01020304"));
        Assert.IsTrue(DnsMessageReader.TryCreate(over, out reader));
        Assert.IsFalse(reader.TryReadRecord(out _));
        Assert.IsTrue(reader.IsMalformed);
        Assert.IsFalse(DnsMessage.TryParse(over, out _));
    }

    [TestMethod]
    public void ValidViews_NeverYieldAFallbackRootName()
    {
        // Every name the reader hands out must decode: a view never silently reports the root name for a bad owner.
        byte[] message = H.Cat(
            H.Hex("0001 8000 0001 0002 0000 0000"),
            H.Wire("a.example"), H.Hex("0001 0001"),
            H.Hex("C00C 0001 0001 00000001 0004 01020304"),
            H.Hex("C00C 0001 0001 00000001 0004 01020304"));
        // Corrupt the second owner pointer so that it points at itself.
        int secondOwner = message.Length - 16;
        Assert.AreEqual((byte)0xC0, message[secondOwner]);
        message[secondOwner + 1] = (byte)secondOwner;

        Assert.IsTrue(DnsMessageReader.TryCreate(message, out DnsMessageReader reader));
        Assert.IsTrue(reader.TryReadRecord(out DnsRecordView first));
        Assert.AreEqual("a.example", first.GetName().ToString());
        Assert.IsFalse(reader.TryReadRecord(out _));
        Assert.IsTrue(reader.IsMalformed);
        Assert.IsFalse(DnsMessage.TryParse(message, out _));
    }

    [TestMethod]
    public void RecordView_ToRecord_MalformedData_GivesUnknownRecordData()
    {
        // An A record with three octets of data.
        byte[] message = H.Hex("0001 8000 0000 0001 0000 0000 00 0001 0001 00000001 0003 010203");
        Assert.IsTrue(DnsMessageReader.TryCreate(message, out DnsMessageReader reader));
        Assert.IsTrue(reader.TryReadRecord(out DnsRecordView record));
        Assert.IsFalse(record.TryGetIPv4(out _));
        DnsRecord parsed = record.ToRecord();
        Assert.AreEqual(DnsRecordType.A, parsed.Type);
        var unknown = Assert.IsInstanceOfType<UnknownRecordData>(parsed.Data);
        Assert.IsTrue(unknown.IsMalformed);
        H.AssertBytes([1, 2, 3], unknown.Data);
        Assert.IsFalse(reader.IsMalformed);
    }

    [TestMethod]
    public void TryGetNameInData_RespectsTheDataBoundary()
    {
        // An MX record whose exchange name runs one octet past the end of its data into the next record.
        byte[] message = H.Cat(
            H.Hex("0001 8000 0000 0002 0000 0000"),
            H.Hex("00 000F 0001 00000001 0005  000A 03 6162"),
            H.Hex("63 0001 0001 00000001 0000"));
        Assert.IsTrue(DnsMessageReader.TryCreate(message, out DnsMessageReader reader));
        Assert.IsTrue(reader.TryReadRecord(out DnsRecordView mx));
        byte[] buffer = new byte[255];
        Assert.IsFalse(mx.TryGetNameInData(2, buffer, out _, out _));
        var unknown = Assert.IsInstanceOfType<UnknownRecordData>(mx.ToRecord().Data);
        Assert.IsTrue(unknown.IsMalformed);
    }
}
