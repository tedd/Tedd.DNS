namespace Tedd.DNS.Core.Tests;

[TestClass]
public sealed class DnsHeaderTests
{
    private static DnsHeader RoundTrip(DnsHeader header)
    {
        byte[] buffer = new byte[DnsHeader.Size];
        header.Write(buffer);
        Assert.IsTrue(DnsHeader.TryRead(buffer, out DnsHeader read));
        return read;
    }

    [TestMethod]
    [DataRow(DnsHeaderFlags.Response, 0x80, 0x00)]
    [DataRow(DnsHeaderFlags.AuthoritativeAnswer, 0x04, 0x00)]
    [DataRow(DnsHeaderFlags.Truncated, 0x02, 0x00)]
    [DataRow(DnsHeaderFlags.RecursionDesired, 0x01, 0x00)]
    [DataRow(DnsHeaderFlags.RecursionAvailable, 0x00, 0x80)]
    [DataRow(DnsHeaderFlags.Reserved, 0x00, 0x40)]
    [DataRow(DnsHeaderFlags.AuthenticData, 0x00, 0x20)]
    [DataRow(DnsHeaderFlags.CheckingDisabled, 0x00, 0x10)]
    public void EachFlag_HasItsWireBit_AndRoundTrips(DnsHeaderFlags flag, int byte2, int byte3)
    {
        var header = new DnsHeader { Flags = flag };
        byte[] buffer = new byte[DnsHeader.Size];
        header.Write(buffer);
        Assert.AreEqual((byte)byte2, buffer[2]);
        Assert.AreEqual((byte)byte3, buffer[3]);

        DnsHeader read = RoundTrip(header);
        Assert.AreEqual(flag, read.Flags);
        Assert.AreEqual(DnsOpCode.Query, read.OpCode);
        Assert.AreEqual(DnsResponseCode.NoError, read.ResponseCode);
        Assert.AreEqual(flag == DnsHeaderFlags.Response, read.IsResponse);
        Assert.AreEqual(flag == DnsHeaderFlags.Truncated, read.IsTruncated);
    }

    [TestMethod]
    public void AllFlagCombinations_RoundTrip()
    {
        DnsHeaderFlags[] flags = Enum.GetValues<DnsHeaderFlags>().Where(f => f != DnsHeaderFlags.None).ToArray();
        for (int mask = 0; mask < 1 << flags.Length; mask++)
        {
            DnsHeaderFlags combined = DnsHeaderFlags.None;
            for (int i = 0; i < flags.Length; i++)
                if ((mask & (1 << i)) != 0) combined |= flags[i];
            var header = new DnsHeader { OpCode = DnsOpCode.Update, ResponseCode = DnsResponseCode.Refused, Flags = combined };
            DnsHeader read = RoundTrip(header);
            Assert.AreEqual(combined, read.Flags);
            Assert.AreEqual(DnsOpCode.Update, read.OpCode);
            Assert.AreEqual(DnsResponseCode.Refused, read.ResponseCode);
        }
    }

    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(3)]
    [DataRow(4)]
    [DataRow(5)]
    [DataRow(6)]
    [DataRow(7)]
    [DataRow(8)]
    [DataRow(9)]
    [DataRow(10)]
    [DataRow(11)]
    [DataRow(12)]
    [DataRow(13)]
    [DataRow(14)]
    [DataRow(15)]
    public void OpCode_And_RCode_RoundTrip_Independently(int value)
    {
        const DnsHeaderFlags AllFlags = (DnsHeaderFlags)0x87F0;
        var header = new DnsHeader { Flags = AllFlags, OpCode = (DnsOpCode)value };
        Assert.AreEqual((ushort)(0x87F0 | (value << 11)), header.RawFlags);
        DnsHeader read = RoundTrip(header);
        Assert.AreEqual((DnsOpCode)value, read.OpCode);
        Assert.AreEqual(DnsResponseCode.NoError, read.ResponseCode);
        Assert.AreEqual(AllFlags, read.Flags);

        header = new DnsHeader { Flags = AllFlags, ResponseCode = (DnsResponseCode)value };
        Assert.AreEqual((ushort)(0x87F0 | value), header.RawFlags);
        read = RoundTrip(header);
        Assert.AreEqual((DnsResponseCode)value, read.ResponseCode);
        Assert.AreEqual(DnsOpCode.Query, read.OpCode);
        Assert.AreEqual(AllFlags, read.Flags);

        // Opcode and response code together with no flags.
        header = new DnsHeader { OpCode = (DnsOpCode)value, ResponseCode = (DnsResponseCode)(15 - value) };
        read = RoundTrip(header);
        Assert.AreEqual((DnsOpCode)value, read.OpCode);
        Assert.AreEqual((DnsResponseCode)(15 - value), read.ResponseCode);
        Assert.AreEqual(DnsHeaderFlags.None, read.Flags);
    }

    [TestMethod]
    public void Setters_DoNotDisturbOtherFields()
    {
        var header = new DnsHeader { RawFlags = 0xFFFF };
        header.OpCode = DnsOpCode.Query;
        Assert.AreEqual((ushort)0x87FF, header.RawFlags);
        header.ResponseCode = DnsResponseCode.NoError;
        Assert.AreEqual((ushort)0x87F0, header.RawFlags);
        header.Flags = DnsHeaderFlags.None;
        Assert.AreEqual((ushort)0, header.RawFlags);

        header = new DnsHeader { OpCode = DnsOpCode.Notify, ResponseCode = DnsResponseCode.NotAuth };
        header.Flags = (DnsHeaderFlags)0xFFFF;
        Assert.AreEqual(DnsOpCode.Notify, header.OpCode);
        Assert.AreEqual(DnsResponseCode.NotAuth, header.ResponseCode);
        // A response code above 15 keeps only its low four bits in the header.
        header.ResponseCode = DnsResponseCode.BadCookie;
        Assert.AreEqual((DnsResponseCode)7, header.ResponseCode);
        Assert.AreEqual(DnsOpCode.Notify, header.OpCode);
    }

    [TestMethod]
    public void AllFields_RoundTrip_BigEndian()
    {
        var header = new DnsHeader
        {
            Id = 0x1234, RawFlags = 0x8583, QuestionCount = 0x0102, AnswerCount = 0x0304, AuthorityCount = 0x0506, AdditionalCount = 0x0708,
        };
        byte[] buffer = new byte[DnsHeader.Size];
        header.Write(buffer);
        H.AssertBytes(H.Hex("1234 8583 0102 0304 0506 0708"), buffer);
        DnsHeader read = RoundTrip(header);
        Assert.AreEqual((ushort)0x1234, read.Id);
        Assert.AreEqual((ushort)0x8583, read.RawFlags);
        Assert.AreEqual((ushort)0x0102, read.QuestionCount);
        Assert.AreEqual((ushort)0x0304, read.AnswerCount);
        Assert.AreEqual((ushort)0x0506, read.AuthorityCount);
        Assert.AreEqual((ushort)0x0708, read.AdditionalCount);
        Assert.IsTrue(read.IsResponse);
        Assert.AreEqual(DnsResponseCode.NameError, read.ResponseCode);
        Assert.AreEqual(DnsHeaderFlags.Response | DnsHeaderFlags.AuthoritativeAnswer | DnsHeaderFlags.RecursionDesired | DnsHeaderFlags.RecursionAvailable, read.Flags);
    }

    [TestMethod]
    public void MaxValues_RoundTrip()
    {
        var header = new DnsHeader
        {
            Id = 0xFFFF, RawFlags = 0xFFFF, QuestionCount = 0xFFFF, AnswerCount = 0xFFFF, AuthorityCount = 0xFFFF, AdditionalCount = 0xFFFF,
        };
        DnsHeader read = RoundTrip(header);
        Assert.AreEqual(header, read);
    }

    [TestMethod]
    [DataRow(0)]
    [DataRow(1)]
    [DataRow(2)]
    [DataRow(11)]
    public void TryRead_ShortBuffer_ReturnsFalse(int length)
    {
        byte[] buffer = new byte[length];
        Array.Fill(buffer, (byte)0xFF);
        Assert.IsFalse(DnsHeader.TryRead(buffer, out DnsHeader header));
        Assert.AreEqual(default, header);
    }

    [TestMethod]
    public void TryRead_IgnoresOctetsAfterTheHeader()
    {
        byte[] buffer = H.Hex("ABCD 0100 0001 0000 0000 0000 FFFFFFFF");
        Assert.IsTrue(DnsHeader.TryRead(buffer, out DnsHeader header));
        Assert.AreEqual((ushort)0xABCD, header.Id);
        Assert.AreEqual((ushort)1, header.QuestionCount);
        Assert.AreEqual(DnsHeaderFlags.RecursionDesired, header.Flags);
    }

    [TestMethod]
    public void Write_ShortBuffer_Throws()
    {
        Assert.Throws<ArgumentException>(() => new DnsHeader().Write(new byte[11]));
    }

    [TestMethod]
    public void ReadId_WriteId()
    {
        byte[] buffer = new byte[DnsHeader.Size];
        DnsHeader.WriteId(buffer, 0xBEEF);
        H.AssertBytes(H.Hex("BEEF"), buffer.AsSpan(0, 2));
        Assert.AreEqual((ushort)0xBEEF, DnsHeader.ReadId(buffer));
        Assert.IsTrue(DnsHeader.TryRead(buffer, out DnsHeader header));
        Assert.AreEqual((ushort)0xBEEF, header.Id);
    }
}

[TestClass]
public sealed class DnsMnemonicsTests
{
    [TestMethod]
    [DataRow(DnsRecordType.A, "A")]
    [DataRow(DnsRecordType.AAAA, "AAAA")]
    [DataRow(DnsRecordType.NSAPPTR, "NSAP-PTR")]
    [DataRow(DnsRecordType.NSEC3PARAM, "NSEC3PARAM")]
    [DataRow(DnsRecordType.HTTPS, "HTTPS")]
    [DataRow(DnsRecordType.ANY, "ANY")]
    [DataRow(DnsRecordType.DLV, "DLV")]
    [DataRow((DnsRecordType)65280, "TYPE65280")]
    [DataRow((DnsRecordType)54, "TYPE54")]
    [DataRow((DnsRecordType)65535, "TYPE65535")]
    [DataRow(DnsRecordType.None, "TYPE0")]
    public void RecordType_ToMnemonic(DnsRecordType type, string expected)
    {
        Assert.AreEqual(expected, type.ToMnemonic());
        Assert.IsTrue(DnsMnemonics.TryParseRecordType(expected, out DnsRecordType parsed));
        Assert.AreEqual(type, parsed);
        Assert.IsTrue(DnsMnemonics.TryParseRecordType(expected.ToLowerInvariant(), out parsed));
        Assert.AreEqual(type, parsed);
    }

    [TestMethod]
    public void RecordType_EveryDefinedValue_RoundTrips()
    {
        foreach (DnsRecordType type in Enum.GetValues<DnsRecordType>())
        {
            string mnemonic = type.ToMnemonic();
            Assert.IsTrue(DnsMnemonics.TryParseRecordType(mnemonic, out DnsRecordType parsed), mnemonic);
            Assert.AreEqual(type, parsed, mnemonic);
            // The RFC 3597 form always works.
            Assert.IsTrue(DnsMnemonics.TryParseRecordType("TYPE" + (ushort)type, out parsed));
            Assert.AreEqual(type, parsed);
        }
    }

    [TestMethod]
    [DataRow("TYPE1", DnsRecordType.A)]
    [DataRow("type28", DnsRecordType.AAAA)]
    [DataRow("Type255", DnsRecordType.ANY)]
    [DataRow("nsap-ptr", DnsRecordType.NSAPPTR)]
    [DataRow("mx", DnsRecordType.MX)]
    [DataRow("Soa", DnsRecordType.SOA)]
    public void RecordType_Parse_Accepts(string text, DnsRecordType expected)
    {
        Assert.IsTrue(DnsMnemonics.TryParseRecordType(text, out DnsRecordType parsed));
        Assert.AreEqual(expected, parsed);
    }

    [TestMethod]
    [DataRow("")]
    [DataRow("TYPE")]
    [DataRow("TYPE65536")]
    [DataRow("TYPE-1")]
    [DataRow("TYPE+1")]
    [DataRow("TYPE 1")]
    [DataRow("TYPE1x")]
    [DataRow("1")]
    [DataRow("28")]
    [DataRow("+1")]
    [DataRow("-1")]
    [DataRow(" A")]
    [DataRow("A ")]
    [DataRow("A,NS")]
    [DataRow("A, NS")]
    [DataRow("None")]
    [DataRow("BOGUS")]
    [DataRow("IN")]
    public void RecordType_Parse_Rejects(string text)
    {
        Assert.IsFalse(DnsMnemonics.TryParseRecordType(text, out DnsRecordType parsed), $"'{text}' parsed as {parsed}");
        Assert.AreEqual(DnsRecordType.None, parsed);
    }

    [TestMethod]
    [DataRow(DnsClass.IN, "IN")]
    [DataRow(DnsClass.CS, "CS")]
    [DataRow(DnsClass.CH, "CH")]
    [DataRow(DnsClass.HS, "HS")]
    [DataRow(DnsClass.None, "NONE")]
    [DataRow(DnsClass.Any, "ANY")]
    [DataRow((DnsClass)32, "CLASS32")]
    [DataRow((DnsClass)0, "CLASS0")]
    [DataRow((DnsClass)65535, "CLASS65535")]
    public void Class_ToMnemonic_And_Parse(DnsClass cls, string expected)
    {
        Assert.AreEqual(expected, cls.ToMnemonic());
        Assert.IsTrue(DnsMnemonics.TryParseClass(expected, out DnsClass parsed));
        Assert.AreEqual(cls, parsed);
        Assert.IsTrue(DnsMnemonics.TryParseClass(expected.ToLowerInvariant(), out parsed));
        Assert.AreEqual(cls, parsed);
    }

    [TestMethod]
    public void Class_GenericForm()
    {
        Assert.IsTrue(DnsMnemonics.TryParseClass("CLASS1", out DnsClass parsed));
        Assert.AreEqual(DnsClass.IN, parsed);
        Assert.IsTrue(DnsMnemonics.TryParseClass("class255", out parsed));
        Assert.AreEqual(DnsClass.Any, parsed);
    }

    [TestMethod]
    [DataRow("")]
    [DataRow("CLASS")]
    [DataRow("CLASS65536")]
    [DataRow("CLASS-1")]
    [DataRow("1")]
    [DataRow("+1")]
    [DataRow("-1")]
    [DataRow(" IN")]
    [DataRow("IN,CH")]
    [DataRow("A")]
    [DataRow("INTERNET")]
    public void Class_Parse_Rejects(string text)
    {
        Assert.IsFalse(DnsMnemonics.TryParseClass(text, out DnsClass parsed), $"'{text}' parsed as {parsed}");
    }

    [TestMethod]
    [DataRow(DnsResponseCode.NoError, "NOERROR")]
    [DataRow(DnsResponseCode.FormatError, "FORMERR")]
    [DataRow(DnsResponseCode.ServerFailure, "SERVFAIL")]
    [DataRow(DnsResponseCode.NameError, "NXDOMAIN")]
    [DataRow(DnsResponseCode.NotImplemented, "NOTIMP")]
    [DataRow(DnsResponseCode.Refused, "REFUSED")]
    [DataRow(DnsResponseCode.YXDomain, "YXDOMAIN")]
    [DataRow(DnsResponseCode.YXRRSet, "YXRRSET")]
    [DataRow(DnsResponseCode.NXRRSet, "NXRRSET")]
    [DataRow(DnsResponseCode.NotAuth, "NOTAUTH")]
    [DataRow(DnsResponseCode.NotZone, "NOTZONE")]
    [DataRow(DnsResponseCode.BadVersion, "BADVERS")]
    [DataRow(DnsResponseCode.BadCookie, "BADCOOKIE")]
    [DataRow((DnsResponseCode)3841, "RCODE3841")]
    public void ResponseCode_ToMnemonic(DnsResponseCode code, string expected) => Assert.AreEqual(expected, code.ToMnemonic());

    [TestMethod]
    [DataRow(DnsRecordType.OPT, 41)]
    [DataRow(DnsRecordType.RRSIG, 46)]
    [DataRow(DnsRecordType.SVCB, 64)]
    [DataRow(DnsRecordType.HTTPS, 65)]
    [DataRow(DnsRecordType.CAA, 257)]
    [DataRow(DnsRecordType.DLV, 32769)]
    [DataRow(DnsResponseCode.BadVersion, 16)]
    [DataRow(DnsResponseCode.BadCookie, 23)]
    [DataRow(EdnsOptionCode.ClientSubnet, 8)]
    [DataRow(EdnsOptionCode.Cookie, 10)]
    [DataRow(EdnsOptionCode.ExtendedError, 15)]
    [DataRow(DnssecAlgorithm.EcdsaP256Sha256, 13)]
    [DataRow(DnssecAlgorithm.Ed25519, 15)]
    [DataRow(DnsOpCode.Update, 5)]
    [DataRow(DnsClass.None, 254)]
    [DataRow(DnssecDigestType.Sha384, 4)]
    [DataRow(SvcParamKey.Ech, 5)]
    public void EnumValues_MatchIana(object value, int expected) => Assert.AreEqual(expected, Convert.ToInt32(value));

    [TestMethod]
    public void DnsFormatException_IsAFormatException()
    {
        var inner = new InvalidOperationException("inner");
        var e = new DnsFormatException("outer", inner);
        Assert.IsInstanceOfType<FormatException>(e);
        Assert.AreEqual("outer", e.Message);
        Assert.AreSame(inner, e.InnerException);
        Assert.AreEqual("m", new DnsFormatException("m").Message);
    }
}
