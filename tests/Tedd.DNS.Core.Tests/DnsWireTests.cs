namespace Tedd.DNS.Core.Tests;

[TestClass]
public sealed class DnsWireWriterTests
{
    [TestMethod]
    public void Primitives_AreBigEndian()
    {
        byte[] buffer = new byte[64];
        var writer = new DnsWireWriter(buffer);
        writer.WriteByte(0xAB);
        Assert.AreEqual(1, writer.Position);
        writer.WriteUInt16(0x1234);
        Assert.AreEqual(3, writer.Position);
        writer.WriteUInt32(0x89ABCDEF);
        Assert.AreEqual(7, writer.Position);
        writer.WriteUInt48(0x0102_0304_0506);
        Assert.AreEqual(13, writer.Position);
        writer.WriteUInt64(0x1122_3344_5566_7788);
        Assert.AreEqual(21, writer.Position);
        writer.WriteBytes([0xDE, 0xAD]);
        Assert.AreEqual(23, writer.Position);
        writer.WriteCharString("hi"u8);
        Assert.AreEqual(26, writer.Position);
        writer.WriteCharString([]);
        writer.WriteBytes([]);
        Assert.AreEqual(27, writer.Position);
        Assert.IsFalse(writer.Overflowed);
        H.AssertBytes(H.Hex("AB 1234 89ABCDEF 010203040506 1122334455667788 DEAD 026869 00"), writer.WrittenSpan);
        Assert.AreEqual(64, writer.Limit);
        Assert.AreEqual(64, writer.Buffer.Length);
        Assert.IsTrue(writer.Compress);
        Assert.IsFalse(writer.LowercaseNames);
    }

    [TestMethod]
    public void UInt48_TruncatesHighBits()
    {
        byte[] buffer = new byte[6];
        var writer = new DnsWireWriter(buffer);
        writer.WriteUInt48(0xFFFF_0000_0000_0001);
        H.AssertBytes(H.Hex("000000000001"), buffer);
        writer.Rollback(0);
        writer.WriteUInt48(0xFFFF_FFFF_FFFF);
        H.AssertBytes(H.Hex("FFFFFFFFFFFF"), buffer);
    }

    [TestMethod]
    [DataRow(0, 0, DisplayName = "WriteByte")]
    [DataRow(1, 1, DisplayName = "WriteUInt16")]
    [DataRow(2, 3, DisplayName = "WriteUInt32")]
    [DataRow(3, 5, DisplayName = "WriteUInt48")]
    [DataRow(4, 7, DisplayName = "WriteUInt64")]
    [DataRow(5, 4, DisplayName = "WriteBytes")]
    [DataRow(6, 5, DisplayName = "WriteCharString")]
    [DataRow(7, 4, DisplayName = "WriteName")]
    public void Overflow_SetsFlag_WritesNothing_DoesNotThrow(int operation, int freeOctets)
    {
        // The buffer has 3 octets of prefix and then one octet less than the operation needs.
        byte[] buffer = new byte[3 + freeOctets];
        Array.Fill(buffer, (byte)0xEE);
        var writer = new DnsWireWriter(buffer);
        writer.WriteBytes([1, 2, 3]);
        Assert.IsFalse(writer.Overflowed);

        switch (operation)
        {
            case 0: writer.WriteByte(0x11); break;
            case 1: writer.WriteUInt16(0x1111); break;
            case 2: writer.WriteUInt32(0x11111111); break;
            case 3: writer.WriteUInt48(0x111111111111); break;
            case 4: writer.WriteUInt64(0x1111111111111111); break;
            case 5: writer.WriteBytes([0x11, 0x11, 0x11, 0x11, 0x11]); break;
            case 6: writer.WriteCharString([0x11, 0x11, 0x11, 0x11, 0x11]); break;
            case 7: writer.WriteName(H.Wire("abc")); break;
        }

        Assert.IsTrue(writer.Overflowed);
        Assert.AreEqual(3, writer.Position);
        H.AssertBytes([1, 2, 3], writer.WrittenSpan);
        // A name is written label by label, so octets past the position can be scratch; every other write is all or nothing.
        if (operation != 7)
            for (int i = 3; i < buffer.Length; i++) Assert.AreEqual((byte)0xEE, buffer[i], $"Octet {i} was written.");

        // Later writes are ignored even if they would fit.
        writer.WriteByte(0x22);
        writer.WriteBytes([]);
        writer.WriteName([0]);
        Assert.IsTrue(writer.Overflowed);
        Assert.AreEqual(3, writer.Position);
        if (operation != 7)
            for (int i = 3; i < buffer.Length; i++) Assert.AreEqual((byte)0xEE, buffer[i]);

        // Rollback clears the state.
        writer.Rollback(1);
        Assert.IsFalse(writer.Overflowed);
        Assert.AreEqual(1, writer.Position);
        writer.WriteByte(0x33);
        Assert.IsFalse(writer.Overflowed);
        H.AssertBytes([1, 0x33], writer.WrittenSpan);
    }

    [TestMethod]
    public void ExactFit_DoesNotOverflow()
    {
        byte[] buffer = new byte[8];
        var writer = new DnsWireWriter(buffer);
        writer.WriteUInt64(1);
        Assert.IsFalse(writer.Overflowed);
        Assert.AreEqual(8, writer.Position);
        writer.WriteBytes([]);
        Assert.IsFalse(writer.Overflowed);
        writer.WriteByte(1);
        Assert.IsTrue(writer.Overflowed);
    }

    [TestMethod]
    public void EmptyBuffer_Overflows()
    {
        var writer = new DnsWireWriter([]);
        Assert.AreEqual(0, writer.Limit);
        writer.WriteByte(1);
        Assert.IsTrue(writer.Overflowed);
        Assert.AreEqual(0, writer.Position);
        Assert.AreEqual(0, writer.WrittenSpan.Length);
    }

    [TestMethod]
    public void CharString_255Accepted_256Rejected()
    {
        byte[] buffer = new byte[1024];
        var writer = new DnsWireWriter(buffer);
        writer.WriteCharString(new byte[255]);
        Assert.IsFalse(writer.Overflowed);
        Assert.AreEqual(256, writer.Position);
        Assert.AreEqual((byte)255, buffer[0]);

        writer.WriteCharString(new byte[256]);
        Assert.IsTrue(writer.Overflowed);
        Assert.AreEqual(256, writer.Position);
        Assert.AreEqual((byte)0, buffer[256]);
    }

    [TestMethod]
    public void Limit_RestrictsWrites_AndClamps()
    {
        byte[] buffer = new byte[16];
        var writer = new DnsWireWriter(buffer);
        writer.Limit = 4;
        Assert.AreEqual(4, writer.Limit);
        writer.WriteUInt32(0xAABBCCDD);
        Assert.IsFalse(writer.Overflowed);
        writer.WriteByte(1);
        Assert.IsTrue(writer.Overflowed);
        Assert.AreEqual(4, writer.Position);
        Assert.AreEqual((byte)0, buffer[4]);

        writer.Rollback(4);
        writer.Limit = 6;
        writer.WriteUInt16(0x0102);
        Assert.IsFalse(writer.Overflowed);
        Assert.AreEqual(6, writer.Position);

        // The limit cannot go below the position or above the buffer.
        writer.Limit = 0;
        Assert.AreEqual(6, writer.Limit);
        writer.Limit = -5;
        Assert.AreEqual(6, writer.Limit);
        writer.Limit = 1000;
        Assert.AreEqual(16, writer.Limit);
        writer.WriteUInt64(7);
        Assert.IsFalse(writer.Overflowed);
        Assert.AreEqual(14, writer.Position);
    }

    [TestMethod]
    public void PatchUInt16_OverwritesInPlace()
    {
        byte[] buffer = new byte[8];
        var writer = new DnsWireWriter(buffer);
        writer.WriteUInt16(0);
        writer.WriteUInt32(0xFFFFFFFF);
        writer.PatchUInt16(0, 0xBEEF);
        writer.PatchUInt16(3, 0x0102);
        Assert.AreEqual(6, writer.Position);
        H.AssertBytes(H.Hex("BEEF FF0102FF"), writer.WrittenSpan);
    }

    // ---- Names ----

    [TestMethod]
    public void WriteName_Uncompressed_WhenNothingToPointAt()
    {
        byte[] buffer = new byte[64];
        var writer = new DnsWireWriter(buffer);
        writer.WriteName(DnsName.Parse("www.example.com"));
        H.AssertBytes(H.Wire("www.example.com"), writer.WrittenSpan);
        writer.WriteName(DnsName.Root);
        Assert.AreEqual(18, writer.Position);
        Assert.AreEqual((byte)0, buffer[17]);
    }

    [TestMethod]
    public void WriteName_CompressesAgainstEarlierNames()
    {
        byte[] buffer = new byte[256];
        var writer = new DnsWireWriter(buffer);
        writer.WriteName(DnsName.Parse("example.com"));              // offset 0, 13 octets
        writer.WriteName(DnsName.Parse("www.example.com"));          // offset 13: 3www C000
        writer.WriteName(DnsName.Parse("example.com"));              // offset 19: C000
        writer.WriteName(DnsName.Parse("com"));                      // offset 21: C008
        writer.WriteName(DnsName.Parse("www.example.com"));          // offset 23: C00D
        writer.WriteName(DnsName.Parse("mail.www.example.com"));     // offset 25: 4mail C00D
        writer.WriteName(DnsName.Parse("example.org"));              // offset 32: uncompressed, 13 octets
        writer.WriteName(DnsName.Parse("ftp.example.org"));          // offset 45: 3ftp C020
        writer.WriteName(DnsName.Root);                              // offset 51: 00
        Assert.IsFalse(writer.Overflowed);

        H.AssertBytes(H.Cat(
            H.Wire("example.com"),
            H.Hex("03777777 C000"),
            H.Hex("C000"),
            H.Hex("C008"),
            H.Hex("C00D"),
            H.Hex("046D61696C C00D"),
            H.Wire("example.org"),
            H.Hex("03667470 C020"),
            H.Hex("00")), writer.WrittenSpan);

        ReadOnlySpan<byte> message = writer.WrittenSpan;
        Assert.AreEqual("example.com", H.NameAt(message, 0));
        Assert.AreEqual("www.example.com", H.NameAt(message, 13));
        Assert.AreEqual("example.com", H.NameAt(message, 19));
        Assert.AreEqual("com", H.NameAt(message, 21));
        Assert.AreEqual("www.example.com", H.NameAt(message, 23));
        Assert.AreEqual("mail.www.example.com", H.NameAt(message, 25));
        Assert.AreEqual("example.org", H.NameAt(message, 32));
        Assert.AreEqual("ftp.example.org", H.NameAt(message, 45));
        Assert.AreEqual(".", H.NameAt(message, 51));
    }

    [TestMethod]
    public void WriteName_CompressionIsCaseInsensitive_AndDecodesToAnEqualName()
    {
        byte[] buffer = new byte[128];
        var writer = new DnsWireWriter(buffer);
        writer.WriteName(DnsName.Parse("Example.COM"));
        writer.WriteName(DnsName.Parse("WWW.example.com"));
        H.AssertBytes(H.Cat(H.Wire("Example.COM"), H.Hex("03575757 C000")), writer.WrittenSpan);
        Assert.AreEqual(DnsName.Parse("www.example.com"), DnsName.Parse(H.NameAt(writer.WrittenSpan, 13)));
    }

    [TestMethod]
    public void WriteName_AllowCompressionFalse_WritesInFull_ButIsATarget()
    {
        byte[] buffer = new byte[128];
        var writer = new DnsWireWriter(buffer);
        writer.WriteName(DnsName.Parse("example.com"));
        writer.WriteName(DnsName.Parse("srv.example.com"), allowCompression: false);
        writer.WriteName(DnsName.Parse("srv.example.com"));
        H.AssertBytes(H.Cat(H.Wire("example.com"), H.Wire("srv.example.com"), H.Hex("C00D")), writer.WrittenSpan);
    }

    [TestMethod]
    public void WriteName_CompressDisabled_NeverWritesPointers()
    {
        byte[] buffer = new byte[128];
        var writer = new DnsWireWriter(buffer, compress: false);
        Assert.IsFalse(writer.Compress);
        writer.WriteName(DnsName.Parse("example.com"));
        writer.WriteName(DnsName.Parse("www.example.com"));
        writer.WriteName(DnsName.Parse("example.com"));
        H.AssertBytes(H.Cat(H.Wire("example.com"), H.Wire("www.example.com"), H.Wire("example.com")), writer.WrittenSpan);

        // The property can be switched on later; names written before are not targets.
        writer.Compress = true;
        writer.WriteName(DnsName.Parse("example.com"));
        writer.WriteName(DnsName.Parse("example.com"));
        Assert.AreEqual(13 + 17 + 13 + 13 + 2, writer.Position);
    }

    [TestMethod]
    public void WriteName_LowercaseNames_FoldsCase_AndDisablesPointers()
    {
        byte[] buffer = new byte[128];
        var writer = new DnsWireWriter(buffer) { LowercaseNames = true };
        writer.WriteName(DnsName.Parse("WWW.Example.COM"));
        writer.WriteName(DnsName.Parse("www.EXAMPLE.com"));
        H.AssertBytes(H.Cat(H.Wire("www.example.com"), H.Wire("www.example.com")), writer.WrittenSpan);
        // Octets that are not letters are unchanged.
        writer.Rollback(0);
        writer.WriteName(DnsName.Parse(@"A\000Z\@\[.x"));
        H.AssertBytes(H.Hex("05 61 00 7A 40 5B 01 78 00"), writer.WrittenSpan);
    }

    [TestMethod]
    [DataRow("40 00", DisplayName = "label longer than 63")]
    [DataRow("C000", DisplayName = "compression pointer in the source")]
    [DataRow("03 6162", DisplayName = "truncated label")]
    [DataRow("03 616263", DisplayName = "no terminator")]
    [DataRow("03 616263 05 6162", DisplayName = "second label truncated")]
    [DataRow("", DisplayName = "empty")]
    public void WriteName_InvalidSource_OverflowsAndWritesNothing(string hex)
    {
        byte[] buffer = new byte[64];
        var writer = new DnsWireWriter(buffer);
        writer.WriteUInt16(0xFFFF);
        writer.WriteName(H.Hex(hex));
        Assert.IsTrue(writer.Overflowed);
        Assert.AreEqual(2, writer.Position);
        writer.Rollback(2);
        // The failed name left no compression target behind.
        writer.WriteName(H.Wire("abc"));
        H.AssertBytes(H.Cat([0xFF, 0xFF], H.Wire("abc")), writer.WrittenSpan);
    }

    [TestMethod]
    [DataRow(4, DisplayName = "no room for the second label")]
    [DataRow(12, DisplayName = "no room for the third label")]
    [DataRow(16, DisplayName = "no room for the terminator")]
    [DataRow(0, DisplayName = "no room at all")]
    public void WriteName_OverflowInsideAName_WritesNothing(int capacity)
    {
        byte[] buffer = new byte[2 + capacity];
        var writer = new DnsWireWriter(buffer);
        writer.WriteUInt16(0xFFFF);
        writer.WriteName(H.Wire("www.example.com"));   // needs 17 octets
        Assert.IsTrue(writer.Overflowed);
        Assert.AreEqual(2, writer.Position, "A name that does not fit must leave the position unchanged.");
        H.AssertBytes([0xFF, 0xFF], writer.WrittenSpan);
    }

    [TestMethod]
    public void WriteName_OverflowOnThePointer_WritesNothing()
    {
        byte[] buffer = new byte[13 + 4 + 1];
        var writer = new DnsWireWriter(buffer);
        writer.WriteName(H.Wire("example.com"));
        writer.WriteName(H.Wire("www.example.com"));   // needs 3www + a 2-octet pointer: one octet short
        Assert.IsTrue(writer.Overflowed);
        Assert.AreEqual(13, writer.Position);
        writer.Rollback(13);
        writer.WriteName(H.Wire("ww.example.com"));
        Assert.IsFalse(writer.Overflowed);
        Assert.AreEqual(18, writer.Position);
        Assert.AreEqual("ww.example.com", H.NameAt(writer.WrittenSpan, 13));
    }

    [TestMethod]
    public void Rollback_RemovesCompressionTargets()
    {
        byte[] buffer = new byte[128];
        var writer = new DnsWireWriter(buffer);
        writer.WriteName(H.Wire("example.com"));
        int mark = writer.Position;
        writer.WriteName(H.Wire("gone.example.net"));
        writer.Rollback(mark);
        Assert.AreEqual(mark, writer.Position);
        // Different octets now occupy the place of the removed name.
        writer.WriteBytes(new byte[18]);
        int second = writer.Position;
        writer.WriteName(H.Wire("gone.example.net"));
        H.AssertBytes(H.Wire("gone.example.net"), writer.WrittenSpan[second..]);
        // Targets before the rollback position survive.
        int third = writer.Position;
        writer.WriteName(H.Wire("www.example.com"));
        H.AssertBytes(H.Hex("03777777 C000"), writer.WrittenSpan[third..]);
    }

    [TestMethod]
    public void Compression_NeverPointsPastOffset0x3FFF()
    {
        byte[] buffer = new byte[0x4000 + 256];
        var writer = new DnsWireWriter(buffer);
        writer.WriteBytes(new byte[0x3FFE]);
        Assert.AreEqual(0x3FFE, writer.Position);

        // "aaa" starts at 0x3FFE (a legal target). "bbb" at 0x4002 and "example" at 0x4006 cannot be targets.
        writer.WriteName(H.Wire("aaa.bbb.example"));
        int second = writer.Position;
        Assert.AreEqual(0x3FFE + 17, second);
        writer.WriteName(H.Wire("bbb.example"));
        int third = writer.Position;
        H.AssertBytes(H.Wire("bbb.example"), writer.WrittenSpan[second..third]);

        writer.WriteName(H.Wire("aaa.bbb.example"));
        int fourth = writer.Position;
        H.AssertBytes(H.Hex("FFFE"), writer.WrittenSpan[third..fourth]);

        writer.WriteName(H.Wire("x.aaa.bbb.example"));
        int fifth = writer.Position;
        H.AssertBytes(H.Hex("0178 FFFE"), writer.WrittenSpan[fourth..fifth]);

        // A name written entirely past 0x3FFF is never a target.
        writer.WriteName(H.Wire("late.test"));
        int sixth = writer.Position;
        writer.WriteName(H.Wire("late.test"));
        H.AssertBytes(H.Wire("late.test"), writer.WrittenSpan[sixth..]);
        Assert.IsFalse(writer.Overflowed);

        ReadOnlySpan<byte> message = writer.WrittenSpan;
        Assert.AreEqual("aaa.bbb.example", H.NameAt(message, 0x3FFE));
        Assert.AreEqual("bbb.example", H.NameAt(message, second));
        Assert.AreEqual("aaa.bbb.example", H.NameAt(message, third));
        Assert.AreEqual("x.aaa.bbb.example", H.NameAt(message, fourth));
        Assert.AreEqual("late.test", H.NameAt(message, sixth));
    }

    [TestMethod]
    public void Compression_ManyNames_AllDecode_AndEveryPointerIsBackwardAndInRange()
    {
        byte[] buffer = new byte[0x10000];
        var writer = new DnsWireWriter(buffer);
        var random = new Random(1035);
        string[] tlds = ["com", "net", "org", "example", "test"];
        var names = new List<(int Offset, string Name)>();
        for (int i = 0; i < 1200; i++)
        {
            int labels = random.Next(1, 5);
            string name = string.Join('.', Enumerable.Range(0, labels).Select(_ => "l" + random.Next(0, 40))) + "." + tlds[random.Next(tlds.Length)];
            names.Add((writer.Position, name));
            writer.WriteName(DnsName.Parse(name));
            // Some filler between names, as record headers would be.
            writer.WriteBytes(new byte[random.Next(0, 24)]);
        }
        Assert.IsFalse(writer.Overflowed);
        Assert.IsGreaterThan(0x4000, writer.Position, "The test must cross the 14-bit offset limit.");

        byte[] message = writer.WrittenSpan.ToArray();
        int pointers = 0;
        foreach ((int offset, string name) in names)
        {
            Assert.AreEqual(name, H.NameAt(message, offset));
            // Walk the name as written and inspect a pointer, if it ends with one.
            int pos = offset;
            while (message[pos] != 0 && (message[pos] & 0xC0) == 0) pos += 1 + message[pos];
            if ((message[pos] & 0xC0) == 0xC0)
            {
                int target = ((message[pos] & 0x3F) << 8) | message[pos + 1];
                Assert.IsLessThan(offset, target, "A pointer must go backwards.");
                Assert.IsLessThan(0x4000, target);
                pointers++;
            }
        }
        Assert.IsGreaterThan(100, pointers, "Compression should have been used.");
    }

    [TestMethod]
    public void Compression_TargetTableFull_StillProducesValidOutput()
    {
        byte[] buffer = new byte[8192];
        var writer = new DnsWireWriter(buffer);
        var offsets = new List<int>();
        for (int i = 0; i < 200; i++)
        {
            offsets.Add(writer.Position);
            writer.WriteName(DnsName.Parse($"host{i}.zone{i}.example"));
        }
        offsets.Add(writer.Position);
        writer.WriteName(DnsName.Parse("host199.zone199.example"));
        Assert.IsFalse(writer.Overflowed);
        for (int i = 0; i < 200; i++) Assert.AreEqual($"host{i}.zone{i}.example", H.NameAt(writer.WrittenSpan, offsets[i]));
        Assert.AreEqual("host199.zone199.example", H.NameAt(writer.WrittenSpan, offsets[200]));
        // The first name is always a target.
        int last = writer.Position;
        writer.WriteName(DnsName.Parse("host0.zone0.example"));
        H.AssertBytes(H.Hex("C000"), writer.WrittenSpan[last..]);
    }
}

[TestClass]
public sealed class DnsWireReaderTests
{
    [TestMethod]
    public void Primitives_AreBigEndian()
    {
        byte[] data = H.Hex("AB 1234 89ABCDEF 010203040506 1122334455667788 DEAD 026869 00 FFFE");
        var reader = new DnsWireReader(data);
        Assert.AreEqual(0, reader.Position);
        Assert.AreEqual(data.Length, reader.End);
        Assert.AreEqual(data.Length, reader.Remaining);
        Assert.AreEqual(data.Length, reader.Message.Length);
        Assert.AreEqual((byte)0xAB, reader.ReadByte());
        Assert.AreEqual((ushort)0x1234, reader.ReadUInt16());
        Assert.AreEqual(0x89ABCDEFu, reader.ReadUInt32());
        Assert.AreEqual(0x0102_0304_0506ul, reader.ReadUInt48());
        Assert.AreEqual(0x1122_3344_5566_7788ul, reader.ReadUInt64());
        H.AssertBytes([0xDE, 0xAD], reader.ReadBytes(2));
        H.AssertBytes("hi"u8, reader.ReadCharString());
        Assert.AreEqual(0, reader.ReadCharString().Length);
        Assert.AreEqual(0, reader.ReadBytes(0).Length);
        Assert.AreEqual(2, reader.Remaining);
        H.AssertBytes([0xFF, 0xFE], reader.ReadRemaining());
        Assert.AreEqual(0, reader.Remaining);
        Assert.AreEqual(data.Length, reader.Position);
        Assert.AreEqual(0, reader.ReadRemaining().Length);
    }

    [TestMethod]
    public void Skip_Advances()
    {
        var reader = new DnsWireReader(H.Hex("0102030405"));
        reader.Skip(3);
        Assert.AreEqual(3, reader.Position);
        Assert.AreEqual((byte)4, reader.ReadByte());
        reader.Skip(0);
        reader.Skip(1);
        Assert.AreEqual(0, reader.Remaining);
    }

    [TestMethod]
    [DataRow(0, 0, DisplayName = "ReadByte")]
    [DataRow(1, 1, DisplayName = "ReadUInt16")]
    [DataRow(2, 3, DisplayName = "ReadUInt32")]
    [DataRow(3, 5, DisplayName = "ReadUInt48")]
    [DataRow(4, 7, DisplayName = "ReadUInt64")]
    [DataRow(5, 4, DisplayName = "ReadBytes(5)")]
    [DataRow(6, 5, DisplayName = "ReadCharString with length 5")]
    [DataRow(7, 4, DisplayName = "Skip(5)")]
    [DataRow(8, 4, DisplayName = "ReadName")]
    [DataRow(9, 0, DisplayName = "ReadCharString without a length octet")]
    [DataRow(10, 3, DisplayName = "ReadBytes(-1)")]
    [DataRow(11, 3, DisplayName = "Skip(-1)")]
    public void Underrun_ThrowsDnsFormatException(int operation, int available)
    {
        byte[] data = new byte[available];
        if (available > 0) data[0] = 5;    // a char-string length or a label length that exceeds the data
        Assert.ThrowsExactly<DnsFormatException>(() =>
        {
            var reader = new DnsWireReader(data);
            switch (operation)
            {
                case 0: reader.ReadByte(); break;
                case 1: reader.ReadUInt16(); break;
                case 2: reader.ReadUInt32(); break;
                case 3: reader.ReadUInt48(); break;
                case 4: reader.ReadUInt64(); break;
                case 5: reader.ReadBytes(5); break;
                case 6: reader.ReadCharString(); break;
                case 7: reader.Skip(5); break;
                case 8: reader.ReadName(); break;
                case 9: reader.ReadCharString(); break;
                case 10: reader.ReadBytes(-1); break;
                case 11: reader.Skip(-1); break;
            }
        });
    }

    [TestMethod]
    public void Underrun_DoesNotAdvance()
    {
        var reader = new DnsWireReader(H.Hex("010203"));
        reader.ReadByte();
        try
        {
            reader.ReadUInt32();
            Assert.Fail("Expected an exception.");
        }
        catch (DnsFormatException)
        {
        }
        Assert.AreEqual(1, reader.Position);
        Assert.AreEqual((ushort)0x0203, reader.ReadUInt16());
    }

    [TestMethod]
    public void Range_LimitsReads()
    {
        byte[] data = H.Hex("00 01 02 03 04 05 06 07");
        var reader = new DnsWireReader(data, 2, 5);
        Assert.AreEqual(2, reader.Position);
        Assert.AreEqual(5, reader.End);
        Assert.AreEqual(3, reader.Remaining);
        Assert.AreEqual(8, reader.Message.Length);
        Assert.AreEqual((ushort)0x0203, reader.ReadUInt16());
        H.AssertBytes([4], reader.ReadRemaining());

        Assert.ThrowsExactly<DnsFormatException>(() =>
        {
            var r = new DnsWireReader(data, 2, 5);
            r.ReadUInt32();     // the message has the octets, the range does not
        });
        var empty = new DnsWireReader(data, 8, 8);
        Assert.AreEqual(0, empty.Remaining);
    }

    [TestMethod]
    [DataRow(-1, 4)]
    [DataRow(5, 4)]
    [DataRow(0, 9)]
    [DataRow(9, 9)]
    [DataRow(0, -1)]
    public void Range_Invalid_Throws(int start, int end)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() =>
        {
            var reader = new DnsWireReader(new byte[8], start, end);
            reader.Skip(0);
        });
    }

    [TestMethod]
    public void ReadName_Uncompressed_Compressed_Root()
    {
        byte[] message = H.Hex("076578616D706C65 03636F6D 00  03777777 C000  00  C00D");
        var reader = new DnsWireReader(message);
        Assert.AreEqual("example.com", reader.ReadName().ToString());
        Assert.AreEqual(13, reader.Position);
        Assert.AreEqual("www.example.com", reader.ReadName().ToString());
        Assert.AreEqual(19, reader.Position);
        DnsName root = reader.ReadName();
        Assert.IsTrue(root.IsRoot);
        Assert.AreEqual(20, reader.Position);
        Span<byte> destination = stackalloc byte[255];
        int written = reader.ReadName(destination);
        Assert.AreEqual(17, written);
        H.AssertBytes(H.Wire("www.example.com"), destination[..written]);
        Assert.AreEqual(0, reader.Remaining);
    }

    [TestMethod]
    public void ReadName_OwnsItsMemory()
    {
        byte[] message = H.Wire("copy.example");
        var reader = new DnsWireReader(message);
        DnsName name = reader.ReadName();
        Array.Clear(message);
        Assert.AreEqual("copy.example", name.ToString());
    }

    [TestMethod]
    public void ReadName_InARange_FollowsPointersOutOfTheRange_ButMustEndInside()
    {
        byte[] message = H.Hex("076578616D706C65 03636F6D 00  03777777 C000  FFFF");
        // The range is exactly the compressed name.
        var reader = new DnsWireReader(message, 13, 19);
        Assert.AreEqual("www.example.com", reader.ReadName().ToString());
        Assert.AreEqual(0, reader.Remaining);

        // The range ends inside the name: the label would have to be read past the end.
        Assert.ThrowsExactly<DnsFormatException>(() =>
        {
            var r = new DnsWireReader(message, 13, 18);
            r.ReadName();
        });
        Assert.ThrowsExactly<DnsFormatException>(() =>
        {
            var r = new DnsWireReader(message, 13, 15);
            r.ReadName();
        });
        Assert.ThrowsExactly<DnsFormatException>(() =>
        {
            var r = new DnsWireReader(message, 0, 12);
            r.ReadName();
        });
    }

    [TestMethod]
    [DataRow("C000", DisplayName = "pointer to itself")]
    [DataRow("C002 C000", DisplayName = "forward pointer")]
    [DataRow("03616263 C000", DisplayName = "label and pointer back to it")]
    [DataRow("4100", DisplayName = "reserved label type")]
    [DataRow("03616263", DisplayName = "no terminator")]
    public void ReadName_Malformed_Throws(string hex)
    {
        byte[] message = H.Hex(hex);
        Assert.ThrowsExactly<DnsFormatException>(() =>
        {
            var reader = new DnsWireReader(message);
            reader.ReadName();
        });
    }

    [TestMethod]
    public void WriterOutput_ReadsBack()
    {
        byte[] buffer = new byte[256];
        var writer = new DnsWireWriter(buffer);
        writer.WriteName(DnsName.Parse("a.example"));
        writer.WriteUInt16(0xCAFE);
        writer.WriteName(DnsName.Parse("b.a.example"));
        writer.WriteUInt48(123456789012);
        writer.WriteCharString("text"u8);
        writer.WriteUInt64(ulong.MaxValue);
        writer.WriteName(DnsName.Parse("B.A.EXAMPLE"));
        writer.WriteUInt32(42);

        var reader = new DnsWireReader(writer.WrittenSpan);
        Assert.AreEqual("a.example", reader.ReadName().ToString());
        Assert.AreEqual((ushort)0xCAFE, reader.ReadUInt16());
        Assert.AreEqual("b.a.example", reader.ReadName().ToString());
        Assert.AreEqual(123456789012ul, reader.ReadUInt48());
        H.AssertBytes("text"u8, reader.ReadCharString());
        Assert.AreEqual(ulong.MaxValue, reader.ReadUInt64());
        Assert.AreEqual(DnsName.Parse("b.a.example"), reader.ReadName());
        Assert.AreEqual(42u, reader.ReadUInt32());
        Assert.AreEqual(0, reader.Remaining);
    }
}
