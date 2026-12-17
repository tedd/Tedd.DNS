using System.Buffers.Binary;
using System.Net;
using System.Text;

namespace Tedd.DNS.NetBios.Tests;

[TestClass]
public sealed class NetBiosWireTests
{
    [TestMethod]
    public void FirstLevelEncodingMatchesRfc1001TestVectors()
    {
        var fred = new NetBiosName("FRED", suffix: 0x20);
        Span<byte> raw = stackalloc byte[16];
        Span<byte> encoded = stackalloc byte[32];
        fred.WriteRaw16(raw);
        NetBiosName.EncodeFirstLevel(raw, encoded);
        Assert.AreEqual("EGFCEFEECACACACACACACACACACACACA", Encoding.ASCII.GetString(encoded));

        Span<byte> wildRaw = stackalloc byte[16];
        Span<byte> wildEnc = stackalloc byte[32];
        NetBiosName.Wildcard.WriteRaw16(wildRaw);
        NetBiosName.EncodeFirstLevel(wildRaw, wildEnc);
        Assert.AreEqual("CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", Encoding.ASCII.GetString(wildEnc));

        Span<byte> decoded = stackalloc byte[16];
        Assert.IsTrue(NetBiosName.TryDecodeFirstLevel(encoded, decoded));
        NetBiosName roundTrip = NetBiosName.FromRaw16(decoded);
        Assert.AreEqual(fred, roundTrip);
        Assert.AreEqual("FRED", roundTrip.Name);
        Assert.AreEqual(0x20, roundTrip.Suffix);
    }

    [TestMethod]
    public void FirstLevelEncodingRoundTripsAll256ByteValues()
    {
        Span<byte> raw = stackalloc byte[16];
        Span<byte> encoded = stackalloc byte[32];
        Span<byte> decoded = stackalloc byte[16];

        for (int block = 0; block < 16; block++)
        {
            for (int i = 0; i < 16; i++)
                raw[i] = (byte)(block * 16 + i);

            NetBiosName.EncodeFirstLevel(raw, encoded);
            for (int i = 0; i < 32; i++)
                Assert.IsTrue(encoded[i] is >= (byte)'A' and <= (byte)'P', $"Encoded byte {encoded[i]} out of range");

            Assert.IsTrue(NetBiosName.TryDecodeFirstLevel(encoded, decoded));
            Assert.IsTrue(raw.SequenceEqual(decoded));
        }
    }

    [TestMethod]
    public void TryDecodeFirstLevelRejectsInvalidCharactersAndShortBuffers()
    {
        Span<byte> raw = stackalloc byte[16];
        // Character above 'P'
        Assert.IsFalse(NetBiosName.TryDecodeFirstLevel("EGFCEFEECACACACACACACACACACACACZ"u8, raw));
        // Character below 'A'
        Assert.IsFalse(NetBiosName.TryDecodeFirstLevel("@GFCEFEECACACACACACACACACACACACA"u8, raw));
        // High nibble invalid at various positions
        Assert.IsFalse(NetBiosName.TryDecodeFirstLevel("AAAAAAAAAAAAAAAAQAAAAAAAAAAAAAAA"u8, raw));
        // Short source / short destination
        Assert.IsFalse(NetBiosName.TryDecodeFirstLevel("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"u8, raw));
        Assert.IsFalse(NetBiosName.TryDecodeFirstLevel("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"u8, raw[..15]));
    }

    [TestMethod]
    public void NetBiosNameConstructionParsingAndEqualityEdgeCases()
    {
        var maxLen = new NetBiosName("ABCDEFGHIJKLMNO", NetBiosSuffix.Workstation);
        Assert.AreEqual("ABCDEFGHIJKLMNO", maxLen.Name);
        Assert.AreEqual("ABCDEFGHIJKLMNO<00>", maxLen.ToString());

        var trimmed = new NetBiosName("host   ", NetBiosSuffix.FileServer);
        Assert.AreEqual("HOST", trimmed.Name);
        Assert.AreEqual(new NetBiosName("HOST", NetBiosSuffix.FileServer), trimmed);
        Assert.AreEqual(trimmed.GetHashCode(), new NetBiosName("HOST", NetBiosSuffix.FileServer).GetHashCode());

        // "*" with non-zero suffix is NOT wildcard
        var starFile = new NetBiosName("*", NetBiosSuffix.FileServer);
        Assert.IsFalse(starFile.IsWildcard);
        Assert.AreEqual("*<20>", starFile.ToString());

        // Wildcard with scope
        var scopedWild = new NetBiosName("*", 0, "CORP.LAN");
        Assert.IsTrue(scopedWild.IsWildcard);
        Assert.AreEqual("corp.lan", scopedWild.Scope);
        Assert.AreEqual("*.corp.lan", scopedWild.ToString());
        Assert.AreEqual("*", NetBiosName.Wildcard.ToString());

        // Parse / TryParse with <XX> suffix
        Assert.IsTrue(NetBiosName.TryParse("nas<20>", out NetBiosName parsed));
        Assert.AreEqual("NAS", parsed.Name);
        Assert.AreEqual(NetBiosSuffix.FileServer, parsed.Suffix);
        Assert.AreEqual(parsed, NetBiosName.Parse("NAS<20>"));

        Assert.IsTrue(NetBiosName.TryParse("workgroup<1e>", out NetBiosName wg, "home.lan"));
        Assert.AreEqual("WORKGROUP", wg.Name);
        Assert.AreEqual(NetBiosSuffix.BrowserElection, wg.Suffix);
        Assert.AreEqual("home.lan", wg.Scope);
        Assert.AreEqual("WORKGROUP<1E>.home.lan", wg.ToString());

        Assert.IsTrue(NetBiosName.TryParse("*", out NetBiosName wildParsed));
        Assert.IsTrue(wildParsed.IsWildcard);

        // Invalid names
        Assert.IsFalse(NetBiosName.TryParse(null, out _));
        Assert.IsFalse(NetBiosName.TryParse("", out _));
        Assert.IsFalse(NetBiosName.TryParse("   ", out _));
        Assert.IsFalse(NetBiosName.TryParse("1234567890123456", out _)); // 16 chars
        Assert.IsFalse(NetBiosName.TryParse("NAS<ZZ>", out _));
        Assert.IsFalse(NetBiosName.TryParse("BAD\x01NAME", out _));
        Assert.IsFalse(NetBiosName.TryParse("NAS", out _, "bad..scope"));
        Assert.ThrowsExactly<FormatException>(() => NetBiosName.Parse("1234567890123456"));
        Assert.ThrowsExactly<ArgumentException>(() => new NetBiosName("1234567890123456"));
        Assert.ThrowsExactly<ArgumentException>(() => new NetBiosName("NAS", 0, new string('a', 64)));
    }

    [TestMethod]
    public void WireNameRoundTripsWithAndWithoutScope()
    {
        var scoped = new NetBiosName("FILESERVER", NetBiosSuffix.FileServer, "corp.home.lan");
        byte[] buffer = new byte[128];
        Assert.IsFalse(scoped.TryWriteWire(buffer.AsSpan(0, scoped.WireLength - 1), out int smallWritten));
        Assert.AreEqual(0, smallWritten);

        Assert.IsTrue(scoped.TryWriteWire(buffer, out int written));
        Assert.AreEqual(scoped.WireLength, written);

        int offset = 0;
        Assert.IsTrue(NetBiosName.TryReadWire(buffer.AsSpan(0, written), ref offset, out NetBiosName parsed));
        Assert.AreEqual(written, offset);
        Assert.AreEqual(scoped, parsed);
        Assert.AreEqual("FILESERVER", parsed.Name);
        Assert.AreEqual(NetBiosSuffix.FileServer, parsed.Suffix);
        Assert.AreEqual("corp.home.lan", parsed.Scope);

        // Every truncation of the wire name must return false
        for (int len = 0; len < written; len++)
        {
            int o = 0;
            Assert.IsFalse(NetBiosName.TryReadWire(buffer.AsSpan(0, len), ref o, out _), $"Should fail for truncated length {len}");
        }
    }

    [TestMethod]
    public void TryReadWireHandlesCompressionPointersAndRejectsMalformedOnes()
    {
        // Self-referencing cycle
        int offset = 0;
        Assert.IsFalse(NetBiosName.TryReadWire([0xC0, 0x00], ref offset, out _));

        // 2-node cycle: 0 -> 2 -> 0
        offset = 0;
        Assert.IsFalse(NetBiosName.TryReadWire([0xC0, 0x02, 0xC0, 0x00], ref offset, out _));

        // Out-of-bounds pointer
        offset = 0;
        Assert.IsFalse(NetBiosName.TryReadWire([0xC0, 0xFF], ref offset, out _));

        // Truncated pointer
        offset = 0;
        Assert.IsFalse(NetBiosName.TryReadWire([0xC0], ref offset, out _));

        // Reserved label bits (0x40 / 0x80)
        offset = 0;
        Assert.IsFalse(NetBiosName.TryReadWire([0x40, 0x00], ref offset, out _));
        offset = 0;
        Assert.IsFalse(NetBiosName.TryReadWire([0x80, 0x00], ref offset, out _));

        // Wrong first label length (31 instead of 32)
        byte[] wrongLen = new byte[33];
        wrongLen[0] = 31;
        wrongLen.AsSpan(1, 31).Fill((byte)'A');
        offset = 0;
        Assert.IsFalse(NetBiosName.TryReadWire(wrongLen, ref offset, out _));

        // Valid 2-hop pointer chain: [0..33] = wire name "NAS", [34..35] = ptr to 0, [36..37] = ptr to 34
        byte[] chain = new byte[38];
        var nas = new NetBiosName("NAS", NetBiosSuffix.Workstation);
        Assert.IsTrue(nas.TryWriteWire(chain, out int w));
        Assert.AreEqual(34, w);
        chain[34] = 0xC0; chain[35] = 0x00;
        chain[36] = 0xC0; chain[37] = 0x22;

        offset = 36;
        Assert.IsTrue(NetBiosName.TryReadWire(chain, ref offset, out NetBiosName resolved));
        Assert.AreEqual(38, offset);
        Assert.AreEqual(nas, resolved);
    }

    [TestMethod]
    public void HeaderFlagsAndAddressAndNodeEntriesRoundTrip()
    {
        ushort flags = NetBiosHeader.MakeFlags(
            isResponse: true,
            NetBiosOpcode.MultiHomedRegistration,
            authoritative: true,
            truncated: true,
            recursionDesired: true,
            recursionAvailable: true,
            broadcast: true,
            responseCode: NetBiosResponseCode.ConflictError);
        var hdr = new NetBiosHeader(0xABCD, flags, 1, 2, 3, 4);
        byte[] buf = new byte[12];
        hdr.Write(buf);
        Assert.IsTrue(NetBiosHeader.TryRead(buf, out NetBiosHeader read));
        Assert.AreEqual(hdr, read);
        Assert.IsTrue(read.IsResponse);
        Assert.AreEqual(NetBiosOpcode.MultiHomedRegistration, read.Opcode);
        Assert.IsTrue(read.IsAuthoritative);
        Assert.IsTrue(read.IsTruncated);
        Assert.IsTrue(read.RecursionDesired);
        Assert.IsTrue(read.RecursionAvailable);
        Assert.IsTrue(read.IsBroadcast);
        Assert.AreEqual(NetBiosResponseCode.ConflictError, read.ResponseCode);

        // IPv4-mapped IPv6 converts cleanly; pure IPv6 throws
        NetBiosAddressEntry mapped = NetBiosAddressEntry.Create(IPAddress.Parse("::ffff:10.20.30.40"), isGroup: true, NetBiosNodeType.MNode);
        Assert.AreEqual(IPAddress.Parse("10.20.30.40"), mapped.Address);
        Assert.IsTrue(mapped.IsGroup);
        Assert.AreEqual(NetBiosNodeType.MNode, mapped.NodeType);
        Assert.ThrowsExactly<ArgumentException>(() => NetBiosAddressEntry.Create(IPAddress.Parse("fd00::1")));

        // Node name entry flags
        ushort nflags = (ushort)(NetBiosNodeNameEntry.MakeFlags(isGroup: true, NetBiosNodeType.PNode, active: true, permanent: true)
            | (ushort)NetBiosNameFlags.Deregistering | (ushort)NetBiosNameFlags.Conflict);
        var ne = new NetBiosNodeNameEntry("WORKGROUP", NetBiosSuffix.Workstation, nflags);
        Assert.IsTrue(ne.IsGroup);
        Assert.AreEqual(NetBiosNodeType.PNode, ne.NodeType);
        Assert.IsTrue(ne.IsActive);
        Assert.IsTrue(ne.IsPermanent);
        Assert.IsTrue(ne.IsDeregistering);
        Assert.IsTrue(ne.IsConflict);
        Assert.AreEqual("WORKGROUP<00> (GROUP)", ne.ToString());

        // PrimaryHostName fallback: FileServer when no Workstation, null when only Group
        var onlyFileServer = new NetBiosNodeStatus(
            [
                new("WORKGROUP", NetBiosSuffix.Workstation, NetBiosNodeNameEntry.MakeFlags(isGroup: true)),
                new("STORAGE", NetBiosSuffix.FileServer, NetBiosNodeNameEntry.MakeFlags(isGroup: false)),
            ],
            []);
        Assert.AreEqual("STORAGE", onlyFileServer.PrimaryHostName);
        Assert.AreEqual(string.Empty, onlyFileServer.MacAddress);

        var onlyGroup = new NetBiosNodeStatus([new("WORKGROUP", NetBiosSuffix.Workstation, NetBiosNodeNameEntry.MakeFlags(isGroup: true))], []);
        Assert.IsNull(onlyGroup.PrimaryHostName);
    }

    [TestMethod]
    public void ParseAndWriteNameQueryAndOperationPackets()
    {
        byte[] buf = new byte[512];
        var name = new NetBiosName("NAS", NetBiosSuffix.FileServer);
        int qLen = NetBiosWire.WriteNameQuery(buf, 0x1234, name, broadcast: true);
        NetBiosMessage query = NetBiosMessage.Parse(buf.AsSpan(0, qLen));

        Assert.AreEqual((ushort)0x1234, query.Header.TransactionId);
        Assert.IsFalse(query.Header.IsResponse);
        Assert.AreEqual(NetBiosOpcode.Query, query.Header.Opcode);
        Assert.IsTrue(query.Header.IsBroadcast);
        Assert.HasCount(1, query.Questions);
        Assert.AreEqual(name, query.Questions[0].Name);
        Assert.AreEqual(NetBiosRecordType.NB, query.Questions[0].Type);

        NetBiosAddressEntry entry = NetBiosAddressEntry.Create(IPAddress.Parse("192.168.1.10"), isGroup: false, NetBiosNodeType.HNode);
        int regLen = NetBiosWire.WriteNameOperation(buf, 0x5678, NetBiosOpcode.Registration, name, entry, ttl: 600, broadcast: false);
        NetBiosMessage reg = NetBiosMessage.Parse(buf.AsSpan(0, regLen));

        Assert.AreEqual(NetBiosOpcode.Registration, reg.Header.Opcode);
        Assert.HasCount(1, reg.Questions);
        Assert.HasCount(1, reg.Additional);
        Assert.AreEqual(name, reg.Additional[0].Name);
        Assert.AreEqual(600u, reg.Additional[0].Ttl);
        Assert.IsNotNull(reg.Additional[0].Addresses);
        Assert.AreEqual(IPAddress.Parse("192.168.1.10"), reg.Additional[0].Addresses![0].Address);
        Assert.AreEqual(NetBiosNodeType.HNode, reg.Additional[0].Addresses![0].NodeType);
    }

    [TestMethod]
    public void ParseAndWriteNodeStatusResponse()
    {
        byte[] buf = new byte[512];
        byte[] mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        NetBiosNodeNameEntry[] entries =
        [
            new("NAS", NetBiosSuffix.Workstation, NetBiosNodeNameEntry.MakeFlags(isGroup: false)),
            new("NAS", NetBiosSuffix.FileServer, NetBiosNodeNameEntry.MakeFlags(isGroup: false)),
            new("WORKGROUP", NetBiosSuffix.Workstation, NetBiosNodeNameEntry.MakeFlags(isGroup: true)),
        ];

        int len = NetBiosWire.WriteNodeStatusResponse(buf, 0xBEEF, NetBiosName.Wildcard, entries, mac);
        NetBiosMessage parsed = NetBiosMessage.Parse(buf.AsSpan(0, len));

        Assert.IsTrue(parsed.Header.IsResponse);
        Assert.HasCount(1, parsed.Answers);
        NetBiosNodeStatus? status = parsed.Answers[0].NodeStatus;
        Assert.IsNotNull(status);
        Assert.AreEqual("00-11-22-33-44-55", status.MacAddress);
        Assert.AreEqual("NAS", status.PrimaryHostName);
        Assert.HasCount(3, status.Names);
        Assert.IsFalse(status.Names[0].IsGroup);
        Assert.IsTrue(status.Names[2].IsGroup);
        Assert.AreEqual("WORKGROUP", status.Names[2].Name);

        // Full NetBiosMessage.ToArray() round-trip
        byte[] reserialized = parsed.ToArray();
        NetBiosMessage reparsed = NetBiosMessage.Parse(reserialized);
        Assert.AreEqual("00-11-22-33-44-55", reparsed.Answers[0].NodeStatus!.MacAddress);
        Assert.HasCount(3, reparsed.Answers[0].NodeStatus!.Names);
    }

    [TestMethod]
    public void TruncatedPacketsNeverThrowInTryParse()
    {
        byte[] buf = new byte[512];
        var name = new NetBiosName("SERVER1", NetBiosSuffix.FileServer, "lan");
        NetBiosAddressEntry[] addrs =
        [
            NetBiosAddressEntry.Create(IPAddress.Parse("192.168.1.10")),
            NetBiosAddressEntry.Create(IPAddress.Parse("192.168.1.11")),
        ];

        byte[][] validPackets =
        [
            buf.AsSpan(0, NetBiosWire.WriteNameQuery(buf, 1, name)).ToArray(),
            buf.AsSpan(0, NetBiosWire.WriteNodeStatusQuery(buf, 2)).ToArray(),
            buf.AsSpan(0, NetBiosWire.WritePositiveQueryResponse(buf, 3, name, addrs, 300)).ToArray(),
            buf.AsSpan(0, NetBiosWire.WriteNegativeQueryResponse(buf, 4, name)).ToArray(),
            buf.AsSpan(0, NetBiosWire.WriteNameOperation(buf, 5, NetBiosOpcode.Registration, name, addrs[0])).ToArray(),
            buf.AsSpan(0, NetBiosWire.WriteNodeStatusResponse(buf, 6, NetBiosName.Wildcard, [new("SERVER1", 0, 0x0400)], [1, 2, 3, 4, 5, 6])).ToArray(),
        ];

        foreach (byte[] packet in validPackets)
        {
            Assert.IsTrue(NetBiosMessage.TryParse(packet, out _));
            for (int truncatedLen = 0; truncatedLen < packet.Length; truncatedLen++)
                Assert.IsFalse(NetBiosMessage.TryParse(packet.AsSpan(0, truncatedLen), out _), $"Truncated length {truncatedLen} of {packet.Length} should fail");
        }
    }

    [TestMethod]
    public void MalformedNbstatNameCountOverflowReturnsFalse()
    {
        byte[] buf = new byte[256];
        int len = NetBiosWire.WriteNodeStatusResponse(buf, 0x10, NetBiosName.Wildcard, [new("A", 0, 0)], [0, 0, 0, 0, 0, 0]);
        // Offset of NBSTAT RDATA is 12 (header) + 34 (wildcard name) + 10 (type/class/ttl/rdlen) = 56
        buf[56] = 200; // Claims 200 * 18 = 3600 bytes inside a 65-byte RDATA
        Assert.IsFalse(NetBiosMessage.TryParse(buf.AsSpan(0, len), out _));
    }

    [TestMethod]
    public void RawRecordTypesRoundTripThroughNetBiosMessage()
    {
        var msg = new NetBiosMessage
        {
            Header = new NetBiosHeader(0x7777, NetBiosHeader.MakeFlags(true, NetBiosOpcode.Query, authoritative: true), 0, 1, 0, 0),
        };
        msg.Answers.Add(new NetBiosResourceRecord
        {
            Name = new NetBiosName("RAWHOST"),
            Type = NetBiosRecordType.NULL,
            Ttl = 42,
            RawData = [0xDE, 0xAD, 0xBE, 0xEF],
        });

        byte[] wire = msg.ToArray();
        NetBiosMessage parsed = NetBiosMessage.Parse(wire);
        Assert.HasCount(1, parsed.Answers);
        Assert.AreEqual(NetBiosRecordType.NULL, parsed.Answers[0].Type);
        Assert.AreEqual(42u, parsed.Answers[0].Ttl);
        CollectionAssert.AreEqual(new byte[] { 0xDE, 0xAD, 0xBE, 0xEF }, parsed.Answers[0].RawData);
    }
}

[TestClass]
public sealed class NetBiosNameTableTests
{
    [TestMethod]
    public async Task BroadcastQueriesRespectAnswerNegativeOnBroadcastSetting()
    {
        var table = new InMemoryNetBiosNameTable();
        byte[] req = new byte[256];
        byte[] res = new byte[256];
        var ctx = new NetBiosRequestContext();

        int reqLen = NetBiosWire.WriteNameQuery(req, 1, new NetBiosName("MISSING"), broadcast: true);

        // Default: silent on broadcast miss
        int replyLen = await table.HandleAsync(ctx, req.AsMemory(0, reqLen), res, CancellationToken.None);
        Assert.AreEqual(0, replyLen);

        // Enabled: returns NameError
        table.AnswerNegativeOnBroadcast = true;
        replyLen = await table.HandleAsync(ctx, req.AsMemory(0, reqLen), res, CancellationToken.None);
        Assert.IsGreaterThan(0, replyLen);
        NetBiosMessage msg = NetBiosMessage.Parse(res.AsSpan(0, replyLen));
        Assert.AreEqual(NetBiosResponseCode.NameError, msg.Header.ResponseCode);
    }

    [TestMethod]
    public async Task BroadcastRegistrationIsSilentOnSuccessAndRepliesOnConflict()
    {
        var table = new InMemoryNetBiosNameTable();
        byte[] req = new byte[256];
        byte[] res = new byte[256];
        var ctx = new NetBiosRequestContext();
        var name = new NetBiosName("BOX1");

        // First broadcast registration: silent success
        int reqLen = NetBiosWire.WriteNameOperation(req, 1, NetBiosOpcode.Registration, name, NetBiosAddressEntry.Create(IPAddress.Parse("10.0.0.1")), broadcast: true);
        int replyLen = await table.HandleAsync(ctx, req.AsMemory(0, reqLen), res, CancellationToken.None);
        Assert.AreEqual(0, replyLen);
        Assert.IsTrue(table.TryResolve(name, out NetBiosAddressEntry[] addrs, out _));
        Assert.AreEqual(IPAddress.Parse("10.0.0.1"), addrs[0].Address);

        // Conflicting broadcast registration from different IP: must reply ActiveError
        reqLen = NetBiosWire.WriteNameOperation(req, 2, NetBiosOpcode.Registration, name, NetBiosAddressEntry.Create(IPAddress.Parse("10.0.0.2")), broadcast: true);
        replyLen = await table.HandleAsync(ctx, req.AsMemory(0, reqLen), res, CancellationToken.None);
        Assert.IsGreaterThan(0, replyLen);
        Assert.AreEqual(NetBiosResponseCode.ActiveError, NetBiosMessage.Parse(res.AsSpan(0, replyLen)).Header.ResponseCode);

        // Group vs Unique conflict on unicast
        reqLen = NetBiosWire.WriteNameOperation(req, 3, NetBiosOpcode.Registration, name, NetBiosAddressEntry.Create(IPAddress.Parse("10.0.0.1"), isGroup: true), broadcast: false);
        replyLen = await table.HandleAsync(ctx, req.AsMemory(0, reqLen), res, CancellationToken.None);
        Assert.AreEqual(NetBiosResponseCode.ActiveError, NetBiosMessage.Parse(res.AsSpan(0, replyLen)).Header.ResponseCode);
    }

    [TestMethod]
    public async Task AllowDynamicRegistrationFalseRefusesUnicastAndIgnoresBroadcast()
    {
        var table = new InMemoryNetBiosNameTable { AllowDynamicRegistration = false };
        byte[] req = new byte[256];
        byte[] res = new byte[256];
        var ctx = new NetBiosRequestContext();
        var name = new NetBiosName("LOCKED");
        var entry = NetBiosAddressEntry.Create(IPAddress.Parse("10.0.0.9"));

        int uniLen = NetBiosWire.WriteNameOperation(req, 1, NetBiosOpcode.Registration, name, entry, broadcast: false);
        int replyLen = await table.HandleAsync(ctx, req.AsMemory(0, uniLen), res, CancellationToken.None);
        Assert.AreEqual(NetBiosResponseCode.Refused, NetBiosMessage.Parse(res.AsSpan(0, replyLen)).Header.ResponseCode);

        int relLen = NetBiosWire.WriteNameOperation(req, 2, NetBiosOpcode.Release, name, entry, broadcast: false);
        replyLen = await table.HandleAsync(ctx, req.AsMemory(0, relLen), res, CancellationToken.None);
        Assert.AreEqual(NetBiosResponseCode.Refused, NetBiosMessage.Parse(res.AsSpan(0, replyLen)).Header.ResponseCode);

        int bcastLen = NetBiosWire.WriteNameOperation(req, 3, NetBiosOpcode.Registration, name, entry, broadcast: true);
        replyLen = await table.HandleAsync(ctx, req.AsMemory(0, bcastLen), res, CancellationToken.None);
        Assert.AreEqual(0, replyLen);
    }

    [TestMethod]
    public async Task UnsupportedOpcodeAndMalformedRegistrationReturnExpectedErrors()
    {
        var table = new InMemoryNetBiosNameTable();
        byte[] req = new byte[256];
        byte[] res = new byte[256];
        var ctx = new NetBiosRequestContext();
        var name = new NetBiosName("HOST");

        // Unsupported opcode (WACK) as request
        ushort wackFlags = NetBiosHeader.MakeFlags(isResponse: false, NetBiosOpcode.Wack, broadcast: false);
        new NetBiosHeader(10, wackFlags, 1, 0, 0, 0).Write(req);
        name.TryWriteWire(req.AsSpan(12), out int w);
        BinaryPrimitives.WriteUInt16BigEndian(req.AsSpan(12 + w), (ushort)NetBiosRecordType.NB);
        BinaryPrimitives.WriteUInt16BigEndian(req.AsSpan(12 + w + 2), (ushort)NetBiosClass.IN);

        int replyLen = await table.HandleAsync(ctx, req.AsMemory(0, 12 + w + 4), res, CancellationToken.None);
        Assert.AreEqual(NetBiosResponseCode.UnsupportedRequest, NetBiosMessage.Parse(res.AsSpan(0, replyLen)).Header.ResponseCode);

        // Registration missing Additional record -> FormatError
        ushort regFlags = NetBiosHeader.MakeFlags(isResponse: false, NetBiosOpcode.Registration, broadcast: false);
        new NetBiosHeader(11, regFlags, 1, 0, 0, 0).Write(req);
        replyLen = await table.HandleAsync(ctx, req.AsMemory(0, 12 + w + 4), res, CancellationToken.None);
        Assert.AreEqual(NetBiosResponseCode.FormatError, NetBiosMessage.Parse(res.AsSpan(0, replyLen)).Header.ResponseCode);
    }

    [TestMethod]
    public async Task SpecificNbstatQueryFiltersByRequestedNameAndUnregisterRemovesPartialIp()
    {
        var table = new InMemoryNetBiosNameTable { UnitId = [1, 2, 3, 4, 5, 6] };
        var nas = new NetBiosName("NAS", NetBiosSuffix.FileServer);
        var pc = new NetBiosName("PC1", NetBiosSuffix.Workstation);
        table.Register(nas, NetBiosAddressEntry.Create(IPAddress.Parse("192.168.1.10"), isGroup: true));
        table.Register(nas, NetBiosAddressEntry.Create(IPAddress.Parse("192.168.1.11"), isGroup: true));
        table.Register(pc, NetBiosAddressEntry.Create(IPAddress.Parse("192.168.1.20")));

        byte[] req = new byte[256];
        byte[] res = new byte[512];
        int reqLen = NetBiosWire.WriteNodeStatusQuery(req, 99, nas);
        int replyLen = await table.HandleAsync(new NetBiosRequestContext(), req.AsMemory(0, reqLen), res, CancellationToken.None);
        NetBiosNodeStatus status = NetBiosMessage.Parse(res.AsSpan(0, replyLen)).Answers[0].NodeStatus!;
        Assert.HasCount(1, status.Names);
        Assert.AreEqual("NAS", status.Names[0].Name);

        // Partial unregister removes one IP, leaves the other
        Assert.IsTrue(table.Unregister(nas, IPAddress.Parse("192.168.1.10")));
        Assert.IsTrue(table.TryResolve(nas, out NetBiosAddressEntry[] remaining, out _));
        Assert.HasCount(1, remaining);
        Assert.AreEqual(IPAddress.Parse("192.168.1.11"), remaining[0].Address);

        Assert.IsTrue(table.Unregister(nas, IPAddress.Parse("192.168.1.11")));
        Assert.IsFalse(table.TryResolve(nas, out _, out _));
        Assert.IsFalse(table.Unregister(nas));
    }

    [TestMethod]
    public async Task TtlExpirationRemovesStaleEntries()
    {
        var table = new InMemoryNetBiosNameTable();
        var name = new NetBiosName("EPHEMERAL");
        table.Register(name, NetBiosAddressEntry.Create(IPAddress.Parse("10.1.1.1")), ttl: 1);
        Assert.IsTrue(table.TryResolve(name, out _, out _));

        await Task.Delay(1100);
        Assert.IsFalse(table.TryResolve(name, out _, out _));
        Assert.IsEmpty(table.GetAll());
    }
}

[TestClass]
public sealed class NetBiosClientServerTests
{
    [TestMethod]
    public async Task ClientResolvesRegisteredAndUnknownNamesOverUdp()
    {
        var table = new InMemoryNetBiosNameTable
        {
            UnitId = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
        };
        table.Register("NAS", IPAddress.Parse("192.168.1.10"), NetBiosSuffix.Workstation, ttl: 1200);
        table.Register("NAS", IPAddress.Parse("192.168.1.10"), NetBiosSuffix.FileServer, ttl: 1200);
        table.Register("WORKGROUP", IPAddress.Parse("192.168.1.10"), NetBiosSuffix.Workstation, isGroup: true, ttl: 1200);
        table.Register("WORKGROUP", IPAddress.Parse("192.168.1.11"), NetBiosSuffix.Workstation, isGroup: true, ttl: 1200);

        await using var server = new NetBiosServer(table, new IPEndPoint(IPAddress.Loopback, 0));
        server.Start();

        await using var client = new NetBiosClient(new NetBiosClientOptions
        {
            DefaultTarget = server.LocalEndPoint!,
            Timeout = TimeSpan.FromSeconds(2),
            Retries = 1,
        });

        NetBiosQueryResult found = await client.QueryNameAsync("nas", NetBiosSuffix.FileServer);
        Assert.IsTrue(found.Success);
        Assert.AreEqual(NetBiosResponseCode.NoError, found.ResponseCode);
        Assert.HasCount(1, found.Addresses);
        Assert.AreEqual(IPAddress.Parse("192.168.1.10"), found.Addresses[0].Address);
        Assert.IsFalse(found.Addresses[0].IsGroup);

        NetBiosQueryResult group = await client.QueryNameAsync("WORKGROUP", NetBiosSuffix.Workstation);
        Assert.IsTrue(group.Success);
        Assert.HasCount(2, group.Addresses);
        Assert.IsTrue(group.Addresses.All(a => a.IsGroup));

        NetBiosQueryResult missing = await client.QueryNameAsync("DOESNOTEXIST");
        Assert.IsFalse(missing.Success);
        Assert.AreEqual(NetBiosResponseCode.NameError, missing.ResponseCode);

        NetBiosNodeStatus? status = await client.QueryNodeStatusAsync(IPAddress.Loopback, server.LocalEndPoint!.Port);
        Assert.IsNotNull(status);
        Assert.AreEqual("AA-BB-CC-DD-EE-FF", status.MacAddress);
        Assert.AreEqual("NAS", status.PrimaryHostName);
        Assert.IsGreaterThanOrEqualTo(3, status.Names.Count);

        Assert.IsGreaterThanOrEqualTo(4L, server.RequestsReceived);
        Assert.IsGreaterThanOrEqualTo(4L, server.ResponsesSent);
    }

    [TestMethod]
    public async Task ScopedNamesResolveIndependently()
    {
        var table = new InMemoryNetBiosNameTable();
        table.Register("APP", IPAddress.Parse("10.1.0.1"), scope: "alpha.lan");
        table.Register("APP", IPAddress.Parse("10.2.0.1"), scope: "beta.lan");

        await using var server = new NetBiosServer(table, new IPEndPoint(IPAddress.Loopback, 0));
        server.Start();

        await using var client = new NetBiosClient(server.LocalEndPoint!);
        NetBiosQueryResult a = await client.QueryNameAsync("APP", scope: "alpha.lan");
        NetBiosQueryResult b = await client.QueryNameAsync("APP", scope: "beta.lan");
        NetBiosQueryResult unscoped = await client.QueryNameAsync("APP");

        Assert.AreEqual(IPAddress.Parse("10.1.0.1"), a.Addresses[0].Address);
        Assert.AreEqual(IPAddress.Parse("10.2.0.1"), b.Addresses[0].Address);
        Assert.AreEqual(NetBiosResponseCode.NameError, unscoped.ResponseCode);
    }

    [TestMethod]
    public async Task DynamicRegistrationConflictRefreshAndReleaseWorkEndToEnd()
    {
        var table = new InMemoryNetBiosNameTable();
        int registeredEvents = 0;
        int releasedEvents = 0;
        table.NameRegistered += (_, _, _) => Interlocked.Increment(ref registeredEvents);
        table.NameReleased += (_, _, _) => Interlocked.Increment(ref releasedEvents);

        await using var server = new NetBiosServer(table, new IPEndPoint(IPAddress.Loopback, 0));
        server.Start();

        await using var client = new NetBiosClient(server.LocalEndPoint!);

        NetBiosOperationResult reg1 = await client.RegisterNameAsync("WORKSTATION1", IPAddress.Parse("10.0.0.5"), ttl: 300);
        Assert.IsTrue(reg1.Success);
        Assert.AreEqual(1, Volatile.Read(ref registeredEvents));

        NetBiosOperationResult conflict = await client.RegisterNameAsync("WORKSTATION1", IPAddress.Parse("10.0.0.6"), ttl: 300);
        Assert.IsFalse(conflict.Success);
        Assert.AreEqual(NetBiosResponseCode.ActiveError, conflict.ResponseCode);

        NetBiosOperationResult multi = await client.RegisterNameAsync("WORKSTATION1", IPAddress.Parse("10.0.0.7"), ttl: 300, multiHomed: true);
        Assert.IsTrue(multi.Success);

        NetBiosQueryResult queried = await client.QueryNameAsync("WORKSTATION1");
        Assert.IsTrue(queried.Success);
        Assert.HasCount(2, queried.Addresses);

        NetBiosOperationResult refresh = await client.RefreshNameAsync("WORKSTATION1", IPAddress.Parse("10.0.0.5"), ttl: 600);
        Assert.IsTrue(refresh.Success);

        NetBiosOperationResult rel1 = await client.ReleaseNameAsync("WORKSTATION1", IPAddress.Parse("10.0.0.5"));
        NetBiosOperationResult rel2 = await client.ReleaseNameAsync("WORKSTATION1", IPAddress.Parse("10.0.0.7"));
        Assert.IsTrue(rel1.Success);
        Assert.IsTrue(rel2.Success);
        Assert.AreEqual(2, Volatile.Read(ref releasedEvents));

        NetBiosQueryResult afterRelease = await client.QueryNameAsync("WORKSTATION1");
        Assert.AreEqual(NetBiosResponseCode.NameError, afterRelease.ResponseCode);
    }

    [TestMethod]
    public async Task ClientRetriesAndTimesOutAgainstSilentServer()
    {
        int received = 0;
        var silent = new DelegateNetBiosHandler(_ =>
        {
            Interlocked.Increment(ref received);
            return null;
        });

        await using var server = new NetBiosServer(silent, new IPEndPoint(IPAddress.Loopback, 0));
        server.Start();

        await using var client = new NetBiosClient(new NetBiosClientOptions
        {
            DefaultTarget = server.LocalEndPoint!,
            Timeout = TimeSpan.FromMilliseconds(80),
            Retries = 2,
        });

        await Assert.ThrowsExactlyAsync<TimeoutException>(async () => await client.QueryNameAsync("SILENT"));
        Assert.AreEqual(3, Volatile.Read(ref received)); // 1 initial + 2 retries
    }

    [TestMethod]
    public async Task ClientCancellationAndValidationWork()
    {
        var silent = new DelegateNetBiosHandler(_ => null);
        await using var server = new NetBiosServer(silent, new IPEndPoint(IPAddress.Loopback, 0));
        server.Start();

        var client = new NetBiosClient(new NetBiosClientOptions
        {
            DefaultTarget = server.LocalEndPoint!,
            Timeout = TimeSpan.FromSeconds(10),
            Retries = 0,
        });

        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(60));
        await Assert.ThrowsAsync<OperationCanceledException>(async () => await client.QueryNameAsync("CANCELLED", cancellationToken: cts.Token));

        await Assert.ThrowsExactlyAsync<ArgumentException>(async () => await client.SendRawAsync(new byte[4], new byte[64]));

        await client.DisposeAsync();
        await Assert.ThrowsExactlyAsync<ObjectDisposedException>(async () => await client.SendRawAsync(new byte[12], new byte[64]));
    }

    [TestMethod]
    public async Task ServerCanStopAndRestartAndSurvivesHandlerExceptions()
    {
        int calls = 0;
        var flaky = new DelegateNetBiosHandler(req =>
        {
            if (Interlocked.Increment(ref calls) == 1)
                throw new InvalidOperationException("Simulated handler crash");

            var reply = new NetBiosMessage
            {
                Header = new NetBiosHeader(req.Header.TransactionId, NetBiosHeader.MakeFlags(true, NetBiosOpcode.Query, authoritative: true), 0, 1, 0, 0),
            };
            reply.Answers.Add(new NetBiosResourceRecord
            {
                Name = req.Questions[0].Name,
                Type = NetBiosRecordType.NB,
                Ttl = 60,
                Addresses = [NetBiosAddressEntry.Create(IPAddress.Parse("127.0.0.2"))],
            });
            return reply;
        });

        await using var server = new NetBiosServer(flaky, new IPEndPoint(IPAddress.Loopback, 0));
        server.Start();
        Assert.ThrowsExactly<InvalidOperationException>(() => server.Start());

        await using (var client = new NetBiosClient(new NetBiosClientOptions
        {
            DefaultTarget = server.LocalEndPoint!,
            Timeout = TimeSpan.FromMilliseconds(120),
            Retries = 1,
        }))
        {
            // First attempt throws inside handler (no reply), retry succeeds!
            NetBiosQueryResult res = await client.QueryNameAsync("FLAKY");
            Assert.IsTrue(res.Success);
            Assert.AreEqual(IPAddress.Parse("127.0.0.2"), res.Addresses[0].Address);
        }

        // Stop and restart cleanly
        await server.StopAsync();
        server.Start();
        Assert.IsNotNull(server.LocalEndPoint);
    }

    [TestMethod]
    public async Task MultiplexedClientHandlesHighConcurrencyAndRawBuffers()
    {
        var table = new InMemoryNetBiosNameTable();
        for (int i = 0; i < 200; i++)
            table.Register($"HOST{i:D3}", IPAddress.Parse($"192.168.{i / 200 + 10}.{i % 200 + 1}"));

        await using var server = new NetBiosServer(table, new IPEndPoint(IPAddress.Loopback, 0));
        server.Start();

        await using var client = new NetBiosClient(server.LocalEndPoint!);

        Task<NetBiosQueryResult>[] tasks = Enumerable.Range(0, 200)
            .Select(i => client.QueryNameAsync($"HOST{i:D3}").AsTask())
            .ToArray();
        NetBiosQueryResult[] results = await Task.WhenAll(tasks);

        for (int i = 0; i < 200; i++)
        {
            Assert.IsTrue(results[i].Success);
            Assert.AreEqual(IPAddress.Parse($"192.168.{i / 200 + 10}.{i % 200 + 1}"), results[i].Addresses[0].Address);
        }

        byte[] req = new byte[128];
        byte[] res = new byte[512];
        int reqLen = NetBiosWire.WriteNameQuery(req, 0x4242, new NetBiosName("HOST005"), broadcast: false);
        (int resLen, IPEndPoint remote) = await client.SendRawAsync(req.AsMemory(0, reqLen), res);
        Assert.AreEqual(server.LocalEndPoint, remote);
        NetBiosMessage parsed = NetBiosMessage.Parse(res.AsSpan(0, resLen));
        Assert.AreEqual(IPAddress.Parse("192.168.10.6"), parsed.Answers[0].Addresses![0].Address);
    }
}
