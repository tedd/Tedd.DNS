using System.Net;
using System.Text;

namespace Tedd.DNS.NetBios.Tests;

[TestClass]
public sealed class NetBiosWireTests
{
    [TestMethod]
    public void FirstLevelEncodingMatchesRfc1001TestVectors()
    {
        // RFC 1001 section 14.1: "FRED" (space-padded to 15 + 0x20 space? No, 16 spaces/0x20 for RFC example "FRED            ")
        // With suffix 0x20 (FileServer), all 12 trailing bytes are 0x20 ('C','A').
        var fred = new NetBiosName("FRED", suffix: 0x20);
        Span<byte> raw = stackalloc byte[16];
        Span<byte> encoded = stackalloc byte[32];
        fred.WriteRaw16(raw);
        NetBiosName.EncodeFirstLevel(raw, encoded);
        Assert.AreEqual("EGFCEFEECACACACACACACACACACACACA", Encoding.ASCII.GetString(encoded));

        // Wildcard "*" followed by 15 NUL bytes -> "CK" + 30 'A's.
        Span<byte> wildRaw = stackalloc byte[16];
        Span<byte> wildEnc = stackalloc byte[32];
        NetBiosName.Wildcard.WriteRaw16(wildRaw);
        NetBiosName.EncodeFirstLevel(wildRaw, wildEnc);
        Assert.AreEqual("CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", Encoding.ASCII.GetString(wildEnc));

        // Round-trip decode
        Span<byte> decoded = stackalloc byte[16];
        Assert.IsTrue(NetBiosName.TryDecodeFirstLevel(encoded, decoded));
        NetBiosName roundTrip = NetBiosName.FromRaw16(decoded);
        Assert.AreEqual(fred, roundTrip);
        Assert.AreEqual("FRED", roundTrip.Name);
        Assert.AreEqual(0x20, roundTrip.Suffix);
    }

    [TestMethod]
    public void TryDecodeFirstLevelRejectsOutOfRangeCharacters()
    {
        byte[] bad = Encoding.ASCII.GetBytes("EGFCEFEECACACACACACACACACACACACZ");
        Span<byte> raw = stackalloc byte[16];
        Assert.IsFalse(NetBiosName.TryDecodeFirstLevel(bad, raw));
    }

    [TestMethod]
    public void WireNameRoundTripsWithAndWithoutScope()
    {
        var scoped = new NetBiosName("FILESERVER", NetBiosSuffix.FileServer, "corp.home.lan");
        byte[] buffer = new byte[128];
        Assert.IsTrue(scoped.TryWriteWire(buffer, out int written));
        Assert.AreEqual(scoped.WireLength, written);

        int offset = 0;
        Assert.IsTrue(NetBiosName.TryReadWire(buffer.AsSpan(0, written), ref offset, out NetBiosName parsed));
        Assert.AreEqual(written, offset);
        Assert.AreEqual(scoped, parsed);
        Assert.AreEqual("FILESERVER", parsed.Name);
        Assert.AreEqual(NetBiosSuffix.FileServer, parsed.Suffix);
        Assert.AreEqual("corp.home.lan", parsed.Scope);
    }

    [TestMethod]
    public void TryReadWireRejectsCyclicCompressionPointers()
    {
        // Pointer at offset 0 pointing back to offset 0 (0xC0 0x00).
        byte[] cyclic = [0xC0, 0x00];
        int offset = 0;
        Assert.IsFalse(NetBiosName.TryReadWire(cyclic, ref offset, out _));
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

        // Registration packet uses 0xC00C compression pointer in Additional section.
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

        // NBSTAT Node Status query
        NetBiosNodeStatus? status = await client.QueryNodeStatusAsync(IPAddress.Loopback, server.LocalEndPoint!.Port);
        Assert.IsNotNull(status);
        Assert.AreEqual("AA-BB-CC-DD-EE-FF", status.MacAddress);
        Assert.AreEqual("NAS", status.PrimaryHostName);
        Assert.IsGreaterThanOrEqualTo(3, status.Names.Count);

        Assert.IsGreaterThanOrEqualTo(4L, server.RequestsReceived);
        Assert.IsGreaterThanOrEqualTo(4L, server.ResponsesSent);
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

        // Register unique name
        NetBiosOperationResult reg1 = await client.RegisterNameAsync("WORKSTATION1", IPAddress.Parse("10.0.0.5"), ttl: 300);
        Assert.IsTrue(reg1.Success);
        Assert.AreEqual(1, Volatile.Read(ref registeredEvents));

        // Conflicting registration from a different IP must return ActiveError
        NetBiosOperationResult conflict = await client.RegisterNameAsync("WORKSTATION1", IPAddress.Parse("10.0.0.6"), ttl: 300);
        Assert.IsFalse(conflict.Success);
        Assert.AreEqual(NetBiosResponseCode.ActiveError, conflict.ResponseCode);

        // Multi-homed registration adds a second IP to the same name
        NetBiosOperationResult multi = await client.RegisterNameAsync("WORKSTATION1", IPAddress.Parse("10.0.0.7"), ttl: 300, multiHomed: true);
        Assert.IsTrue(multi.Success);

        NetBiosQueryResult queried = await client.QueryNameAsync("WORKSTATION1");
        Assert.IsTrue(queried.Success);
        Assert.HasCount(2, queried.Addresses);

        // Refresh succeeds
        NetBiosOperationResult refresh = await client.RefreshNameAsync("WORKSTATION1", IPAddress.Parse("10.0.0.5"), ttl: 600);
        Assert.IsTrue(refresh.Success);

        // Release both IPs -> name disappears
        NetBiosOperationResult rel1 = await client.ReleaseNameAsync("WORKSTATION1", IPAddress.Parse("10.0.0.5"));
        NetBiosOperationResult rel2 = await client.ReleaseNameAsync("WORKSTATION1", IPAddress.Parse("10.0.0.7"));
        Assert.IsTrue(rel1.Success);
        Assert.IsTrue(rel2.Success);
        Assert.AreEqual(2, Volatile.Read(ref releasedEvents));

        NetBiosQueryResult afterRelease = await client.QueryNameAsync("WORKSTATION1");
        Assert.AreEqual(NetBiosResponseCode.NameError, afterRelease.ResponseCode);
    }

    [TestMethod]
    public async Task MultiplexedClientHandlesConcurrentQueriesAndRawBuffers()
    {
        var table = new InMemoryNetBiosNameTable();
        for (int i = 0; i < 32; i++)
            table.Register($"HOST{i:D2}", IPAddress.Parse($"192.168.10.{i + 1}"));

        await using var server = new NetBiosServer(table, new IPEndPoint(IPAddress.Loopback, 0));
        server.Start();

        await using var client = new NetBiosClient(server.LocalEndPoint!);

        Task<NetBiosQueryResult>[] tasks = Enumerable.Range(0, 32)
            .Select(i => client.QueryNameAsync($"HOST{i:D2}").AsTask())
            .ToArray();
        NetBiosQueryResult[] results = await Task.WhenAll(tasks);

        for (int i = 0; i < 32; i++)
        {
            Assert.IsTrue(results[i].Success);
            Assert.AreEqual(IPAddress.Parse($"192.168.10.{i + 1}"), results[i].Addresses[0].Address);
        }

        // Raw bring-your-own-buffer path
        byte[] req = new byte[128];
        byte[] res = new byte[512];
        int reqLen = NetBiosWire.WriteNameQuery(req, 0x4242, new NetBiosName("HOST05"), broadcast: false);
        (int resLen, IPEndPoint remote) = await client.SendRawAsync(req.AsMemory(0, reqLen), res);
        Assert.AreEqual(server.LocalEndPoint, remote);
        NetBiosMessage parsed = NetBiosMessage.Parse(res.AsSpan(0, resLen));
        Assert.AreEqual(IPAddress.Parse("192.168.10.6"), parsed.Answers[0].Addresses![0].Address);
    }

    [TestMethod]
    public async Task DelegateNetBiosHandlerRespondsToCustomQueries()
    {
        var handler = new DelegateNetBiosHandler(request =>
        {
            var reply = new NetBiosMessage
            {
                Header = new NetBiosHeader(
                    request.Header.TransactionId,
                    NetBiosHeader.MakeFlags(isResponse: true, NetBiosOpcode.Query, authoritative: true),
                    0, 1, 0, 0),
            };
            reply.Answers.Add(new NetBiosResourceRecord
            {
                Name = request.Questions[0].Name,
                Type = NetBiosRecordType.NB,
                Ttl = 60,
                Addresses = [NetBiosAddressEntry.Create(IPAddress.Parse("172.16.0.42"))],
            });
            return reply;
        });

        await using var server = new NetBiosServer(handler, new IPEndPoint(IPAddress.Loopback, 0));
        server.Start();

        await using var client = new NetBiosClient(server.LocalEndPoint!);
        NetBiosQueryResult res = await client.QueryNameAsync("CUSTOM");
        Assert.IsTrue(res.Success);
        Assert.AreEqual(IPAddress.Parse("172.16.0.42"), res.Addresses[0].Address);
    }
}
