using System.Net;
using System.Net.Sockets;

namespace Tedd.DNS.Mdns.Tests;

[TestClass]
public sealed class MdnsClientServerTests
{
    private static int GetFreeUdpPort()
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)socket.LocalEndPoint!).Port;
    }

    [TestMethod]
    public async Task ClientResolvesHostAndReversePtrFromServer()
    {
        int port = GetFreeUdpPort();
        var endpoint = new IPEndPoint(IPAddress.Loopback, port);

        var responder = new MdnsRecordResponder();
        responder.AddHost("printer.local", IPAddress.Parse("192.168.1.25"), ttl: 120);
        responder.AddHost("printer.local", IPAddress.Parse("fd00::25"), ttl: 120);

        await using var server = new MdnsServer(responder, new MdnsServerOptions
        {
            UseIPv4 = true,
            UseIPv6 = false,
            IPv4MulticastEndPoint = endpoint,
        });
        server.Start();

        await using var client = new MdnsClient(new MdnsClientOptions
        {
            UseIPv4 = true,
            UseIPv6 = false,
            IPv4MulticastEndPoint = endpoint,
            BindMulticastPort = false,
            Timeout = TimeSpan.FromSeconds(3),
        });

        IPAddress[] addresses = await client.ResolveAsync("printer.local");
        Assert.Contains(IPAddress.Parse("192.168.1.25"), addresses);
        Assert.Contains(IPAddress.Parse("fd00::25"), addresses);

        string[] reverse4 = await client.ResolveReverseAsync(IPAddress.Parse("192.168.1.25"));
        CollectionAssert.AreEqual(new[] { "printer.local" }, reverse4);

        string[] reverse6 = await client.ResolveReverseAsync(IPAddress.Parse("fd00::25"));
        CollectionAssert.AreEqual(new[] { "printer.local" }, reverse6);

        Assert.IsGreaterThanOrEqualTo(3L, server.ResponsesSent);
    }

    [TestMethod]
    public async Task ClientBrowsesMultipleDnsSdServicesAndMetaServices()
    {
        int port = GetFreeUdpPort();
        var endpoint = new IPEndPoint(IPAddress.Loopback, port);

        var responder = new MdnsRecordResponder();
        responder.AddService(new MdnsServiceDefinition
        {
            InstanceName = "TeddNAS",
            ServiceType = "_http._tcp.local",
            HostName = "nas.local",
            Port = 8080,
            Addresses = [IPAddress.Parse("192.168.1.10"), IPAddress.Parse("fd00::10")],
            TxtRecords = ["path=/", "version=1"],
        });
        responder.AddService(new MdnsServiceDefinition
        {
            InstanceName = "MediaBox",
            ServiceType = "_http._tcp.local",
            HostName = "media.local",
            Port = 8096,
            Addresses = [IPAddress.Parse("192.168.1.20")],
            TxtRecords = ["path=/web"],
        });

        await using var server = new MdnsServer(responder, new MdnsServerOptions
        {
            UseIPv4 = true,
            UseIPv6 = false,
            IPv4MulticastEndPoint = endpoint,
        });
        server.Start();

        await using var client = new MdnsClient(new MdnsClientOptions
        {
            UseIPv4 = true,
            UseIPv6 = false,
            IPv4MulticastEndPoint = endpoint,
            BindMulticastPort = false,
            BrowseWindow = TimeSpan.FromMilliseconds(250),
        });

        IReadOnlyList<MdnsServiceInstance> services = await client.BrowseServicesAsync("_http._tcp.local");
        Assert.HasCount(2, services);

        MdnsServiceInstance nas = services.Single(s => s.InstanceName == "TeddNAS._http._tcp.local");
        Assert.AreEqual("nas.local", nas.HostName);
        Assert.AreEqual((ushort)8080, nas.Port);
        Assert.Contains(IPAddress.Parse("192.168.1.10"), nas.Addresses);
        Assert.Contains(IPAddress.Parse("fd00::10"), nas.Addresses);
        CollectionAssert.Contains(nas.TxtRecords, "path=/");
        CollectionAssert.Contains(nas.TxtRecords, "version=1");

        MdnsServiceInstance media = services.Single(s => s.InstanceName == "MediaBox._http._tcp.local");
        Assert.AreEqual("media.local", media.HostName);
        Assert.AreEqual((ushort)8096, media.Port);

        // Meta-browse _services._dns-sd._udp.local
        IReadOnlyList<MdnsServiceInstance> meta = await client.BrowseServicesAsync(MdnsProtocol.ServicesBrowseName);
        Assert.IsTrue(meta.Any(m => m.InstanceName == "_http._tcp.local"));
    }

    [TestMethod]
    public async Task ServerAdaptsStandardDnsRequestHandlerAndSuppressesNxDomain()
    {
        int port = GetFreeUdpPort();
        var endpoint = new IPEndPoint(IPAddress.Loopback, port);
        DnsClass? seenClass = null;

        var dnsHandler = new DelegateDnsHandler(request =>
        {
            seenClass = request.Questions[0].Class;
            DnsMessage reply = DnsMessage.CreateResponse(request);
            if (request.Questions[0].Name == "custom.local" && request.Questions[0].Type == DnsRecordType.A)
                reply.AddAnswer(IPAddress.Parse("10.20.30.40"), ttl: 60);
            else
                reply.ResponseCode = DnsResponseCode.NameError;
            return reply;
        });

        await using var server = new MdnsServer(dnsHandler, new MdnsServerOptions
        {
            UseIPv4 = true,
            UseIPv6 = false,
            IPv4MulticastEndPoint = endpoint,
        });
        server.Start();

        await using var client = new MdnsClient(new MdnsClientOptions
        {
            UseIPv4 = true,
            UseIPv6 = false,
            IPv4MulticastEndPoint = endpoint,
            BindMulticastPort = false,
            Timeout = TimeSpan.FromMilliseconds(350),
        });

        DnsMessage msg = await client.QueryAsync("custom.local", DnsRecordType.A);
        Assert.HasCount(1, msg.Answers);
        Assert.AreEqual("10.20.30.40", ((ARecordData)msg.Answers[0].Data).Address.ToString());
        Assert.AreEqual(DnsClass.IN, seenClass, "Adapter must strip the QU bit before invoking the inner handler.");

        // NXDOMAIN must not be transmitted over mDNS, so client times out.
        await Assert.ThrowsExactlyAsync<DnsClientException>(async () =>
            await client.QueryAsync("missing.local", DnsRecordType.A));
    }

    [TestMethod]
    public async Task PassiveListenerReceivesUnsolicitedAnnouncementAndGoodbye()
    {
        int port = GetFreeUdpPort();
        var endpoint = new IPEndPoint(IPAddress.Loopback, port);

        var announceTcs = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var goodbyeTcs = new TaskCompletionSource<uint>(TaskCreationOptions.RunContinuationsAsynchronously);

        await using var listener = new MdnsClient(new MdnsClientOptions
        {
            UseIPv4 = true,
            UseIPv6 = false,
            IPv4MulticastEndPoint = endpoint,
            BindMulticastPort = true,
        });
        listener.PacketReceived += (in MdnsPacketContext ctx, ReadOnlySpan<byte> packet) =>
        {
            _ = ctx;
            if (DnsMessageReader.TryCreate(packet, out DnsMessageReader reader) && reader.Header.IsResponse)
            {
                while (reader.TryReadQuestion(out _)) { }
                while (reader.TryReadRecord(out DnsRecordView record))
                {
                    if (record.Type == DnsRecordType.A && record.TryGetIPv4(out ReadOnlySpan<byte> ip))
                    {
                        if (record.Ttl == 0) goodbyeTcs.TrySetResult(record.Ttl);
                        else announceTcs.TrySetResult($"{record.GetName()}={new IPAddress(ip)}");
                    }
                }
            }
        };
        listener.StartListening();

        var responder = new MdnsRecordResponder();
        responder.AddHost("sensor.local", IPAddress.Parse("192.168.1.77"), ttl: 120);

        await using var server = new MdnsServer(responder, new MdnsServerOptions
        {
            UseIPv4 = true,
            UseIPv6 = false,
            IPv4MulticastEndPoint = endpoint,
        });
        server.Start();
        await server.AnnounceAsync(responder);
        string announcement = await announceTcs.Task.WaitAsync(TimeSpan.FromSeconds(3));
        Assert.AreEqual("sensor.local=192.168.1.77", announcement);

        await server.SendGoodbyeAsync(responder);
        uint goodbyeTtl = await goodbyeTcs.Task.WaitAsync(TimeSpan.FromSeconds(3));
        Assert.AreEqual(0u, goodbyeTtl);
        Assert.IsGreaterThanOrEqualTo(2L, listener.PacketsReceived);
    }

    [TestMethod]
    public async Task ParallelBurstOfQueriesSucceedsUnderConcurrency()
    {
        int port = GetFreeUdpPort();
        var endpoint = new IPEndPoint(IPAddress.Loopback, port);

        var responder = new MdnsRecordResponder();
        for (int i = 0; i < 32; i++)
            responder.AddHost($"node{i}.local", IPAddress.Parse($"192.168.50.{i + 1}"), ttl: 120, addReversePtr: false);

        await using var server = new MdnsServer(responder, new MdnsServerOptions
        {
            UseIPv4 = true,
            UseIPv6 = false,
            IPv4MulticastEndPoint = endpoint,
            ReceiveConcurrency = 8,
        });
        server.Start();

        await using var client = new MdnsClient(new MdnsClientOptions
        {
            UseIPv4 = true,
            UseIPv6 = false,
            IPv4MulticastEndPoint = endpoint,
            BindMulticastPort = false,
            Timeout = TimeSpan.FromSeconds(3),
        });

        Task<DnsMessage>[] tasks = Enumerable.Range(0, 64)
            .Select(i => client.QueryAsync($"node{i % 32}.local", DnsRecordType.A).AsTask())
            .ToArray();

        DnsMessage[] results = await Task.WhenAll(tasks);
        for (int i = 0; i < results.Length; i++)
        {
            Assert.HasCount(1, results[i].Answers);
            Assert.AreEqual($"192.168.50.{(i % 32) + 1}", ((ARecordData)results[i].Answers[0].Data).Address.ToString());
        }
    }

    [TestMethod]
    public async Task CancellationAndOptionValidationBehaveCorrectly()
    {
        Assert.ThrowsExactly<ArgumentException>(() => new MdnsClient(new MdnsClientOptions { UseIPv4 = false, UseIPv6 = false }));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new MdnsClient(new MdnsClientOptions { ReceiveBufferSize = 100 }));
        Assert.ThrowsExactly<ArgumentException>(() => new MdnsServer(new MdnsRecordResponder(), new MdnsServerOptions { UseIPv4 = false, UseIPv6 = false }));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new MdnsServer(new MdnsRecordResponder(), new MdnsServerOptions { MaxPacketSize = 100 }));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new MdnsServer(new MdnsRecordResponder(), new MdnsServerOptions { ReceiveConcurrency = 0 }));

        int port = GetFreeUdpPort();
        var endpoint = new IPEndPoint(IPAddress.Loopback, port);
        await using var client = new MdnsClient(new MdnsClientOptions
        {
            UseIPv4 = true,
            UseIPv6 = false,
            IPv4MulticastEndPoint = endpoint,
            BindMulticastPort = false,
            Timeout = TimeSpan.FromSeconds(10),
        });

        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(50));
        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await client.QueryAsync("nobody.local", DnsRecordType.A, cancellationToken: cts.Token));

        await client.DisposeAsync();
        await Assert.ThrowsExactlyAsync<ObjectDisposedException>(async () =>
            await client.QueryAsync("nobody.local", DnsRecordType.A));
    }
}
