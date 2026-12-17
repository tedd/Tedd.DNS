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

        string[] reverse = await client.ResolveReverseAsync(IPAddress.Parse("192.168.1.25"));
        CollectionAssert.AreEqual(new[] { "printer.local" }, reverse);
        Assert.IsGreaterThanOrEqualTo(1L, server.ResponsesSent);
    }

    [TestMethod]
    public async Task ClientBrowsesDnsSdServicesFromServer()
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
            Addresses = [IPAddress.Parse("192.168.1.10")],
            TxtRecords = ["path=/", "version=1"],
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
            BrowseWindow = TimeSpan.FromMilliseconds(350),
        });

        IReadOnlyList<MdnsServiceInstance> services = await client.BrowseServicesAsync("_http._tcp.local");
        Assert.HasCount(1, services);
        MdnsServiceInstance svc = services[0];
        Assert.AreEqual("TeddNAS._http._tcp.local", svc.InstanceName);
        Assert.AreEqual("nas.local", svc.HostName);
        Assert.AreEqual((ushort)8080, svc.Port);
        Assert.Contains(IPAddress.Parse("192.168.1.10"), svc.Addresses);
        CollectionAssert.Contains(svc.TxtRecords, "path=/");
        CollectionAssert.Contains(svc.TxtRecords, "version=1");
    }

    [TestMethod]
    public async Task ServerAdaptsStandardDnsRequestHandler()
    {
        int port = GetFreeUdpPort();
        var endpoint = new IPEndPoint(IPAddress.Loopback, port);

        var dnsHandler = new DelegateDnsHandler(request =>
        {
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
            Timeout = TimeSpan.FromSeconds(3),
        });

        DnsMessage msg = await client.QueryAsync("custom.local", DnsRecordType.A);
        Assert.HasCount(1, msg.Answers);
        Assert.AreEqual("10.20.30.40", ((ARecordData)msg.Answers[0].Data).Address.ToString());
    }

    [TestMethod]
    public async Task PassiveListenerReceivesUnsolicitedAnnouncement()
    {
        int port = GetFreeUdpPort();
        var endpoint = new IPEndPoint(IPAddress.Loopback, port);

        var received = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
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
                        received.TrySetResult($"{record.GetName()}={new IPAddress(ip)}");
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

        string announcement = await received.Task.WaitAsync(TimeSpan.FromSeconds(3));
        Assert.AreEqual("sensor.local=192.168.1.77", announcement);
        Assert.IsGreaterThanOrEqualTo(1L, listener.PacketsReceived);
    }
}
