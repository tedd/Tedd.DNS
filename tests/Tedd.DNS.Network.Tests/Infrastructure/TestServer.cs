using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace Tedd.DNS.Network.Tests.Infrastructure;

/// <summary>An in-process <see cref="DnsServer"/> on loopback with a port that the operating system selected.</summary>
public sealed class TestServer : IAsyncDisposable
{
    private TestServer(DnsServer server, IDnsRequestHandler handler, ConcurrentQueue<(Exception Exception, string What)> errors)
    {
        Server = server;
        Handler = handler;
        Errors = errors;
    }

    public DnsServer Server { get; }
    public IDnsRequestHandler Handler { get; }

    /// <summary>The handler as a <see cref="TestZone"/>. Fails for a server with another handler.</summary>
    public TestZone Zone => (TestZone)Handler;

    /// <summary>Errors the server reported to <see cref="DnsServerOptions.ErrorHandler"/>.</summary>
    public ConcurrentQueue<(Exception Exception, string What)> Errors { get; }

    /// <summary>The port of the first endpoint: the same number for UDP and TCP.</summary>
    public int Port => Server.LocalEndPoints[0].Port;

    public IPEndPoint EndPoint => new(IPAddress.Loopback, Port);

    /// <summary>The port of the first IPv6 socket.</summary>
    public int PortV6 => Server.LocalEndPoints.First(e => e.AddressFamily == AddressFamily.InterNetworkV6).Port;

    public IPEndPoint EndPointV6 => new(IPAddress.IPv6Loopback, PortV6);

    public string UdpAddress => $"udp://127.0.0.1:{Port}";
    public string TcpAddress => $"tcp://127.0.0.1:{Port}";

    /// <summary>Starts a server on 127.0.0.1 with UDP and TCP on one port.</summary>
    public static TestServer Start(IDnsRequestHandler? handler = null, Action<DnsServerOptions>? configure = null)
        => Start(handler, configure, new DnsListenEndpoint(IPAddress.Loopback, 0));

    public static TestServer Start(IDnsRequestHandler? handler, Action<DnsServerOptions>? configure, params DnsListenEndpoint[] endpoints)
    {
        handler ??= new TestZone();
        var errors = new ConcurrentQueue<(Exception, string)>();
        var options = new DnsServerOptions { ErrorHandler = (exception, what) => errors.Enqueue((exception, what)) };
        options.Endpoints.AddRange(endpoints);
        configure?.Invoke(options);
        var server = new DnsServer(handler, options);
        server.Start();
        return new TestServer(server, handler, errors);
    }

    /// <summary>A client for this server over UDP with TCP fallback.</summary>
    public DnsClient CreateClient(Action<DnsClientOptions>? configure = null) => CreateClient(UdpAddress, configure);

    public static DnsClient CreateClient(string server, Action<DnsClientOptions>? configure = null)
    {
        var options = new DnsClientOptions();
        options.Servers.Add(DnsServerAddress.Parse(server));
        configure?.Invoke(options);
        return new DnsClient(options);
    }

    public ValueTask DisposeAsync() => Server.DisposeAsync();
}

public static class TestNet
{
    private static readonly Lazy<bool> s_ipv6Loopback = new(() =>
    {
        if (!Socket.OSSupportsIPv6) return false;
        try
        {
            using var socket = new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp);
            socket.Bind(new IPEndPoint(IPAddress.IPv6Loopback, 0));
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
    });

    public static bool HasIPv6Loopback => s_ipv6Loopback.Value;

    /// <summary>Ends the test as inconclusive on a host without the address ::1.</summary>
    public static void RequireIPv6Loopback()
    {
        if (!HasIPv6Loopback) Assert.Inconclusive("The operating system has no IPv6 loopback address (::1).");
    }

    /// <summary>Waits for a condition that another thread makes true, such as a server counter.</summary>
    public static async Task WaitUntilAsync(Func<bool> condition, string what, int timeoutMilliseconds = 10_000)
    {
        long deadline = Environment.TickCount64 + timeoutMilliseconds;
        while (!condition())
        {
            if (Environment.TickCount64 > deadline) Assert.Fail($"Timeout after {timeoutMilliseconds} ms: {what}");
            await Task.Delay(10).ConfigureAwait(false);
        }
    }

    /// <summary>A complete query message with a chosen identifier.</summary>
    public static byte[] BuildQuery(string name, DnsRecordType type, ushort id, bool edns = true, ushort udpPayloadSize = DnsEdns.DefaultUdpPayloadSize, bool dnssecOk = false)
    {
        DnsMessage query = DnsMessage.CreateQuery(DnsName.Parse(name), type, edns: edns, dnssecOk: dnssecOk);
        query.Id = id;
        if (query.Edns is not null) query.Edns.UdpPayloadSize = udpPayloadSize;
        return query.ToArray();
    }

    /// <summary>Sends one datagram from a new socket and returns the response datagram, or null if none arrives in time.</summary>
    public static async Task<byte[]?> UdpExchangeAsync(IPEndPoint server, ReadOnlyMemory<byte> datagram, int timeoutMilliseconds = 5000)
    {
        using var socket = new Socket(server.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        socket.Connect(server);
        await socket.SendAsync(datagram, SocketFlags.None).ConfigureAwait(false);
        byte[] buffer = new byte[DnsMessage.MaxLength];
        using var timeout = new CancellationTokenSource(timeoutMilliseconds);
        try
        {
            int length = await socket.ReceiveAsync(buffer.AsMemory(), SocketFlags.None, timeout.Token).ConfigureAwait(false);
            return buffer.AsSpan(0, length).ToArray();
        }
        catch (OperationCanceledException)
        {
            return null;
        }
        catch (SocketException)
        {
            return null;
        }
    }

    /// <summary>Sends one message with the two-octet length prefix on an open TCP connection and reads one response message.</summary>
    public static async Task<byte[]> TcpExchangeAsync(Stream stream, ReadOnlyMemory<byte> message, int timeoutMilliseconds = 5000)
    {
        using var timeout = new CancellationTokenSource(timeoutMilliseconds);
        byte[] frame = new byte[2 + message.Length];
        frame[0] = (byte)(message.Length >> 8);
        frame[1] = (byte)message.Length;
        message.CopyTo(frame.AsMemory(2));
        await stream.WriteAsync(frame, timeout.Token).ConfigureAwait(false);
        byte[] prefix = new byte[2];
        await stream.ReadExactlyAsync(prefix, timeout.Token).ConfigureAwait(false);
        byte[] response = new byte[(prefix[0] << 8) | prefix[1]];
        await stream.ReadExactlyAsync(response, timeout.Token).ConfigureAwait(false);
        return response;
    }

    public static IPAddress SingleAddress(DnsMessage response, DnsRecordType type = DnsRecordType.A)
    {
        DnsRecord record = response.Answers.Single(r => r.Type == type);
        return record.Data switch
        {
            ARecordData a => a.Address,
            AaaaRecordData aaaa => aaaa.Address,
            _ => throw new AssertFailedException($"The record {record} has no address."),
        };
    }

    public static void AssertHostAnswer(DnsMessage response)
    {
        Assert.AreEqual(DnsResponseCode.NoError, response.ResponseCode);
        Assert.IsTrue(response.IsResponse);
        Assert.AreEqual(IPAddress.Parse(TestZone.HostAddress), SingleAddress(response));
    }
}
