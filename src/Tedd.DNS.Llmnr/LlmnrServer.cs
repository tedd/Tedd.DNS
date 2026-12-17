using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace Tedd.DNS.Llmnr;

/// <summary>
/// High-performance asynchronous LLMNR responder (RFC 4795) over UDP multicast/unicast and optional TCP.
/// Pools pinned buffers and <see cref="SocketAddress"/> instances to avoid per-request allocations.
/// </summary>
public sealed class LlmnrServer : IAsyncDisposable, IDisposable
{
    private readonly ILlmnrRequestHandler _handler;
    private readonly LlmnrServerOptions _options;
    private readonly List<UdpListener> _udp = [];
    private readonly List<Socket> _tcp = [];
    private readonly List<IPEndPoint> _udpEndPoints = [];
    private readonly List<IPEndPoint> _tcpEndPoints = [];
    private readonly List<Task> _loops = [];
    private readonly CancellationTokenSource _stop = new();
    private int _started;
    private int _stopped;
    private int _udpInFlight;
    private int _tcpInFlight;
    private long _requests;
    private long _responses;
    private long _dropped;
    private long _errors;

    public LlmnrServer(ILlmnrRequestHandler handler, LlmnrServerOptions? options = null)
    {
        _handler = handler ?? throw new ArgumentNullException(nameof(handler));
        _options = options ?? new LlmnrServerOptions();
    }

    /// <summary>The bound UDP endpoints after <see cref="Start"/>.</summary>
    public IReadOnlyList<IPEndPoint> LocalEndPoints => _udpEndPoints;

    /// <summary>The bound TCP endpoints after <see cref="Start"/> (when <see cref="LlmnrServerOptions.EnableTcp"/> is true).</summary>
    public IReadOnlyList<IPEndPoint> TcpEndPoints => _tcpEndPoints;

    /// <summary>Total valid LLMNR queries dispatched to the handler.</summary>
    public long RequestsReceived => Volatile.Read(ref _requests);

    /// <summary>Total LLMNR responses sent.</summary>
    public long ResponsesSent => Volatile.Read(ref _responses);

    /// <summary>Total packets dropped (invalid header, concurrency limit, etc.).</summary>
    public long PacketsDropped => Volatile.Read(ref _dropped);

    /// <summary>Total socket or handler errors reported.</summary>
    public long Errors => Volatile.Read(ref _errors);

    /// <summary>Binds sockets, joins multicast groups (if configured), and starts receiving requests.</summary>
    public void Start()
    {
        if (Interlocked.Exchange(ref _started, 1) != 0)
            throw new InvalidOperationException("The LLMNR server has already been started.");

        try
        {
            if (_options.ListenEndPoints.Count > 0)
            {
                foreach (IPEndPoint ep in _options.ListenEndPoints)
                {
                    int boundPort = BindUdp(ep);
                    if (_options.EnableTcp) BindTcp(new IPEndPoint(ep.Address, ep.Port == 0 ? boundPort : ep.Port));
                }
            }
            else
            {
                if (_options.EnableIPv4)
                {
                    int boundPort = BindUdp(new IPEndPoint(IPAddress.Any, _options.Port));
                    if (_options.EnableTcp) BindTcp(new IPEndPoint(IPAddress.Any, _options.Port == 0 ? boundPort : _options.Port));
                }
                if (_options.EnableIPv6 && Socket.OSSupportsIPv6)
                {
                    try
                    {
                        int boundPort = BindUdp(new IPEndPoint(IPAddress.IPv6Any, _options.Port));
                        if (_options.EnableTcp) BindTcp(new IPEndPoint(IPAddress.IPv6Any, _options.Port == 0 ? boundPort : _options.Port));
                    }
                    catch (SocketException e) when (_udp.Count > 0)
                    {
                        Report(e, "IPv6 bind");
                    }
                }
            }

            foreach (UdpListener listener in _udp)
                _loops.Add(Task.Run(() => UdpReceiveLoopAsync(listener)));
            foreach (Socket tcpSocket in _tcp)
                _loops.Add(Task.Run(() => TcpAcceptLoopAsync(tcpSocket)));
        }
        catch
        {
            CloseSockets();
            throw;
        }
    }

    private int BindUdp(IPEndPoint endPoint)
    {
        var socket = new Socket(endPoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            if (endPoint.AddressFamily == AddressFamily.InterNetworkV6)
                socket.DualMode = false;
            if (_options.ReuseAddress)
                socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            if (OperatingSystem.IsWindows())
            {
                // Disable SIO_UDP_CONNRESET so ICMP Port Unreachable does not fault the receive loop.
                const int SioUdpConnReset = -1744830452;
                socket.IOControl((IOControlCode)SioUdpConnReset, [0, 0, 0, 0], null);
            }

            socket.Bind(endPoint);

            if (_options.JoinMulticast)
                JoinMulticastGroups(socket, endPoint.AddressFamily);
        }
        catch
        {
            socket.Dispose();
            throw;
        }

        var local = (IPEndPoint)socket.LocalEndPoint!;
        _udp.Add(new UdpListener(socket, new NetEndPoint(local), endPoint.AddressFamily));
        _udpEndPoints.Add(local);
        return local.Port;
    }

    private void JoinMulticastGroups(Socket socket, AddressFamily family)
    {
        IEnumerable<NetworkInterface> interfaces = _options.NetworkInterfaces.Count > 0
            ? _options.NetworkInterfaces
            : NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up
                    && n.SupportsMulticast
                    && n.NetworkInterfaceType != NetworkInterfaceType.Loopback);

        bool joinedAny = false;
        if (family == AddressFamily.InterNetwork)
        {
            socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastTimeToLive, LlmnrConstants.MulticastHopLimit);
            foreach (NetworkInterface nic in interfaces)
            {
                IPInterfaceProperties props;
                try { props = nic.GetIPProperties(); }
                catch { continue; }
                foreach (UnicastIPAddressInformation uni in props.UnicastAddresses)
                {
                    if (uni.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                    try
                    {
                        socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.AddMembership,
                            new MulticastOption(LlmnrConstants.IPv4MulticastAddress, uni.Address));
                        joinedAny = true;
                    }
                    catch (SocketException e) { Report(e, $"IPv4 multicast join ({nic.Name})"); }
                }
            }
            if (!joinedAny)
            {
                try
                {
                    socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.AddMembership,
                        new MulticastOption(LlmnrConstants.IPv4MulticastAddress));
                }
                catch (SocketException e) { Report(e, "IPv4 multicast join (default)"); }
            }
        }
        else if (family == AddressFamily.InterNetworkV6)
        {
            socket.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.MulticastTimeToLive, LlmnrConstants.MulticastHopLimit);
            foreach (NetworkInterface nic in interfaces)
            {
                int index;
                try { index = nic.GetIPProperties().GetIPv6Properties().Index; }
                catch { continue; }
                try
                {
                    socket.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.AddMembership,
                        new IPv6MulticastOption(LlmnrConstants.IPv6MulticastAddress, index));
                    joinedAny = true;
                }
                catch (SocketException e) { Report(e, $"IPv6 multicast join ({nic.Name})"); }
            }
            if (!joinedAny)
            {
                try
                {
                    socket.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.AddMembership,
                        new IPv6MulticastOption(LlmnrConstants.IPv6MulticastAddress));
                }
                catch (SocketException e) { Report(e, "IPv6 multicast join (default)"); }
            }
        }
    }

    private void BindTcp(IPEndPoint endPoint)
    {
        var socket = new Socket(endPoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            if (endPoint.AddressFamily == AddressFamily.InterNetworkV6)
                socket.DualMode = false;
            socket.Bind(endPoint);
            socket.Listen(_options.TcpBacklog);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
        _tcp.Add(socket);
        _tcpEndPoints.Add((IPEndPoint)socket.LocalEndPoint!);
    }

    private UdpSession RentSession(UdpListener listener)
        => listener.Pool.TryDequeue(out UdpSession? session) ? session : new UdpSession(
            listener,
            GC.AllocateUninitializedArray<byte>(Math.Max(512, _options.MaxUdpMessageSize), pinned: true),
            GC.AllocateUninitializedArray<byte>(Math.Max(512, _options.MaxUdpMessageSize), pinned: true),
            new SocketAddress(listener.Family));

    private async Task UdpReceiveLoopAsync(UdpListener listener)
    {
        CancellationToken stop = _stop.Token;
        while (!stop.IsCancellationRequested)
        {
            UdpSession session = RentSession(listener);
            int length;
            try
            {
                length = await listener.Socket.ReceiveFromAsync(session.Request.AsMemory(), SocketFlags.None, session.Remote, stop).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (SocketException e)
            {
                listener.Pool.Enqueue(session);
                if (stop.IsCancellationRequested || e.SocketErrorCode is SocketError.OperationAborted or SocketError.Interrupted) break;
                if (e.SocketErrorCode != SocketError.MessageSize) Report(e, "UDP receive");
                continue;
            }

            if (!LlmnrHeader.TryRead(session.Request.AsSpan(0, length), out LlmnrHeader header))
            {
                Interlocked.Increment(ref _dropped);
                listener.Pool.Enqueue(session);
                continue;
            }

            // Passive response observation (QR=1). Never answer a response (prevents reflection loops).
            if (header.IsResponse)
            {
                if (_options.ResponseObserver is { } observer && NetEndPoint.TryFromSocketAddress(session.Remote, out NetEndPoint remoteEp))
                {
                    try { observer(remoteEp, session.Request.AsMemory(0, length)); }
                    catch (Exception e) { Report(e, "response observer"); }
                }
                listener.Pool.Enqueue(session);
                continue;
            }

            // RFC 4795 §2.1.1: silently ignore malformed or non-compliant queries.
            if (!header.IsValidQuery || Volatile.Read(ref _udpInFlight) >= _options.MaxConcurrentUdpRequests)
            {
                Interlocked.Increment(ref _dropped);
                listener.Pool.Enqueue(session);
                continue;
            }

            Interlocked.Increment(ref _requests);
            Interlocked.Increment(ref _udpInFlight);
            _ = ProcessUdpAsync(session, length, header, stop);
        }
    }

    private async Task ProcessUdpAsync(UdpSession session, int length, LlmnrHeader header, CancellationToken stop)
    {
        try
        {
            NetEndPoint.TryFromSocketAddress(session.Remote, out NetEndPoint remoteEp);
            session.Context.RemoteEndPoint = remoteEp;
            session.Context.LocalEndPoint = session.Listener.Local;
            session.Context.Protocol = DnsTransportProtocol.Udp;
            session.Context.Header = header;
            session.Context.Server = this;

            int responseLength = await _handler.HandleAsync(
                session.Context,
                session.Request.AsMemory(0, length),
                session.Response.AsMemory(),
                stop).ConfigureAwait(false);

            if (responseLength > 0)
            {
                await session.Listener.Socket.SendToAsync(
                    session.Response.AsMemory(0, responseLength),
                    SocketFlags.None,
                    session.Remote,
                    stop).ConfigureAwait(false);
                Interlocked.Increment(ref _responses);
            }
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
        catch (Exception e)
        {
            Report(e, "UDP handle");
        }
        finally
        {
            Interlocked.Decrement(ref _udpInFlight);
            session.Listener.Pool.Enqueue(session);
        }
    }

    private async Task TcpAcceptLoopAsync(Socket listenSocket)
    {
        CancellationToken stop = _stop.Token;
        while (!stop.IsCancellationRequested)
        {
            Socket client;
            try
            {
                client = await listenSocket.AcceptAsync(stop).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (SocketException e)
            {
                if (stop.IsCancellationRequested || e.SocketErrorCode is SocketError.OperationAborted or SocketError.Interrupted) break;
                Report(e, "TCP accept");
                continue;
            }

            if (Volatile.Read(ref _tcpInFlight) >= _options.MaxConcurrentTcpConnections)
            {
                Interlocked.Increment(ref _dropped);
                client.Dispose();
                continue;
            }

            Interlocked.Increment(ref _tcpInFlight);
            _ = ProcessTcpConnectionAsync(client, stop);
        }
    }

    private async Task ProcessTcpConnectionAsync(Socket client, CancellationToken stop)
    {
        byte[] lengthBuf = ArrayPool<byte>.Shared.Rent(2);
        byte[]? reqBuf = null;
        byte[]? respBuf = null;
        try
        {
            client.NoDelay = true;
            var remote = new NetEndPoint((IPEndPoint)client.RemoteEndPoint!);
            var local = new NetEndPoint((IPEndPoint)client.LocalEndPoint!);
            var context = new LlmnrRequestContext
            {
                RemoteEndPoint = remote,
                LocalEndPoint = local,
                Protocol = DnsTransportProtocol.Tcp,
                Server = this,
            };

            while (!stop.IsCancellationRequested)
            {
                using var idleCts = CancellationTokenSource.CreateLinkedTokenSource(stop);
                idleCts.CancelAfter(_options.TcpIdleTimeout);

                if (!await ReadExactAsync(client, lengthBuf.AsMemory(0, 2), idleCts.Token).ConfigureAwait(false))
                    break;

                int reqLen = BinaryPrimitives.ReadUInt16BigEndian(lengthBuf);
                if (reqLen < LlmnrHeader.Size)
                {
                    Interlocked.Increment(ref _dropped);
                    break;
                }

                if (reqBuf is null || reqBuf.Length < reqLen)
                {
                    if (reqBuf is not null) ArrayPool<byte>.Shared.Return(reqBuf);
                    reqBuf = ArrayPool<byte>.Shared.Rent(reqLen);
                }

                if (!await ReadExactAsync(client, reqBuf.AsMemory(0, reqLen), idleCts.Token).ConfigureAwait(false))
                    break;

                if (!LlmnrMessage.TryValidateQuery(reqBuf.AsSpan(0, reqLen), out LlmnrHeader header))
                {
                    Interlocked.Increment(ref _dropped);
                    break;
                }

                Interlocked.Increment(ref _requests);
                context.Header = header;
                respBuf ??= ArrayPool<byte>.Shared.Rent(DnsMessage.MaxLength + 2);

                int respLen = await _handler.HandleAsync(
                    context,
                    reqBuf.AsMemory(0, reqLen),
                    respBuf.AsMemory(2, DnsMessage.MaxLength),
                    idleCts.Token).ConfigureAwait(false);

                if (respLen > 0)
                {
                    BinaryPrimitives.WriteUInt16BigEndian(respBuf, (ushort)respLen);
                    await SendAllAsync(client, respBuf.AsMemory(0, respLen + 2), idleCts.Token).ConfigureAwait(false);
                    Interlocked.Increment(ref _responses);
                }
            }
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
        catch (SocketException) { }
        catch (Exception e)
        {
            Report(e, "TCP handle");
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(lengthBuf);
            if (reqBuf is not null) ArrayPool<byte>.Shared.Return(reqBuf);
            if (respBuf is not null) ArrayPool<byte>.Shared.Return(respBuf);
            client.Dispose();
            Interlocked.Decrement(ref _tcpInFlight);
        }
    }

    private static async ValueTask<bool> ReadExactAsync(Socket socket, Memory<byte> buffer, CancellationToken ct)
    {
        int read = 0;
        while (read < buffer.Length)
        {
            int n = await socket.ReceiveAsync(buffer.Slice(read), SocketFlags.None, ct).ConfigureAwait(false);
            if (n == 0) return false;
            read += n;
        }
        return true;
    }

    private static async ValueTask SendAllAsync(Socket socket, ReadOnlyMemory<byte> buffer, CancellationToken ct)
    {
        int sent = 0;
        while (sent < buffer.Length)
        {
            int n = await socket.SendAsync(buffer.Slice(sent), SocketFlags.None, ct).ConfigureAwait(false);
            if (n == 0) throw new SocketException((int)SocketError.ConnectionReset);
            sent += n;
        }
    }

    private void Report(Exception exception, string what)
    {
        Interlocked.Increment(ref _errors);
        try { _options.ErrorHandler?.Invoke(exception, what); }
        catch { }
    }

    private void CloseSockets()
    {
        foreach (UdpListener listener in _udp) listener.Socket.Dispose();
        foreach (Socket socket in _tcp) socket.Dispose();
    }

    /// <summary>Stops all listeners and waits for receive loops to complete.</summary>
    public async Task StopAsync()
    {
        if (Interlocked.Exchange(ref _stopped, 1) != 0) return;
        await _stop.CancelAsync().ConfigureAwait(false);
        CloseSockets();
        if (_loops.Count > 0)
        {
            try { await Task.WhenAll(_loops).ConfigureAwait(false); }
            catch { }
        }
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync().ConfigureAwait(false);
        _stop.Dispose();
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _stopped, 1) == 0)
        {
            _stop.Cancel();
            CloseSockets();
        }
        _stop.Dispose();
    }

    private sealed class UdpListener(Socket socket, NetEndPoint local, AddressFamily family)
    {
        public Socket Socket { get; } = socket;
        public NetEndPoint Local { get; } = local;
        public AddressFamily Family { get; } = family;
        public ConcurrentQueue<UdpSession> Pool { get; } = new();
    }

    private sealed class UdpSession(UdpListener listener, byte[] request, byte[] response, SocketAddress remote)
    {
        public UdpListener Listener { get; } = listener;
        public byte[] Request { get; } = request;
        public byte[] Response { get; } = response;
        public SocketAddress Remote { get; } = remote;
        public LlmnrRequestContext Context { get; } = new();
    }
}
