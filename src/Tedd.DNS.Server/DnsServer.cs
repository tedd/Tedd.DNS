using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Tedd.DNS.Server;

/// <summary>
/// Information about one request. The server reuses the object: it is valid only until the handler call completes.
/// </summary>
public sealed class DnsRequestContext
{
    private NetEndPoint _remoteEndPoint;
    private NetEndPoint _localEndPoint;

    /// <summary>The address and port of the requester.</summary>
    public NetEndPoint RemoteEndPoint { get => _remoteEndPoint; internal set => _remoteEndPoint = value; }

    /// <summary>The server address and port the request arrived on.</summary>
    public NetEndPoint LocalEndPoint { get => _localEndPoint; internal set => _localEndPoint = value; }

    /// <summary>Direct reference to <see cref="RemoteEndPoint"/> to avoid copying on hot server paths.</summary>
    [EditorBrowsable(EditorBrowsableState.Advanced)]
    public ref readonly NetEndPoint RemoteEndPointRef => ref _remoteEndPoint;

    /// <summary>Direct reference to <see cref="LocalEndPoint"/> to avoid copying on hot server paths.</summary>
    [EditorBrowsable(EditorBrowsableState.Advanced)]
    public ref readonly NetEndPoint LocalEndPointRef => ref _localEndPoint;

    public DnsTransportProtocol Protocol { get; internal set; }

    /// <summary>The server that received the request.</summary>
    public DnsServer? Server { get; internal set; }

    /// <summary>Creates a context for tests and for other hosts such as an HTTP endpoint.</summary>
    public static DnsRequestContext Create(NetEndPoint remote, NetEndPoint local, DnsTransportProtocol protocol)
        => new() { RemoteEndPoint = remote, LocalEndPoint = local, Protocol = protocol };
}

/// <summary>A listen endpoint cannot be bound.</summary>
public sealed class DnsBindException : Exception
{
    public DnsBindException(IPEndPoint endPoint, string protocol, SocketException inner)
        : base($"Cannot bind {protocol} {endPoint}: {inner.Message} ({inner.SocketErrorCode})", inner)
    {
        EndPoint = endPoint;
        SocketErrorCode = inner.SocketErrorCode;
    }

    public IPEndPoint EndPoint { get; }
    public SocketError SocketErrorCode { get; }
}

/// <summary>
/// Handles DNS requests at the buffer level. Implement this interface for allocation-free processing,
/// or derive from <see cref="DnsMessageHandler"/> for the object model.
/// </summary>
public interface IDnsRequestHandler
{
    /// <summary>Handles one request.</summary>
    /// <param name="context">The requester and the transport. Valid only during the call.</param>
    /// <param name="request">The complete request message. The handler can change it in place, for example to forward it with a new identifier.</param>
    /// <param name="response">
    /// The destination for the response. Its length is the largest response the requester accepts: the negotiated
    /// UDP payload size, or 65535 octets for TCP, TLS, and HTTPS.
    /// </param>
    /// <param name="cancellationToken">Signals a server stop.</param>
    /// <returns>The response length, or 0 to send no response.</returns>
    ValueTask<int> HandleAsync(DnsRequestContext context, Memory<byte> request, Memory<byte> response, CancellationToken cancellationToken);
}

/// <summary>A handler base class that works with <see cref="DnsMessage"/> objects. Convenient, but it allocates for each request.</summary>
public abstract class DnsMessageHandler : IDnsRequestHandler
{
    public async ValueTask<int> HandleAsync(DnsRequestContext context, Memory<byte> request, Memory<byte> response, CancellationToken cancellationToken)
    {
        if (!DnsMessage.TryParse(request.Span, out DnsMessage? message))
            return await HandleMalformedAsync(context, request, response, cancellationToken).ConfigureAwait(false);
        DnsMessage? reply = await HandleAsync(context, message, cancellationToken).ConfigureAwait(false);
        // Write() drops records that do not fit the buffer and sets the TC bit.
        return reply is null ? 0 : reply.Write(response.Span);
    }

    /// <summary>Handles one request.</summary>
    /// <returns>The response, or null to send no response. <see cref="DnsMessage.CreateResponse"/> makes a skeleton.</returns>
    protected abstract ValueTask<DnsMessage?> HandleAsync(DnsRequestContext context, DnsMessage request, CancellationToken cancellationToken);

    /// <summary>
    /// Handles a request that is not a well-formed DNS message. The default writes a FORMERR response. Override this method
    /// to write a different response, or to send none.
    /// </summary>
    /// <remarks>
    /// The server drops a message that is shorter than a DNS header or has the QR bit set. Such a message does not arrive here.
    /// </remarks>
    /// <param name="request">The request as received. At least the header is complete.</param>
    /// <param name="response">The destination for the response.</param>
    /// <returns>The response length, or 0 to send no response.</returns>
    protected virtual ValueTask<int> HandleMalformedAsync(DnsRequestContext context, Memory<byte> request, Memory<byte> response, CancellationToken cancellationToken)
        => ValueTask.FromResult(DnsResponses.WriteEmpty(request.Span, response.Span, DnsResponseCode.FormatError));
}

/// <summary>A handler from a delegate.</summary>
public sealed class DelegateDnsHandler : DnsMessageHandler
{
    private readonly Func<DnsRequestContext, DnsMessage, CancellationToken, ValueTask<DnsMessage?>> _handler;

    public DelegateDnsHandler(Func<DnsRequestContext, DnsMessage, CancellationToken, ValueTask<DnsMessage?>> handler)
        => _handler = handler ?? throw new ArgumentNullException(nameof(handler));

    public DelegateDnsHandler(Func<DnsMessage, DnsMessage?> handler)
    {
        ArgumentNullException.ThrowIfNull(handler);
        _handler = (_, request, _) => ValueTask.FromResult(handler(request));
    }

    /// <summary>
    /// Called with the context, the request, and the response buffer for a request that is not a well-formed DNS message.
    /// Returns the response length, or 0 to send no response. Without it, the response is FORMERR.
    /// </summary>
    public Func<DnsRequestContext, Memory<byte>, Memory<byte>, int>? OnMalformedRequest { get; init; }

    protected override ValueTask<int> HandleMalformedAsync(DnsRequestContext context, Memory<byte> request, Memory<byte> response, CancellationToken cancellationToken)
        => OnMalformedRequest is { } handler
            ? ValueTask.FromResult(handler(context, request, response))
            : base.HandleMalformedAsync(context, request, response, cancellationToken);

    protected override ValueTask<DnsMessage?> HandleAsync(DnsRequestContext context, DnsMessage request, CancellationToken cancellationToken)
        => _handler(context, request, cancellationToken);
}

/// <summary>
/// A DNS server for UDP, TCP, and DNS over TLS on any number of addresses. The request path allocates nothing in the
/// steady state: buffers, socket addresses, and contexts are pooled.
/// </summary>
public sealed class DnsServer : IAsyncDisposable
{
    private static readonly int MaxPooledUdpSessions = Math.Clamp(Environment.ProcessorCount * 32, 64, 512);

    private sealed class UdpListener
    {
        public required Socket Socket;
        public required NetEndPoint Local;
        public required AddressFamily Family;
        public readonly ConcurrentQueue<UdpSession> Pool = new();
        public int PoolCount;
        /// <summary>Held while a send starts. See <see cref="SendResponse"/>.</summary>
        public readonly Lock SendLock = new();
    }

    private sealed class UdpSession
    {
        public required UdpListener Listener;
        public required byte[] Request;
        public required byte[] Response;
        public required SocketAddress Remote;
        public readonly DnsRequestContext Context = new();
    }

    private readonly IDnsRequestHandler _handler;
    private readonly DnsServerOptions _options;
    private readonly CancellationTokenSource _stop = new();
    private readonly List<UdpListener> _udp = [];
    private readonly List<(Socket Socket, DnsListenEndpoint Endpoint)> _tcp = [];
    private readonly List<Task> _loops = [];
    private readonly List<IPEndPoint> _localEndPoints = [];
    private readonly ConcurrentDictionary<Socket, byte> _connections = new();
    private int _udpInFlight, _tcpConnections, _state;
    private long _requests, _responses, _dropped, _errors;

    public DnsServer(IDnsRequestHandler handler, DnsServerOptions options)
    {
        _handler = handler ?? throw new ArgumentNullException(nameof(handler));
        _options = options ?? throw new ArgumentNullException(nameof(options));
    }

    /// <summary>Creates a server for the given endpoints with default options.</summary>
    public DnsServer(IDnsRequestHandler handler, params DnsListenEndpoint[] endpoints) : this(handler, CreateOptions(endpoints)) { }

    private static DnsServerOptions CreateOptions(DnsListenEndpoint[] endpoints)
    {
        var options = new DnsServerOptions();
        options.Endpoints.AddRange(endpoints);
        return options;
    }

    public DnsServerOptions Options => _options;

    /// <summary>The bound addresses and ports after <see cref="Start"/>. One entry for each socket.</summary>
    public IReadOnlyList<IPEndPoint> LocalEndPoints => _localEndPoints;

    public long RequestsReceived => Interlocked.Read(ref _requests);
    public long ResponsesSent => Interlocked.Read(ref _responses);
    /// <summary>Requests dropped without a response: malformed, over a limit, or dropped by the handler.</summary>
    public long RequestsDropped => Interlocked.Read(ref _dropped);
    public long Errors => Interlocked.Read(ref _errors);
    public int OpenTcpConnections => Volatile.Read(ref _tcpConnections);

    /// <summary>Binds all endpoints and starts to serve requests.</summary>
    /// <exception cref="DnsBindException">An endpoint cannot be bound, for example because the port is in use.</exception>
    public void Start()
    {
        if (Interlocked.CompareExchange(ref _state, 1, 0) != 0) throw new InvalidOperationException("The server was started before.");
        if (_options.Endpoints.Count == 0) throw new InvalidOperationException("No listen endpoints are configured.");
        try
        {
            foreach (DnsListenEndpoint endpoint in _options.Endpoints) BindEndpoint(endpoint);
        }
        catch
        {
            CloseSockets();
            throw;
        }
        foreach (UdpListener listener in _udp)
            for (int i = 0; i < Math.Max(1, _options.UdpReceiveLoopsPerSocket); i++)
                _loops.Add(Task.Run(() => UdpReceiveLoopAsync(listener)));
        foreach ((Socket socket, DnsListenEndpoint endpoint) in _tcp)
            _loops.Add(Task.Run(() => TcpAcceptLoopAsync(socket, endpoint)));
    }

    /// <summary>The number of ports to try for an endpoint with port 0 before the bind error is reported.</summary>
    private const int DynamicPortAttempts = 16;

    /// <summary>The dynamic port range of IANA (RFC 6335), from which the later attempts for port 0 take a random port.</summary>
    private const int DynamicPortFirst = 49152, DynamicPortLast = 65535;

    /// <summary>
    /// Binds all sockets of one endpoint to one port. For port 0 the operating system selects the port for the first
    /// socket and the other sockets (TCP, and the other addresses of a UDP wildcard) take the same port, so that one
    /// port number reaches the endpoint over every transport.
    /// </summary>
    private void BindEndpoint(DnsListenEndpoint endpoint)
    {
        bool udp = (endpoint.Protocols & DnsListenProtocols.Udp) != 0;
        bool tcp = (endpoint.Protocols & (DnsListenProtocols.Tcp | DnsListenProtocols.Tls)) != 0;
        if ((endpoint.Protocols & DnsListenProtocols.Tls) != 0 && endpoint.Certificate is null)
            throw new InvalidOperationException($"The TLS endpoint {endpoint} has no certificate.");
        for (int attempt = 1; ; attempt++)
        {
            int udpCount = _udp.Count, tcpCount = _tcp.Count, localCount = _localEndPoints.Count;
            int port = endpoint.Port;
            // Windows reserves port ranges for each transport separately (for Hyper-V and WSL), and it keeps the reserved
            // ranges of one transport out of its selection for that transport only. It also selects ports in sequence, so
            // a port that it selects for one transport can be refused for the other transport many times in sequence.
            // Thus the selection changes with the attempt: the first port comes from the TCP selection, the second from the
            // UDP selection, and the subsequent ports are random numbers from the dynamic range, which leave a reserved range.
            if (port == 0 && udp && tcp && attempt > 2) port = Random.Shared.Next(DynamicPortFirst, DynamicPortLast + 1);
            try
            {
                if (udp && tcp && port == 0 && attempt == 1)
                {
                    port = BindTcp(endpoint, 0);
                    foreach (IPAddress address in ExpandUdpAddress(endpoint.Address)) BindUdp(address, port);
                    // The UDP end points stay first in the list, as for a fixed port.
                    IPEndPoint tcpLocal = _localEndPoints[localCount];
                    _localEndPoints.RemoveAt(localCount);
                    _localEndPoints.Add(tcpLocal);
                    return;
                }
                if (udp)
                    foreach (IPAddress address in ExpandUdpAddress(endpoint.Address)) port = BindUdp(address, port);
                if (tcp) BindTcp(endpoint, port);
                return;
            }
            catch (DnsBindException e) when (endpoint.Port == 0 && attempt < DynamicPortAttempts
                                             && e.SocketErrorCode is SocketError.AddressAlreadyInUse or SocketError.AccessDenied)
            {
                // The port of this attempt is taken or reserved on another address or transport of this endpoint:
                // release the sockets of this attempt and try another port.
                for (int i = _udp.Count - 1; i >= udpCount; i--)
                {
                    _udp[i].Socket.Dispose();
                    _udp.RemoveAt(i);
                }
                for (int i = _tcp.Count - 1; i >= tcpCount; i--)
                {
                    _tcp[i].Socket.Dispose();
                    _tcp.RemoveAt(i);
                }
                _localEndPoints.RemoveRange(localCount, _localEndPoints.Count - localCount);
            }
        }
    }

    private IEnumerable<IPAddress> ExpandUdpAddress(IPAddress address)
    {
        bool wildcard = address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any);
        if (!wildcard || _options.UdpWildcardMode == UdpWildcardMode.SingleSocket) return [address];
        var result = new List<IPAddress>();
        try
        {
            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up) continue;
                foreach (UnicastIPAddressInformation unicast in nic.GetIPProperties().UnicastAddresses)
                    if (unicast.Address.AddressFamily == address.AddressFamily && !result.Contains(unicast.Address)) result.Add(unicast.Address);
            }
        }
        catch (NetworkInformationException) { }
        return result.Count == 0 ? [address] : result;
    }

    /// <returns>The bound port.</returns>
    private int BindUdp(IPAddress address, int port)
    {
        var socket = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            if (address.AddressFamily == AddressFamily.InterNetworkV6) socket.DualMode = false;
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            {
                // SIO_UDP_CONNRESET off: an ICMP "port unreachable" for an earlier response must not fail the next receive.
                const int SioUdpConnReset = unchecked((int)0x9800000C);
                socket.IOControl(SioUdpConnReset, [0], null);
            }
            socket.ReceiveBufferSize = _options.UdpSocketBufferSize;
            socket.SendBufferSize = _options.UdpSocketBufferSize;
            socket.Bind(new IPEndPoint(address, port));
        }
        catch (SocketException e)
        {
            socket.Dispose();
            throw new DnsBindException(new IPEndPoint(address, port), "UDP", e);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
        var local = (IPEndPoint)socket.LocalEndPoint!;
        _udp.Add(new UdpListener { Socket = socket, Local = new NetEndPoint(local), Family = address.AddressFamily });
        _localEndPoints.Add(local);
        return local.Port;
    }

    /// <returns>The bound port.</returns>
    private int BindTcp(DnsListenEndpoint endpoint, int port)
    {
        var socket = new Socket(endpoint.Address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            if (endpoint.Address.AddressFamily == AddressFamily.InterNetworkV6) socket.DualMode = false;
            // No ReuseAddress option. On Windows it would permit port hijacking. On Unix, .NET sets SO_REUSEPORT together
            // with it, and then a second server can listen on the same port. A restart while old connections are in
            // TIME_WAIT needs no option: on Unix the runtime sets SO_REUSEADDR for each TCP bind, and Windows permits it.
            socket.Bind(new IPEndPoint(endpoint.Address, port));
            socket.Listen(_options.TcpBacklog);
        }
        catch (SocketException e)
        {
            socket.Dispose();
            throw new DnsBindException(new IPEndPoint(endpoint.Address, port), "TCP", e);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
        var local = (IPEndPoint)socket.LocalEndPoint!;
        _tcp.Add((socket, endpoint));
        _localEndPoints.Add(local);
        return local.Port;
    }

    private void Report(Exception exception, string what)
    {
        Interlocked.Increment(ref _errors);
        try
        {
            _options.ErrorHandler?.Invoke(exception, what);
        }
        catch
        {
            // An error handler must not stop the server.
        }
    }

    // ---- UDP ----

    private UdpSession RentSession(UdpListener listener)
    {
        if (listener.Pool.TryDequeue(out UdpSession? session))
        {
            Interlocked.Decrement(ref listener.PoolCount);
            return session;
        }
        return new UdpSession
        {
            Listener = listener,
            Request = GC.AllocateUninitializedArray<byte>(Math.Max(512, _options.MaxUdpRequestSize), pinned: true),
            Response = GC.AllocateUninitializedArray<byte>(Math.Clamp(_options.MaxUdpResponseSize, 512, DnsMessage.MaxLength), pinned: true),
            Remote = new SocketAddress(listener.Family),
        };
    }

    private static void ReturnSession(UdpListener listener, UdpSession session)
    {
        if (Interlocked.Increment(ref listener.PoolCount) <= MaxPooledUdpSessions)
            listener.Pool.Enqueue(session);
        else
            Interlocked.Decrement(ref listener.PoolCount);
    }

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
                ReturnSession(listener, session);
                if (stop.IsCancellationRequested || e.SocketErrorCode is SocketError.OperationAborted or SocketError.Interrupted) break;
                // An oversized datagram or a transient network error: continue to serve.
                if (e.SocketErrorCode != SocketError.MessageSize) Report(e, "UDP receive");
                continue;
            }

            Interlocked.Increment(ref _requests);
            // Drop what cannot be a query: too short, or the QR bit is set (never answer a response: no reflection loops).
            if (length < DnsHeader.Size || (session.Request[2] & 0x80) != 0 || Volatile.Read(ref _udpInFlight) >= _options.MaxConcurrentUdpRequests)
            {
                Interlocked.Increment(ref _dropped);
                ReturnSession(listener, session);
                continue;
            }

            Interlocked.Increment(ref _udpInFlight);
            ValueTask<int> pending;
            try
            {
                pending = InvokeUdpHandler(session, length, stop);
            }
            catch (Exception e)
            {
                pending = ValueTask.FromException<int>(e);
            }
            if (pending.IsCompletedSuccessfully)
            {
                // Fast path: the handler answered synchronously. Send inline without a state machine allocation.
                int responseLength = pending.Result;
                try
                {
                    if (responseLength > 0)
                    {
                        await SendResponse(session, responseLength, stop).ConfigureAwait(false);
                        Interlocked.Increment(ref _responses);
                    }
                    else Interlocked.Increment(ref _dropped);
                }
                catch (Exception e)
                {
                    // No failure of one send may end the receive loop. Cancellation and a disposed socket are a server stop.
                    if (e is not (OperationCanceledException or ObjectDisposedException)) Report(e, "UDP send");
                }
                Interlocked.Decrement(ref _udpInFlight);
                ReturnSession(listener, session);
            }
            else
            {
                // Slow path: the handler waits, for example for an upstream server. This loop continues with a new session.
                _ = CompleteUdpAsync(session, length, pending);
            }
        }
    }

    /// <summary>
    /// Starts the send of the response of a session. The lock covers the start of the operation, not the wait for it.
    /// <see cref="Socket.SendToAsync(ReadOnlyMemory{byte}, SocketFlags, SocketAddress, CancellationToken)"/> is not safe for
    /// concurrent calls on one socket (.NET 10): after a synchronous completion it clears the address of its event
    /// arguments object when that object is already back in the cache of the socket, where a concurrent call can have
    /// taken it. That call then fails with an <see cref="ArgumentException"/> and its response is lost.
    /// </summary>
    private static ValueTask<int> SendResponse(UdpSession session, int length, CancellationToken cancellationToken)
    {
        UdpListener listener = session.Listener;
        lock (listener.SendLock)
            return listener.Socket.SendToAsync(session.Response.AsMemory(0, length), SocketFlags.None, session.Remote, cancellationToken);
    }

    private ValueTask<int> InvokeUdpHandler(UdpSession session, int length, CancellationToken stop)
    {
        DnsRequestContext context = session.Context;
        NetEndPoint.TryFromSocketAddress(session.Remote, out NetEndPoint remote);
        context.RemoteEndPoint = remote;
        context.LocalEndPoint = session.Listener.Local;
        context.Protocol = DnsTransportProtocol.Udp;
        context.Server = this;
        int max = Math.Min(session.Response.Length, DnsMessageInfo.GetMaxUdpResponseSize(session.Request.AsSpan(0, length)));
        return _handler.HandleAsync(context, session.Request.AsMemory(0, length), session.Response.AsMemory(0, max), stop);
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder))]
    private async ValueTask CompleteUdpAsync(UdpSession session, int requestLength, ValueTask<int> pending)
    {
        UdpListener listener = session.Listener;
        try
        {
            int responseLength;
            try
            {
                responseLength = await pending.ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (_stop.IsCancellationRequested)
            {
                return;
            }
            catch (Exception e)
            {
                Report(e, "DNS request handler");
                responseLength = DnsResponses.WriteEmpty(session.Request.AsSpan(0, requestLength), session.Response, DnsResponseCode.ServerFailure);
            }
            if (responseLength > 0)
            {
                await SendResponse(session, responseLength, _stop.Token).ConfigureAwait(false);
                Interlocked.Increment(ref _responses);
            }
            else Interlocked.Increment(ref _dropped);
        }
        catch (Exception e)
        {
            // Nobody awaits this method, so every failure is reported here. Cancellation and a disposed socket are a server stop.
            if (e is not (OperationCanceledException or ObjectDisposedException)) Report(e, "UDP send");
        }
        finally
        {
            Interlocked.Decrement(ref _udpInFlight);
            ReturnSession(listener, session);
        }
    }

    // ---- TCP and TLS ----

    private async Task TcpAcceptLoopAsync(Socket listenSocket, DnsListenEndpoint endpoint)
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
                if (stop.IsCancellationRequested) break;
                Report(e, "TCP accept");
                continue;
            }
            if (Interlocked.Increment(ref _tcpConnections) > _options.MaxTcpConnections)
            {
                Interlocked.Decrement(ref _tcpConnections);
                Interlocked.Increment(ref _dropped);
                client.Dispose();
                continue;
            }
            ThreadPool.UnsafeQueueUserWorkItem(static state => _ = state.Server.ServeConnectionAsync(state.Client, state.Endpoint), (Server: this, Client: client, Endpoint: endpoint), preferLocal: false);
        }
    }

    private async Task ServeConnectionAsync(Socket socket, DnsListenEndpoint endpoint)
    {
        _connections.TryAdd(socket, 0);
        byte[] request = ArrayPool<byte>.Shared.Rent(2048);
        using var idle = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
        Stream? stream = null;
        try
        {
            socket.NoDelay = true;
            bool tls = (endpoint.Protocols & DnsListenProtocols.Tls) != 0;
            var context = new DnsRequestContext
            {
                RemoteEndPoint = new NetEndPoint((IPEndPoint)socket.RemoteEndPoint!),
                LocalEndPoint = new NetEndPoint((IPEndPoint)socket.LocalEndPoint!),
                Protocol = tls ? DnsTransportProtocol.Tls : DnsTransportProtocol.Tcp,
                Server = this,
            };
            stream = new NetworkStream(socket, ownsSocket: false);
            idle.CancelAfter(_options.TcpIdleTimeout);
            if (tls)
            {
                var ssl = new SslStream(stream, leaveInnerStreamOpen: false);
                stream = ssl;
                await ssl.AuthenticateAsServerAsync(endpoint.TlsOptions, idle.Token).ConfigureAwait(false);
            }

            while (true)
            {
                idle.CancelAfter(_options.TcpIdleTimeout);
                // A clean close by the client ends the loop: zero octets where a length prefix starts.
                int first = await stream.ReadAsync(request.AsMemory(0, 2), idle.Token).ConfigureAwait(false);
                if (first == 0) break;
                if (first == 1) await stream.ReadExactlyAsync(request.AsMemory(1, 1), idle.Token).ConfigureAwait(false);
                int length = BinaryPrimitives.ReadUInt16BigEndian(request);
                if (length < DnsHeader.Size) break;
                if (request.Length < length)
                {
                    ArrayPool<byte>.Shared.Return(request);
                    request = ArrayPool<byte>.Shared.Rent(length);
                }
                await stream.ReadExactlyAsync(request.AsMemory(0, length), idle.Token).ConfigureAwait(false);
                Interlocked.Increment(ref _requests);
                if ((request[2] & 0x80) != 0)
                {
                    Interlocked.Increment(ref _dropped);
                    continue;
                }

                // Rent 64 KiB (SOH, avoiding the 128 KiB LOH bucket) per request so idle connections hold no large buffer.
                byte[] response = ArrayPool<byte>.Shared.Rent(65536);
                try
                {
                    int responseLength;
                    try
                    {
                        responseLength = await _handler.HandleAsync(context, request.AsMemory(0, length), response.AsMemory(0, DnsMessage.MaxLength), _stop.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (_stop.IsCancellationRequested)
                    {
                        break;
                    }
                    catch (Exception e)
                    {
                        Report(e, "DNS request handler");
                        responseLength = DnsResponses.WriteEmpty(request.AsSpan(0, length), response, DnsResponseCode.ServerFailure);
                    }
                    if (responseLength <= 0)
                    {
                        Interlocked.Increment(ref _dropped);
                        continue;
                    }
                    idle.CancelAfter(_options.TcpIdleTimeout);
                    if (responseLength <= response.Length - 2)
                    {
                        response.AsSpan(0, responseLength).CopyTo(response.AsSpan(2));
                        BinaryPrimitives.WriteUInt16BigEndian(response, (ushort)responseLength);
                        await stream.WriteAsync(response.AsMemory(0, 2 + responseLength), idle.Token).ConfigureAwait(false);
                    }
                    else
                    {
                        BinaryPrimitives.WriteUInt16BigEndian(request, (ushort)responseLength);
                        await stream.WriteAsync(request.AsMemory(0, 2), idle.Token).ConfigureAwait(false);
                        await stream.WriteAsync(response.AsMemory(0, responseLength), idle.Token).ConfigureAwait(false);
                    }
                    await stream.FlushAsync(idle.Token).ConfigureAwait(false);
                    Interlocked.Increment(ref _responses);
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(response);
                }
            }
        }
        catch (Exception e) when (e is IOException or SocketException or OperationCanceledException or ObjectDisposedException
                                      or System.Security.Authentication.AuthenticationException)
        {
            // The client closed the connection, the idle timeout expired, or the TLS handshake failed.
        }
        catch (Exception e)
        {
            Report(e, "TCP connection");
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(request);
            _connections.TryRemove(socket, out _);
            if (stream is not null) await stream.DisposeAsync().ConfigureAwait(false);
            socket.Dispose();
            Interlocked.Decrement(ref _tcpConnections);
        }
    }

    private void CloseSockets()
    {
        foreach (UdpListener listener in _udp) listener.Socket.Dispose();
        foreach ((Socket socket, _) in _tcp) socket.Dispose();
        foreach (Socket socket in _connections.Keys) socket.Dispose();
    }

    /// <summary>Stops all listeners and closes all connections.</summary>
    public async Task StopAsync()
    {
        if (Interlocked.Exchange(ref _state, 2) == 2) return;
        _stop.Cancel();
        CloseSockets();
        try
        {
            await Task.WhenAll(_loops).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
        catch (Exception e) when (e is TimeoutException or OperationCanceledException or SocketException or ObjectDisposedException)
        {
            // The loops end when their sockets close.
        }
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync().ConfigureAwait(false);
        _stop.Dispose();
    }
}
