using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.CompilerServices;

namespace Tedd.DNS.Server.Mdns;

/// <summary>Determines where <see cref="MdnsServer"/> sends a handler's response.</summary>
public enum MdnsReplyTarget
{
    /// <summary>Follow RFC 6762: unicast if the query came from a non-5353 port or set the QU bit, otherwise multicast.</summary>
    Auto = 0,
    /// <summary>Always send the response to the mDNS multicast group.</summary>
    Multicast = 1,
    /// <summary>Always send the response directly to the requester's endpoint.</summary>
    Unicast = 2,
    /// <summary>Do not send a response.</summary>
    None = 3,
}

/// <summary>
/// Information about one received mDNS packet. The server reuses the object across requests on the same pooled
/// session: it is valid only until the handler call completes.
/// </summary>
public sealed class MdnsRequestContext
{
    /// <summary>The address and port of the sender.</summary>
    public NetEndPoint RemoteEndPoint { get; internal set; }

    /// <summary>The local socket endpoint on which the packet arrived.</summary>
    public NetEndPoint LocalEndPoint { get; internal set; }

    /// <summary>The multicast group endpoint associated with this listener.</summary>
    public NetEndPoint MulticastEndPoint { get; internal set; }

    /// <summary>True if the query came from a port other than the mDNS port (legacy unicast query, RFC 6762 §6.7).</summary>
    public bool IsLegacyUnicastQuery { get; internal set; }

    /// <summary>True if any question in the query had the RFC 6762 QU (unicast response) bit set, or if <see cref="IsLegacyUnicastQuery"/> is true.</summary>
    public bool IsUnicastReplyRequested { get; internal set; }

    /// <summary>Controls how the server transmits the response. Reset to <see cref="MdnsReplyTarget.Auto"/> before each call.</summary>
    public MdnsReplyTarget ReplyTarget { get; set; }

    /// <summary>The server that received the packet.</summary>
    public MdnsServer? Server { get; internal set; }

    /// <summary>Creates a context for unit tests or custom transports.</summary>
    public static MdnsRequestContext Create(NetEndPoint remote, NetEndPoint local, NetEndPoint multicast, bool isLegacyUnicast = false, bool isUnicastRequested = false) =>
        new()
        {
            RemoteEndPoint = remote,
            LocalEndPoint = local,
            MulticastEndPoint = multicast,
            IsLegacyUnicastQuery = isLegacyUnicast,
            IsUnicastReplyRequested = isLegacyUnicast || isUnicastRequested,
            ReplyTarget = MdnsReplyTarget.Auto,
        };
}

/// <summary>
/// Handles mDNS packets at the buffer level for allocation-free processing.
/// </summary>
public interface IMdnsRequestHandler
{
    /// <summary>Handles one received mDNS packet.</summary>
    /// <param name="context">The sender and reply routing flags. Valid only during the call.</param>
    /// <param name="request">The complete received mDNS packet.</param>
    /// <param name="response">The destination buffer for the response.</param>
    /// <param name="cancellationToken">Signals server stop.</param>
    /// <returns>The response length in octets, or 0 to send no response.</returns>
    ValueTask<int> HandleAsync(MdnsRequestContext context, Memory<byte> request, Memory<byte> response, CancellationToken cancellationToken);
}

/// <summary>
/// Adapts any <see cref="IDnsRequestHandler"/> from <c>Tedd.DNS.Server</c> to run on <see cref="MdnsServer"/>.
/// Non-query packets are ignored; QU bits on incoming questions are cleared before forwarding to the inner handler.
/// </summary>
public sealed class MdnsDnsHandlerAdapter : IMdnsRequestHandler
{
    private readonly IDnsRequestHandler _inner;

    public MdnsDnsHandlerAdapter(IDnsRequestHandler inner) => _inner = inner ?? throw new ArgumentNullException(nameof(inner));

    public async ValueTask<int> HandleAsync(MdnsRequestContext context, Memory<byte> request, Memory<byte> response, CancellationToken cancellationToken)
    {
        if (!DnsMessageReader.TryCreate(request.Span, out DnsMessageReader reader) || reader.Header.IsResponse || reader.Header.QuestionCount == 0)
            return 0;

        // Clear the RFC 6762 QU bit on questions in-place so standard DNS handlers see DnsClass.IN.
        ClearQuestionUnicastBits(request.Span);

        var dnsContext = DnsRequestContext.Create(context.RemoteEndPoint, context.LocalEndPoint, DnsTransportProtocol.Udp);
        int written = await _inner.HandleAsync(dnsContext, request, response, cancellationToken).ConfigureAwait(false);
        if (written < DnsHeader.Size) return 0;

        // Only send authoritative positive answers over mDNS (never broadcast NXDOMAIN/REFUSED).
        Span<byte> outSpan = response.Span[..written];
        ushort rawFlags = BinaryPrimitives.ReadUInt16BigEndian(outSpan[2..]);
        var rcode = (DnsResponseCode)(rawFlags & 0x0F);
        ushort anCount = BinaryPrimitives.ReadUInt16BigEndian(outSpan[6..]);
        if (rcode != DnsResponseCode.NoError || anCount == 0) return 0;

        // Standard mDNS responses use ID = 0 and AA = 1; legacy unicast queries preserve the query ID.
        if (!context.IsLegacyUnicastQuery)
        {
            outSpan[0] = 0;
            outSpan[1] = 0;
        }
        outSpan[2] |= 0x84; // QR | AA
        return written;
    }

    private static void ClearQuestionUnicastBits(Span<byte> packet)
    {
        if (packet.Length < DnsHeader.Size) return;
        ushort qdCount = BinaryPrimitives.ReadUInt16BigEndian(packet[4..]);
        int pos = DnsHeader.Size;
        Span<byte> scratch = stackalloc byte[DnsName.MaxWireLength];
        for (int i = 0; i < qdCount; i++)
        {
            if (!DnsNameWire.TryRead(packet, pos, scratch, out _, out int consumed)) return;
            int next = pos + consumed;
            if (next + 4 > packet.Length) return;
            packet[next + 2] &= 0x7F;
            pos = next + 4;
        }
    }
}

/// <summary>Configuration for <see cref="MdnsServer"/>.</summary>
public sealed class MdnsServerOptions
{
    /// <summary>Listen on IPv4 multicast (default <c>true</c>).</summary>
    public bool UseIPv4 { get; set; } = true;

    /// <summary>Listen on IPv6 multicast (default <c>true</c>).</summary>
    public bool UseIPv6 { get; set; } = true;

    /// <summary>IPv4 multicast endpoint. Defaults to 224.0.0.251:5353.</summary>
    public IPEndPoint IPv4MulticastEndPoint { get; set; } = new(IPAddress.Parse("224.0.0.251"), 5353);

    /// <summary>IPv6 multicast endpoint. Defaults to [ff02::fb]:5353.</summary>
    public IPEndPoint IPv6MulticastEndPoint { get; set; } = new(IPAddress.Parse("ff02::fb"), 5353);

    /// <summary>Concurrent receive operations posted per multicast socket. Defaults to <c>Clamp(ProcessorCount, 2, 16)</c>.</summary>
    public int ReceiveConcurrency { get; set; } = Math.Clamp(Environment.ProcessorCount, 2, 16);

    /// <summary>Maximum mDNS packet size in octets. Defaults to 9000 (RFC 6762 §17).</summary>
    public int MaxPacketSize { get; set; } = 9000;

    /// <summary>OS socket receive buffer size in bytes. Defaults to 1 MiB.</summary>
    public int SocketReceiveBufferBytes { get; set; } = 1024 * 1024;

    /// <summary>OS socket send buffer size in bytes. Defaults to 1 MiB.</summary>
    public int SocketSendBufferBytes { get; set; } = 1024 * 1024;

    /// <summary>Allow receiving multicast packets sent from the same host (default <c>true</c>).</summary>
    public bool MulticastLoopback { get; set; } = true;

    /// <summary>Optional specific network interfaces to join multicast on. Null selects all active multicast-capable interfaces.</summary>
    public NetworkInterface[]? NetworkInterfaces { get; set; }

    /// <summary>Optional callback invoked when a socket or handler throws an exception.</summary>
    public Action<Exception>? OnError { get; set; }

    /// <summary>Optional observer invoked for received mDNS response/announcement packets (QR=1) before they are ignored.</summary>
    public Action<NetEndPoint, ReadOnlyMemory<byte>>? ResponseObserver { get; set; }
}

/// <summary>
/// Low-level, high-performance Multicast DNS (RFC 6762) UDP server.
/// Uses pooled <see cref="SocketAsyncEventArgs"/>, pooled request/response buffers, and reused
/// <see cref="MdnsRequestContext"/> instances for zero-allocation steady-state packet handling.
/// </summary>
public sealed class MdnsServer : IAsyncDisposable
{
    private sealed class MulticastListener
    {
        public required Socket Socket;
        public required AddressFamily Family;
        public required IPEndPoint MulticastEndPoint;
        public required SocketAddress MulticastSocketAddress;
        public required NetEndPoint LocalEndPoint;
        public required NetEndPoint MulticastNetEndPoint;
        public readonly ConcurrentQueue<UdpSession> Pool = new();
        public readonly Lock SendLock = new();
    }

    private sealed class UdpSession
    {
        public required MulticastListener Listener;
        public required byte[] Request;
        public required byte[] Response;
        public required SocketAsyncEventArgs ReceiveArgs;
        public required SocketAddress RemoteSocketAddress;
        public required MdnsRequestContext Context;
    }

    private readonly IMdnsRequestHandler _handler;
    private readonly MdnsServerOptions _options;
    private readonly List<MulticastListener> _listeners = [];
    private readonly CancellationTokenSource _cts = new();
    private bool _started;
    private bool _disposed;

    private long _packetsReceived;
    private long _queriesHandled;
    private long _responsesSent;
    private long _packetsDropped;
    private long _errors;

    /// <summary>Creates an mDNS server backed by a buffer-level <see cref="IMdnsRequestHandler"/>.</summary>
    public MdnsServer(IMdnsRequestHandler handler, MdnsServerOptions? options = null)
    {
        _handler = handler ?? throw new ArgumentNullException(nameof(handler));
        _options = options ?? new MdnsServerOptions();
        if (!_options.UseIPv4 && !_options.UseIPv6)
            throw new ArgumentException("At least one of UseIPv4 or UseIPv6 must be enabled.", nameof(options));
        if (_options.MaxPacketSize < 512)
            throw new ArgumentOutOfRangeException(nameof(options), "MaxPacketSize must be at least 512.");
        if (_options.ReceiveConcurrency < 1)
            throw new ArgumentOutOfRangeException(nameof(options), "ReceiveConcurrency must be at least 1.");
    }

    /// <summary>Creates an mDNS server backed by a standard <see cref="IDnsRequestHandler"/> via <see cref="MdnsDnsHandlerAdapter"/>.</summary>
    public MdnsServer(IDnsRequestHandler handler, MdnsServerOptions? options = null)
        : this(new MdnsDnsHandlerAdapter(handler), options) { }

    /// <summary>Total UDP packets received.</summary>
    public long PacketsReceived => Volatile.Read(ref _packetsReceived);

    /// <summary>Total mDNS query packets dispatched to the handler.</summary>
    public long QueriesHandled => Volatile.Read(ref _queriesHandled);

    /// <summary>Total mDNS responses transmitted.</summary>
    public long ResponsesSent => Volatile.Read(ref _responsesSent);

    /// <summary>Total packets ignored because they were malformed or not queries.</summary>
    public long PacketsDropped => Volatile.Read(ref _packetsDropped);

    /// <summary>Total socket or handler errors.</summary>
    public long Errors => Volatile.Read(ref _errors);

    /// <summary>The local endpoints bound by this server after <see cref="Start"/>.</summary>
    public IReadOnlyList<NetEndPoint> LocalEndPoints => [.. _listeners.Select(l => l.LocalEndPoint)];

    /// <summary>Binds the multicast sockets and starts receiving mDNS packets.</summary>
    public void Start()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_started) throw new InvalidOperationException("The mDNS server is already started.");

        Exception? lastError = null;
        if (_options.UseIPv4)
        {
            try { _listeners.Add(CreateListener(AddressFamily.InterNetwork, _options.IPv4MulticastEndPoint)); }
            catch (SocketException e) { lastError = e; }
        }
        if (_options.UseIPv6)
        {
            try { _listeners.Add(CreateListener(AddressFamily.InterNetworkV6, _options.IPv6MulticastEndPoint)); }
            catch (SocketException e) { lastError = e; }
        }
        if (_listeners.Count == 0)
            throw new InvalidOperationException("Could not bind any mDNS multicast socket.", lastError);

        _started = true;
        foreach (MulticastListener listener in _listeners)
        {
            for (int i = 0; i < _options.ReceiveConcurrency; i++)
                PostReceive(CreateSession(listener));
        }
    }

    private MulticastListener CreateListener(AddressFamily family, IPEndPoint multicastEndPoint)
    {
        var socket = new Socket(family, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            if (family == AddressFamily.InterNetworkV6)
                socket.DualMode = false;

            if (_options.SocketReceiveBufferBytes > 0)
            {
                try { socket.ReceiveBufferSize = _options.SocketReceiveBufferBytes; }
                catch (SocketException) { }
            }
            if (_options.SocketSendBufferBytes > 0)
            {
                try { socket.SendBufferSize = _options.SocketSendBufferBytes; }
                catch (SocketException) { }
            }

            IPAddress bindAddress = family == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any;
            socket.Bind(new IPEndPoint(bindAddress, multicastEndPoint.Port));

            socket.MulticastLoopback = _options.MulticastLoopback;
            // RFC 6762 §11: mDNS packets MUST be sent with IP TTL / hop limit 255.
            if (family == AddressFamily.InterNetwork)
                socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastTimeToLive, 255);
            else
                socket.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.MulticastTimeToLive, 255);

            if (IsMulticast(multicastEndPoint.Address))
                JoinMulticastGroups(socket, family, multicastEndPoint.Address, _options.NetworkInterfaces);

            var local = new NetEndPoint((IPEndPoint)socket.LocalEndPoint!);
            return new MulticastListener
            {
                Socket = socket,
                Family = family,
                MulticastEndPoint = multicastEndPoint,
                MulticastSocketAddress = multicastEndPoint.Serialize(),
                LocalEndPoint = local,
                MulticastNetEndPoint = new NetEndPoint(multicastEndPoint),
            };
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static bool IsMulticast(IPAddress address) =>
        address.AddressFamily == AddressFamily.InterNetwork
            ? (address.GetAddressBytes()[0] & 0xF0) == 0xE0
            : address.IsIPv6Multicast;

    private static void JoinMulticastGroups(Socket socket, AddressFamily family, IPAddress group, NetworkInterface[]? interfaces)
    {
        bool joinedAny = false;
        NetworkInterface[] nics;
        try { nics = interfaces ?? NetworkInterface.GetAllNetworkInterfaces(); }
        catch (NetworkInformationException) { nics = []; }

        foreach (NetworkInterface nic in nics)
        {
            if (nic.OperationalStatus != OperationalStatus.Up || !nic.SupportsMulticast) continue;
            IPInterfaceProperties props;
            try { props = nic.GetIPProperties(); }
            catch (NetworkInformationException) { continue; }

            if (family == AddressFamily.InterNetwork && nic.Supports(NetworkInterfaceComponent.IPv4))
            {
                foreach (UnicastIPAddressInformation uni in props.UnicastAddresses)
                {
                    if (uni.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                    try
                    {
                        socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.AddMembership, new MulticastOption(group, uni.Address));
                        joinedAny = true;
                    }
                    catch (SocketException) { }
                }
            }
            else if (family == AddressFamily.InterNetworkV6 && nic.Supports(NetworkInterfaceComponent.IPv6))
            {
                try
                {
                    IPv6InterfaceProperties v6 = props.GetIPv6Properties();
                    socket.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.AddMembership, new IPv6MulticastOption(group, v6.Index));
                    joinedAny = true;
                }
                catch (SocketException) { }
                catch (NetworkInformationException) { }
            }
        }

        if (!joinedAny)
        {
            try
            {
                if (family == AddressFamily.InterNetwork)
                    socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.AddMembership, new MulticastOption(group, IPAddress.Any));
                else
                    socket.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.AddMembership, new IPv6MulticastOption(group));
            }
            catch (SocketException) { }
        }
    }

    private UdpSession CreateSession(MulticastListener listener)
    {
        byte[] request = new byte[_options.MaxPacketSize];
        byte[] response = new byte[_options.MaxPacketSize];
        var args = new SocketAsyncEventArgs();
        args.SetBuffer(request, 0, request.Length);
        args.RemoteEndPoint = listener.Family == AddressFamily.InterNetwork
            ? new IPEndPoint(IPAddress.Any, 0)
            : new IPEndPoint(IPAddress.IPv6Any, 0);

        var session = new UdpSession
        {
            Listener = listener,
            Request = request,
            Response = response,
            ReceiveArgs = args,
            RemoteSocketAddress = new SocketAddress(listener.Family),
            Context = new MdnsRequestContext
            {
                LocalEndPoint = listener.LocalEndPoint,
                MulticastEndPoint = listener.MulticastNetEndPoint,
                Server = this,
            },
        };
        args.UserToken = session;
        args.Completed += OnReceiveCompleted;
        return session;
    }

    private void PostReceive(UdpSession session)
    {
        while (!_cts.IsCancellationRequested)
        {
            session.ReceiveArgs.SetBuffer(0, session.Request.Length);
            bool pending;
            try
            {
                pending = session.Listener.Socket.ReceiveFromAsync(session.ReceiveArgs);
            }
            catch (ObjectDisposedException)
            {
                return;
            }
            catch (SocketException e)
            {
                if (!_cts.IsCancellationRequested)
                {
                    Interlocked.Increment(ref _errors);
                    _options.OnError?.Invoke(e);
                }
                return;
            }

            if (pending) return;
            if (!ProcessCompletedReceive(session)) return;
        }
    }

    private void OnReceiveCompleted(object? sender, SocketAsyncEventArgs e)
    {
        var session = (UdpSession)e.UserToken!;
        if (ProcessCompletedReceive(session))
            PostReceive(session);
    }

    private bool ProcessCompletedReceive(UdpSession session)
    {
        SocketAsyncEventArgs e = session.ReceiveArgs;
        if (_cts.IsCancellationRequested || e.SocketError == SocketError.OperationAborted) return false;

        if (e.SocketError != SocketError.Success)
        {
            Interlocked.Increment(ref _errors);
            return true;
        }

        int received = e.BytesTransferred;
        if (received < DnsHeader.Size)
        {
            Interlocked.Increment(ref _packetsDropped);
            return true;
        }

        Interlocked.Increment(ref _packetsReceived);

        // Quick header filter: ignore responses (QR=1) so we never loop on our own multicast announcements.
        if ((session.Request[2] & 0x80) != 0)
        {
            if (_options.ResponseObserver is { } observer)
            {
                try { observer(new NetEndPoint((IPEndPoint)e.RemoteEndPoint!), session.Request.AsMemory(0, received)); }
                catch (Exception ex) { _options.OnError?.Invoke(ex); }
            }
            return true;
        }

        var remoteIp = (IPEndPoint)e.RemoteEndPoint!;
        NetEndPoint remote = new(remoteIp);
        bool isLegacy = remote.Port != session.Listener.MulticastEndPoint.Port;
        bool hasQu = isLegacy || HasUnicastResponseQuestion(session.Request.AsSpan(0, received));

        MdnsRequestContext ctx = session.Context;
        ctx.RemoteEndPoint = remote;
        ctx.LocalEndPoint = session.Listener.LocalEndPoint;
        ctx.MulticastEndPoint = session.Listener.MulticastNetEndPoint;
        ctx.IsLegacyUnicastQuery = isLegacy;
        ctx.IsUnicastReplyRequested = hasQu;
        ctx.ReplyTarget = MdnsReplyTarget.Auto;

        Interlocked.Increment(ref _queriesHandled);

        ValueTask<int> task;
        try
        {
            task = _handler.HandleAsync(ctx, session.Request.AsMemory(0, received), session.Response.AsMemory(), _cts.Token);
        }
        catch (Exception ex)
        {
            Interlocked.Increment(ref _errors);
            _options.OnError?.Invoke(ex);
            return true;
        }

        if (task.IsCompletedSuccessfully)
        {
            int length = task.Result;
            if (length > 0) SendResponse(session, remoteIp, length);
            return true;
        }

        // Async handler completion: rent/create a fresh session for the receive loop so concurrency stays full.
        UdpSession next = session.Listener.Pool.TryDequeue(out UdpSession? pooled) ? pooled : CreateSession(session.Listener);
        _ = CompleteAsync(session, remoteIp, task);
        PostReceive(next);
        return false;
    }

    private async Task CompleteAsync(UdpSession session, IPEndPoint remoteIp, ValueTask<int> task)
    {
        try
        {
            int length = await task.ConfigureAwait(false);
            if (length > 0 && !_cts.IsCancellationRequested)
                SendResponse(session, remoteIp, length);
        }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            Interlocked.Increment(ref _errors);
            _options.OnError?.Invoke(ex);
        }
        finally
        {
            if (!_cts.IsCancellationRequested)
                session.Listener.Pool.Enqueue(session);
        }
    }

    private void SendResponse(UdpSession session, IPEndPoint remoteIp, int length)
    {
        MdnsReplyTarget target = session.Context.ReplyTarget;
        if (target == MdnsReplyTarget.None) return;
        bool unicast = target == MdnsReplyTarget.Unicast || (target == MdnsReplyTarget.Auto && session.Context.IsUnicastReplyRequested);
        EndPoint destination = unicast ? remoteIp : session.Listener.MulticastEndPoint;

        try
        {
            lock (session.Listener.SendLock)
                session.Listener.Socket.SendTo(session.Response, 0, length, SocketFlags.None, destination);
            Interlocked.Increment(ref _responsesSent);
        }
        catch (SocketException e)
        {
            if (!_cts.IsCancellationRequested)
            {
                Interlocked.Increment(ref _errors);
                _options.OnError?.Invoke(e);
            }
        }
        catch (ObjectDisposedException) { }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool HasUnicastResponseQuestion(ReadOnlySpan<byte> packet)
    {
        if (!DnsMessageReader.TryCreate(packet, out DnsMessageReader reader)) return false;
        while (reader.TryReadQuestion(out DnsQuestionView question))
        {
            if (((ushort)question.Class & 0x8000) != 0) return true;
        }
        return false;
    }

    /// <summary>Sends an unsolicited mDNS packet (announcement or goodbye) to all active multicast groups.</summary>
    public async ValueTask AnnounceAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!_started) throw new InvalidOperationException("The mDNS server has not been started.");

        foreach (MulticastListener listener in _listeners)
        {
            try
            {
                await listener.Socket.SendToAsync(packet, SocketFlags.None, listener.MulticastSocketAddress, cancellationToken).ConfigureAwait(false);
                Interlocked.Increment(ref _responsesSent);
            }
            catch (SocketException e)
            {
                Interlocked.Increment(ref _errors);
                _options.OnError?.Invoke(e);
            }
        }
    }

    /// <summary>Sends an unsolicited mDNS announcement for all records registered in <paramref name="responder"/>.</summary>
    public async ValueTask AnnounceAsync(MdnsRecordResponder responder, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(responder);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(_options.MaxPacketSize);
        try
        {
            int length = responder.WriteAnnouncement(buffer);
            if (length > 0) await AnnounceAsync(buffer.AsMemory(0, length), cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    /// <summary>Sends an RFC 6762 §10.1 goodbye packet (TTL = 0) for all records registered in <paramref name="responder"/>.</summary>
    public async ValueTask SendGoodbyeAsync(MdnsRecordResponder responder, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(responder);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(_options.MaxPacketSize);
        try
        {
            int length = responder.WriteGoodbye(buffer);
            if (length > 0) await AnnounceAsync(buffer.AsMemory(0, length), cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    /// <summary>Stops listening and closes all multicast sockets.</summary>
    public ValueTask StopAsync()
    {
        if (!_cts.IsCancellationRequested) _cts.Cancel();
        foreach (MulticastListener listener in _listeners)
        {
            try { listener.Socket.Dispose(); }
            catch { }
            while (listener.Pool.TryDequeue(out UdpSession? session))
                session.ReceiveArgs.Dispose();
        }
        _listeners.Clear();
        _started = false;
        return ValueTask.CompletedTask;
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed) return;
        _disposed = true;
        await StopAsync().ConfigureAwait(false);
        _cts.Dispose();
    }
}
