using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Text;

namespace Tedd.DNS.Client.Mdns;

/// <summary>Metadata for a received mDNS packet. Passed by readonly reference to avoid heap allocation.</summary>
public readonly struct MdnsPacketContext
{
    public MdnsPacketContext(NetEndPoint remoteEndPoint, NetEndPoint localEndPoint, AddressFamily addressFamily)
    {
        RemoteEndPoint = remoteEndPoint;
        LocalEndPoint = localEndPoint;
        AddressFamily = addressFamily;
    }

    /// <summary>The sender of the packet.</summary>
    public NetEndPoint RemoteEndPoint { get; }

    /// <summary>The local socket endpoint on which the packet arrived.</summary>
    public NetEndPoint LocalEndPoint { get; }

    /// <summary>The address family (<see cref="AddressFamily.InterNetwork"/> or <see cref="AddressFamily.InterNetworkV6"/>).</summary>
    public AddressFamily AddressFamily { get; }
}

/// <summary>Allocation-free callback invoked for each received mDNS packet.</summary>
public delegate void MdnsPacketHandler(in MdnsPacketContext context, ReadOnlySpan<byte> packet);

/// <summary>One mDNS response message together with the endpoint that sent it.</summary>
public sealed record MdnsResponse(NetEndPoint RemoteEndPoint, DnsMessage Message);

/// <summary>A DNS-SD service instance assembled from mDNS PTR, SRV, TXT, A, and AAAA records.</summary>
public sealed class MdnsServiceInstance
{
    public required string InstanceName { get; init; }
    public required string ServiceType { get; init; }
    public string? HostName { get; set; }
    public ushort Port { get; set; }
    public uint Ttl { get; set; }
    public List<IPAddress> Addresses { get; } = [];
    public List<string> TxtRecords { get; } = [];
}

/// <summary>Configuration for <see cref="MdnsClient"/>.</summary>
public sealed class MdnsClientOptions
{
    /// <summary>Use IPv4 multicast (default <c>true</c>).</summary>
    public bool UseIPv4 { get; set; } = true;

    /// <summary>Use IPv6 multicast (default <c>true</c>).</summary>
    public bool UseIPv6 { get; set; } = true;

    /// <summary>IPv4 multicast destination endpoint. Defaults to <see cref="MdnsProtocol.IPv4EndPoint"/> (224.0.0.251:5353).</summary>
    public IPEndPoint IPv4MulticastEndPoint { get; set; } = MdnsProtocol.IPv4EndPoint;

    /// <summary>IPv6 multicast destination endpoint. Defaults to <see cref="MdnsProtocol.IPv6EndPoint"/> ([ff02::fb]:5353).</summary>
    public IPEndPoint IPv6MulticastEndPoint { get; set; } = MdnsProtocol.IPv6EndPoint;

    /// <summary>
    /// When <c>true</c> (default), binds to the multicast port (5353) with <c>SO_REUSEADDR</c> and joins the mDNS
    /// multicast groups so both multicast responses and passive announcements are received. When <c>false</c>, binds
    /// an ephemeral UDP port and sets the RFC 6762 QU (unicast response) bit on outgoing queries.
    /// </summary>
    public bool BindMulticastPort { get; set; } = true;

    /// <summary>Set the RFC 6762 QU (unicast response requested) bit on outgoing queries.</summary>
    public bool PreferUnicastResponse { get; set; }

    /// <summary>Timeout for single-response queries (<see cref="MdnsClient.QueryAsync"/>). Default 2 seconds.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(2);

    /// <summary>Default collection window for multi-responder queries and DNS-SD browsing. Default 1.5 seconds.</summary>
    public TimeSpan BrowseWindow { get; set; } = TimeSpan.FromMilliseconds(1500);

    /// <summary>Receive buffer size per socket in octets. Default 9000 (RFC 6762 §17).</summary>
    public int ReceiveBufferSize { get; set; } = MdnsProtocol.MaxPacketSize;

    /// <summary>OS socket receive buffer size in bytes. Default 1 MiB.</summary>
    public int SocketReceiveBufferBytes { get; set; } = 1024 * 1024;

    /// <summary>Allow receiving multicast packets sent from the same host (default <c>true</c>).</summary>
    public bool MulticastLoopback { get; set; } = true;

    /// <summary>Optional specific network interfaces to join multicast on. Null selects all active multicast-capable interfaces.</summary>
    public NetworkInterface[]? NetworkInterfaces { get; set; }

    /// <summary>Optional callback invoked if a receive loop encounters a non-fatal socket error.</summary>
    public Action<Exception>? OnError { get; set; }
}

/// <summary>
/// Low-level, high-performance Multicast DNS (RFC 6762) and DNS-SD (RFC 6763) client.
/// Implements <see cref="IDnsClient"/> for seamless integration with <c>Tedd.DNS.Client</c> extensions, caching, and
/// buffer-oriented zero-allocation queries, while also supporting multi-responder collection, DNS-SD browsing, and
/// allocation-free passive packet observation.
/// </summary>
public sealed class MdnsClient : IDnsClient, IAsyncDisposable
{
    private sealed class Channel
    {
        public required Socket Socket;
        public required AddressFamily Family;
        public required IPEndPoint MulticastEndPoint;
        public required SocketAddress MulticastSocketAddress;
        public required NetEndPoint LocalEndPoint;
        public readonly Lock SendLock = new();
        public Task? ReceiveTask;
    }

    private sealed class PendingWaiter
    {
        public required byte[] QuestionWireName;
        public required DnsRecordType QuestionType;
        public required ushort OriginalId;
        public Memory<byte> Destination;
        public readonly TaskCompletionSource<int> Completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public List<MdnsResponse>? CollectAll;
        public readonly Lock CollectLock = new();
    }

    private readonly MdnsClientOptions _options;
    private readonly Lock _stateLock = new();
    private readonly List<Channel> _channels = [];
    private readonly List<PendingWaiter> _waiters = [];
    private readonly CancellationTokenSource _cts = new();
    private bool _started;
    private bool _disposed;

    private long _packetsReceived;
    private long _packetsSent;

    /// <summary>Creates a new mDNS client with default options.</summary>
    public MdnsClient() : this(new MdnsClientOptions()) { }

    /// <summary>Creates a new mDNS client with the given options.</summary>
    public MdnsClient(MdnsClientOptions options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        if (!options.UseIPv4 && !options.UseIPv6)
            throw new ArgumentException("At least one of UseIPv4 or UseIPv6 must be enabled.", nameof(options));
        if (options.ReceiveBufferSize < 512)
            throw new ArgumentOutOfRangeException(nameof(options), "ReceiveBufferSize must be at least 512.");
    }

    /// <summary>
    /// Raised on the receive thread for every valid mDNS packet received. The span is only valid for the duration of
    /// the callback; parse with <see cref="DnsMessageReader"/> for zero-allocation inspection.
    /// </summary>
    public event MdnsPacketHandler? PacketReceived;

    /// <summary>Total mDNS packets received since the client started.</summary>
    public long PacketsReceived => Volatile.Read(ref _packetsReceived);

    /// <summary>Total mDNS packets transmitted since the client started.</summary>
    public long PacketsSent => Volatile.Read(ref _packetsSent);

    /// <summary>The local endpoints bound by this client.</summary>
    public IReadOnlyList<NetEndPoint> LocalEndPoints
    {
        get
        {
            lock (_stateLock) return [.. _channels.Select(c => c.LocalEndPoint)];
        }
    }

    /// <summary>
    /// Opens the multicast sockets and starts the background receive loops. Called automatically on the first query
    /// or send, or explicitly to begin passive listening immediately.
    /// </summary>
    public void StartListening()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        lock (_stateLock)
        {
            if (_started) return;
            OpenChannelsLocked();
            _started = true;
        }
    }

    private void OpenChannelsLocked()
    {
        Exception? lastError = null;
        if (_options.UseIPv4)
        {
            try
            {
                _channels.Add(CreateChannel(AddressFamily.InterNetwork, _options.IPv4MulticastEndPoint));
            }
            catch (SocketException e)
            {
                lastError = e;
            }
        }
        if (_options.UseIPv6)
        {
            try
            {
                _channels.Add(CreateChannel(AddressFamily.InterNetworkV6, _options.IPv6MulticastEndPoint));
            }
            catch (SocketException e)
            {
                lastError = e;
            }
        }
        if (_channels.Count == 0)
            throw new InvalidOperationException("Could not open any mDNS UDP socket.", lastError);

        foreach (Channel channel in _channels)
            channel.ReceiveTask = Task.Run(() => ReceiveLoopAsync(channel, _cts.Token));
    }

    private Channel CreateChannel(AddressFamily family, IPEndPoint multicastEndPoint)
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

            int bindPort = _options.BindMulticastPort ? multicastEndPoint.Port : 0;
            IPAddress bindAddress = family == AddressFamily.InterNetwork ? IPAddress.Any : IPAddress.IPv6Any;
            socket.Bind(new IPEndPoint(bindAddress, bindPort));

            socket.MulticastLoopback = _options.MulticastLoopback;
            if (family == AddressFamily.InterNetwork)
                socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastTimeToLive, 255);
            else
                socket.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.MulticastTimeToLive, 255);

            if (_options.BindMulticastPort && IsMulticast(multicastEndPoint.Address))
                JoinMulticastGroups(socket, family, multicastEndPoint.Address, _options.NetworkInterfaces);

            var local = new NetEndPoint((IPEndPoint)socket.LocalEndPoint!);
            return new Channel
            {
                Socket = socket,
                Family = family,
                MulticastEndPoint = multicastEndPoint,
                MulticastSocketAddress = multicastEndPoint.Serialize(),
                LocalEndPoint = local,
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
        try
        {
            nics = interfaces ?? NetworkInterface.GetAllNetworkInterfaces();
        }
        catch (NetworkInformationException)
        {
            nics = [];
        }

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

    private async Task ReceiveLoopAsync(Channel channel, CancellationToken cancellationToken)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(_options.ReceiveBufferSize);
        var remoteAddress = new SocketAddress(channel.Family);
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                int received;
                try
                {
                    received = await channel.Socket.ReceiveFromAsync(buffer, SocketFlags.None, remoteAddress, cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (SocketException e) when (cancellationToken.IsCancellationRequested || e.SocketErrorCode == SocketError.OperationAborted)
                {
                    break;
                }
                catch (SocketException e)
                {
                    _options.OnError?.Invoke(e);
                    continue;
                }

                if (received < DnsHeader.Size) continue;
                Interlocked.Increment(ref _packetsReceived);
                NetEndPoint.TryFromSocketAddress(remoteAddress, out NetEndPoint remote);
                var context = new MdnsPacketContext(remote, channel.LocalEndPoint, channel.Family);
                DispatchPacket(in context, buffer.AsSpan(0, received));
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private void DispatchPacket(in MdnsPacketContext context, ReadOnlySpan<byte> packet)
    {
        MdnsPacketHandler? handler = PacketReceived;
        if (handler is not null)
        {
            try { handler(in context, packet); }
            catch (Exception e) { _options.OnError?.Invoke(e); }
        }

        // Snapshot active waiters under lock only when at least one query is in flight.
        PendingWaiter[]? waiters = null;
        lock (_waiters)
        {
            if (_waiters.Count > 0) waiters = [.. _waiters];
        }
        if (waiters is null) return;

        foreach (PendingWaiter waiter in waiters)
        {
            if (!MdnsProtocol.MatchesQuestion(packet, waiter.QuestionWireName, waiter.QuestionType)) continue;
            if (waiter.CollectAll is { } list)
            {
                if (DnsMessage.TryParse(packet, out DnsMessage? parsed))
                {
                    lock (waiter.CollectLock) list.Add(new MdnsResponse(context.RemoteEndPoint, parsed));
                }
            }
            else if (!waiter.Completion.Task.IsCompleted)
            {
                if (packet.Length <= waiter.Destination.Length)
                {
                    packet.CopyTo(waiter.Destination.Span);
                    if (waiter.OriginalId != 0)
                        BinaryPrimitives.WriteUInt16BigEndian(waiter.Destination.Span, waiter.OriginalId);
                    waiter.Completion.TrySetResult(packet.Length);
                }
            }
        }
    }

    /// <summary>Sends a raw mDNS wire packet to all active multicast channels.</summary>
    public async ValueTask SendAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!_started) StartListening();

        Channel[] channels;
        lock (_stateLock) channels = [.. _channels];

        foreach (Channel channel in channels)
        {
            try
            {
                await channel.Socket.SendToAsync(packet, SocketFlags.None, channel.MulticastSocketAddress, cancellationToken).ConfigureAwait(false);
                Interlocked.Increment(ref _packetsSent);
            }
            catch (SocketException e)
            {
                _options.OnError?.Invoke(e);
            }
        }
    }

    /// <summary>
    /// Sends a DNS/mDNS query over multicast and writes the first matching response into <paramref name="response"/>.
    /// Implements <see cref="IDnsClient"/> so all <c>Tedd.DNS.Client</c> extensions work directly with mDNS.
    /// </summary>
    [SkipLocalsInit]
    public async ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> response, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!_started) StartListening();

        Span<byte> wireName = stackalloc byte[DnsName.MaxWireLength];
        if (!MdnsProtocol.TryReadFirstQuestion(query.Span, wireName, out int wireNameLength, out DnsRecordType qtype))
            throw new ArgumentException("The query is not a valid DNS message with a question.", nameof(query));

        ushort originalId = BinaryPrimitives.ReadUInt16BigEndian(query.Span);
        byte[] keyName = wireName[..wireNameLength].ToArray();
        var waiter = new PendingWaiter
        {
            QuestionWireName = keyName,
            QuestionType = qtype,
            OriginalId = originalId,
            Destination = response,
        };

        lock (_waiters) _waiters.Add(waiter);
        byte[]? rented = null;
        try
        {
            ReadOnlyMemory<byte> outbound = PrepareOutboundQuery(query, out rented);
            await SendAsync(outbound, cancellationToken).ConfigureAwait(false);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _cts.Token);
            timeoutCts.CancelAfter(_options.Timeout);
            try
            {
                return await waiter.Completion.Task.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && !_cts.IsCancellationRequested)
            {
                throw new DnsClientException($"mDNS query timed out after {_options.Timeout.TotalMilliseconds:F0} ms.");
            }
        }
        finally
        {
            lock (_waiters) _waiters.Remove(waiter);
            if (rented is not null) ArrayPool<byte>.Shared.Return(rented);
        }
    }

    private ReadOnlyMemory<byte> PrepareOutboundQuery(ReadOnlyMemory<byte> query, out byte[]? rented)
    {
        bool needQu = _options.PreferUnicastResponse || !_options.BindMulticastPort;
        ushort id = BinaryPrimitives.ReadUInt16BigEndian(query.Span);
        // RFC 6762 §18.1: multicast queries should have ID = 0 (unless legacy unicast), and QU bit if requested.
        if (id == 0 && !needQu)
        {
            rented = null;
            return query;
        }
        rented = ArrayPool<byte>.Shared.Rent(query.Length);
        query.Span.CopyTo(rented);
        if (_options.BindMulticastPort)
        {
            // Standard mDNS query uses ID = 0 and clears RD.
            rented[0] = 0;
            rented[1] = 0;
            rented[2] &= unchecked((byte)~0x01);
        }
        if (needQu && DnsMessageReader.TryCreate(rented.AsSpan(0, query.Length), out _))
        {
            // Set QU bit on the first question's QCLASS (located right after the name + 2-byte QTYPE).
            int pos = DnsHeader.Size;
            Span<byte> scratch = stackalloc byte[DnsName.MaxWireLength];
            if (DnsNameWire.TryRead(rented.AsSpan(0, query.Length), pos, scratch, out _, out int consumed) && pos + consumed + 4 <= query.Length)
                rented[pos + consumed + 2] |= 0x80;
        }
        return rented.AsMemory(0, query.Length);
    }

    /// <summary>
    /// Sends an mDNS query and collects all matching responses received during <paramref name="listenWindow"/>
    /// (default <see cref="MdnsClientOptions.BrowseWindow"/>).
    /// </summary>
    public async ValueTask<IReadOnlyList<MdnsResponse>> QueryAllAsync(
        DnsName name,
        DnsRecordType type,
        TimeSpan? listenWindow = null,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!_started) StartListening();

        TimeSpan window = listenWindow ?? _options.BrowseWindow;
        bool qu = _options.PreferUnicastResponse || !_options.BindMulticastPort;
        byte[] packet = ArrayPool<byte>.Shared.Rent(DnsQuery.MaxLength);
        var collected = new List<MdnsResponse>();
        var waiter = new PendingWaiter
        {
            QuestionWireName = name.Wire.ToArray(),
            QuestionType = type,
            OriginalId = 0,
            CollectAll = collected,
        };

        lock (_waiters) _waiters.Add(waiter);
        try
        {
            int length = MdnsProtocol.WriteQuery(packet, name, type, unicastResponse: qu);
            await SendAsync(packet.AsMemory(0, length), cancellationToken).ConfigureAwait(false);

            using var windowCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _cts.Token);
            try
            {
                await Task.Delay(window, windowCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                // Client disposed during window.
            }
            cancellationToken.ThrowIfCancellationRequested();
            lock (waiter.CollectLock) return [.. collected];
        }
        finally
        {
            lock (_waiters) _waiters.Remove(waiter);
            ArrayPool<byte>.Shared.Return(packet);
        }
    }

    /// <summary>
    /// Performs DNS-SD service discovery (RFC 6763) for <paramref name="serviceType"/> (for example
    /// <c>"_http._tcp.local"</c> or <see cref="MdnsProtocol.ServicesBrowseName"/>) and assembles the discovered
    /// service instances from PTR, SRV, TXT, A, and AAAA records.
    /// </summary>
    public async ValueTask<IReadOnlyList<MdnsServiceInstance>> BrowseServicesAsync(
        string serviceType = MdnsProtocol.ServicesBrowseName,
        TimeSpan? listenWindow = null,
        CancellationToken cancellationToken = default)
    {
        DnsName queryName = DnsName.Parse(serviceType);
        IReadOnlyList<MdnsResponse> responses = await QueryAllAsync(queryName, DnsRecordType.PTR, listenWindow, cancellationToken).ConfigureAwait(false);

        var instances = new Dictionary<string, MdnsServiceInstance>(StringComparer.OrdinalIgnoreCase);
        var hostAddresses = new Dictionary<string, List<IPAddress>>(StringComparer.OrdinalIgnoreCase);

        foreach (MdnsResponse response in responses)
        {
            foreach (DnsRecord record in response.Message.Answers.Concat(response.Message.Additionals))
            {
                if (MdnsProtocol.StripClassFlags(record.Class) != DnsClass.IN || record.Ttl == 0) continue;
                string owner = record.Name.ToString(trailingDot: false);
                switch (record.Data)
                {
                    case NameRecordData { Type: DnsRecordType.PTR } ptr when owner.Equals(queryName.ToString(false), StringComparison.OrdinalIgnoreCase):
                        string instanceName = ptr.Target.ToString(trailingDot: false);
                        if (!instances.ContainsKey(instanceName))
                        {
                            instances[instanceName] = new MdnsServiceInstance
                            {
                                InstanceName = instanceName,
                                ServiceType = owner,
                                Ttl = record.Ttl,
                            };
                        }
                        break;
                    case SrvRecordData srv:
                        if (!instances.TryGetValue(owner, out MdnsServiceInstance? srvInst))
                        {
                            srvInst = new MdnsServiceInstance { InstanceName = owner, ServiceType = queryName.ToString(false), Ttl = record.Ttl };
                            instances[owner] = srvInst;
                        }
                        srvInst.HostName = srv.Target.ToString(trailingDot: false);
                        srvInst.Port = srv.Port;
                        break;
                    case TextRecordData txt:
                        if (instances.TryGetValue(owner, out MdnsServiceInstance? txtInst))
                        {
                            foreach (byte[] entry in txt.Strings)
                            {
                                string text = Encoding.UTF8.GetString(entry);
                                if (!txtInst.TxtRecords.Contains(text, StringComparer.Ordinal)) txtInst.TxtRecords.Add(text);
                            }
                        }
                        break;
                    case ARecordData a4:
                        AddHostAddress(hostAddresses, owner, a4.Address);
                        break;
                    case AaaaRecordData a6:
                        AddHostAddress(hostAddresses, owner, a6.Address);
                        break;
                }
            }
        }

        foreach (MdnsServiceInstance instance in instances.Values)
        {
            if (instance.HostName is not null && hostAddresses.TryGetValue(instance.HostName, out List<IPAddress>? addrs))
            {
                foreach (IPAddress addr in addrs)
                    if (!instance.Addresses.Contains(addr)) instance.Addresses.Add(addr);
            }
        }

        return [.. instances.Values];
    }

    private static void AddHostAddress(Dictionary<string, List<IPAddress>> map, string host, IPAddress address)
    {
        if (!map.TryGetValue(host, out List<IPAddress>? list))
        {
            list = [];
            map[host] = list;
        }
        if (!list.Contains(address)) list.Add(address);
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed) return;
        _disposed = true;
        _cts.Cancel();

        Channel[] channels;
        lock (_stateLock)
        {
            channels = [.. _channels];
            _channels.Clear();
        }
        foreach (Channel channel in channels)
        {
            try { channel.Socket.Dispose(); }
            catch { }
        }
        foreach (Channel channel in channels)
        {
            if (channel.ReceiveTask is { } task)
            {
                try { await task.ConfigureAwait(false); }
                catch { }
            }
        }
        lock (_waiters)
        {
            foreach (PendingWaiter waiter in _waiters) waiter.Completion.TrySetCanceled();
            _waiters.Clear();
        }
        _cts.Dispose();
    }
}
