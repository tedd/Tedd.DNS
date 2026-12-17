using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace Tedd.DNS.NetBios;

/// <summary>Configuration options for <see cref="NetBiosClient"/>.</summary>
public sealed class NetBiosClientOptions
{
    /// <summary>Local endpoint to bind the UDP socket to. Defaults to <see cref="IPAddress.Any"/> on an ephemeral port (0).</summary>
    public IPEndPoint LocalEndPoint { get; set; } = new(IPAddress.Any, 0);

    /// <summary>Default target endpoint when none is passed to a query method (defaults to 255.255.255.255:137).</summary>
    public IPEndPoint DefaultTarget { get; set; } = new(IPAddress.Broadcast, NetBiosConstants.DefaultPort);

    /// <summary>Timeout per attempt. Default is 2 seconds.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(2);

    /// <summary>Number of retries after the initial attempt on timeout. Default is 2.</summary>
    public int Retries { get; set; } = 2;

    /// <summary>NetBIOS node type reported in registration and release requests. Default is <see cref="NetBiosNodeType.BNode"/>.</summary>
    public NetBiosNodeType NodeType { get; set; } = NetBiosNodeType.BNode;

    /// <summary>Enables SO_BROADCAST on the UDP socket. Default is true.</summary>
    public bool EnableBroadcast { get; set; } = true;

    /// <summary>Receive buffer size for the background reader loop. Default is 2048 bytes.</summary>
    public int ReceiveBufferSize { get; set; } = NetBiosConstants.DefaultBufferSize;
}

/// <summary>Result of a NetBIOS Name Query.</summary>
public sealed class NetBiosQueryResult
{
    public required NetBiosName Name { get; init; }
    public required NetBiosResponseCode ResponseCode { get; init; }
    public required IReadOnlyList<NetBiosAddressEntry> Addresses { get; init; }
    public required uint Ttl { get; init; }
    public required IPEndPoint Responder { get; init; }

    public bool Success => ResponseCode == NetBiosResponseCode.NoError && Addresses.Count > 0;
}

/// <summary>Result of a NetBIOS Name Registration, Refresh, or Release operation.</summary>
public sealed class NetBiosOperationResult
{
    public required NetBiosName Name { get; init; }
    public required NetBiosResponseCode ResponseCode { get; init; }
    public required uint Ttl { get; init; }
    public IPEndPoint? Responder { get; init; }

    public bool Success => ResponseCode == NetBiosResponseCode.NoError;
}

/// <summary>
/// High-performance asynchronous UDP NetBIOS Name Service (NBNS / NBSTAT) client.
/// Multiplexes concurrent requests over a single UDP socket using transaction IDs.
/// </summary>
public sealed class NetBiosClient : IAsyncDisposable, IDisposable
{
    private sealed class PendingRequest(Memory<byte> destination)
    {
        public Memory<byte> Destination { get; } = destination;
        public TaskCompletionSource<(int BytesRead, IPEndPoint Remote)> Completion { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    private readonly NetBiosClientOptions _options;
    private readonly Socket _socket;
    private readonly ConcurrentDictionary<ushort, PendingRequest> _pending = new();
    private readonly CancellationTokenSource _disposeCts = new();
    private readonly Task _receiveLoop;
    private int _txId = Random.Shared.Next(1, ushort.MaxValue);
    private int _disposed;

    /// <summary>Creates a client using default options (broadcast to 255.255.255.255:137).</summary>
    public NetBiosClient() : this(new NetBiosClientOptions()) { }

    /// <summary>Creates a client targeting a specific NBNS / WINS server endpoint.</summary>
    public NetBiosClient(IPEndPoint defaultTarget) : this(new NetBiosClientOptions { DefaultTarget = defaultTarget }) { }

    /// <summary>Creates a client with explicit <see cref="NetBiosClientOptions"/>.</summary>
    public NetBiosClient(NetBiosClientOptions options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        if (_options.EnableBroadcast) _socket.EnableBroadcast = true;
        _socket.Bind(_options.LocalEndPoint);
        _receiveLoop = Task.Run(ReceiveLoopAsync);
    }

    /// <summary>The local UDP endpoint bound by this client.</summary>
    public IPEndPoint LocalEndPoint => (IPEndPoint)_socket.LocalEndPoint!;

    private ushort NextTransactionId() => (ushort)Interlocked.Increment(ref _txId);

    /// <summary>
    /// Sends a raw NetBIOS Name Service request and writes the matching response into <paramref name="response"/>.
    /// Zero-allocation on the hot path when callers provide their own buffers.
    /// </summary>
    public async ValueTask<(int BytesRead, IPEndPoint RemoteEndPoint)> SendRawAsync(
        ReadOnlyMemory<byte> request,
        Memory<byte> response,
        IPEndPoint? target = null,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        if (request.Length < NetBiosConstants.HeaderSize)
            throw new ArgumentException("Request is shorter than the 12-byte NetBIOS header.", nameof(request));

        ushort txId = BinaryPrimitives.ReadUInt16BigEndian(request.Span);
        IPEndPoint dest = target ?? _options.DefaultTarget;
        var pending = new PendingRequest(response);
        if (!_pending.TryAdd(txId, pending))
            throw new InvalidOperationException($"Transaction ID {txId} is already in flight.");

        try
        {
            int attempts = Math.Max(1, _options.Retries + 1);
            for (int attempt = 0; attempt < attempts; attempt++)
            {
                await _socket.SendToAsync(request, SocketFlags.None, dest, cancellationToken).ConfigureAwait(false);

                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposeCts.Token);
                timeoutCts.CancelAfter(_options.Timeout);
                try
                {
                    return await pending.Completion.Task.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && !_disposeCts.IsCancellationRequested)
                {
                    // Retry on per-attempt timeout, or fall through to TimeoutException after the last attempt.
                }
            }
            throw new TimeoutException($"NetBIOS Name Service request to {dest} timed out after {attempts} attempt(s).");
        }
        finally
        {
            _pending.TryRemove(txId, out _);
        }
    }

    /// <summary>Resolves a NetBIOS name (NB query) to one or more IPv4 addresses.</summary>
    public ValueTask<NetBiosQueryResult> QueryNameAsync(
        string name,
        byte suffix = NetBiosSuffix.Workstation,
        IPEndPoint? target = null,
        string? scope = null,
        CancellationToken cancellationToken = default)
        => QueryNameAsync(new NetBiosName(name, suffix, scope), target, cancellationToken);

    /// <summary>Resolves a <see cref="NetBiosName"/> (NB query) to one or more IPv4 addresses.</summary>
    public async ValueTask<NetBiosQueryResult> QueryNameAsync(
        NetBiosName name,
        IPEndPoint? target = null,
        CancellationToken cancellationToken = default)
    {
        IPEndPoint dest = target ?? _options.DefaultTarget;
        bool broadcast = dest.Address.Equals(IPAddress.Broadcast);
        byte[] reqBuf = ArrayPool<byte>.Shared.Rent(NetBiosConstants.MaxUdpPacketSize);
        byte[] resBuf = ArrayPool<byte>.Shared.Rent(_options.ReceiveBufferSize);
        try
        {
            ushort txId = NextTransactionId();
            int reqLen = NetBiosWire.WriteNameQuery(reqBuf, txId, name, broadcast: broadcast);
            (int resLen, IPEndPoint responder) = await SendRawAsync(reqBuf.AsMemory(0, reqLen), resBuf, dest, cancellationToken).ConfigureAwait(false);
            NetBiosMessage msg = NetBiosMessage.Parse(resBuf.AsSpan(0, resLen));

            var addresses = new List<NetBiosAddressEntry>();
            uint ttl = 0;
            foreach (NetBiosResourceRecord answer in msg.Answers)
            {
                if (answer.Type == NetBiosRecordType.NB && answer.Addresses is { Length: > 0 })
                {
                    addresses.AddRange(answer.Addresses);
                    ttl = answer.Ttl;
                }
            }

            return new NetBiosQueryResult
            {
                Name = name,
                ResponseCode = msg.Header.ResponseCode,
                Addresses = addresses,
                Ttl = ttl,
                Responder = responder,
            };
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(reqBuf);
            ArrayPool<byte>.Shared.Return(resBuf);
        }
    }

    /// <summary>Sends an NBSTAT Node Status Query to a specific IPv4 host (equivalent to <c>nbtstat -A</c>).</summary>
    public async ValueTask<NetBiosNodeStatus?> QueryNodeStatusAsync(
        IPAddress target,
        int port = NetBiosConstants.DefaultPort,
        NetBiosName? queryName = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(target);
        var endpoint = new IPEndPoint(target, port);
        byte[] reqBuf = ArrayPool<byte>.Shared.Rent(NetBiosConstants.MaxUdpPacketSize);
        byte[] resBuf = ArrayPool<byte>.Shared.Rent(_options.ReceiveBufferSize);
        try
        {
            ushort txId = NextTransactionId();
            int reqLen = NetBiosWire.WriteNodeStatusQuery(reqBuf, txId, queryName);
            (int resLen, _) = await SendRawAsync(reqBuf.AsMemory(0, reqLen), resBuf, endpoint, cancellationToken).ConfigureAwait(false);
            NetBiosMessage msg = NetBiosMessage.Parse(resBuf.AsSpan(0, resLen));
            foreach (NetBiosResourceRecord answer in msg.Answers)
                if (answer.Type == NetBiosRecordType.NBSTAT && answer.NodeStatus is not null)
                    return answer.NodeStatus;
            return null;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(reqBuf);
            ArrayPool<byte>.Shared.Return(resBuf);
        }
    }

    /// <summary>Registers a NetBIOS name with an NBNS / WINS server or via broadcast.</summary>
    public ValueTask<NetBiosOperationResult> RegisterNameAsync(
        string name,
        IPAddress address,
        byte suffix = NetBiosSuffix.Workstation,
        uint ttl = NetBiosConstants.DefaultTtl,
        IPEndPoint? target = null,
        bool isGroup = false,
        bool multiHomed = false,
        CancellationToken cancellationToken = default)
        => SendNameOperationAsync(
            multiHomed ? NetBiosOpcode.MultiHomedRegistration : NetBiosOpcode.Registration,
            new NetBiosName(name, suffix),
            address,
            ttl,
            target,
            isGroup,
            cancellationToken);

    /// <summary>Refreshes an existing NetBIOS name registration.</summary>
    public ValueTask<NetBiosOperationResult> RefreshNameAsync(
        string name,
        IPAddress address,
        byte suffix = NetBiosSuffix.Workstation,
        uint ttl = NetBiosConstants.DefaultTtl,
        IPEndPoint? target = null,
        bool isGroup = false,
        CancellationToken cancellationToken = default)
        => SendNameOperationAsync(NetBiosOpcode.Refresh, new NetBiosName(name, suffix), address, ttl, target, isGroup, cancellationToken);

    /// <summary>Releases a previously registered NetBIOS name.</summary>
    public ValueTask<NetBiosOperationResult> ReleaseNameAsync(
        string name,
        IPAddress address,
        byte suffix = NetBiosSuffix.Workstation,
        IPEndPoint? target = null,
        bool isGroup = false,
        CancellationToken cancellationToken = default)
        => SendNameOperationAsync(NetBiosOpcode.Release, new NetBiosName(name, suffix), address, 0, target, isGroup, cancellationToken);

    private async ValueTask<NetBiosOperationResult> SendNameOperationAsync(
        NetBiosOpcode opcode,
        NetBiosName name,
        IPAddress address,
        uint ttl,
        IPEndPoint? target,
        bool isGroup,
        CancellationToken cancellationToken)
    {
        IPEndPoint dest = target ?? _options.DefaultTarget;
        bool broadcast = dest.Address.Equals(IPAddress.Broadcast);
        NetBiosAddressEntry entry = NetBiosAddressEntry.Create(address, isGroup, _options.NodeType);
        byte[] reqBuf = ArrayPool<byte>.Shared.Rent(NetBiosConstants.MaxUdpPacketSize);
        byte[] resBuf = ArrayPool<byte>.Shared.Rent(_options.ReceiveBufferSize);
        try
        {
            ushort txId = NextTransactionId();
            int reqLen = NetBiosWire.WriteNameOperation(reqBuf, txId, opcode, name, entry, ttl, broadcast: broadcast);
            (int resLen, IPEndPoint responder) = await SendRawAsync(reqBuf.AsMemory(0, reqLen), resBuf, dest, cancellationToken).ConfigureAwait(false);
            NetBiosMessage msg = NetBiosMessage.Parse(resBuf.AsSpan(0, resLen));
            uint respTtl = msg.Answers.Count > 0 ? msg.Answers[0].Ttl : 0;
            return new NetBiosOperationResult
            {
                Name = name,
                ResponseCode = msg.Header.ResponseCode,
                Ttl = respTtl,
                Responder = responder,
            };
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(reqBuf);
            ArrayPool<byte>.Shared.Return(resBuf);
        }
    }

    private async Task ReceiveLoopAsync()
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(_options.ReceiveBufferSize);
        var remoteAddr = new SocketAddress(AddressFamily.InterNetwork);
        try
        {
            while (!_disposeCts.IsCancellationRequested)
            {
                int received = await _socket.ReceiveFromAsync(buffer, SocketFlags.None, remoteAddr, _disposeCts.Token).ConfigureAwait(false);
                if (received < NetBiosConstants.HeaderSize) continue;

                ushort txId = BinaryPrimitives.ReadUInt16BigEndian(buffer);
                if (!_pending.TryGetValue(txId, out PendingRequest? pending)) continue;

                int copyLen = Math.Min(received, pending.Destination.Length);
                buffer.AsSpan(0, copyLen).CopyTo(pending.Destination.Span);
                var remoteEp = (IPEndPoint)LocalEndPoint.Create(remoteAddr);
                pending.Completion.TrySetResult((copyLen, remoteEp));
            }
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
        catch (SocketException) { }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
            foreach (KeyValuePair<ushort, PendingRequest> kvp in _pending)
                kvp.Value.Completion.TrySetCanceled();
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
        _disposeCts.Cancel();
        _socket.Dispose();
        _disposeCts.Dispose();
    }

    public async ValueTask DisposeAsync()
    {
        Dispose();
        try { await _receiveLoop.ConfigureAwait(false); }
        catch { }
    }
}
