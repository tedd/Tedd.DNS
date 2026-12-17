using System.Buffers;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace Tedd.DNS.NetBios;

/// <summary>
/// Per-request metadata for <see cref="INetBiosRequestHandler"/>.
/// Reused by the server worker; valid only for the duration of the handler call.
/// </summary>
public sealed class NetBiosRequestContext
{
    public IPEndPoint RemoteEndPoint { get; internal set; } = new(IPAddress.Any, 0);
    public IPEndPoint LocalEndPoint { get; internal set; } = new(IPAddress.Any, 0);
    public NetBiosServer? Server { get; internal set; }
}

/// <summary>
/// Buffer-level handler for NetBIOS Name Service requests.
/// Implement directly for zero-allocation processing, or derive from <see cref="NetBiosMessageHandler"/>.
/// </summary>
public interface INetBiosRequestHandler
{
    /// <summary>Handles one incoming NetBIOS Name Service datagram.</summary>
    /// <param name="context">Request metadata. Valid only during this call.</param>
    /// <param name="request">The received UDP datagram.</param>
    /// <param name="response">Buffer for the response datagram.</param>
    /// <param name="cancellationToken">Signals server shutdown.</param>
    /// <returns>Number of bytes written to <paramref name="response"/>, or 0 to send no reply.</returns>
    ValueTask<int> HandleAsync(NetBiosRequestContext context, Memory<byte> request, Memory<byte> response, CancellationToken cancellationToken);
}

/// <summary>Object-model handler base class using <see cref="NetBiosMessage"/>.</summary>
public abstract class NetBiosMessageHandler : INetBiosRequestHandler
{
    public async ValueTask<int> HandleAsync(NetBiosRequestContext context, Memory<byte> request, Memory<byte> response, CancellationToken cancellationToken)
    {
        if (!NetBiosMessage.TryParse(request.Span, out NetBiosMessage? message) || message is null)
            return 0;
        NetBiosMessage? reply = await HandleAsync(context, message, cancellationToken).ConfigureAwait(false);
        return reply is null ? 0 : reply.Write(response.Span);
    }

    protected abstract ValueTask<NetBiosMessage?> HandleAsync(NetBiosRequestContext context, NetBiosMessage request, CancellationToken cancellationToken);
}

/// <summary>Delegate-backed <see cref="NetBiosMessageHandler"/>.</summary>
public sealed class DelegateNetBiosHandler : NetBiosMessageHandler
{
    private readonly Func<NetBiosRequestContext, NetBiosMessage, CancellationToken, ValueTask<NetBiosMessage?>> _handler;

    public DelegateNetBiosHandler(Func<NetBiosRequestContext, NetBiosMessage, CancellationToken, ValueTask<NetBiosMessage?>> handler)
        => _handler = handler ?? throw new ArgumentNullException(nameof(handler));

    public DelegateNetBiosHandler(Func<NetBiosMessage, NetBiosMessage?> handler)
        : this((_, msg, _) => ValueTask.FromResult(handler(msg)))
    {
        ArgumentNullException.ThrowIfNull(handler);
    }

    protected override ValueTask<NetBiosMessage?> HandleAsync(NetBiosRequestContext context, NetBiosMessage request, CancellationToken cancellationToken)
        => _handler(context, request, cancellationToken);
}

/// <summary>Configuration options for <see cref="NetBiosServer"/>.</summary>
public sealed class NetBiosServerOptions
{
    /// <summary>UDP endpoint to bind to. Defaults to 0.0.0.0:137.</summary>
    public IPEndPoint EndPoint { get; set; } = new(IPAddress.Any, NetBiosConstants.DefaultPort);

    /// <summary>Per-worker request/response buffer size in bytes. Default is 2048.</summary>
    public int BufferSize { get; set; } = NetBiosConstants.DefaultBufferSize;

    /// <summary>OS socket receive buffer size in bytes. Default is 1 MB.</summary>
    public int SocketReceiveBufferSize { get; set; } = 1024 * 1024;

    /// <summary>OS socket send buffer size in bytes. Default is 1 MB.</summary>
    public int SocketSendBufferSize { get; set; } = 1024 * 1024;

    /// <summary>Number of concurrent receive worker loops. Defaults to <see cref="Environment.ProcessorCount"/>.</summary>
    public int WorkerCount { get; set; } = Math.Max(1, Environment.ProcessorCount);

    /// <summary>Sets SO_REUSEADDR before binding so the server can share port 137 when supported by the OS. Default is true.</summary>
    public bool ReuseAddress { get; set; } = true;

    /// <summary>Enables SO_BROADCAST on the socket. Default is true.</summary>
    public bool EnableBroadcast { get; set; } = true;
}

/// <summary>
/// High-performance asynchronous UDP NetBIOS Name Service (NBNS / NBSTAT) server.
/// Uses per-worker pooled buffers and zero-allocation socket I/O on the request path.
/// </summary>
public sealed class NetBiosServer : IAsyncDisposable, IDisposable
{
    private readonly INetBiosRequestHandler _handler;
    private readonly NetBiosServerOptions _options;
    private Socket? _socket;
    private CancellationTokenSource? _cts;
    private Task[]? _workers;
    private long _requestsReceived;
    private long _responsesSent;
    private int _state; // 0 = stopped, 1 = running, 2 = disposed

    public NetBiosServer(INetBiosRequestHandler handler, NetBiosServerOptions? options = null)
    {
        _handler = handler ?? throw new ArgumentNullException(nameof(handler));
        _options = options ?? new NetBiosServerOptions();
    }

    public NetBiosServer(INetBiosRequestHandler handler, IPEndPoint endPoint)
        : this(handler, new NetBiosServerOptions { EndPoint = endPoint }) { }

    /// <summary>The bound local endpoint after <see cref="Start"/> has been called.</summary>
    public IPEndPoint? LocalEndPoint => _socket?.LocalEndPoint as IPEndPoint;

    /// <summary>Total UDP datagrams received.</summary>
    public long RequestsReceived => Volatile.Read(ref _requestsReceived);

    /// <summary>Total UDP response datagrams sent.</summary>
    public long ResponsesSent => Volatile.Read(ref _responsesSent);

    /// <summary>Binds the UDP socket and starts the asynchronous receive workers.</summary>
    public void Start()
    {
        if (Interlocked.CompareExchange(ref _state, 1, 0) != 0)
            throw new InvalidOperationException("Server is already started or disposed.");

        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        if (_options.ReuseAddress) socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        if (_options.EnableBroadcast) socket.EnableBroadcast = true;
        socket.ReceiveBufferSize = _options.SocketReceiveBufferSize;
        socket.SendBufferSize = _options.SocketSendBufferSize;
        socket.Bind(_options.EndPoint);

        _socket = socket;
        _cts = new CancellationTokenSource();
        int count = Math.Max(1, _options.WorkerCount);
        _workers = new Task[count];
        for (int i = 0; i < count; i++)
            _workers[i] = Task.Run(() => WorkerLoopAsync(socket, _cts.Token));
    }

    /// <summary>Stops the server and waits for active workers to exit.</summary>
    public async ValueTask StopAsync()
    {
        if (Interlocked.CompareExchange(ref _state, 0, 1) != 1) return;
        _cts?.Cancel();
        _socket?.Dispose();
        if (_workers is not null)
        {
            try { await Task.WhenAll(_workers).ConfigureAwait(false); }
            catch { }
        }
        _cts?.Dispose();
        _cts = null;
        _socket = null;
        _workers = null;
    }

    private async Task WorkerLoopAsync(Socket socket, CancellationToken cancellationToken)
    {
        byte[] reqBuffer = ArrayPool<byte>.Shared.Rent(_options.BufferSize);
        byte[] resBuffer = ArrayPool<byte>.Shared.Rent(_options.BufferSize);
        var remoteAddr = new SocketAddress(AddressFamily.InterNetwork);
        var localEp = (IPEndPoint)socket.LocalEndPoint!;
        var context = new NetBiosRequestContext { LocalEndPoint = localEp, Server = this };

        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                int received = await socket.ReceiveFromAsync(reqBuffer, SocketFlags.None, remoteAddr, cancellationToken).ConfigureAwait(false);
                if (received < NetBiosConstants.HeaderSize) continue;

                Interlocked.Increment(ref _requestsReceived);
                context.RemoteEndPoint = (IPEndPoint)localEp.Create(remoteAddr);

                int replyLen;
                try
                {
                    replyLen = await _handler.HandleAsync(
                        context,
                        reqBuffer.AsMemory(0, received),
                        resBuffer.AsMemory(0, _options.BufferSize),
                        cancellationToken).ConfigureAwait(false);
                }
                catch
                {
                    replyLen = 0;
                }

                if (replyLen > 0)
                {
                    await socket.SendToAsync(resBuffer.AsMemory(0, replyLen), SocketFlags.None, remoteAddr, cancellationToken).ConfigureAwait(false);
                    Interlocked.Increment(ref _responsesSent);
                }
            }
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
        catch (SocketException) { }
        finally
        {
            ArrayPool<byte>.Shared.Return(reqBuffer);
            ArrayPool<byte>.Shared.Return(resBuffer);
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _state, 2) == 2) return;
        _cts?.Cancel();
        _socket?.Dispose();
        _cts?.Dispose();
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _state, 2) == 2) return;
        _cts?.Cancel();
        _socket?.Dispose();
        if (_workers is not null)
        {
            try { await Task.WhenAll(_workers).ConfigureAwait(false); }
            catch { }
        }
        _cts?.Dispose();
    }
}

/// <summary>Snapshot of a registered entry in <see cref="InMemoryNetBiosNameTable"/>.</summary>
public sealed record NetBiosNameRegistration(
    NetBiosName Name,
    bool IsGroup,
    NetBiosAddressEntry[] Addresses,
    DateTimeOffset ExpiresAt);

/// <summary>
/// High-performance, thread-safe in-memory NetBIOS Name Service / WINS name table and <see cref="INetBiosRequestHandler"/>.
/// Handles Name Queries, Node Status (NBSTAT) queries, Name Registrations, Multi-Homed Registrations, Refreshes, and Releases.
/// </summary>
public sealed class InMemoryNetBiosNameTable : INetBiosRequestHandler
{
    private sealed class RecordState
    {
        public readonly object Sync = new();
        public bool IsGroup;
        public List<NetBiosAddressEntry> Addresses = [];
        public DateTimeOffset ExpiresAt;
    }

    private readonly ConcurrentDictionary<NetBiosName, RecordState> _table = new();

    /// <summary>6-byte MAC address (UNIT_ID) reported in NBSTAT Node Status responses.</summary>
    public byte[] UnitId { get; set; } = new byte[6];

    /// <summary>When true, processes incoming Registration, MultiHomedRegistration, Refresh, and Release packets. Default is true.</summary>
    public bool AllowDynamicRegistration { get; set; } = true;

    /// <summary>
    /// When false (RFC 1002 default for B-nodes), broadcast name queries for unknown names receive no reply.
    /// Unicast name queries always receive a negative <see cref="NetBiosResponseCode.NameError"/> reply.
    /// </summary>
    public bool AnswerNegativeOnBroadcast { get; set; }

    /// <summary>Raised when a name is dynamically registered or refreshed via the network.</summary>
    public event Action<NetBiosName, NetBiosAddressEntry, IPEndPoint>? NameRegistered;

    /// <summary>Raised when a name is dynamically released via the network.</summary>
    public event Action<NetBiosName, NetBiosAddressEntry, IPEndPoint>? NameReleased;

    /// <summary>Registers or updates a name in the table.</summary>
    public void Register(
        string name,
        IPAddress address,
        byte suffix = NetBiosSuffix.Workstation,
        bool isGroup = false,
        uint ttl = NetBiosConstants.DefaultTtl,
        NetBiosNodeType nodeType = NetBiosNodeType.BNode,
        string? scope = null)
        => Register(new NetBiosName(name, suffix, scope), NetBiosAddressEntry.Create(address, isGroup, nodeType), ttl);

    /// <summary>Registers or updates a <see cref="NetBiosName"/> in the table.</summary>
    public void Register(NetBiosName name, NetBiosAddressEntry entry, uint ttl = NetBiosConstants.DefaultTtl)
    {
        DateTimeOffset expires = ttl == 0 ? DateTimeOffset.MaxValue : DateTimeOffset.UtcNow.AddSeconds(ttl);
        RecordState state = _table.GetOrAdd(name, _ => new RecordState());
        lock (state.Sync)
        {
            state.IsGroup = entry.IsGroup;
            if (!state.Addresses.Exists(e => e.IPv4BigEndian == entry.IPv4BigEndian))
                state.Addresses.Add(entry);
            state.ExpiresAt = expires;
        }
    }

    /// <summary>Removes a name (or a specific IP from a multi-homed/group name) from the table.</summary>
    public bool Unregister(NetBiosName name, IPAddress? address = null)
    {
        if (!_table.TryGetValue(name, out RecordState? state)) return false;
        if (address is null) return _table.TryRemove(name, out _);

        NetBiosAddressEntry target = NetBiosAddressEntry.Create(address);
        lock (state.Sync)
        {
            bool removed = state.Addresses.RemoveAll(e => e.IPv4BigEndian == target.IPv4BigEndian) > 0;
            if (state.Addresses.Count == 0) _table.TryRemove(name, out _);
            return removed;
        }
    }

    /// <summary>Looks up a non-expired name in the table.</summary>
    public bool TryResolve(NetBiosName name, out NetBiosAddressEntry[] addresses, out uint remainingTtl)
    {
        addresses = [];
        remainingTtl = 0;
        if (!_table.TryGetValue(name, out RecordState? state)) return false;

        lock (state.Sync)
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            if (state.ExpiresAt <= now || state.Addresses.Count == 0)
            {
                _table.TryRemove(name, out _);
                return false;
            }
            addresses = [.. state.Addresses];
            remainingTtl = state.ExpiresAt == DateTimeOffset.MaxValue
                ? NetBiosConstants.DefaultTtl
                : (uint)Math.Clamp((state.ExpiresAt - now).TotalSeconds, 1, uint.MaxValue);
            return true;
        }
    }

    /// <summary>Returns a snapshot of all non-expired registrations.</summary>
    public List<NetBiosNameRegistration> GetAll()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var result = new List<NetBiosNameRegistration>();
        foreach (KeyValuePair<NetBiosName, RecordState> kvp in _table)
        {
            lock (kvp.Value.Sync)
            {
                if (kvp.Value.ExpiresAt <= now || kvp.Value.Addresses.Count == 0) continue;
                result.Add(new NetBiosNameRegistration(kvp.Key, kvp.Value.IsGroup, [.. kvp.Value.Addresses], kvp.Value.ExpiresAt));
            }
        }
        return result;
    }

    public ValueTask<int> HandleAsync(NetBiosRequestContext context, Memory<byte> request, Memory<byte> response, CancellationToken cancellationToken)
    {
        ReadOnlySpan<byte> req = request.Span;
        if (!NetBiosHeader.TryRead(req, out NetBiosHeader header) || header.IsResponse || header.QuestionCount == 0)
            return ValueTask.FromResult(0);

        int offset = NetBiosConstants.HeaderSize;
        if (!NetBiosName.TryReadWire(req, ref offset, out NetBiosName qname) || offset + 4 > req.Length)
            return ValueTask.FromResult(0);

        var qtype = (NetBiosRecordType)System.Buffers.Binary.BinaryPrimitives.ReadUInt16BigEndian(req.Slice(offset));
        offset += 4;

        switch (header.Opcode)
        {
            case NetBiosOpcode.Query when qtype == NetBiosRecordType.NB:
                return ValueTask.FromResult(HandleNameQuery(header, qname, response.Span));

            case NetBiosOpcode.Query when qtype == NetBiosRecordType.NBSTAT:
                return ValueTask.FromResult(HandleNodeStatusQuery(header, qname, response.Span));

            case NetBiosOpcode.Registration:
            case NetBiosOpcode.MultiHomedRegistration:
            case NetBiosOpcode.Refresh:
            case NetBiosOpcode.RefreshAlt:
                return ValueTask.FromResult(HandleRegistration(context, header, qname, req, offset, response.Span));

            case NetBiosOpcode.Release:
                return ValueTask.FromResult(HandleRelease(context, header, qname, req, offset, response.Span));

            default:
                return ValueTask.FromResult(header.IsBroadcast
                    ? 0
                    : NetBiosWire.WriteNegativeQueryResponse(response.Span, header.TransactionId, qname, NetBiosResponseCode.UnsupportedRequest, header.RecursionDesired));
        }
    }

    private int HandleNameQuery(NetBiosHeader header, NetBiosName qname, Span<byte> response)
    {
        if (TryResolve(qname, out NetBiosAddressEntry[] addresses, out uint ttl))
            return NetBiosWire.WritePositiveQueryResponse(response, header.TransactionId, qname, addresses, ttl, header.RecursionDesired);

        if (header.IsBroadcast && !AnswerNegativeOnBroadcast)
            return 0;

        return NetBiosWire.WriteNegativeQueryResponse(response, header.TransactionId, qname, NetBiosResponseCode.NameError, header.RecursionDesired);
    }

    private int HandleNodeStatusQuery(NetBiosHeader header, NetBiosName qname, Span<byte> response)
    {
        List<NetBiosNameRegistration> all = GetAll();
        var entries = new List<NetBiosNodeNameEntry>(all.Count);
        foreach (NetBiosNameRegistration reg in all)
        {
            if (reg.Name.IsWildcard) continue;
            if (!qname.IsWildcard && !reg.Name.Equals(qname)) continue;
            NetBiosNodeType nt = reg.Addresses.Length > 0 ? reg.Addresses[0].NodeType : NetBiosNodeType.BNode;
            ushort flags = NetBiosNodeNameEntry.MakeFlags(reg.IsGroup, nt, active: true);
            entries.Add(new NetBiosNodeNameEntry(reg.Name.Name, reg.Name.Suffix, flags));
        }
        return NetBiosWire.WriteNodeStatusResponse(response, header.TransactionId, qname, entries.ToArray(), UnitId);
    }

    private int HandleRegistration(NetBiosRequestContext context, NetBiosHeader header, NetBiosName qname, ReadOnlySpan<byte> req, int offset, Span<byte> response)
    {
        if (!AllowDynamicRegistration)
            return header.IsBroadcast ? 0 : NetBiosWire.WriteOperationResponse(response, header.TransactionId, header.Opcode, qname, NetBiosResponseCode.Refused);

        if (!TryReadAdditionalAddress(req, offset, out NetBiosAddressEntry entry, out uint ttl))
            return header.IsBroadcast ? 0 : NetBiosWire.WriteOperationResponse(response, header.TransactionId, header.Opcode, qname, NetBiosResponseCode.FormatError);

        uint effectiveTtl = ttl == 0 ? NetBiosConstants.DefaultTtl : ttl;
        DateTimeOffset expires = DateTimeOffset.UtcNow.AddSeconds(effectiveTtl);
        bool allowMultiple = entry.IsGroup || header.Opcode == NetBiosOpcode.MultiHomedRegistration;

        RecordState state = _table.GetOrAdd(qname, _ => new RecordState());
        NetBiosResponseCode rcode = NetBiosResponseCode.NoError;
        NetBiosAddressEntry? replyEntry = entry;

        lock (state.Sync)
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            if (state.ExpiresAt <= now) state.Addresses.Clear();

            if (state.Addresses.Count == 0)
            {
                state.IsGroup = entry.IsGroup;
                state.Addresses.Add(entry);
                state.ExpiresAt = expires;
            }
            else if (state.IsGroup != entry.IsGroup)
            {
                rcode = NetBiosResponseCode.ActiveError;
                replyEntry = state.Addresses[0];
            }
            else if (allowMultiple)
            {
                if (!state.Addresses.Exists(e => e.IPv4BigEndian == entry.IPv4BigEndian))
                    state.Addresses.Add(entry);
                state.ExpiresAt = expires;
            }
            else if (state.Addresses.Exists(e => e.IPv4BigEndian == entry.IPv4BigEndian))
            {
                state.ExpiresAt = expires;
            }
            else
            {
                // Unique name already owned by another IPv4 address.
                rcode = NetBiosResponseCode.ActiveError;
                replyEntry = state.Addresses[0];
            }
        }

        if (rcode == NetBiosResponseCode.NoError)
            NameRegistered?.Invoke(qname, entry, context.RemoteEndPoint);

        // On broadcast registrations, RFC 1002 nodes only reply if there is a conflict.
        if (header.IsBroadcast && rcode == NetBiosResponseCode.NoError)
            return 0;

        return NetBiosWire.WriteOperationResponse(response, header.TransactionId, header.Opcode, qname, rcode, replyEntry, effectiveTtl, header.RecursionDesired);
    }

    private int HandleRelease(NetBiosRequestContext context, NetBiosHeader header, NetBiosName qname, ReadOnlySpan<byte> req, int offset, Span<byte> response)
    {
        if (!AllowDynamicRegistration)
            return header.IsBroadcast ? 0 : NetBiosWire.WriteOperationResponse(response, header.TransactionId, NetBiosOpcode.Release, qname, NetBiosResponseCode.Refused);

        if (!TryReadAdditionalAddress(req, offset, out NetBiosAddressEntry entry, out _))
            return header.IsBroadcast ? 0 : NetBiosWire.WriteOperationResponse(response, header.TransactionId, NetBiosOpcode.Release, qname, NetBiosResponseCode.FormatError);

        NetBiosResponseCode rcode = NetBiosResponseCode.NameError;
        if (_table.TryGetValue(qname, out RecordState? state))
        {
            lock (state.Sync)
            {
                if (state.Addresses.RemoveAll(e => e.IPv4BigEndian == entry.IPv4BigEndian) > 0)
                {
                    rcode = NetBiosResponseCode.NoError;
                    if (state.Addresses.Count == 0) _table.TryRemove(qname, out _);
                }
            }
        }

        if (rcode == NetBiosResponseCode.NoError)
            NameReleased?.Invoke(qname, entry, context.RemoteEndPoint);

        if (header.IsBroadcast) return 0;
        return NetBiosWire.WriteOperationResponse(response, header.TransactionId, NetBiosOpcode.Release, qname, rcode, entry, 0, header.RecursionDesired);
    }

    private static bool TryReadAdditionalAddress(ReadOnlySpan<byte> req, int offset, out NetBiosAddressEntry entry, out uint ttl)
    {
        entry = default;
        ttl = 0;
        if (!NetBiosName.TryReadWire(req, ref offset, out _)) return false;
        if (offset + 10 > req.Length) return false;
        var rtype = (NetBiosRecordType)System.Buffers.Binary.BinaryPrimitives.ReadUInt16BigEndian(req.Slice(offset));
        ttl = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(req.Slice(offset + 4));
        ushort rdlen = System.Buffers.Binary.BinaryPrimitives.ReadUInt16BigEndian(req.Slice(offset + 8));
        offset += 10;
        if (rtype != NetBiosRecordType.NB || rdlen < 6 || offset + 6 > req.Length) return false;
        entry = NetBiosAddressEntry.ReadFrom(req.Slice(offset, 6));
        return true;
    }
}
