using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace Tedd.DNS.Llmnr;

/// <summary>
/// High-performance asynchronous LLMNR client (RFC 4795).
/// Supports caller-owned buffers for allocation-free queries, IPv4/IPv6 link-local multicast (TTL/hop limit = 1),
/// automatic TCP fallback on truncation (TC=1), and multi-responder collection.
/// </summary>
public sealed class LlmnrClient : IAsyncDisposable, IDisposable
{
    private readonly LlmnrClientOptions _options;
    private int _disposed;

    public LlmnrClient(LlmnrClientOptions? options = null)
        => _options = options ?? new LlmnrClientOptions();

    /// <summary>Creates a client targeting explicit endpoints (useful for loopback tests or unicast queries).</summary>
    public LlmnrClient(params IPEndPoint[] targetEndPoints)
    {
        ArgumentNullException.ThrowIfNull(targetEndPoints);
        _options = new LlmnrClientOptions();
        foreach (IPEndPoint ep in targetEndPoints) _options.TargetEndPoints.Add(ep);
    }

    /// <summary>
    /// Sends a pre-encoded LLMNR query and writes the first valid response into <paramref name="response"/>.
    /// </summary>
    /// <returns>The number of octets written to <paramref name="response"/>, or 0 if no responder answered within the timeout.</returns>
    public async ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> response, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (!LlmnrHeader.TryRead(query.Span, out LlmnrHeader queryHeader) || !queryHeader.IsValidQuery)
            throw new ArgumentException("The query buffer does not contain a valid RFC 4795 LLMNR query header.", nameof(query));

        int attempts = Math.Max(1, _options.MaxAttempts);
        List<SendTarget> targets = BuildTargets();
        if (targets.Count == 0) return 0;

        byte[] recvBuf = ArrayPool<byte>.Shared.Rent(Math.Max(LlmnrConstants.DefaultUdpBufferSize, response.Length));
        List<Socket> sockets = OpenSockets(targets);
        try
        {
            for (int attempt = 0; attempt < attempts; attempt++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                await SendToAllAsync(sockets, targets, query, cancellationToken).ConfigureAwait(false);

                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeoutCts.CancelAfter(_options.Timeout);

                (int len, LlmnrHeader respHeader, IPEndPoint? responder, int targetPort) =
                    await ReceiveFirstValidAsync(sockets, targets, queryHeader.Id, recvBuf, timeoutCts.Token).ConfigureAwait(false);

                if (len == 0) continue;

                if (respHeader.IsTruncated && _options.EnableTcpFallback && responder is not null)
                {
                    int tcpLen = await QueryTcpAsync(new IPEndPoint(responder.Address, targetPort), query, response, cancellationToken).ConfigureAwait(false);
                    if (tcpLen > 0) return tcpLen;
                }

                int copyLen = Math.Min(len, response.Length);
                recvBuf.AsSpan(0, copyLen).CopyTo(response.Span);
                return copyLen;
            }
            return 0;
        }
        finally
        {
            foreach (Socket s in sockets) s.Dispose();
            ArrayPool<byte>.Shared.Return(recvBuf);
        }
    }

    /// <summary>Sends an LLMNR query for <paramref name="name"/> and <paramref name="type"/> into caller-owned <paramref name="response"/>.</summary>
    public async ValueTask<int> QueryAsync(DnsName name, DnsRecordType type, Memory<byte> response, DnsClass cls = DnsClass.IN, CancellationToken cancellationToken = default)
    {
        byte[] queryBuf = ArrayPool<byte>.Shared.Rent(LlmnrMessage.MaxQueryLength);
        try
        {
            int queryLen = LlmnrMessage.WriteQuery(queryBuf, LlmnrMessage.NextId(), name, type, cls);
            return await QueryAsync(queryBuf.AsMemory(0, queryLen), response, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(queryBuf);
        }
    }

    /// <summary>Queries an LLMNR name and returns the parsed <see cref="DnsMessage"/>, or null if no host responded.</summary>
    public async ValueTask<DnsMessage?> QueryAsync(DnsName name, DnsRecordType type, DnsClass cls = DnsClass.IN, CancellationToken cancellationToken = default)
    {
        byte[] respBuf = ArrayPool<byte>.Shared.Rent(DnsMessage.MaxLength);
        try
        {
            int len = await QueryAsync(name, type, respBuf.AsMemory(), cls, cancellationToken).ConfigureAwait(false);
            return len == 0 ? null : DnsMessage.Parse(respBuf.AsSpan(0, len));
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(respBuf);
        }
    }

    /// <summary>Queries an LLMNR name and returns the parsed <see cref="DnsMessage"/>, or null if no host responded.</summary>
    public ValueTask<DnsMessage?> QueryAsync(string name, DnsRecordType type = DnsRecordType.A, DnsClass cls = DnsClass.IN, CancellationToken cancellationToken = default)
        => QueryAsync(DnsName.Parse(name), type, cls, cancellationToken);

    /// <summary>Resolves IPv4 and IPv6 addresses of a host in parallel via LLMNR.</summary>
    public async ValueTask<IPAddress[]> ResolveAsync(string name, CancellationToken cancellationToken = default)
    {
        DnsName dnsName = DnsName.Parse(name);
        Task<DnsMessage?> aTask = QueryAsync(dnsName, DnsRecordType.A, DnsClass.IN, cancellationToken).AsTask();
        Task<DnsMessage?> aaaaTask = QueryAsync(dnsName, DnsRecordType.AAAA, DnsClass.IN, cancellationToken).AsTask();
        await Task.WhenAll(aTask, aaaaTask).ConfigureAwait(false);

        var addresses = new List<IPAddress>();
        CollectAddresses(aTask.Result, addresses);
        CollectAddresses(aaaaTask.Result, addresses);
        return [.. addresses];
    }

    /// <summary>Resolves host names for an IP address through an LLMNR PTR query in <c>in-addr.arpa</c> or <c>ip6.arpa</c>.</summary>
    public async ValueTask<string[]> ResolveReverseAsync(IPAddress address, CancellationToken cancellationToken = default)
    {
        DnsMessage? response = await QueryAsync(LlmnrMessage.GetReverseName(address), DnsRecordType.PTR, DnsClass.IN, cancellationToken).ConfigureAwait(false);
        if (response is null) return [];
        var names = new List<string>();
        foreach (DnsRecord record in response.Answers)
            if (record.Data is NameRecordData { Type: DnsRecordType.PTR } ptr)
                names.Add(ptr.Target.ToString());
        return [.. names];
    }

    /// <summary>
    /// Sends an LLMNR query and collects all valid responses received within <see cref="LlmnrClientOptions.Timeout"/>.
    /// Useful for conflict detection (RFC 4795 §4.1) and discovering multiple responders.
    /// </summary>
    public async ValueTask<IReadOnlyList<LlmnrResponse>> QueryAllAsync(DnsName name, DnsRecordType type, DnsClass cls = DnsClass.IN, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        List<SendTarget> targets = BuildTargets();
        if (targets.Count == 0) return [];

        ushort id = LlmnrMessage.NextId();
        byte[] queryBuf = ArrayPool<byte>.Shared.Rent(LlmnrMessage.MaxQueryLength);
        byte[] recvBuf = ArrayPool<byte>.Shared.Rent(LlmnrConstants.DefaultUdpBufferSize);
        List<Socket> sockets = OpenSockets(targets);
        try
        {
            int queryLen = LlmnrMessage.WriteQuery(queryBuf, id, name, type, cls);
            await SendToAllAsync(sockets, targets, queryBuf.AsMemory(0, queryLen), cancellationToken).ConfigureAwait(false);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(_options.Timeout);

            var results = new List<LlmnrResponse>();
            var gate = new Lock();
            var tasks = new Task[sockets.Count];
            for (int i = 0; i < sockets.Count; i++)
            {
                Socket socket = sockets[i];
                tasks[i] = Task.Run(async () =>
                {
                    byte[] localBuf = ArrayPool<byte>.Shared.Rent(LlmnrConstants.DefaultUdpBufferSize);
                    var remote = new SocketAddress(socket.AddressFamily);
                    try
                    {
                        while (!timeoutCts.IsCancellationRequested)
                        {
                            int n;
                            try
                            {
                                n = await socket.ReceiveFromAsync(localBuf.AsMemory(), SocketFlags.None, remote, timeoutCts.Token).ConfigureAwait(false);
                            }
                            catch (OperationCanceledException) { break; }
                            catch (ObjectDisposedException) { break; }
                            catch (SocketException) { break; }

                            if (!LlmnrMessage.TryValidateResponse(localBuf.AsSpan(0, n), id, out LlmnrHeader header))
                                continue;
                            if (_options.IgnoreTentative && header.IsTentative)
                                continue;
                            if (!DnsMessage.TryParse(localBuf.AsSpan(0, n), out DnsMessage? message))
                                continue;

                            NetEndPoint.TryFromSocketAddress(remote, out NetEndPoint remoteEp);
                            var item = new LlmnrResponse(remoteEp, header, message);
                            lock (gate) results.Add(item);
                        }
                    }
                    finally
                    {
                        ArrayPool<byte>.Shared.Return(localBuf);
                    }
                }, CancellationToken.None);
            }

            await Task.WhenAll(tasks).ConfigureAwait(false);
            return results;
        }
        finally
        {
            foreach (Socket s in sockets) s.Dispose();
            ArrayPool<byte>.Shared.Return(queryBuf);
            ArrayPool<byte>.Shared.Return(recvBuf);
        }
    }

    private static void CollectAddresses(DnsMessage? message, List<IPAddress> list)
    {
        if (message is null) return;
        foreach (DnsRecord record in message.Answers)
        {
            if (record.Data is ARecordData a4) list.Add(a4.Address);
            else if (record.Data is AaaaRecordData a6) list.Add(a6.Address);
        }
    }

    private List<SendTarget> BuildTargets()
    {
        var targets = new List<SendTarget>();
        if (_options.TargetEndPoints.Count > 0)
        {
            foreach (IPEndPoint ep in _options.TargetEndPoints)
                targets.Add(new SendTarget(ep, null, -1));
            return targets;
        }

        IEnumerable<NetworkInterface> interfaces = _options.NetworkInterfaces.Count > 0
            ? _options.NetworkInterfaces
            : NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up
                    && n.SupportsMulticast
                    && n.NetworkInterfaceType != NetworkInterfaceType.Loopback);

        if (_options.UseIPv4)
        {
            bool added = false;
            foreach (NetworkInterface nic in interfaces)
            {
                IPInterfaceProperties props;
                try { props = nic.GetIPProperties(); }
                catch { continue; }
                foreach (UnicastIPAddressInformation uni in props.UnicastAddresses)
                {
                    if (uni.Address.AddressFamily != AddressFamily.InterNetwork) continue;
                    targets.Add(new SendTarget(LlmnrConstants.IPv4MulticastEndPoint, uni.Address, -1));
                    added = true;
                    break;
                }
            }
            if (!added) targets.Add(new SendTarget(LlmnrConstants.IPv4MulticastEndPoint, IPAddress.Any, -1));
        }

        if (_options.UseIPv6 && Socket.OSSupportsIPv6)
        {
            bool added = false;
            foreach (NetworkInterface nic in interfaces)
            {
                int index;
                try { index = nic.GetIPProperties().GetIPv6Properties().Index; }
                catch { continue; }
                targets.Add(new SendTarget(LlmnrConstants.IPv6MulticastEndPoint, IPAddress.IPv6Any, index));
                added = true;
            }
            if (!added) targets.Add(new SendTarget(LlmnrConstants.IPv6MulticastEndPoint, IPAddress.IPv6Any, -1));
        }

        return targets;
    }

    private static List<Socket> OpenSockets(List<SendTarget> targets)
    {
        var sockets = new List<Socket>(targets.Count);
        foreach (SendTarget target in targets)
        {
            var socket = new Socket(target.EndPoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            try
            {
                if (target.EndPoint.AddressFamily == AddressFamily.InterNetworkV6)
                    socket.DualMode = false;

                if (OperatingSystem.IsWindows())
                {
                    const int SioUdpConnReset = -1744830452;
                    socket.IOControl((IOControlCode)SioUdpConnReset, [0, 0, 0, 0], null);
                }

                IPAddress bindAddr = target.BindAddress ?? (target.EndPoint.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any);
                socket.Bind(new IPEndPoint(bindAddr, 0));

                // RFC 4795 §2.5: link-local multicast TTL / hop limit MUST be 1.
                if (target.EndPoint.AddressFamily == AddressFamily.InterNetwork)
                {
                    socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastTimeToLive, LlmnrConstants.MulticastHopLimit);
                }
                else
                {
                    socket.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.MulticastTimeToLive, LlmnrConstants.MulticastHopLimit);
                    if (target.IPv6InterfaceIndex >= 0)
                        socket.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.MulticastInterface, target.IPv6InterfaceIndex);
                }

                sockets.Add(socket);
            }
            catch
            {
                socket.Dispose();
                sockets.Add(new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp));
            }
        }
        return sockets;
    }

    private static async ValueTask SendToAllAsync(List<Socket> sockets, List<SendTarget> targets, ReadOnlyMemory<byte> query, CancellationToken ct)
    {
        for (int i = 0; i < sockets.Count; i++)
        {
            if (!sockets[i].IsBound) continue;
            try
            {
                await sockets[i].SendToAsync(query, SocketFlags.None, targets[i].EndPoint, ct).ConfigureAwait(false);
            }
            catch (SocketException) { }
        }
    }

    private async ValueTask<(int Length, LlmnrHeader Header, IPEndPoint? Responder, int TargetPort)> ReceiveFirstValidAsync(
        List<Socket> sockets, List<SendTarget> targets, ushort expectedId, byte[] destination, CancellationToken ct)
    {
        if (sockets.Count == 1)
        {
            var remote = new SocketAddress(sockets[0].AddressFamily);
            while (!ct.IsCancellationRequested)
            {
                int n;
                try
                {
                    n = await sockets[0].ReceiveFromAsync(destination.AsMemory(), SocketFlags.None, remote, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) { return (0, default, null, 0); }
                catch (SocketException) { return (0, default, null, 0); }

                if (!LlmnrMessage.TryValidateResponse(destination.AsSpan(0, n), expectedId, out LlmnrHeader header))
                    continue;
                if (_options.IgnoreTentative && header.IsTentative)
                    continue;

                return (n, header, ToIPEndPoint(remote), targets[0].EndPoint.Port);
            }
            return (0, default, null, 0);
        }

        using var firstCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        int winnerLen = 0;
        LlmnrHeader winnerHeader = default;
        IPEndPoint? winnerResponder = null;
        int winnerPort = 0;
        int won = 0;

        var tasks = new Task[sockets.Count];
        for (int i = 0; i < sockets.Count; i++)
        {
            int idx = i;
            Socket socket = sockets[idx];
            int targetPort = targets[idx].EndPoint.Port;
            tasks[idx] = Task.Run(async () =>
            {
                if (!socket.IsBound) return;
                byte[] localBuf = ArrayPool<byte>.Shared.Rent(destination.Length);
                var remote = new SocketAddress(socket.AddressFamily);
                try
                {
                    while (!firstCts.IsCancellationRequested)
                    {
                        int n;
                        try
                        {
                            n = await socket.ReceiveFromAsync(localBuf.AsMemory(), SocketFlags.None, remote, firstCts.Token).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException) { break; }
                        catch (ObjectDisposedException) { break; }
                        catch (SocketException) { break; }

                        if (!LlmnrMessage.TryValidateResponse(localBuf.AsSpan(0, n), expectedId, out LlmnrHeader header))
                            continue;
                        if (_options.IgnoreTentative && header.IsTentative)
                            continue;

                        if (Interlocked.Exchange(ref won, 1) == 0)
                        {
                            localBuf.AsSpan(0, n).CopyTo(destination);
                            winnerLen = n;
                            winnerHeader = header;
                            winnerResponder = ToIPEndPoint(remote);
                            winnerPort = targetPort;
                            await firstCts.CancelAsync().ConfigureAwait(false);
                        }
                        break;
                    }
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(localBuf);
                }
            }, CancellationToken.None);
        }

        await Task.WhenAll(tasks).ConfigureAwait(false);
        return (winnerLen, winnerHeader, winnerResponder, winnerPort);
    }

    private async ValueTask<int> QueryTcpAsync(IPEndPoint endPoint, ReadOnlyMemory<byte> query, Memory<byte> response, CancellationToken ct)
    {
        using var socket = new Socket(endPoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(_options.Timeout);

        byte[] frame = ArrayPool<byte>.Shared.Rent(query.Length + 2);
        byte[] lenBuf = ArrayPool<byte>.Shared.Rent(2);
        try
        {
            await socket.ConnectAsync(endPoint, timeoutCts.Token).ConfigureAwait(false);
            BinaryPrimitives.WriteUInt16BigEndian(frame, (ushort)query.Length);
            query.Span.CopyTo(frame.AsSpan(2));
            await SendAllAsync(socket, frame.AsMemory(0, query.Length + 2), timeoutCts.Token).ConfigureAwait(false);

            if (!await ReadExactAsync(socket, lenBuf.AsMemory(0, 2), timeoutCts.Token).ConfigureAwait(false))
                return 0;

            int respLen = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
            if (respLen < LlmnrHeader.Size || respLen > response.Length)
                return 0;

            if (!await ReadExactAsync(socket, response.Slice(0, respLen), timeoutCts.Token).ConfigureAwait(false))
                return 0;

            return respLen;
        }
        catch (OperationCanceledException) { return 0; }
        catch (SocketException) { return 0; }
        finally
        {
            ArrayPool<byte>.Shared.Return(frame);
            ArrayPool<byte>.Shared.Return(lenBuf);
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

    private static IPEndPoint? ToIPEndPoint(SocketAddress remote)
        => NetEndPoint.TryFromSocketAddress(remote, out NetEndPoint ep) ? ep.ToIPEndPoint() : null;

    public ValueTask DisposeAsync()
    {
        Dispose();
        return ValueTask.CompletedTask;
    }

    public void Dispose() => Interlocked.Exchange(ref _disposed, 1);

    private readonly record struct SendTarget(IPEndPoint EndPoint, IPAddress? BindAddress, int IPv6InterfaceIndex);
}
