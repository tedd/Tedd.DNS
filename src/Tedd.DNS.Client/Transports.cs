using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.CompilerServices;

namespace Tedd.DNS.Client;

/// <summary>
/// DNS over UDP to one server. Each query in flight has exclusive use of one connected socket, so the response is
/// received directly into the caller's buffer and the source port differs between concurrent queries.
/// Sockets are pooled and replaced after a number of uses so that the source port changes over time.
/// </summary>
public sealed class UdpDnsTransport : IDnsClient
{
    private sealed class Channel : IDisposable
    {
        public required Socket Socket;
        public CancellationTokenSource Timeout = new();
        public int Uses;

        public void Dispose()
        {
            Socket.Dispose();
            Timeout.Dispose();
        }
    }

    private readonly IPEndPoint _server;
    private readonly string _serverText;
    private readonly TimeSpan _timeout;
    private readonly int _socketMaxUses;
    private readonly ConcurrentQueue<Channel> _idle = new();
    private readonly SemaphoreSlim _concurrency;
    private volatile bool _disposed;

    /// <param name="server">The server address and port.</param>
    /// <param name="timeout">The time to wait for a response. The default is 2 seconds.</param>
    /// <param name="maxConcurrentQueries">The maximum number of queries in flight, which is also the maximum number of sockets.</param>
    /// <param name="socketMaxUses">The number of queries after which a socket is replaced to obtain a new source port.</param>
    public UdpDnsTransport(IPEndPoint server, TimeSpan? timeout = null, int maxConcurrentQueries = 512, int socketMaxUses = 256)
    {
        _server = server ?? throw new ArgumentNullException(nameof(server));
        _serverText = server.ToString();
        _timeout = timeout ?? TimeSpan.FromSeconds(2);
        _socketMaxUses = Math.Max(1, socketMaxUses);
        _concurrency = new SemaphoreSlim(Math.Max(1, maxConcurrentQueries));
    }

    public IPEndPoint Server => _server;

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    public async ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (query.Length < DnsHeader.Size) throw new ArgumentException("The query is shorter than a DNS header.", nameof(query));
        await _concurrency.WaitAsync(cancellationToken).ConfigureAwait(false);
        Channel? channel = null;
        bool reusable = false;
        try
        {
            channel = Rent();
            channel.Timeout.CancelAfter(_timeout);
            CancellationToken token = channel.Timeout.Token;
            CancellationTokenRegistration registration = cancellationToken.CanBeCanceled
                ? cancellationToken.UnsafeRegister(static state => ((CancellationTokenSource)state!).Cancel(), channel.Timeout)
                : default;
            try
            {
                await channel.Socket.SendAsync(query, SocketFlags.None, token).ConfigureAwait(false);
                while (true)
                {
                    int length = await channel.Socket.ReceiveAsync(responseBuffer, SocketFlags.None, token).ConfigureAwait(false);
                    // A datagram that does not answer this query is a late response to an earlier query or a forgery: ignore it.
                    if (DnsMessageInfo.IsResponseTo(query.Span, responseBuffer.Span[..length]))
                    {
                        reusable = true;
                        return length;
                    }
                }
            }
            catch (OperationCanceledException)
            {
                cancellationToken.ThrowIfCancellationRequested();
                throw new DnsTimeoutException(_serverText);
            }
            catch (SocketException e) when (e.SocketErrorCode == SocketError.MessageSize)
            {
                throw new DnsResponseTooLargeException(_serverText, -1, responseBuffer.Length);
            }
            catch (SocketException e)
            {
                throw new DnsClientException($"The UDP query to {_serverText} failed: {e.SocketErrorCode}.", e);
            }
            finally
            {
                registration.Dispose();
            }
        }
        finally
        {
            if (channel is not null) Return(channel, reusable);
            _concurrency.Release();
        }
    }

    private Channel Rent()
    {
        if (_idle.TryDequeue(out Channel? channel)) return channel;
        var socket = new Socket(_server.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            // Connect binds a random source port and makes the kernel drop datagrams from other sources.
            socket.Connect(_server);
        }
        catch (SocketException e)
        {
            socket.Dispose();
            throw new DnsClientException($"No route to DNS server {_serverText}: {e.SocketErrorCode}.", e);
        }
        return new Channel { Socket = socket };
    }

    private void Return(Channel channel, bool reusable)
    {
        if (reusable && !_disposed && ++channel.Uses < _socketMaxUses && channel.Timeout.TryReset()) _idle.Enqueue(channel);
        else channel.Dispose();
    }

    public ValueTask DisposeAsync()
    {
        _disposed = true;
        while (_idle.TryDequeue(out Channel? channel)) channel.Dispose();
        return ValueTask.CompletedTask;
    }
}

/// <summary>Options for <see cref="TcpDnsTransport"/>.</summary>
public sealed class TcpDnsTransportOptions
{
    /// <summary>The time allowed for one query, including a connect. The default is 5 seconds.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>The maximum number of connections and of queries in flight. The default is 64.</summary>
    public int MaxConnections { get; set; } = 64;

    /// <summary>The time after which an unused connection is closed. The default is 30 seconds.</summary>
    public TimeSpan IdleTimeout { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Set this to use DNS over TLS (RFC 7858). <see cref="SslClientAuthenticationOptions.TargetHost"/> names the server certificate.</summary>
    public SslClientAuthenticationOptions? Tls { get; set; }
}

/// <summary>
/// DNS over TCP (RFC 7766) or DNS over TLS (RFC 7858) to one server, with pooled persistent connections.
/// </summary>
public sealed class TcpDnsTransport : IDnsClient
{
    private sealed class Connection : IDisposable
    {
        public required Socket Socket;
        public required Stream Stream;
        public byte[] SendBuffer = new byte[1024];
        public readonly byte[] LengthBuffer = new byte[2];
        public CancellationTokenSource Timeout = new();
        public long LastUsed;

        public void Dispose()
        {
            Stream.Dispose();
            Socket.Dispose();
            Timeout.Dispose();
        }
    }

    private readonly IPEndPoint _server;
    private readonly string _serverText;
    private readonly TcpDnsTransportOptions _options;
    private readonly ConcurrentQueue<Connection> _idle = new();
    private readonly SemaphoreSlim _concurrency;
    private volatile bool _disposed;

    public TcpDnsTransport(IPEndPoint server, TcpDnsTransportOptions? options = null)
    {
        _server = server ?? throw new ArgumentNullException(nameof(server));
        _options = options ?? new TcpDnsTransportOptions();
        _serverText = (_options.Tls is null ? "tcp://" : "tls://") + server;
        _concurrency = new SemaphoreSlim(Math.Max(1, _options.MaxConnections));
    }

    public IPEndPoint Server => _server;

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    public async ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (query.Length is < DnsHeader.Size or > DnsMessage.MaxLength) throw new ArgumentException("The query length is out of range.", nameof(query));
        await _concurrency.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            // A pooled connection can be closed by the server at any time: retry one time on a new connection.
            for (int attempt = 0; ; attempt++)
            {
                Connection? connection = RentIdle();
                bool pooled = connection is not null;
                bool reusable = false;
                var timeout = connection?.Timeout ?? new CancellationTokenSource();
                timeout.CancelAfter(_options.Timeout);
                CancellationTokenRegistration registration = cancellationToken.CanBeCanceled
                    ? cancellationToken.UnsafeRegister(static state => ((CancellationTokenSource)state!).Cancel(), timeout)
                    : default;
                try
                {
                    connection ??= await ConnectAsync(timeout).ConfigureAwait(false);
                    int length = await ExchangeAsync(connection, query, responseBuffer, timeout.Token).ConfigureAwait(false);
                    reusable = true;
                    return length;
                }
                catch (OperationCanceledException)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    throw new DnsTimeoutException(_serverText);
                }
                catch (Exception e) when (e is IOException or SocketException or System.Security.Authentication.AuthenticationException)
                {
                    if (pooled && attempt == 0) continue;
                    throw new DnsClientException($"The query to {_serverText} failed: {e.Message}", e);
                }
                finally
                {
                    registration.Dispose();
                    if (connection is null) timeout.Dispose();
                    else Return(connection, reusable);
                }
            }
        }
        finally
        {
            _concurrency.Release();
        }
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<int> ExchangeAsync(Connection connection, ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken token)
    {
        // The length prefix and the message go out in one write, as RFC 7766 section 8 recommends.
        int total = 2 + query.Length;
        if (connection.SendBuffer.Length < total) connection.SendBuffer = new byte[Math.Max(total, connection.SendBuffer.Length * 2)];
        BinaryPrimitives.WriteUInt16BigEndian(connection.SendBuffer, (ushort)query.Length);
        query.CopyTo(connection.SendBuffer.AsMemory(2));
        await connection.Stream.WriteAsync(connection.SendBuffer.AsMemory(0, total), token).ConfigureAwait(false);
        await connection.Stream.FlushAsync(token).ConfigureAwait(false);

        await connection.Stream.ReadExactlyAsync(connection.LengthBuffer, token).ConfigureAwait(false);
        int length = BinaryPrimitives.ReadUInt16BigEndian(connection.LengthBuffer);
        if (length > responseBuffer.Length) throw new DnsResponseTooLargeException(_serverText, length, responseBuffer.Length);
        await connection.Stream.ReadExactlyAsync(responseBuffer[..length], token).ConfigureAwait(false);
        if (!DnsMessageInfo.IsResponseTo(query.Span, responseBuffer.Span[..length])) throw new IOException("The server sent a response that does not match the query.");
        return length;
    }

    private Connection? RentIdle()
    {
        long now = Environment.TickCount64;
        while (_idle.TryDequeue(out Connection? connection))
        {
            if (now - connection.LastUsed < (long)_options.IdleTimeout.TotalMilliseconds && connection.Socket.Connected) return connection;
            connection.Dispose();
        }
        return null;
    }

    private async ValueTask<Connection> ConnectAsync(CancellationTokenSource timeout)
    {
        var socket = new Socket(_server.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        Stream? stream = null;
        try
        {
            await socket.ConnectAsync(_server, timeout.Token).ConfigureAwait(false);
            stream = new NetworkStream(socket, ownsSocket: false);
            if (_options.Tls is { } tls)
            {
                var ssl = new SslStream(stream, leaveInnerStreamOpen: false);
                stream = ssl;
                await ssl.AuthenticateAsClientAsync(tls, timeout.Token).ConfigureAwait(false);
            }
            return new Connection { Socket = socket, Stream = stream, Timeout = timeout };
        }
        catch
        {
            stream?.Dispose();
            socket.Dispose();
            throw;
        }
    }

    private void Return(Connection connection, bool reusable)
    {
        if (reusable && !_disposed && connection.Timeout.TryReset())
        {
            connection.LastUsed = Environment.TickCount64;
            _idle.Enqueue(connection);
        }
        else connection.Dispose();
    }

    public ValueTask DisposeAsync()
    {
        _disposed = true;
        while (_idle.TryDequeue(out Connection? connection)) connection.Dispose();
        return ValueTask.CompletedTask;
    }
}
