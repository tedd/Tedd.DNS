using System.Buffers;
using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;

namespace Tedd.DNS.Client.Doh;

/// <summary>Options for <see cref="DohDnsClient"/>.</summary>
public sealed class DohClientOptions
{
    /// <summary>The DNS over HTTPS endpoint, for example https://cloudflare-dns.com/dns-query.</summary>
    public required Uri Endpoint { get; set; }

    /// <summary>Use GET with the "dns" query parameter instead of POST. GET responses can be cached by HTTP caches. The default is false.</summary>
    public bool UseGet { get; set; }

    /// <summary>The time allowed for one query. The default is 5 seconds.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>The preferred HTTP version. The default is HTTP/2. Set 3.0 for HTTP/3 where the platform supports QUIC.</summary>
    public Version HttpVersion { get; set; } = System.Net.HttpVersion.Version20;

    /// <summary>Whether a lower or higher HTTP version is acceptable. The default accepts a lower version.</summary>
    public HttpVersionPolicy HttpVersionPolicy { get; set; } = HttpVersionPolicy.RequestVersionOrLower;

    /// <summary>
    /// A custom message handler, for example to accept a self-signed server certificate or to connect to a fixed
    /// address. Null creates a <see cref="SocketsHttpHandler"/> with pooled connections.
    /// </summary>
    public HttpMessageHandler? Handler { get; set; }

    /// <summary>
    /// The address to connect to instead of a lookup of the endpoint host name. Set this when this client is the
    /// system's only resolver, to avoid a bootstrap dependency. The certificate is still verified against the host name.
    /// </summary>
    public IPAddress? BootstrapAddress { get; set; }
}

/// <summary>
/// DNS over HTTPS (RFC 8484). It has the same interface as the UDP and TCP transports, so it can replace them or
/// stand behind <see cref="CachingDnsClient"/>.
/// </summary>
public sealed class DohDnsClient : IDnsClient
{
    private static readonly MediaTypeHeaderValue s_dnsMessage = new("application/dns-message");
    private static readonly MediaTypeWithQualityHeaderValue s_acceptDnsMessage = new("application/dns-message");

    private readonly HttpClient _http;
    private readonly DohClientOptions _options;

    public DohDnsClient(DohClientOptions options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        if (!options.Endpoint.IsAbsoluteUri || options.Endpoint.Scheme is not ("https" or "http"))
            throw new ArgumentException("The endpoint must be an absolute http or https URI.", nameof(options));
        HttpMessageHandler handler = options.Handler ?? CreateHandler(options);
        _http = new HttpClient(handler, disposeHandler: true) { Timeout = Timeout.InfiniteTimeSpan };
    }

    /// <summary>Creates a client for an endpoint URI such as "https://dns.google/dns-query".</summary>
    public DohDnsClient(string endpoint) : this(new DohClientOptions { Endpoint = new Uri(endpoint) }) { }

    private static SocketsHttpHandler CreateHandler(DohClientOptions options)
    {
        var handler = new SocketsHttpHandler
        {
            PooledConnectionIdleTimeout = TimeSpan.FromMinutes(2),
            PooledConnectionLifetime = TimeSpan.FromMinutes(15),
            EnableMultipleHttp2Connections = true,
            AutomaticDecompression = DecompressionMethods.None,
            UseCookies = false,
            UseProxy = false,
        };
        if (options.BootstrapAddress is { } address)
        {
            handler.ConnectCallback = async (context, cancellationToken) =>
            {
                var socket = new System.Net.Sockets.Socket(address.AddressFamily, System.Net.Sockets.SocketType.Stream, System.Net.Sockets.ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    await socket.ConnectAsync(new IPEndPoint(address, context.DnsEndPoint.Port), cancellationToken).ConfigureAwait(false);
                    return new System.Net.Sockets.NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            };
        }
        return handler;
    }

    public async ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
    {
        if (query.Length < DnsHeader.Size) throw new ArgumentException("The query is shorter than a DNS header.", nameof(query));
        // RFC 8484 section 4.1: the identifier is 0 on the wire so that HTTP caches can match equal queries.
        byte[] wire = ArrayPool<byte>.Shared.Rent(query.Length);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_options.Timeout);
        try
        {
            query.CopyTo(wire);
            wire[0] = wire[1] = 0;
            using HttpRequestMessage request = CreateRequest(wire.AsMemory(0, query.Length));
            using HttpResponseMessage response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token).ConfigureAwait(false);
            if (!response.IsSuccessStatusCode)
                throw new DnsClientException($"The DNS over HTTPS server {_options.Endpoint.Host} answered HTTP {(int)response.StatusCode}.");

            await using Stream body = await response.Content.ReadAsStreamAsync(timeout.Token).ConfigureAwait(false);
            int length = 0;
            while (true)
            {
                if (length == responseBuffer.Length)
                {
                    // The buffer is full: one more octet means the response does not fit.
                    byte[] probe = new byte[1];
                    if (await body.ReadAsync(probe, timeout.Token).ConfigureAwait(false) == 0) break;
                    throw new DnsResponseTooLargeException(_options.Endpoint.Host, (int)(response.Content.Headers.ContentLength ?? -1), responseBuffer.Length);
                }
                int read = await body.ReadAsync(responseBuffer[length..], timeout.Token).ConfigureAwait(false);
                if (read == 0) break;
                length += read;
            }
            if (length < DnsHeader.Size) throw new DnsClientException($"The DNS over HTTPS server {_options.Endpoint.Host} sent an incomplete message.");
            // Restore the caller's identifier.
            query.Span[..2].CopyTo(responseBuffer.Span);
            if (!DnsMessageInfo.IsResponseTo(query.Span, responseBuffer.Span[..length]))
                throw new DnsClientException($"The DNS over HTTPS server {_options.Endpoint.Host} sent a response that does not match the query.");
            return length;
        }
        catch (OperationCanceledException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            throw new DnsTimeoutException(_options.Endpoint.ToString());
        }
        catch (HttpRequestException e)
        {
            throw new DnsClientException($"The DNS over HTTPS query to {_options.Endpoint.Host} failed: {e.Message}", e);
        }
        catch (IOException e)
        {
            throw new DnsClientException($"The DNS over HTTPS query to {_options.Endpoint.Host} failed: {e.Message}", e);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(wire);
        }
    }

    private HttpRequestMessage CreateRequest(ReadOnlyMemory<byte> wire)
    {
        HttpRequestMessage request;
        if (_options.UseGet)
        {
            string separator = string.IsNullOrEmpty(_options.Endpoint.Query) ? "?" : "&";
            request = new HttpRequestMessage(HttpMethod.Get, _options.Endpoint.AbsoluteUri + separator + "dns=" + Base64Url.EncodeToString(wire.Span));
        }
        else
        {
            request = new HttpRequestMessage(HttpMethod.Post, _options.Endpoint) { Content = new ReadOnlyMemoryContent(wire) };
            request.Content.Headers.ContentType = s_dnsMessage;
        }
        request.Version = _options.HttpVersion;
        request.VersionPolicy = _options.HttpVersionPolicy;
        request.Headers.Accept.Add(s_acceptDnsMessage);
        return request;
    }

    public ValueTask DisposeAsync()
    {
        _http.Dispose();
        return ValueTask.CompletedTask;
    }
}
