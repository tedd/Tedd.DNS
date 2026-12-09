using System.Buffers;
using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Logging;

namespace Tedd.DNS.Server.Doh;

/// <summary>Adds a DNS over HTTPS (RFC 8484) endpoint to an ASP.NET Core application.</summary>
public static class DohEndpointExtensions
{
    private const string DnsMessageType = "application/dns-message";

    /// <summary>
    /// Maps GET and POST for DNS over HTTPS at <paramref name="pattern"/>. The requests go to the same
    /// <see cref="IDnsRequestHandler"/> that serves UDP and TCP.
    /// </summary>
    public static IEndpointConventionBuilder MapDnsOverHttps(this IEndpointRouteBuilder endpoints, string pattern, IDnsRequestHandler handler)
    {
        ArgumentNullException.ThrowIfNull(handler);
        return endpoints.MapMethods(pattern, ["GET", "POST"], context => HandleAsync(context, handler));
    }

    private static async Task HandleAsync(HttpContext http, IDnsRequestHandler handler)
    {
        byte[] request = ArrayPool<byte>.Shared.Rent(DnsMessage.MaxLength);
        byte[] response = ArrayPool<byte>.Shared.Rent(DnsMessage.MaxLength);
        try
        {
            int length;
            if (HttpMethods.IsGet(http.Request.Method))
            {
                string? encoded = http.Request.Query["dns"];
                // DecodeFromChars reports text that is not base64url as a status. TryDecodeFromChars throws for it,
                // which would make a malformed request an HTTP 500 with an error log entry.
                if (string.IsNullOrEmpty(encoded) || Base64Url.DecodeFromChars(encoded, request, out _, out length) != OperationStatus.Done)
                {
                    http.Response.StatusCode = StatusCodes.Status400BadRequest;
                    return;
                }
            }
            else
            {
                if (http.Request.ContentType is not { } contentType || !contentType.StartsWith(DnsMessageType, StringComparison.OrdinalIgnoreCase))
                {
                    http.Response.StatusCode = StatusCodes.Status415UnsupportedMediaType;
                    return;
                }
                length = 0;
                while (true)
                {
                    if (length == request.Length)
                    {
                        http.Response.StatusCode = StatusCodes.Status413PayloadTooLarge;
                        return;
                    }
                    int read = await http.Request.Body.ReadAsync(request.AsMemory(length), http.RequestAborted).ConfigureAwait(false);
                    if (read == 0) break;
                    length += read;
                }
            }
            if (length < DnsHeader.Size || (request[2] & 0x80) != 0)
            {
                http.Response.StatusCode = StatusCodes.Status400BadRequest;
                return;
            }

            ConnectionInfo connection = http.Connection;
            var context = DnsRequestContext.Create(
                new NetEndPoint(new NetAddress(connection.RemoteIpAddress ?? IPAddress.None).Unmap(), (ushort)connection.RemotePort),
                new NetEndPoint(new NetAddress(connection.LocalIpAddress ?? IPAddress.None).Unmap(), (ushort)connection.LocalPort),
                DnsTransportProtocol.Https);

            int responseLength;
            try
            {
                responseLength = await handler.HandleAsync(context, request.AsMemory(0, length), response.AsMemory(0, DnsMessage.MaxLength), http.RequestAborted).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (http.RequestAborted.IsCancellationRequested)
            {
                return;
            }
            catch (Exception e)
            {
                http.RequestServices.GetService(typeof(ILoggerFactory));
                (http.RequestServices.GetService(typeof(ILoggerFactory)) as ILoggerFactory)?.CreateLogger("Tedd.DNS.Server.Doh").LogError(e, "The DNS request handler failed.");
                responseLength = DnsResponses.WriteEmpty(request.AsSpan(0, length), response, DnsResponseCode.ServerFailure);
            }
            if (responseLength <= 0)
            {
                // The handler dropped the request. HTTP needs an answer: report that the service refused it.
                http.Response.StatusCode = StatusCodes.Status403Forbidden;
                return;
            }

            http.Response.StatusCode = StatusCodes.Status200OK;
            http.Response.ContentType = DnsMessageType;
            http.Response.ContentLength = responseLength;
            // RFC 8484 section 5.1: the HTTP freshness lifetime must not exceed the smallest TTL of the answer.
            uint ttl = DnsMessageInfo.GetMinimumTtl(response.AsSpan(0, responseLength));
            http.Response.Headers.CacheControl = ttl > 0 && DnsMessageInfo.GetResponseCode(response.AsSpan(0, responseLength)) == DnsResponseCode.NoError
                ? $"max-age={ttl}" : "no-store";
            await http.Response.Body.WriteAsync(response.AsMemory(0, responseLength), http.RequestAborted).ConfigureAwait(false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(request);
            ArrayPool<byte>.Shared.Return(response);
        }
    }
}

/// <summary>Options for <see cref="DohServer"/>.</summary>
public sealed class DohServerOptions
{
    /// <summary>The addresses and ports to listen on. The conventional port is 443.</summary>
    public List<IPEndPoint> Endpoints { get; } = [];

    /// <summary>
    /// The TLS certificate. Null serves plain HTTP, which is correct only behind a reverse proxy that terminates TLS.
    /// <see cref="DnsCertificate"/> creates a self-signed certificate.
    /// </summary>
    public X509Certificate2? Certificate { get; set; }

    /// <summary>
    /// The intermediate certificates of the issuer of <see cref="Certificate"/>, which the server sends with it. A
    /// certificate from a certificate authority needs them.
    /// </summary>
    public X509Certificate2Collection? CertificateChain { get; set; }

    /// <summary>The URI path. The default is "/dns-query".</summary>
    public string Path { get; set; } = "/dns-query";

    /// <summary>
    /// The HTTP versions to accept. The default is HTTP/1.1 and HTTP/2. Add <see cref="HttpProtocols.Http3"/> (for example
    /// <see cref="HttpProtocols.Http1AndHttp2AndHttp3"/>) for HTTP/3 over QUIC on the same port number over UDP. HTTP/3
    /// needs a <see cref="Certificate"/> and QUIC support of the platform (<see cref="DohServer.IsHttp3Supported"/>):
    /// without them the server leaves HTTP/3 out, and <see cref="DohServer.Protocols"/> and
    /// <see cref="DohServer.Http3Unavailable"/> tell it.
    /// </summary>
    public HttpProtocols Protocols { get; set; } = HttpProtocols.Http1AndHttp2;

    /// <summary>Receives the server's log output. Null disables logging.</summary>
    public ILoggerProvider? LoggerProvider { get; set; }
}

/// <summary>A standalone DNS over HTTPS server on Kestrel for an <see cref="IDnsRequestHandler"/>.</summary>
public sealed class DohServer : IAsyncDisposable
{
    private readonly WebApplication _app;

    /// <summary>
    /// True if this platform can serve and use HTTP/3: Windows 11 or Windows Server 2022 and later, or Linux and macOS
    /// with the native library libmsquic.
    /// </summary>
    public static bool IsHttp3Supported =>
        (OperatingSystem.IsWindows() || OperatingSystem.IsLinux() || OperatingSystem.IsMacOS()) && System.Net.Quic.QuicListener.IsSupported;

    public DohServer(IDnsRequestHandler handler, DohServerOptions options)
    {
        ArgumentNullException.ThrowIfNull(handler);
        ArgumentNullException.ThrowIfNull(options);
        if (options.Endpoints.Count == 0) throw new ArgumentException("At least one endpoint is required.", nameof(options));
        if ((options.Protocols & HttpProtocols.Http1AndHttp2AndHttp3) == HttpProtocols.None) throw new ArgumentException("At least one HTTP version is required.", nameof(options));

        HttpProtocols protocols = options.Protocols;
        if (protocols.HasFlag(HttpProtocols.Http3))
        {
            // HTTP/3 runs over QUIC, which always uses TLS.
            Http3Unavailable = options.Certificate is null ? "HTTP/3 needs a certificate."
                : !IsHttp3Supported ? "This system has no QUIC support (Windows 11 or Windows Server 2022 and later, or libmsquic on Linux and macOS)."
                : null;
            if (Http3Unavailable is not null)
            {
                protocols &= ~HttpProtocols.Http3;
                if (protocols == HttpProtocols.None) throw new ArgumentException($"HTTP/3 is the only HTTP version and is not available: {Http3Unavailable}", nameof(options));
            }
        }
        if (options.Certificate is null)
        {
            // Without TLS there is no ALPN: HTTP/2 is possible only with prior knowledge, so it is HTTP/2 alone or HTTP/1.1.
            protocols = protocols == HttpProtocols.Http2 ? HttpProtocols.Http2 : HttpProtocols.Http1;
        }
        Protocols = protocols;

        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        if (options.LoggerProvider is not null) builder.Logging.AddProvider(options.LoggerProvider);
        builder.WebHost.UseKestrelCore();
        if (options.Certificate is not null) builder.WebHost.UseKestrelHttpsConfiguration();
        // The slim builder has no QUIC transport; HTTP/3 needs it.
        if (protocols.HasFlag(HttpProtocols.Http3)) builder.WebHost.UseQuic();
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.AddServerHeader = false;
            kestrel.Limits.MaxRequestBodySize = DnsMessage.MaxLength;
            bool sharedPort = protocols.HasFlag(HttpProtocols.Http3) && (protocols & HttpProtocols.Http1AndHttp2) != HttpProtocols.None;
            foreach (IPEndPoint configured in options.Endpoints)
            {
                // Kestrel binds TCP and QUIC each on its own port for port 0. The header Alt-Svc announces HTTP/3 on the
                // TCP port, so both must have the same port: select one that is free for both.
                IPEndPoint endpoint = sharedPort && configured.Port == 0 ? new IPEndPoint(configured.Address, FindTcpAndUdpPort(configured.Address)) : configured;
                kestrel.Listen(endpoint, listen =>
                {
                    // With HTTP/3 and an older version, Kestrel sends the header Alt-Svc over HTTP/1.1 and HTTP/2, so
                    // that clients find HTTP/3 on the same port.
                    listen.Protocols = protocols;
                    if (options.Certificate is not null)
                    {
                        listen.UseHttps(https =>
                        {
                            https.ServerCertificate = options.Certificate;
                            if (options.CertificateChain is { Count: > 0 } chain) https.ServerCertificateChain = chain;
                        });
                    }
                });
            }
        });
        _app = builder.Build();
        _app.MapDnsOverHttps(options.Path, handler);
    }

    /// <summary>A port that is free for TCP and for UDP on <paramref name="address"/> at this moment.</summary>
    private static int FindTcpAndUdpPort(IPAddress address)
    {
        for (int attempt = 0; ; attempt++)
        {
            using var tcp = new System.Net.Sockets.Socket(address.AddressFamily, System.Net.Sockets.SocketType.Stream, System.Net.Sockets.ProtocolType.Tcp);
            tcp.Bind(new IPEndPoint(address, 0));
            int port = ((IPEndPoint)tcp.LocalEndPoint!).Port;
            try
            {
                using var udp = new System.Net.Sockets.Socket(address.AddressFamily, System.Net.Sockets.SocketType.Dgram, System.Net.Sockets.ProtocolType.Udp);
                udp.Bind(new IPEndPoint(address, port));
                return port;
            }
            catch (System.Net.Sockets.SocketException) when (attempt < 20)
            {
                // The UDP port is in use or reserved: try another port.
            }
        }
    }

    /// <summary>The HTTP versions that the server accepts: <see cref="DohServerOptions.Protocols"/> without the versions that are not available.</summary>
    public HttpProtocols Protocols { get; }

    /// <summary>Why HTTP/3 is left out although the options ask for it, or null.</summary>
    public string? Http3Unavailable { get; }

    /// <summary>The bound URLs after <see cref="StartAsync"/>, for example "https://127.0.0.1:8443".</summary>
    public ICollection<string> Urls => _app.Urls;

    public Task StartAsync(CancellationToken cancellationToken = default) => _app.StartAsync(cancellationToken);

    public Task StopAsync(CancellationToken cancellationToken = default) => _app.StopAsync(cancellationToken);

    public ValueTask DisposeAsync() => _app.DisposeAsync();
}
