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

    /// <summary>The HTTP versions to accept. The default is HTTP/1.1 and HTTP/2.</summary>
    public HttpProtocols Protocols { get; set; } = HttpProtocols.Http1AndHttp2;

    /// <summary>Receives the server's log output. Null disables logging.</summary>
    public ILoggerProvider? LoggerProvider { get; set; }
}

/// <summary>A standalone DNS over HTTPS server on Kestrel for an <see cref="IDnsRequestHandler"/>.</summary>
public sealed class DohServer : IAsyncDisposable
{
    private readonly WebApplication _app;

    public DohServer(IDnsRequestHandler handler, DohServerOptions options)
    {
        ArgumentNullException.ThrowIfNull(handler);
        ArgumentNullException.ThrowIfNull(options);
        if (options.Endpoints.Count == 0) throw new ArgumentException("At least one endpoint is required.", nameof(options));

        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        if (options.LoggerProvider is not null) builder.Logging.AddProvider(options.LoggerProvider);
        builder.WebHost.UseKestrelCore();
        if (options.Certificate is not null) builder.WebHost.UseKestrelHttpsConfiguration();
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.AddServerHeader = false;
            kestrel.Limits.MaxRequestBodySize = DnsMessage.MaxLength;
            foreach (IPEndPoint endpoint in options.Endpoints)
            {
                kestrel.Listen(endpoint, listen =>
                {
                    if (options.Certificate is not null)
                    {
                        listen.Protocols = options.Protocols;
                        listen.UseHttps(https =>
                        {
                            https.ServerCertificate = options.Certificate;
                            if (options.CertificateChain is { Count: > 0 } chain) https.ServerCertificateChain = chain;
                        });
                    }
                    else
                    {
                        // Without TLS there is no ALPN: HTTP/2 is possible only with prior knowledge.
                        listen.Protocols = options.Protocols == HttpProtocols.Http2 ? HttpProtocols.Http2 : HttpProtocols.Http1;
                    }
                });
            }
        });
        _app = builder.Build();
        _app.MapDnsOverHttps(options.Path, handler);
    }

    /// <summary>The bound URLs after <see cref="StartAsync"/>, for example "https://127.0.0.1:8443".</summary>
    public ICollection<string> Urls => _app.Urls;

    public Task StartAsync(CancellationToken cancellationToken = default) => _app.StartAsync(cancellationToken);

    public Task StopAsync(CancellationToken cancellationToken = default) => _app.StopAsync(cancellationToken);

    public ValueTask DisposeAsync() => _app.DisposeAsync();
}
