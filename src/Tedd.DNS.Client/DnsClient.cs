using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.CompilerServices;

namespace Tedd.DNS.Client;

/// <summary>The address and transport of one DNS server.</summary>
/// <param name="EndPoint">The address and port.</param>
/// <param name="Protocol">UDP (with TCP fallback on truncation), TCP, or TLS.</param>
/// <param name="TlsHostName">For TLS: the name the server certificate must match. Null accepts a certificate for the IP address.</param>
public sealed record DnsServerAddress(IPEndPoint EndPoint, DnsTransportProtocol Protocol = DnsTransportProtocol.Udp, string? TlsHostName = null)
{
    /// <summary>
    /// Parses "address", "address:port", "[v6address]:port", or a URI form "udp://", "tcp://", or "tls://" followed by
    /// the address. For TLS, "#name" after the address gives the certificate name: "tls://1.1.1.1#cloudflare-dns.com".
    /// </summary>
    public static DnsServerAddress Parse(string text)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(text);
        string s = text.Trim();
        var protocol = DnsTransportProtocol.Udp;
        int scheme = s.IndexOf("://", StringComparison.Ordinal);
        if (scheme > 0)
        {
            protocol = s[..scheme].ToLowerInvariant() switch
            {
                "udp" => DnsTransportProtocol.Udp,
                "tcp" => DnsTransportProtocol.Tcp,
                "tls" or "dot" => DnsTransportProtocol.Tls,
                _ => throw new FormatException($"Unknown DNS transport '{s[..scheme]}'. Use udp, tcp, or tls."),
            };
            s = s[(scheme + 3)..];
        }
        string? tlsName = null;
        int hash = s.IndexOf('#');
        if (hash >= 0)
        {
            tlsName = s[(hash + 1)..];
            s = s[..hash];
        }
        int defaultPort = protocol == DnsTransportProtocol.Tls ? 853 : 53;
        // IPAddress.TryParse accepts "[::1]:5335" and drops the port without an error, so a bracket selects the endpoint form.
        if (!s.Contains('[') && IPAddress.TryParse(s, out IPAddress? address)) return new DnsServerAddress(new IPEndPoint(address, defaultPort), protocol, tlsName);
        if (IPEndPoint.TryParse(s, out IPEndPoint? endPoint))
            return new DnsServerAddress(s.Contains("]:") || !s.Contains('[') ? endPoint : new IPEndPoint(endPoint.Address, defaultPort), protocol, tlsName);
        throw new FormatException($"'{text}' is not a DNS server address. Use an IP address with an optional port.");
    }

    public override string ToString()
        => $"{Protocol.ToString().ToLowerInvariant()}://{EndPoint}{(TlsHostName is null ? "" : "#" + TlsHostName)}";
}

/// <summary>Options for <see cref="DnsClient"/>.</summary>
public sealed class DnsClientOptions
{
    /// <summary>The servers in order of preference.</summary>
    public List<DnsServerAddress> Servers { get; } = [];

    /// <summary>The time to wait for one UDP response before the next attempt. The default is 2 seconds.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(2);

    /// <summary>The time allowed for one TCP or TLS exchange. The default is 5 seconds.</summary>
    public TimeSpan TcpTimeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>The number of passes over the server list. The default is 2.</summary>
    public int Attempts { get; set; } = 2;

    /// <summary>Repeat a truncated UDP query over TCP. The default is true.</summary>
    public bool TcpFallback { get; set; } = true;

    /// <summary>Start each query at the next server instead of always at the first. The default is false.</summary>
    public bool RotateServers { get; set; }

    /// <summary>Try the next server when a server answers SERVFAIL or REFUSED. The default is true.</summary>
    public bool FailoverOnServerFailure { get; set; } = true;

    /// <summary>The maximum number of UDP queries in flight to one server. The default is 512.</summary>
    public int MaxConcurrentQueriesPerServer { get; set; } = 512;

    /// <summary>The maximum number of TCP or TLS connections to one server. The default is 64.</summary>
    public int MaxTcpConnectionsPerServer { get; set; } = 64;

    /// <summary>
    /// For TLS servers: verifies the server certificate in place of the default verification, for example to accept
    /// one self-signed certificate by its thumbprint. Null verifies against the system trust store.
    /// </summary>
    public RemoteCertificateValidationCallback? TlsCertificateValidationCallback { get; set; }
}

/// <summary>
/// A DNS client for one or more servers with retry, failover, and TCP fallback.
/// One instance serves any number of concurrent queries; create it once and share it.
/// </summary>
public sealed class DnsClient : IDnsClient
{
    private sealed class Upstream
    {
        public required DnsServerAddress Address;
        public UdpDnsTransport? Udp;
        public required TcpDnsTransport Tcp;
    }

    private readonly Upstream[] _upstreams;
    private int _next;

    public DnsClient(DnsClientOptions options)
    {
        Options = options ?? throw new ArgumentNullException(nameof(options));
        if (options.Servers.Count == 0) throw new ArgumentException("At least one DNS server is required.", nameof(options));
        _upstreams = options.Servers.Select(server => new Upstream
        {
            Address = server,
            Udp = server.Protocol == DnsTransportProtocol.Udp
                ? new UdpDnsTransport(server.EndPoint, options.Timeout, options.MaxConcurrentQueriesPerServer) : null,
            Tcp = new TcpDnsTransport(server.EndPoint, new TcpDnsTransportOptions
            {
                Timeout = options.TcpTimeout,
                MaxConnections = options.MaxTcpConnectionsPerServer,
                Tls = server.Protocol == DnsTransportProtocol.Tls
                    ? new SslClientAuthenticationOptions
                    {
                        TargetHost = server.TlsHostName ?? server.EndPoint.Address.ToString(),
                        RemoteCertificateValidationCallback = options.TlsCertificateValidationCallback,
                    }
                    : null,
            }),
        }).ToArray();
    }

    /// <summary>Creates a client for the given servers. See <see cref="DnsServerAddress.Parse"/> for the text format.</summary>
    public DnsClient(params string[] servers) : this(CreateOptions(servers.Select(DnsServerAddress.Parse))) { }

    public DnsClient(params IPEndPoint[] servers) : this(CreateOptions(servers.Select(e => new DnsServerAddress(e)))) { }

    public DnsClient(params IPAddress[] servers) : this(CreateOptions(servers.Select(a => new DnsServerAddress(new IPEndPoint(a, 53))))) { }

    private static DnsClientOptions CreateOptions(IEnumerable<DnsServerAddress> servers)
    {
        var options = new DnsClientOptions();
        options.Servers.AddRange(servers);
        return options;
    }

    public DnsClientOptions Options { get; }

    /// <summary>Creates a client for the DNS servers of the operating system's network configuration.</summary>
    /// <exception cref="InvalidOperationException">The system has no DNS servers configured.</exception>
    public static DnsClient CreateSystemDefault()
    {
        IPAddress[] servers = GetSystemDnsServers();
        if (servers.Length == 0) throw new InvalidOperationException("The system has no DNS servers configured.");
        return new DnsClient(servers);
    }

    /// <summary>The DNS servers of all operational network interfaces, without duplicates. Works on Windows, Linux, and macOS.</summary>
    public static IPAddress[] GetSystemDnsServers()
    {
        var result = new List<IPAddress>();
        try
        {
            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up || nic.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                foreach (IPAddress address in nic.GetIPProperties().DnsAddresses)
                {
                    // Site-local IPv6 placeholders (fec0:0:0:ffff::1 and similar) are not real servers.
                    if (address.AddressFamily == AddressFamily.InterNetworkV6 && address.IsIPv6SiteLocal) continue;
                    if (address.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6 && !result.Contains(address)) result.Add(address);
                }
            }
        }
        catch (NetworkInformationException) { }
        return result.ToArray();
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    public async ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
    {
        DnsClientException? failure = null;
        int count = _upstreams.Length;
        int first = Options.RotateServers ? (int)((uint)Interlocked.Increment(ref _next) % (uint)count) : 0;
        int attempts = Math.Max(1, Options.Attempts);
        for (int attempt = 0; attempt < attempts; attempt++)
        {
            for (int i = 0; i < count; i++)
            {
                Upstream upstream = _upstreams[(first + i) % count];
                try
                {
                    int length;
                    if (upstream.Udp is null) length = await upstream.Tcp.QueryAsync(query, responseBuffer, cancellationToken).ConfigureAwait(false);
                    else
                    {
                        length = await upstream.Udp.QueryAsync(query, responseBuffer, cancellationToken).ConfigureAwait(false);
                        if (Options.TcpFallback && (responseBuffer.Span[2] & 0x02) != 0)
                        {
                            try
                            {
                                length = await upstream.Tcp.QueryAsync(query, responseBuffer, cancellationToken).ConfigureAwait(false);
                            }
                            catch (DnsResponseTooLargeException)
                            {
                                // The complete response does not fit the caller's buffer, which is still intact:
                                // return the truncated UDP response. A forwarder passes the TC bit on to its requester.
                            }
                        }
                    }
                    bool lastChance = attempt == attempts - 1 && i == count - 1;
                    int rcode = responseBuffer.Span[3] & 0x0F;
                    if (Options.FailoverOnServerFailure && count > 1 && !lastChance && rcode is 2 or 5)
                    {
                        failure = new DnsClientException($"DNS server {upstream.Address} answered {((DnsResponseCode)rcode).ToMnemonic()}.");
                        continue;
                    }
                    return length;
                }
                catch (DnsClientException e)
                {
                    failure = e;
                }
            }
        }
        throw failure ?? new DnsClientException("The DNS query failed.");
    }

    public async ValueTask DisposeAsync()
    {
        foreach (Upstream upstream in _upstreams)
        {
            if (upstream.Udp is not null) await upstream.Udp.DisposeAsync().ConfigureAwait(false);
            await upstream.Tcp.DisposeAsync().ConfigureAwait(false);
        }
    }
}

/// <summary>
/// Tries several clients in order until one answers. Use it to combine different transports, for example
/// DNS over HTTPS first and plain UDP as the fallback.
/// </summary>
public sealed class FailoverDnsClient : IDnsClient
{
    private readonly IDnsClient[] _clients;

    public FailoverDnsClient(params IDnsClient[] clients)
    {
        if (clients is null || clients.Length == 0) throw new ArgumentException("At least one client is required.", nameof(clients));
        _clients = clients;
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    public async ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
    {
        DnsClientException? failure = null;
        foreach (IDnsClient client in _clients)
        {
            try
            {
                return await client.QueryAsync(query, responseBuffer, cancellationToken).ConfigureAwait(false);
            }
            catch (DnsClientException e)
            {
                failure = e;
            }
        }
        throw failure!;
    }

    public async ValueTask DisposeAsync()
    {
        foreach (IDnsClient client in _clients) await client.DisposeAsync().ConfigureAwait(false);
    }
}
