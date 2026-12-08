using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tedd.DNS.Server;

/// <summary>The transports a listen endpoint accepts.</summary>
[Flags]
public enum DnsListenProtocols
{
    None = 0,
    Udp = 1,
    Tcp = 2,
    /// <summary>DNS over TLS (RFC 7858). Needs a certificate.</summary>
    Tls = 4,
    UdpAndTcp = Udp | Tcp,
}

/// <summary>One address and port a server listens on.</summary>
public sealed class DnsListenEndpoint
{
    public DnsListenEndpoint(IPAddress address, int port = 53, DnsListenProtocols protocols = DnsListenProtocols.UdpAndTcp, X509Certificate2? certificate = null)
    {
        Address = address ?? throw new ArgumentNullException(nameof(address));
        if (port is < 0 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        if ((protocols & DnsListenProtocols.Tls) != 0 && (protocols & DnsListenProtocols.Tcp) != 0)
            throw new ArgumentException("TCP and TLS cannot share one port. Use two endpoints.", nameof(protocols));
        Port = port;
        Protocols = protocols;
        Certificate = certificate;
    }

    public IPAddress Address { get; }
    /// <summary>The port. 0 lets the operating system select a free port; read <see cref="DnsServer.LocalEndPoints"/> for the result.</summary>
    public int Port { get; }
    public DnsListenProtocols Protocols { get; }
    /// <summary>The server certificate for TLS.</summary>
    public X509Certificate2? Certificate { get; }

    /// <summary>
    /// The intermediate certificates of the issuer of <see cref="Certificate"/>, which the server sends with it. A
    /// certificate from a certificate authority needs them: a client knows the root certificate only. On Windows, .NET
    /// puts these certificates into the store "Intermediate Certification Authorities" if the system cannot build the
    /// chain without them.
    /// </summary>
    public X509Certificate2Collection? CertificateChain { get; init; }

    private SslServerAuthenticationOptions? _tlsOptions;

    /// <summary>The TLS options of this endpoint. One instance serves all connections, so the chain is built one time.</summary>
    internal SslServerAuthenticationOptions TlsOptions => _tlsOptions ??= CertificateChain is { Count: > 0 } chain && Certificate is not null
        ? new SslServerAuthenticationOptions { ServerCertificateContext = SslStreamCertificateContext.Create(Certificate, chain, offline: true) }
        : new SslServerAuthenticationOptions { ServerCertificate = Certificate };

    /// <summary>All IPv4 and IPv6 addresses.</summary>
    public static DnsListenEndpoint[] Any(int port = 53, DnsListenProtocols protocols = DnsListenProtocols.UdpAndTcp)
        => Socket.OSSupportsIPv6
            ? [new DnsListenEndpoint(IPAddress.Any, port, protocols), new DnsListenEndpoint(IPAddress.IPv6Any, port, protocols)]
            : [new DnsListenEndpoint(IPAddress.Any, port, protocols)];

    /// <summary>The IPv4 and IPv6 loopback addresses.</summary>
    public static DnsListenEndpoint[] Loopback(int port = 53, DnsListenProtocols protocols = DnsListenProtocols.UdpAndTcp)
        => Socket.OSSupportsIPv6
            ? [new DnsListenEndpoint(IPAddress.Loopback, port, protocols), new DnsListenEndpoint(IPAddress.IPv6Loopback, port, protocols)]
            : [new DnsListenEndpoint(IPAddress.Loopback, port, protocols)];

    /// <summary>
    /// All unicast addresses of one network interface. The interface is found by name, description, or identifier
    /// without regard to case, for example "eth0" or "Ethernet 2".
    /// </summary>
    /// <exception cref="ArgumentException">No interface matches.</exception>
    public static DnsListenEndpoint[] ForInterface(string interfaceName, int port = 53, DnsListenProtocols protocols = DnsListenProtocols.UdpAndTcp,
        AddressFamily family = AddressFamily.Unspecified)
    {
        foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (!string.Equals(nic.Name, interfaceName, StringComparison.OrdinalIgnoreCase)
                && !string.Equals(nic.Description, interfaceName, StringComparison.OrdinalIgnoreCase)
                && !string.Equals(nic.Id, interfaceName, StringComparison.OrdinalIgnoreCase)) continue;
            return nic.GetIPProperties().UnicastAddresses
                .Select(a => a.Address)
                .Where(a => a.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6
                            && (family == AddressFamily.Unspecified || a.AddressFamily == family))
                .Select(a => new DnsListenEndpoint(a, port, protocols))
                .ToArray();
        }
        throw new ArgumentException($"No network interface is named '{interfaceName}'. Available: {string.Join(", ", NetworkInterface.GetAllNetworkInterfaces().Select(n => n.Name))}.", nameof(interfaceName));
    }

    /// <summary>
    /// Parses "address", "address:port", "[v6address]:port", optionally after "udp://", "tcp://", or "tls://".
    /// "*" means all addresses, and "if:name" means all addresses of the interface with that name: "udp://if:eth0:53".
    /// Without a scheme the endpoint accepts UDP and TCP. A "tls://" endpoint gets <paramref name="certificate"/> and
    /// the intermediate certificates in <paramref name="certificateChain"/>.
    /// </summary>
    public static DnsListenEndpoint[] Parse(string text, X509Certificate2? certificate = null, X509Certificate2Collection? certificateChain = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(text);
        string s = text.Trim();
        var protocols = DnsListenProtocols.UdpAndTcp;
        int scheme = s.IndexOf("://", StringComparison.Ordinal);
        if (scheme > 0)
        {
            protocols = s[..scheme].ToLowerInvariant() switch
            {
                "udp" => DnsListenProtocols.Udp,
                "tcp" => DnsListenProtocols.Tcp,
                "tls" or "dot" => DnsListenProtocols.Tls,
                "dns" => DnsListenProtocols.UdpAndTcp,
                _ => throw new FormatException($"Unknown listen scheme '{s[..scheme]}'. Use udp, tcp, tls, or dns."),
            };
            s = s[(scheme + 3)..];
        }
        int defaultPort = protocols == DnsListenProtocols.Tls ? 853 : 53;
        X509Certificate2? cert = protocols == DnsListenProtocols.Tls ? certificate : null;
        X509Certificate2Collection? chain = cert is null ? null : certificateChain;

        if (s.StartsWith("if:", StringComparison.OrdinalIgnoreCase))
        {
            string name = s[3..];
            int port = defaultPort;
            int colon = name.LastIndexOf(':');
            if (colon > 0 && int.TryParse(name[(colon + 1)..], out int parsed))
            {
                port = parsed;
                name = name[..colon];
            }
            return ForInterface(name, port, protocols).Select(e => new DnsListenEndpoint(e.Address, e.Port, protocols, cert) { CertificateChain = chain }).ToArray();
        }
        if (s == "*" || s.StartsWith("*:", StringComparison.Ordinal))
        {
            int port = s.Length > 2 ? int.Parse(s[2..]) : defaultPort;
            return Any(port, protocols).Select(e => new DnsListenEndpoint(e.Address, e.Port, protocols, cert) { CertificateChain = chain }).ToArray();
        }
        // IPAddress.TryParse accepts "[::1]:5335" and drops the port without an error, so a bracket selects the endpoint form.
        if (!s.Contains('[') && IPAddress.TryParse(s, out IPAddress? address)) return [new DnsListenEndpoint(address, defaultPort, protocols, cert) { CertificateChain = chain }];
        if (IPEndPoint.TryParse(s, out IPEndPoint? endPoint))
            return [new DnsListenEndpoint(endPoint.Address, s.Contains("]:") || !s.Contains('[') ? endPoint.Port : defaultPort, protocols, cert) { CertificateChain = chain }];
        throw new FormatException($"'{text}' is not a listen endpoint. Use an IP address with an optional port, '*', or 'if:name'.");
    }

    public override string ToString() => $"{Protocols} {new IPEndPoint(Address, Port)}";
}

/// <summary>How a UDP listener treats the addresses 0.0.0.0 and ::.</summary>
public enum UdpWildcardMode
{
    /// <summary>
    /// Bind one socket for each local address at start. Responses always leave from the address the request arrived on,
    /// and the handler sees the true local address. Addresses that appear later are not served until a restart.
    /// </summary>
    SocketPerAddress,
    /// <summary>
    /// Bind one wildcard socket. Addresses that appear later are served. On a host with several addresses the operating
    /// system selects the source address of a response, and the handler sees the wildcard as the local address.
    /// </summary>
    SingleSocket,
}

/// <summary>Options for <see cref="DnsServer"/>.</summary>
public sealed class DnsServerOptions
{
    /// <summary>The addresses and ports to listen on.</summary>
    public List<DnsListenEndpoint> Endpoints { get; } = [];

    /// <summary>How a UDP listener binds 0.0.0.0 and ::. The default is one socket per address.</summary>
    public UdpWildcardMode UdpWildcardMode { get; set; } = UdpWildcardMode.SocketPerAddress;

    /// <summary>The number of concurrent receive operations on each UDP socket. The default is half the processor count, from 1 to 8.</summary>
    public int UdpReceiveLoopsPerSocket { get; set; } = Math.Clamp(Environment.ProcessorCount / 2, 1, 8);

    /// <summary>The largest UDP request the server accepts, in octets. The default is 4096.</summary>
    public int MaxUdpRequestSize { get; set; } = 4096;

    /// <summary>
    /// The largest UDP response the server sends, in octets. A requester's smaller EDNS(0) payload size takes precedence.
    /// The default 1232 avoids IP fragmentation.
    /// </summary>
    public int MaxUdpResponseSize { get; set; } = 1232;

    /// <summary>The maximum number of UDP requests in process. Requests above the limit are dropped. The default is 10 000.</summary>
    public int MaxConcurrentUdpRequests { get; set; } = 10_000;

    /// <summary>The kernel receive and send buffer size of each UDP socket, in octets. The default is 4 MiB.</summary>
    public int UdpSocketBufferSize { get; set; } = 4 * 1024 * 1024;

    /// <summary>The maximum number of open TCP and TLS connections. Connections above the limit are closed at once. The default is 1000.</summary>
    public int MaxTcpConnections { get; set; } = 1000;

    /// <summary>The time a TCP connection can stay without a request before the server closes it. The default is 10 seconds.</summary>
    public TimeSpan TcpIdleTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>The TCP listen backlog. The default is 512.</summary>
    public int TcpBacklog { get; set; } = 512;

    /// <summary>Called for errors that the server handled: handler exceptions and socket errors. Must not throw.</summary>
    public Action<Exception, string>? ErrorHandler { get; set; }
}

/// <summary>Creates and stores server certificates for DNS over TLS and DNS over HTTPS.</summary>
public static class DnsCertificate
{
    /// <summary>Creates a self-signed ECDSA P-256 certificate for server authentication.</summary>
    /// <param name="subjectName">The common name, for example "dns.example.net".</param>
    /// <param name="dnsNames">Additional subject alternative names. <paramref name="subjectName"/> is always included.</param>
    /// <param name="ipAddresses">IP addresses for the subject alternative name extension, so that clients can connect by address.</param>
    /// <param name="validity">The lifetime. The default is 825 days.</param>
    public static X509Certificate2 CreateSelfSigned(string subjectName, IEnumerable<string>? dnsNames = null, IEnumerable<IPAddress>? ipAddresses = null, TimeSpan? validity = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(subjectName);
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={subjectName}", key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(subjectName);
        foreach (string name in dnsNames ?? [])
            if (!string.Equals(name, subjectName, StringComparison.OrdinalIgnoreCase)) san.AddDnsName(name);
        foreach (IPAddress address in ipAddresses ?? []) san.AddIpAddress(address);
        request.CertificateExtensions.Add(san.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 ephemeral = request.CreateSelfSigned(now.AddDays(-1), now.Add(validity ?? TimeSpan.FromDays(825)));
        // Round trip through PKCS #12 so that the private key is usable by SslStream on Windows.
        return X509CertificateLoader.LoadPkcs12(ephemeral.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);
    }

    /// <summary>
    /// Loads a PKCS #12 certificate from <paramref name="path"/>. If the file does not exist, creates a self-signed
    /// certificate and stores it there.
    /// </summary>
    public static X509Certificate2 LoadOrCreate(string path, string? password, string subjectName, IEnumerable<string>? dnsNames = null, IEnumerable<IPAddress>? ipAddresses = null)
    {
        if (File.Exists(path)) return X509CertificateLoader.LoadPkcs12FromFile(path, password, X509KeyStorageFlags.Exportable);
        X509Certificate2 certificate = CreateSelfSigned(subjectName, dnsNames, ipAddresses);
        string? directory = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
        File.WriteAllBytes(path, certificate.Export(X509ContentType.Pfx, password));
        return certificate;
    }

    /// <summary>
    /// Reads PKCS #12 data that holds the server certificate with its private key and, optionally, the intermediate
    /// certificates of its issuer.
    /// </summary>
    /// <param name="chain">The certificates of the data that are not the server certificate. Can be empty.</param>
    /// <returns>The first certificate that has a private key.</returns>
    /// <exception cref="CryptographicException">The data is not PKCS #12, the password is wrong, or no certificate has a private key.</exception>
    public static X509Certificate2 LoadPkcs12(byte[] data, string? password, out X509Certificate2Collection chain)
    {
        ArgumentNullException.ThrowIfNull(data);
        X509Certificate2Collection all = X509CertificateLoader.LoadPkcs12Collection(data, password, X509KeyStorageFlags.Exportable);
        X509Certificate2? server = null;
        chain = [];
        foreach (X509Certificate2 certificate in all)
        {
            if (server is null && certificate.HasPrivateKey) server = certificate;
            else chain.Add(certificate);
        }
        if (server is not null) return server;
        foreach (X509Certificate2 certificate in all) certificate.Dispose();
        throw new CryptographicException("The PKCS #12 data has no certificate with a private key.");
    }

    /// <summary>Writes a certificate with its private key and its intermediate certificates as PKCS #12 data, for <see cref="LoadPkcs12"/>.</summary>
    public static byte[] ExportPkcs12(X509Certificate2 certificate, X509Certificate2Collection? chain = null, string? password = null)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        var all = new X509Certificate2Collection { certificate };
        if (chain is not null) all.AddRange(chain);
        return all.Export(X509ContentType.Pkcs12, password) ?? throw new CryptographicException("The certificate could not be exported.");
    }

    /// <summary>Loads a certificate and private key from PEM files, as certificate authorities such as Let's Encrypt issue them.</summary>
    public static X509Certificate2 LoadPem(string certificatePath, string keyPath)
    {
        using X509Certificate2 pem = X509Certificate2.CreateFromPemFile(certificatePath, keyPath);
        return X509CertificateLoader.LoadPkcs12(pem.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);
    }

    /// <summary>
    /// Loads a certificate, its private key, and the intermediate certificates from PEM files. The first certificate of
    /// <paramref name="certificatePath"/> is the server certificate; the others are its chain, as in the file
    /// "fullchain.pem" of Let's Encrypt.
    /// </summary>
    /// <param name="chain">The other certificates of the file. Can be empty.</param>
    public static X509Certificate2 LoadPem(string certificatePath, string keyPath, out X509Certificate2Collection chain)
    {
        X509Certificate2 certificate = LoadPem(certificatePath, keyPath);
        var all = new X509Certificate2Collection();
        all.ImportFromPemFile(certificatePath);
        chain = [];
        foreach (X509Certificate2 other in all)
        {
            if (other.RawDataMemory.Span.SequenceEqual(certificate.RawDataMemory.Span)) other.Dispose();
            else chain.Add(other);
        }
        return certificate;
    }
}
