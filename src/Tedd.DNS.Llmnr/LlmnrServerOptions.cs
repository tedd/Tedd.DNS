using System.Net;
using System.Net.NetworkInformation;

namespace Tedd.DNS.Llmnr;

/// <summary>Configuration for <see cref="LlmnrServer"/>.</summary>
public sealed class LlmnrServerOptions
{
    /// <summary>The UDP/TCP port to bind. Default is 5355 (<see cref="LlmnrConstants.Port"/>). Use 0 for an ephemeral port in tests.</summary>
    public int Port { get; set; } = LlmnrConstants.Port;

    /// <summary>Listen on IPv4 (224.0.0.252). Default true.</summary>
    public bool EnableIPv4 { get; set; } = true;

    /// <summary>Listen on IPv6 (ff02::1:3). Default true.</summary>
    public bool EnableIPv6 { get; set; } = true;

    /// <summary>Join the RFC 4795 multicast groups on active interfaces. Set false for loopback-only tests. Default true.</summary>
    public bool JoinMulticast { get; set; } = true;

    /// <summary>
    /// Enable TCP listener for RFC 4795 §2.4 truncated-response fallback.
    /// Default false when <see cref="ListenEndPoints"/> is empty to avoid port 5355 conflicts with OS services;
    /// set true to serve TCP fallback queries.
    /// </summary>
    public bool EnableTcp { get; set; }

    /// <summary>
    /// Explicit local endpoints to bind instead of wildcard multicast listeners.
    /// Useful for binding to specific interfaces or loopback in tests.
    /// </summary>
    public IList<IPEndPoint> ListenEndPoints { get; } = [];

    /// <summary>
    /// Specific network interfaces on which to join the LLMNR multicast groups.
    /// Empty means all operational, multicast-capable, non-loopback interfaces.
    /// </summary>
    public IList<NetworkInterface> NetworkInterfaces { get; } = [];

    /// <summary>Set SO_REUSEADDR on UDP sockets so the responder can coexist with OS LLMNR services. Default true.</summary>
    public bool ReuseAddress { get; set; } = true;

    /// <summary>Maximum UDP request/response buffer size in octets. Default 4096.</summary>
    public int MaxUdpMessageSize { get; set; } = LlmnrConstants.DefaultUdpBufferSize;

    /// <summary>Maximum number of concurrent in-flight UDP requests. Default 2048.</summary>
    public int MaxConcurrentUdpRequests { get; set; } = 2048;

    /// <summary>Maximum number of concurrent TCP connections. Default 256.</summary>
    public int MaxConcurrentTcpConnections { get; set; } = 256;

    /// <summary>TCP listen backlog. Default 128.</summary>
    public int TcpBacklog { get; set; } = 128;

    /// <summary>Idle timeout for a TCP connection. Default 5 seconds.</summary>
    public TimeSpan TcpIdleTimeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>
    /// Optional passive observer invoked when an LLMNR response packet (QR=1) is received on a UDP listener.
    /// The memory is valid only for the duration of the callback.
    /// </summary>
    public Action<NetEndPoint, ReadOnlyMemory<byte>>? ResponseObserver { get; set; }

    /// <summary>Optional callback for non-fatal socket or handler errors.</summary>
    public Action<Exception, string>? ErrorHandler { get; set; }
}
