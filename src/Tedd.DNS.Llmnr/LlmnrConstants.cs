using System.Net;

namespace Tedd.DNS.Llmnr;

/// <summary>Protocol constants defined by RFC 4795 (Link-Local Multicast Name Resolution).</summary>
public static class LlmnrConstants
{
    /// <summary>The IANA-assigned UDP and TCP port for LLMNR (RFC 4795 §2).</summary>
    public const int Port = 5355;

    /// <summary>The IPv4 link-local multicast address for LLMNR: 224.0.0.252 (RFC 4795 §2).</summary>
    public static readonly IPAddress IPv4MulticastAddress = new([224, 0, 0, 252]);

    /// <summary>The IPv6 link-local multicast address for LLMNR: ff02::1:3 (RFC 4795 §2).</summary>
    public static readonly IPAddress IPv6MulticastAddress = IPAddress.Parse("ff02::1:3");

    /// <summary>The IPv4 multicast endpoint: 224.0.0.252:5355.</summary>
    public static readonly IPEndPoint IPv4MulticastEndPoint = new(IPv4MulticastAddress, Port);

    /// <summary>The IPv6 multicast endpoint: [ff02::1:3]:5355.</summary>
    public static readonly IPEndPoint IPv6MulticastEndPoint = new(IPv6MulticastAddress, Port);

    /// <summary>The recommended default TTL in seconds for LLMNR responses (RFC 4795 §2.8).</summary>
    public const uint DefaultTtl = 30;

    /// <summary>The default query timeout in milliseconds: LLMNR_TIMEOUT (RFC 4795 §7).</summary>
    public const int DefaultTimeoutMs = 1000;

    /// <summary>The maximum jitter interval in milliseconds: JITTER_INTERVAL (RFC 4795 §7).</summary>
    public const int DefaultJitterMs = 100;

    /// <summary>The default UDP receive/response buffer size in octets (RFC 4795 §2.1).</summary>
    public const int DefaultUdpBufferSize = 4096;

    /// <summary>The IPv4 TTL / IPv6 hop limit for link-local multicast packets (RFC 4795 §2.5).</summary>
    public const int MulticastHopLimit = 1;
}
