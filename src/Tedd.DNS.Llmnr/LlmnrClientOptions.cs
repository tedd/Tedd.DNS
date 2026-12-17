using System.Net;
using System.Net.NetworkInformation;

namespace Tedd.DNS.Llmnr;

/// <summary>Configuration for <see cref="LlmnrClient"/>.</summary>
public sealed class LlmnrClientOptions
{
    /// <summary>Timeout per query attempt. Default is 1000 ms (RFC 4795 §7 LLMNR_TIMEOUT).</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromMilliseconds(LlmnrConstants.DefaultTimeoutMs);

    /// <summary>Maximum number of UDP query attempts before returning no answer. Default is 2 (RFC 4795 §2.7).</summary>
    public int MaxAttempts { get; set; } = 2;

    /// <summary>Send multicast queries over IPv4 (224.0.0.252:5355). Default true.</summary>
    public bool UseIPv4 { get; set; } = true;

    /// <summary>Send multicast queries over IPv6 ([ff02::1:3]:5355). Default true.</summary>
    public bool UseIPv6 { get; set; } = true;

    /// <summary>
    /// Automatically retry over TCP to the responder's unicast address when a UDP response has the TC (truncated) bit set
    /// (RFC 4795 §2.4). Default true.
    /// </summary>
    public bool EnableTcpFallback { get; set; } = true;

    /// <summary>
    /// Ignore responses with the Tentative (T=1) bit set during normal resolution (RFC 4795 §4.1). Default true.
    /// </summary>
    public bool IgnoreTentative { get; set; } = true;

    /// <summary>
    /// Optional explicit target endpoints (e.g. loopback endpoints for unit tests).
    /// When empty, queries are sent to the RFC 4795 multicast groups on active interfaces.
    /// </summary>
    public IList<IPEndPoint> TargetEndPoints { get; } = [];

    /// <summary>
    /// Optional list of network interfaces to send multicast queries on.
    /// Empty means all operational, multicast-capable, non-loopback interfaces.
    /// </summary>
    public IList<NetworkInterface> NetworkInterfaces { get; } = [];
}

/// <summary>One parsed LLMNR response received from a responder.</summary>
/// <param name="RemoteEndPoint">The unicast address and port of the responder.</param>
/// <param name="Header">The LLMNR header of the response.</param>
/// <param name="Message">The parsed DNS/LLMNR message.</param>
public sealed record LlmnrResponse(NetEndPoint RemoteEndPoint, LlmnrHeader Header, DnsMessage Message);
