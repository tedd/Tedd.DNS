namespace Tedd.DNS.Llmnr;

/// <summary>
/// Information about one incoming LLMNR request. The server reuses this object: it is valid only until the handler call completes.
/// </summary>
public sealed class LlmnrRequestContext
{
    /// <summary>The address and port of the requester.</summary>
    public NetEndPoint RemoteEndPoint { get; internal set; }

    /// <summary>The local address and port the request arrived on.</summary>
    public NetEndPoint LocalEndPoint { get; internal set; }

    /// <summary>The transport protocol: <see cref="DnsTransportProtocol.Udp"/> or <see cref="DnsTransportProtocol.Tcp"/>.</summary>
    public DnsTransportProtocol Protocol { get; internal set; }

    /// <summary>The validated LLMNR header of the request.</summary>
    public LlmnrHeader Header { get; internal set; }

    /// <summary>The server that received the request, or null in standalone tests.</summary>
    public LlmnrServer? Server { get; internal set; }

    /// <summary>Creates a context for unit tests or custom transports.</summary>
    public static LlmnrRequestContext Create(NetEndPoint remote, NetEndPoint local, DnsTransportProtocol protocol, LlmnrHeader header)
        => new() { RemoteEndPoint = remote, LocalEndPoint = local, Protocol = protocol, Header = header };
}

/// <summary>
/// Handles LLMNR requests at the raw buffer level without allocation.
/// Return 0 to stay silent (per RFC 4795, responders MUST NOT send NXDOMAIN for names they do not own).
/// </summary>
public interface ILlmnrRequestHandler
{
    /// <summary>Handles one validated LLMNR query.</summary>
    /// <param name="context">Request metadata. Valid only during the call.</param>
    /// <param name="request">The complete LLMNR query message.</param>
    /// <param name="response">The destination buffer for the LLMNR response.</param>
    /// <param name="cancellationToken">Signals a server stop.</param>
    /// <returns>The response length in octets, or 0 to send no response.</returns>
    ValueTask<int> HandleAsync(LlmnrRequestContext context, Memory<byte> request, Memory<byte> response, CancellationToken cancellationToken);
}

/// <summary>Object-model base class for LLMNR request handlers. Convenient, but allocates per request.</summary>
public abstract class LlmnrMessageHandler : ILlmnrRequestHandler
{
    public async ValueTask<int> HandleAsync(LlmnrRequestContext context, Memory<byte> request, Memory<byte> response, CancellationToken cancellationToken)
    {
        if (!DnsMessage.TryParse(request.Span, out DnsMessage? message))
            return 0;
        DnsMessage? reply = await HandleAsync(context, message, cancellationToken).ConfigureAwait(false);
        return reply is null ? 0 : reply.Write(response.Span);
    }

    /// <summary>Handles one parsed LLMNR query. Return null to stay silent.</summary>
    protected abstract ValueTask<DnsMessage?> HandleAsync(LlmnrRequestContext context, DnsMessage request, CancellationToken cancellationToken);
}

/// <summary>Delegate-based LLMNR request handler.</summary>
public sealed class DelegateLlmnrHandler : LlmnrMessageHandler
{
    private readonly Func<LlmnrRequestContext, DnsMessage, CancellationToken, ValueTask<DnsMessage?>> _handler;

    public DelegateLlmnrHandler(Func<LlmnrRequestContext, DnsMessage, CancellationToken, ValueTask<DnsMessage?>> handler)
        => _handler = handler ?? throw new ArgumentNullException(nameof(handler));

    public DelegateLlmnrHandler(Func<DnsMessage, DnsMessage?> handler)
    {
        ArgumentNullException.ThrowIfNull(handler);
        _handler = (_, request, _) => ValueTask.FromResult(handler(request));
    }

    protected override ValueTask<DnsMessage?> HandleAsync(LlmnrRequestContext context, DnsMessage request, CancellationToken cancellationToken)
        => _handler(context, request, cancellationToken);
}
