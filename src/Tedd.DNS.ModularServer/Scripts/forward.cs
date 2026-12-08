// The default script of a new store: forward every request to the upstream servers and log it.
// Upstream servers: configuration key "server.upstreams".
public sealed class Forward : DnsScript
{
    public override async ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
    {
        if (request.Header.OpCode != DnsOpCode.Query || !request.HasQuestion)
        {
            response.SetEmpty(DnsResponseCode.NotImplemented, DnsQueryStatus.Refused);
            return;
        }
        await response.ForwardAsync(Host.Client, cancellationToken: cancellationToken);
    }

    public override ValueTask OnResponseAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
    {
        Host.Log.Write(request, response);
        return default;
    }
}
