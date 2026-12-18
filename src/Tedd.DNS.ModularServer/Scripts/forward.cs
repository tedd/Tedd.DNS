// The default script of a new store: forward every request to the upstream servers and log it.
// Upstream servers: configuration key "server.upstreams".
public sealed class Forward : DnsScript
{
    public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
    {
        if (request.Header.OpCode != DnsOpCode.Query || !request.HasQuestion)
        {
            response.SetEmpty(DnsResponseCode.NotImplemented, DnsQueryStatus.Refused);
            return default;
        }
        ValueTask<bool> forward = response.ForwardAsync(Host.Client, cancellationToken: cancellationToken);
        if (forward.IsCompletedSuccessfully)
        {
            _ = forward.Result;
            return default;
        }
        return AwaitForwardAsync(forward);
    }

    [System.Runtime.CompilerServices.AsyncMethodBuilder(typeof(System.Runtime.CompilerServices.PoolingAsyncValueTaskMethodBuilder))]
    private static async ValueTask AwaitForwardAsync(ValueTask<bool> forward) => await forward.ConfigureAwait(false);

    public override ValueTask OnResponseAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
    {
        Host.Log.Write(request, response);
        return default;
    }
}
