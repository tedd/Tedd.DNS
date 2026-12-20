// The default script of a new store: send every request to Host.Client and log it. Host.Client resolves from the root
// servers (configuration key "server.resolution" = "recursive", the default) or sends to the upstream servers
// ("forward", configuration key "server.upstreams").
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
