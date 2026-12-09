// @order 99000
// Built-in: writes each request and its response to the query log. The dashboard and the query log page of the
// web interface read this log. The configuration key "log.enabled" turns the log off for all scripts.
public sealed class QueryLog : DnsScript
{
    public override ValueTask OnResponseAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
    {
        Host.Log.Write(request, response);
        return default;
    }
}
