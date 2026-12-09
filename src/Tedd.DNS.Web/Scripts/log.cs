// @order 99000
// Built-in: writes each request and its response to the query log. The dashboard and the query log page of the
// web interface read this log. The configuration key "log.enabled" turns the log off for all scripts.
//
// How a script runs: the server calls OnRequestAsync of each script in the run order (the "@order" line above; a lower
// number runs first) until one script gives an answer. Then it calls OnResponseAsync of each script. This script has
// the highest order of the built-in scripts, so it sees the final response, also of a request that an earlier script
// blocked or answered.
public sealed class QueryLog : DnsScript
{
    /// <summary>Runs one time for each request, after the response is known. It only reads the response.</summary>
    public override ValueTask OnResponseAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
    {
        // The log keeps the entry in a buffer and writes it in the background, so the answer to the client is not slower.
        Host.Log.Write(request, response);
        return default;
    }
}
