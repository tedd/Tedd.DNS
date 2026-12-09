// @order 5000
// Built-in: refuses the requests of a client that sends more than "ratelimit.count" requests in
// "ratelimit.seconds" seconds. A count of 0 (the default) turns the limit off.
public sealed class RateLimit : DnsScript
{
    private sealed class Counter
    {
        public long Window;
        public int Count;
    }

    private readonly ConcurrentDictionary<NetAddress, Counter> _counters = new();
    private int _limit;
    private long _windowMilliseconds = 60_000;

    public override ValueTask StartupAsync(CancellationToken cancellationToken)
    {
        ReadConfig();
        Host.Timers.Add("cleanup", TimeSpan.FromMinutes(1));
        return default;
    }

    private void ReadConfig()
    {
        _limit = Math.Max(0, Host.Config.GetInt32("ratelimit.count", 0));
        _windowMilliseconds = Math.Clamp(Host.Config.GetInt32("ratelimit.seconds", 60), 1, 86_400) * 1000L;
    }

    public override ValueTask OnSyncAsync(DnsSyncEvent syncEvent, CancellationToken cancellationToken)
    {
        if (syncEvent.Token == "config") ReadConfig();
        return default;
    }

    public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
    {
        int limit = _limit;
        if (limit <= 0) return default;
        long window = Environment.TickCount64 / _windowMilliseconds;
        Counter counter = _counters.GetOrAdd(request.RemoteAddress, static _ => new Counter());
        lock (counter)
        {
            if (counter.Window != window)
            {
                counter.Window = window;
                counter.Count = 0;
            }
            if (++counter.Count <= limit) return default;
        }
        response.SetEmpty(DnsResponseCode.Refused, DnsQueryStatus.RateLimited);
        return default;
    }

    public override ValueTask OnTimerAsync(IDnsScriptTimer timer, CancellationToken cancellationToken)
    {
        // Counters of clients that sent nothing in the last two windows are removed, so the table does not grow without limit.
        long window = Environment.TickCount64 / _windowMilliseconds;
        foreach (KeyValuePair<NetAddress, Counter> pair in _counters)
            if (pair.Value.Window < window - 1) _counters.TryRemove(pair);
        return default;
    }
}
