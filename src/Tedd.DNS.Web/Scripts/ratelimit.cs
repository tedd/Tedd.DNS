// @order 5000
// Built-in: refuses the requests of a client that sends more than "ratelimit.count" requests in
// "ratelimit.seconds" seconds. A count of 0 (the default) turns the limit off.
//
// Settings (page Settings > DNS of the web interface):
//   ratelimit.count    the maximum number of requests of one client address in one window; 0 = no limit (default 0).
//   ratelimit.seconds  the length of a window in seconds, 1 to 86400 (default 60).
// The script has the lowest order of the built-in scripts, so a refused request costs no work in the later scripts.
// A refused request gets the response code REFUSED and the status "RateLimited" in the query log.
//
// The windows are fixed: they start at multiples of the window length on the clock of the server, not at the first
// request of a client. A client can therefore send up to two times the count in a short time across the end of a window.
public sealed class RateLimit : DnsScript
{
    /// <summary>The count of one client address in the current window.</summary>
    private sealed class Counter
    {
        /// <summary>The number of the window that Count belongs to.</summary>
        public long Window;
        /// <summary>The number of requests in that window.</summary>
        public int Count;
    }

    // One counter for each client address. Many requests run at the same time, so the table is a concurrent dictionary.
    private readonly ConcurrentDictionary<NetAddress, Counter> _counters = new();
    private int _limit;
    private long _windowMilliseconds = 60_000;

    /// <summary>Runs one time when the script is loaded: reads the settings and starts the cleanup timer.</summary>
    public override ValueTask StartupAsync(CancellationToken cancellationToken)
    {
        ReadConfig();
        Host.Timers.Add("cleanup", TimeSpan.FromMinutes(1));
        return default;
    }

    /// <summary>Reads the settings. A value out of range is clamped to the nearest valid value.</summary>
    private void ReadConfig()
    {
        _limit = Math.Max(0, Host.Config.GetInt32("ratelimit.count", 0));
        _windowMilliseconds = Math.Clamp(Host.Config.GetInt32("ratelimit.seconds", 60), 1, 86_400) * 1000L;
    }

    /// <summary>Runs when data changes. The token "config" means that a setting changed.</summary>
    public override ValueTask OnSyncAsync(DnsSyncEvent syncEvent, CancellationToken cancellationToken)
    {
        if (syncEvent.Token == "config") ReadConfig();
        return default;
    }

    /// <summary>
    /// Runs for each request. Below the limit the script returns without an answer, and the next script gets the request.
    /// Above the limit the script answers REFUSED, and no later script sees the request.
    /// </summary>
    public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
    {
        int limit = _limit;
        if (limit <= 0) return default;
        // The number of the current window: the time since the start of the system, divided by the window length.
        long window = Environment.TickCount64 / _windowMilliseconds;
        Counter counter = _counters.GetOrAdd(request.RemoteAddress, static _ => new Counter());
        // Two requests of the same client can arrive at the same time; the lock makes the count exact.
        lock (counter)
        {
            // A new window starts the count again at 0.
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

    /// <summary>Runs each minute (the timer "cleanup" that StartupAsync adds).</summary>
    public override ValueTask OnTimerAsync(IDnsScriptTimer timer, CancellationToken cancellationToken)
    {
        // Counters of clients that sent nothing in the last two windows are removed, so the table does not grow without limit.
        long window = Environment.TickCount64 / _windowMilliseconds;
        foreach (KeyValuePair<NetAddress, Counter> pair in _counters)
            if (pair.Value.Window < window - 1) _counters.TryRemove(pair);
        return default;
    }
}
