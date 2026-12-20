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
    /// <summary>Maximum number of distinct client addresses tracked across all shards (bounds memory under spoofed-IP floods).</summary>
    private const int MaxEntries = 262_144;

    /// <summary>Unmanaged per-client slot stored in open-addressed shard arrays (zero per-client heap objects or GC references).</summary>
    private struct Slot
    {
        public uint Hash; // 0 means empty.
        public NetAddress Address;
        public long Window;
        public int Count;
    }

    /// <summary>One lock-striped open-addressed partition of client counters.</summary>
    private sealed class Shard(int maxEntries)
    {
        private readonly Lock _lock = new();
        private readonly int _maxEntries = maxEntries;
        private Slot[] _slots = [];
        private int _count;
        private int _evictCursor;

        public int Increment(uint hash, NetAddress address, long window)
        {
            lock (_lock)
            {
                int len = _slots.Length;
                if (len > 0)
                {
                    int mask = len - 1;
                    int idx = (int)hash & mask;
                    while (true)
                    {
                        ref Slot s = ref _slots[idx];
                        if (s.Hash == 0) break;
                        if (s.Hash == hash && s.Address == address)
                        {
                            if (s.Window != window)
                            {
                                s.Window = window;
                                s.Count = 1;
                            }
                            else
                            {
                                s.Count++;
                            }
                            return s.Count;
                        }
                        idx = (idx + 1) & mask;
                    }
                }

                if (_count >= _maxEntries)
                {
                    // First reclaim entries from previous windows; if still full (active flood), evict a small slice.
                    RemoveOlderThanLocked(window);
                    if (_count >= _maxEntries) EvictBatchLocked();
                }

                if (_slots.Length == 0 || (_count + 1) * 10 >= _slots.Length * 7)
                    GrowLocked();

                int insertMask = _slots.Length - 1;
                int insertIdx = (int)hash & insertMask;
                while (_slots[insertIdx].Hash != 0) insertIdx = (insertIdx + 1) & insertMask;
                _slots[insertIdx] = new Slot { Hash = hash, Address = address, Window = window, Count = 1 };
                _count++;
                return 1;
            }
        }

        /// <summary>Removes all counters and gives the memory back.</summary>
        public void Clear()
        {
            lock (_lock)
            {
                _slots = [];
                _count = 0;
                _evictCursor = 0;
            }
        }

        public void Cleanup(long minWindow)
        {
            lock (_lock)
            {
                if (_count == 0) return;
                RemoveOlderThanLocked(minWindow);
                if (_count == 0 && _slots.Length > 64) _slots = [];
            }
        }

        private void RemoveOlderThanLocked(long minWindow)
        {
            int i = 0;
            while (i < _slots.Length)
            {
                if (_slots[i].Hash != 0 && _slots[i].Window < minWindow)
                {
                    RemoveAtLocked(i);
                    continue;
                }
                i++;
            }
        }

        private void EvictBatchLocked()
        {
            int target = _maxEntries - Math.Max(1, _maxEntries / 10);
            int len = _slots.Length;
            if (len == 0) return;
            int mask = len - 1;
            int idx = _evictCursor & mask;
            int scanned = 0;
            while (_count > target && scanned < len)
            {
                if (_slots[idx].Hash != 0)
                {
                    RemoveAtLocked(idx);
                    continue;
                }
                idx = (idx + 1) & mask;
                scanned++;
            }
            _evictCursor = idx;
        }

        /// <summary>Removes the slot at <paramref name="index"/> using Knuth Algorithm R backward-shift (no tombstones).</summary>
        private void RemoveAtLocked(int index)
        {
            Slot[] slots = _slots;
            int mask = slots.Length - 1;
            int hole = index;
            int scan = (hole + 1) & mask;
            while (slots[scan].Hash != 0)
            {
                int home = (int)slots[scan].Hash & mask;
                if (((hole - home) & mask) < ((scan - home) & mask))
                {
                    slots[hole] = slots[scan];
                    hole = scan;
                }
                scan = (scan + 1) & mask;
            }
            slots[hole] = default;
            _count--;
        }

        private void GrowLocked()
        {
            int newCap = _slots.Length == 0 ? 64 : _slots.Length * 2;
            var next = new Slot[newCap];
            int mask = newCap - 1;
            for (int i = 0; i < _slots.Length; i++)
            {
                uint h = _slots[i].Hash;
                if (h == 0) continue;
                int idx = (int)h & mask;
                while (next[idx].Hash != 0) idx = (idx + 1) & mask;
                next[idx] = _slots[i];
            }
            _slots = next;
        }
    }

    private readonly Shard[] _shards;
    private readonly int _shardMask;
    private int _limit;
    private long _windowMilliseconds = 60_000;
    /// <summary>The window length of the counters that the shards hold.</summary>
    private long _countedWindowMilliseconds = 60_000;

    public RateLimit()
    {
        int shardCount = Math.Clamp((int)System.Numerics.BitOperations.RoundUpToPowerOf2((uint)(Environment.ProcessorCount * 2)), 4, 64);
        int maxPerShard = Math.Max(64, MaxEntries / shardCount);
        _shards = new Shard[shardCount];
        for (int i = 0; i < shardCount; i++) _shards[i] = new Shard(maxPerShard);
        _shardMask = shardCount - 1;
    }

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
        // The number of a window is the time divided by the window length. After a new length, the counters have numbers
        // of the old length: a counter of a client that sends no more requests can have a number that the cleanup never
        // sees as old. All counters leave; each client starts a new count, as it does in each new window.
        if (_windowMilliseconds != _countedWindowMilliseconds)
        {
            _countedWindowMilliseconds = _windowMilliseconds;
            foreach (Shard shard in _shards) shard.Clear();
        }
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
        NetAddress address = request.RemoteAddress;
        uint hash = HashAddress(address);
        if (_shards[(int)(hash >> 24) & _shardMask].Increment(hash, address, window) <= limit) return default;
        response.SetEmpty(DnsResponseCode.Refused, DnsQueryStatus.RateLimited);
        return default;
    }

    /// <summary>Runs each minute (the timer "cleanup" that StartupAsync adds).</summary>
    public override ValueTask OnTimerAsync(IDnsScriptTimer timer, CancellationToken cancellationToken)
    {
        // Counters of clients that sent nothing in the last two windows are removed.
        long minWindow = Environment.TickCount64 / _windowMilliseconds - 1;
        foreach (Shard shard in _shards) shard.Cleanup(minWindow);
        return default;
    }

    private static uint HashAddress(NetAddress address)
    {
        uint h = (uint)address.GetHashCode();
        h ^= h >> 16;
        h *= 0x7FEB352Du;
        h ^= h >> 15;
        h *= 0x846CA68Bu;
        h ^= h >> 16;
        return h == 0 ? 1u : h;
    }
}
