using System.Diagnostics;
using System.Globalization;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Tedd.DNS.Modular;

/// <summary>Snapshot of the storage maintenance configuration, last run, and next scheduled run.</summary>
public sealed record StorageMaintenanceStatus(
    bool Supported,
    string? Description,
    StorageMaintenanceInterval Interval,
    DateTimeOffset? LastRunAt,
    long? LastDurationMs,
    string? LastNode,
    string? LastError,
    DateTimeOffset? LastErrorAt,
    DateTimeOffset? NextRunAt,
    bool IsRunning,
    string? RunningOnNode);

/// <summary>
/// Runs periodic storage maintenance (<see cref="IDnsMaintenanceStore"/>) with cluster-safe coordination via
/// <see cref="IDnsIoModule.CompareAndSetValueAsync"/> and persistent scheduling state in the store.
/// </summary>
public sealed class StorageMaintenanceRunner
{
    /// <summary>The key-value store that holds the maintenance schedule baseline, last-run metadata, and cluster claim.</summary>
    public const string StoreName = "server.maintenance";

    private const string ScheduleStartKey = "scheduleStart";
    private const string LastRunKey = "lastRun";
    private const string LastDurationKey = "lastDurationMs";
    private const string LastNodeKey = "lastNode";
    private const string LastErrorKey = "lastError";
    private const string LastErrorAtKey = "lastErrorAt";
    private const string ClaimKey = "claim";

    /// <summary>How long a cluster claim keeps other nodes from starting a concurrent maintenance run.</summary>
    public static readonly TimeSpan ClaimDuration = TimeSpan.FromHours(1);

    private readonly IDnsIoModule _io;
    private readonly string _nodeName;
    private readonly string _owner;
    private readonly ILogger _logger;
    private readonly TimeProvider _time;
    private readonly SemaphoreSlim _localLock = new(1, 1);

    public StorageMaintenanceRunner(IDnsIoModule io, string nodeName, ILogger? logger = null, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(io);
        _io = io;
        _nodeName = string.IsNullOrWhiteSpace(nodeName) ? Environment.MachineName : nodeName;
        _owner = _nodeName.Replace('|', '_') + "#" + Guid.NewGuid().ToString("N")[..8];
        _logger = logger ?? NullLogger.Instance;
        _time = timeProvider ?? TimeProvider.System;
    }

    /// <summary>True if the storage module supports maintenance.</summary>
    public bool IsSupported => _io is IDnsMaintenanceStore;

    /// <summary>Reads the current maintenance status and computes the next scheduled run time.</summary>
    public async ValueTask<StorageMaintenanceStatus> GetStatusAsync(StorageMaintenanceInterval interval, CancellationToken cancellationToken = default)
    {
        if (_io is not IDnsMaintenanceStore store)
            return new StorageMaintenanceStatus(false, null, interval, null, null, null, null, null, null, false, null);

        Dictionary<string, string> kv = await ReadStoreAsync(cancellationToken).ConfigureAwait(false);
        DateTimeOffset now = _time.GetUtcNow();
        DateTimeOffset? scheduleStart = ParseTimestamp(kv.GetValueOrDefault(ScheduleStartKey));
        DateTimeOffset? lastRun = ParseTimestamp(kv.GetValueOrDefault(LastRunKey));
        long? lastDurationMs = long.TryParse(kv.GetValueOrDefault(LastDurationKey), NumberStyles.Integer, CultureInfo.InvariantCulture, out long ms) ? ms : null;
        string? lastNode = kv.GetValueOrDefault(LastNodeKey);
        string? lastError = kv.GetValueOrDefault(LastErrorKey);
        DateTimeOffset? lastErrorAt = ParseTimestamp(kv.GetValueOrDefault(LastErrorAtKey));
        (string? claimNode, bool running) = ParseClaim(kv.GetValueOrDefault(ClaimKey), now);

        DateTimeOffset? anchor = lastRun ?? scheduleStart;
        DateTimeOffset? nextRun = interval == StorageMaintenanceInterval.Never
            ? null
            : StorageMaintenanceSchedule.NextDue(anchor ?? now, interval);

        return new StorageMaintenanceStatus(true, store.MaintenanceDescription, interval, lastRun, lastDurationMs, lastNode, lastError, lastErrorAt, nextRun, running, claimNode);
    }

    /// <summary>
    /// Checks whether maintenance is due for <paramref name="interval"/> and, if so, acquires the cluster claim and runs it.
    /// On a new store with no prior run or baseline, records the baseline timestamp and waits one interval.
    /// </summary>
    /// <returns>True if maintenance ran in this call; false if not supported, disabled, not yet due, or already running on another node.</returns>
    public async ValueTask<bool> RunIfDueAsync(StorageMaintenanceInterval interval, CancellationToken cancellationToken = default)
    {
        if (_io is not IDnsMaintenanceStore || interval == StorageMaintenanceInterval.Never) return false;

        Dictionary<string, string> kv = await ReadStoreAsync(cancellationToken).ConfigureAwait(false);
        DateTimeOffset now = _time.GetUtcNow();
        DateTimeOffset? lastRun = ParseTimestamp(kv.GetValueOrDefault(LastRunKey));
        DateTimeOffset? scheduleStart = ParseTimestamp(kv.GetValueOrDefault(ScheduleStartKey));

        if (lastRun is null && scheduleStart is null)
        {
            // First check on a brand-new store: establish the baseline so maintenance runs after one interval.
            string startValue = now.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture);
            await _io.CompareAndSetValueAsync(StoreName, ScheduleStartKey, null, startValue, cancellationToken).ConfigureAwait(false);
            return false;
        }

        DateTimeOffset? nextDue = StorageMaintenanceSchedule.NextDue((lastRun ?? scheduleStart)!.Value, interval);
        if (nextDue is null || now < nextDue.Value) return false;

        return await RunCoreAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Runs storage maintenance immediately (acquiring the cluster claim so concurrent runs do not overlap).</summary>
    /// <returns>True if maintenance ran; false if not supported or another node is already running maintenance.</returns>
    public ValueTask<bool> RunNowAsync(CancellationToken cancellationToken = default) =>
        _io is IDnsMaintenanceStore ? RunCoreAsync(cancellationToken) : ValueTask.FromResult(false);

    private async ValueTask<bool> RunCoreAsync(CancellationToken cancellationToken)
    {
        if (_io is not IDnsMaintenanceStore store) return false;
        if (!await _localLock.WaitAsync(0, cancellationToken).ConfigureAwait(false)) return false;
        try
        {
            string? held = await TryClaimAsync(cancellationToken).ConfigureAwait(false);
            if (held is null) return false;
            try
            {
                _logger.LogInformation("Starting storage maintenance on module '{Module}' ({Description}).", _io.Name, store.MaintenanceDescription);
                long started = Stopwatch.GetTimestamp();
                await store.RunMaintenanceAsync(cancellationToken).ConfigureAwait(false);
                long elapsedMs = (long)Stopwatch.GetElapsedTime(started).TotalMilliseconds;
                DateTimeOffset completedAt = _time.GetUtcNow();

                await _io.SetValuesAsync(StoreName,
                [
                    new(LastRunKey, completedAt.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture)),
                    new(LastDurationKey, elapsedMs.ToString(CultureInfo.InvariantCulture)),
                    new(LastNodeKey, _nodeName),
                ], replaceStore: false, cancellationToken).ConfigureAwait(false);
                await _io.DeleteValueAsync(StoreName, LastErrorKey, cancellationToken).ConfigureAwait(false);
                await _io.DeleteValueAsync(StoreName, LastErrorAtKey, cancellationToken).ConfigureAwait(false);

                _logger.LogInformation("Completed storage maintenance on module '{Module}' in {ElapsedMs} ms.", _io.Name, elapsedMs);
                return true;
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                _logger.LogError(e, "Storage maintenance failed on module '{Module}'.", _io.Name);
                try
                {
                    await _io.SetValuesAsync(StoreName,
                    [
                        new(LastErrorKey, e.Message),
                        new(LastErrorAtKey, _time.GetUtcNow().ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture)),
                        new(LastNodeKey, _nodeName),
                    ], replaceStore: false, CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                    // Store itself may be unavailable; error is already logged.
                }
                throw;
            }
            finally
            {
                try
                {
                    await _io.CompareAndSetValueAsync(StoreName, ClaimKey, held, null, CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                    // Claim will expire automatically after ClaimDuration.
                }
            }
        }
        finally
        {
            _localLock.Release();
        }
    }

    private async ValueTask<string?> TryClaimAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset now = _time.GetUtcNow();
        string? current = await _io.GetValueAsync(StoreName, ClaimKey, cancellationToken).ConfigureAwait(false);
        (_, bool active) = ParseClaim(current, now);
        if (active) return null;
        string value = string.Create(CultureInfo.InvariantCulture, $"{_owner}|{(now + ClaimDuration).ToUnixTimeMilliseconds()}");
        return await _io.CompareAndSetValueAsync(StoreName, ClaimKey, current, value, cancellationToken).ConfigureAwait(false) ? value : null;
    }

    private async ValueTask<Dictionary<string, string>> ReadStoreAsync(CancellationToken cancellationToken)
    {
        Dictionary<string, string> result = new(StringComparer.Ordinal);
        foreach (KeyValueEntry entry in await _io.GetKeyValuesAsync(StoreName, cancellationToken).ConfigureAwait(false))
            result[entry.Key] = entry.Value;
        return result;
    }

    private static DateTimeOffset? ParseTimestamp(string? value) =>
        long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out long ms) && ms > 0
            ? DateTimeOffset.FromUnixTimeMilliseconds(ms)
            : null;

    private static (string? Node, bool Active) ParseClaim(string? value, DateTimeOffset now)
    {
        if (string.IsNullOrEmpty(value)) return (null, false);
        int sep = value.LastIndexOf('|');
        if (sep <= 0 || !long.TryParse(value.AsSpan(sep + 1), NumberStyles.Integer, CultureInfo.InvariantCulture, out long expiresMs))
            return (null, false);
        if (DateTimeOffset.FromUnixTimeMilliseconds(expiresMs) <= now) return (null, false);
        string owner = value[..sep];
        int hash = owner.LastIndexOf('#');
        return (hash > 0 ? owner[..hash] : owner, true);
    }
}
