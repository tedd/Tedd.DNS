using Tedd.DNS.Modular;

namespace Tedd.DNS.ModularServer.Tests;

[TestClass]
public sealed class StorageMaintenanceTests
{
    private sealed class FakeTimeProvider(DateTimeOffset start) : TimeProvider
    {
        private DateTimeOffset _now = start;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now += delta;
        public void Set(DateTimeOffset time) => _now = time;
    }

    private sealed class MaintenanceIoModule : IDnsIoModule, IDnsMaintenanceStore
    {
        private readonly MemoryIoModule _inner = new();
        public int MaintenanceRuns;
        public Func<CancellationToken, ValueTask>? OnMaintenance;

        public string Name => "fake";
        public string MaintenanceDescription => "Fake maintenance.";

        public ValueTask RunMaintenanceAsync(CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref MaintenanceRuns);
            return OnMaintenance is not null ? OnMaintenance(cancellationToken) : ValueTask.CompletedTask;
        }

        public ValueTask InitializeAsync(string configuration, CancellationToken cancellationToken = default) => _inner.InitializeAsync(configuration, cancellationToken);
        public ValueTask DisposeAsync() => _inner.DisposeAsync();
        public ValueTask<IReadOnlyDictionary<string, string>> GetConfigAsync(CancellationToken cancellationToken = default) => _inner.GetConfigAsync(cancellationToken);
        public ValueTask SetConfigAsync(string key, string? value, CancellationToken cancellationToken = default) => _inner.SetConfigAsync(key, value, cancellationToken);
        public ValueTask<IReadOnlyList<DnsScriptSource>> GetScriptsAsync(CancellationToken cancellationToken = default) => _inner.GetScriptsAsync(cancellationToken);
        public ValueTask SaveScriptAsync(DnsScriptSource script, CancellationToken cancellationToken = default) => _inner.SaveScriptAsync(script, cancellationToken);
        public ValueTask<bool> DeleteScriptAsync(string name, CancellationToken cancellationToken = default) => _inner.DeleteScriptAsync(name, cancellationToken);
        public ValueTask<IReadOnlyList<string>> GetKeyValueStoresAsync(CancellationToken cancellationToken = default) => _inner.GetKeyValueStoresAsync(cancellationToken);
        public ValueTask<IReadOnlyList<KeyValueEntry>> GetKeyValuesAsync(string store, CancellationToken cancellationToken = default) => _inner.GetKeyValuesAsync(store, cancellationToken);
        public ValueTask<string?> GetValueAsync(string store, string key, CancellationToken cancellationToken = default) => _inner.GetValueAsync(store, key, cancellationToken);
        public ValueTask SetValueAsync(string store, string key, string value, CancellationToken cancellationToken = default) => _inner.SetValueAsync(store, key, value, cancellationToken);
        public ValueTask SetValuesAsync(string store, IEnumerable<KeyValuePair<string, string>> values, bool replaceStore = false, CancellationToken cancellationToken = default) => _inner.SetValuesAsync(store, values, replaceStore, cancellationToken);
        public ValueTask<bool> DeleteValueAsync(string store, string key, CancellationToken cancellationToken = default) => _inner.DeleteValueAsync(store, key, cancellationToken);
        public ValueTask<bool> CompareAndSetValueAsync(string store, string key, string? expected, string? value, CancellationToken cancellationToken = default) => _inner.CompareAndSetValueAsync(store, key, expected, value, cancellationToken);
        public ValueTask DeleteKeyValueStoreAsync(string store, CancellationToken cancellationToken = default) => _inner.DeleteKeyValueStoreAsync(store, cancellationToken);
        public ValueTask<IReadOnlyList<string>> GetListStoresAsync(CancellationToken cancellationToken = default) => _inner.GetListStoresAsync(cancellationToken);
        public ValueTask<IReadOnlyList<ListEntry>> GetListAsync(string store, CancellationToken cancellationToken = default) => _inner.GetListAsync(store, cancellationToken);
        public ValueTask<long> GetListCountAsync(string store, CancellationToken cancellationToken = default) => _inner.GetListCountAsync(store, cancellationToken);
        public ValueTask AddListValuesAsync(string store, IEnumerable<string> values, CancellationToken cancellationToken = default) => _inner.AddListValuesAsync(store, values, cancellationToken);
        public ValueTask<int> RemoveListValuesAsync(string store, IEnumerable<string> values, CancellationToken cancellationToken = default) => _inner.RemoveListValuesAsync(store, values, cancellationToken);
        public ValueTask<ListChange> ChangeListValuesAsync(string store, IEnumerable<string> remove, IEnumerable<string> add, CancellationToken cancellationToken = default) => _inner.ChangeListValuesAsync(store, remove, add, cancellationToken);
        public ValueTask ReplaceListAsync(string store, IEnumerable<string> values, CancellationToken cancellationToken = default) => _inner.ReplaceListAsync(store, values, cancellationToken);
        public ValueTask DeleteListAsync(string store, CancellationToken cancellationToken = default) => _inner.DeleteListAsync(store, cancellationToken);
        public ValueTask<IReadOnlyList<SyncToken>> GetSyncTokensAsync(CancellationToken cancellationToken = default) => _inner.GetSyncTokensAsync(cancellationToken);
        public ValueTask<long> TouchSyncTokenAsync(string name, CancellationToken cancellationToken = default) => _inner.TouchSyncTokenAsync(name, cancellationToken);
        public ValueTask AppendQueryLogAsync(long writtenAt, int recordCount, ReadOnlyMemory<byte> data, CancellationToken cancellationToken = default) => _inner.AppendQueryLogAsync(writtenAt, recordCount, data, cancellationToken);
        public IAsyncEnumerable<QueryLogBatch> ReadQueryLogAsync(long writtenAfter, CancellationToken cancellationToken = default) => _inner.ReadQueryLogAsync(writtenAfter, cancellationToken);
        public ValueTask<long> PurgeQueryLogAsync(long writtenBefore, CancellationToken cancellationToken = default) => _inner.PurgeQueryLogAsync(writtenBefore, cancellationToken);
    }

    [TestMethod]
    public void Schedule_ParsesAndComputesNextDue_ForAllIntervals()
    {
        DateTimeOffset start = new(2026, 1, 15, 10, 0, 0, TimeSpan.Zero);

        Assert.AreEqual(StorageMaintenanceInterval.Never, StorageMaintenanceSchedule.Parse("never"));
        Assert.AreEqual(StorageMaintenanceInterval.Daily, StorageMaintenanceSchedule.Parse("Daily"));
        Assert.AreEqual(StorageMaintenanceInterval.Weekly, StorageMaintenanceSchedule.Parse(" WEEKLY "));
        Assert.AreEqual(StorageMaintenanceInterval.Monthly, StorageMaintenanceSchedule.Parse("monthly"));
        Assert.AreEqual(StorageMaintenanceInterval.Yearly, StorageMaintenanceSchedule.Parse("yearly"));
        Assert.AreEqual(StorageMaintenanceInterval.Monthly, StorageMaintenanceSchedule.Parse("invalid"));
        Assert.AreEqual(StorageMaintenanceInterval.Monthly, StorageMaintenanceSchedule.Parse(null));
        Assert.IsFalse(StorageMaintenanceSchedule.TryParse("hourly", out _));

        Assert.IsNull(StorageMaintenanceSchedule.NextDue(start, StorageMaintenanceInterval.Never));
        Assert.AreEqual(start.AddDays(1), StorageMaintenanceSchedule.NextDue(start, StorageMaintenanceInterval.Daily));
        Assert.AreEqual(start.AddDays(7), StorageMaintenanceSchedule.NextDue(start, StorageMaintenanceInterval.Weekly));
        Assert.AreEqual(start.AddMonths(1), StorageMaintenanceSchedule.NextDue(start, StorageMaintenanceInterval.Monthly));
        Assert.AreEqual(start.AddYears(1), StorageMaintenanceSchedule.NextDue(start, StorageMaintenanceInterval.Yearly));
    }

    [TestMethod]
    public async Task Runner_RespectsIntervals_AndPersistsBaseline()
    {
        DateTimeOffset start = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
        FakeTimeProvider clock = new(start);
        await using MaintenanceIoModule io = new();
        StorageMaintenanceRunner runner = new(io, "node-a", timeProvider: clock);

        // First check on a brand-new store records baseline and waits one interval.
        Assert.IsFalse(await runner.RunIfDueAsync(StorageMaintenanceInterval.Monthly));
        Assert.AreEqual(0, io.MaintenanceRuns);

        // Not due after 20 days.
        clock.Set(start.AddDays(20));
        Assert.IsFalse(await runner.RunIfDueAsync(StorageMaintenanceInterval.Monthly));
        Assert.AreEqual(0, io.MaintenanceRuns);

        // Due after 1 month.
        clock.Set(start.AddMonths(1));
        Assert.IsTrue(await runner.RunIfDueAsync(StorageMaintenanceInterval.Monthly));
        Assert.AreEqual(1, io.MaintenanceRuns);

        StorageMaintenanceStatus status = await runner.GetStatusAsync(StorageMaintenanceInterval.Monthly);
        Assert.IsTrue(status.Supported);
        Assert.AreEqual("node-a", status.LastNode);
        Assert.AreEqual(start.AddMonths(1), status.LastRunAt);
        Assert.AreEqual(start.AddMonths(2), status.NextRunAt);
        Assert.IsNull(status.LastError);

        // Never interval does not run even years later, but RunNowAsync works.
        clock.Set(start.AddYears(5));
        Assert.IsFalse(await runner.RunIfDueAsync(StorageMaintenanceInterval.Never));
        Assert.AreEqual(1, io.MaintenanceRuns);
        Assert.IsTrue(await runner.RunNowAsync());
        Assert.AreEqual(2, io.MaintenanceRuns);
    }

    [TestMethod]
    public async Task Runner_ClusterClaim_PreventsConcurrentRuns()
    {
        FakeTimeProvider clock = new(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
        await using MaintenanceIoModule io = new();
        TaskCompletionSource entered = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        io.OnMaintenance = async _ =>
        {
            entered.SetResult();
            await release.Task;
        };

        StorageMaintenanceRunner node1 = new(io, "node-1", timeProvider: clock);
        StorageMaintenanceRunner node2 = new(io, "node-2", timeProvider: clock);

        Task<bool> first = node1.RunNowAsync().AsTask();
        await entered.Task;

        // While node-1 holds the claim, node-2 sees IsRunning and does not start a second run.
        StorageMaintenanceStatus status = await node2.GetStatusAsync(StorageMaintenanceInterval.Monthly);
        Assert.IsTrue(status.IsRunning);
        Assert.AreEqual("node-1", status.RunningOnNode);
        Assert.IsFalse(await node2.RunNowAsync());

        release.SetResult();
        Assert.IsTrue(await first);
        Assert.AreEqual(1, io.MaintenanceRuns);
    }

    [TestMethod]
    public async Task Runner_RecordsAndClearsErrors()
    {
        FakeTimeProvider clock = new(new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero));
        await using MaintenanceIoModule io = new();
        io.OnMaintenance = _ => throw new InvalidOperationException("disk full");
        StorageMaintenanceRunner runner = new(io, "node-a", timeProvider: clock);

        await Assert.ThrowsAsync<InvalidOperationException>(() => runner.RunNowAsync().AsTask());
        StorageMaintenanceStatus failed = await runner.GetStatusAsync(StorageMaintenanceInterval.Daily);
        Assert.AreEqual("disk full", failed.LastError);
        Assert.IsNotNull(failed.LastErrorAt);
        Assert.IsFalse(failed.IsRunning);

        io.OnMaintenance = null;
        clock.Advance(TimeSpan.FromMinutes(5));
        Assert.IsTrue(await runner.RunNowAsync());
        StorageMaintenanceStatus recovered = await runner.GetStatusAsync(StorageMaintenanceInterval.Daily);
        Assert.IsNull(recovered.LastError);
        Assert.IsNull(recovered.LastErrorAt);
        Assert.IsNotNull(recovered.LastRunAt);
    }

    [TestMethod]
    public async Task Runner_MemoryIoModule_IsNotSupported()
    {
        await using MemoryIoModule memory = new();
        StorageMaintenanceRunner runner = new(memory, "node-a");
        Assert.IsFalse(runner.IsSupported);
        Assert.IsFalse(await runner.RunIfDueAsync(StorageMaintenanceInterval.Daily));
        Assert.IsFalse(await runner.RunNowAsync());
        StorageMaintenanceStatus status = await runner.GetStatusAsync(StorageMaintenanceInterval.Monthly);
        Assert.IsFalse(status.Supported);
    }
}
