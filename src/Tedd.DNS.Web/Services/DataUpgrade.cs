using System.Globalization;
using Tedd.DNS.Modular;
using Tedd.DNS.Web.Data;

namespace Tedd.DNS.Web.Services;

/// <summary>One step of the database update.</summary>
/// <param name="Version">The data version after the step.</param>
/// <param name="Title">A short name of the step.</param>
/// <param name="Description">What the step changes, for the page that asks for the update.</param>
public sealed record DataUpgradeStep(int Version, string Title, string Description);

/// <summary>
/// The version of the stored data, and the steps that bring the data of an older version to the version of this program.
/// The version is in the key-value store <see cref="Store"/>, so all servers of a cluster see the same value.
/// </summary>
/// <remarks>
/// <para>A new store gets the current version at the first start: it has no old data. A store with users and without a
/// version comes from a version before this service, which is version 0.</para>
/// <para>The program operates on data that is not updated: each step only does what the program would otherwise do
/// later, or does it better. An administrator starts the update on the page /upgrade; the page opens after the sign-in
/// while steps are pending. Each step can run again without harm, and the version is written after each step, so an
/// update that stops in the middle continues at the step that did not end.</para>
/// </remarks>
public sealed class DataUpgradeService(IDnsIoModule io, UserDirectory users, StoreWatcher watcher, SubscribedListService listService, ILogger<DataUpgradeService> logger, StorageStatus? storage = null) : IHostedService
{
    /// <summary>The key-value store of the version.</summary>
    public const string Store = "ui.meta";
    /// <summary>The key of the version in <see cref="Store"/>.</summary>
    public const string VersionKey = "dataVersion";

    /// <summary>The steps, in the order of their versions.</summary>
    public static IReadOnlyList<DataUpgradeStep> Steps { get; } =
    [
        new(1, "An interval for each list",
            "Each subscribed list gets its own download interval. Lists from an older version get the former global interval (the setting lists.updateHours, default 7 days). Until this step, such lists use the default interval of 7 days."),
        new(2, "A new reader for the subscribed lists",
            "Each list gets a syntax: hosts file, filter list (Adblock Plus, AdGuard), one entry for each line, or a custom regular expression. The default is to detect the syntax at each download. The step downloads again each list that is turned on and reads it with the new reader. Differences: the names after the address of a hosts line are all entries, not only the first one; on a block list, the exception rules \"@@||name^\" of a filter list are not entries any more, and filter rules with modifiers other than \"$important\" are ignored, as AdGuard does. A list that cannot be downloaded keeps its entries and is tried again on its schedule; the step does not wait for it."),
    ];

    /// <summary>The version of the data that this program writes.</summary>
    public static int CurrentVersion => Steps[^1].Version;

    private readonly SemaphoreSlim _lock = new(1, 1);
    private volatile int _stored = -1;

    /// <summary>The version in the store. -1 before the first read.</summary>
    public int StoredVersion => _stored;

    /// <summary>True if the store has data of an older version.</summary>
    public bool IsPending => _stored >= 0 && _stored < CurrentVersion;

    /// <summary>True if the store has data of a newer version than this program: a server of the cluster runs a newer program.</summary>
    public bool IsNewer => _stored > CurrentVersion;

    /// <summary>The steps that the update will run.</summary>
    public IReadOnlyList<DataUpgradeStep> PendingSteps => [.. Steps.Where(step => step.Version > _stored)];

    /// <summary>True while this process runs the update.</summary>
    public bool IsRunning { get; private set; }

    /// <summary>Raised when <see cref="StoredVersion"/> changed, in this process or by another server.</summary>
    public event Action? Changed;

    private static int Parse(string? value) => int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out int version) ? version : 0;

    /// <summary>Reads the version from the store.</summary>
    public async Task RefreshAsync(CancellationToken cancellationToken = default)
    {
        int old = _stored;
        _stored = Parse(await io.GetValueAsync(Store, VersionKey, cancellationToken));
        if (old != _stored) Changed?.Invoke();
    }

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        if (storage is { IsAvailable: false }) return;
        watcher.Changed += OnStoreChanged;
        try
        {
            if (await io.GetValueAsync(Store, VersionKey, cancellationToken) is null && await users.CountAsync(cancellationToken) == 0)
            {
                // A new store: no data of an older version. If two servers start at the same time, one write is enough.
                await io.CompareAndSetValueAsync(Store, VersionKey, null, CurrentVersion.ToString(CultureInfo.InvariantCulture), cancellationToken);
            }
            await RefreshAsync(cancellationToken);
            if (IsPending) logger.LogWarning("The database has data version {Stored}; this program uses version {Current}. An administrator must start the update on the page /upgrade.", _stored, CurrentVersion);
            else if (IsNewer) logger.LogWarning("The database has data version {Stored}, which is newer than the version of this program ({Current}). Update this server to the program version of the other servers.", _stored, CurrentVersion);
        }
        catch (Exception e)
        {
            // The program works without the version; the page asks when the store can be read again.
            logger.LogError(e, "The data version could not be read.");
        }
    }

    public Task StopAsync(CancellationToken cancellationToken)
    {
        watcher.Changed -= OnStoreChanged;
        return Task.CompletedTask;
    }

    private void OnStoreChanged(string token)
    {
        if (token != DnsSyncTokens.ForKeyValue(Store)) return;
        _ = Task.Run(async () =>
        {
            try
            {
                await RefreshAsync();
            }
            catch (Exception e)
            {
                logger.LogWarning("The data version could not be read: {Reason}", e.Message);
            }
        });
    }

    /// <summary>Runs the pending steps in order. Each step writes the version when it ends.</summary>
    /// <param name="progress">Receives a text at the start of each step and for each part of a step.</param>
    /// <returns>False if the update runs in this process already.</returns>
    public async Task<bool> RunAsync(IProgress<string>? progress = null, CancellationToken cancellationToken = default)
    {
        if (!await _lock.WaitAsync(0, cancellationToken)) return false;
        IsRunning = true;
        try
        {
            await RefreshAsync(cancellationToken);
            foreach (DataUpgradeStep step in Steps)
            {
                if (step.Version <= _stored) continue;
                progress?.Report($"Step {step.Version}: {step.Title}");
                logger.LogInformation("Database update: step {Version}, {Title}.", step.Version, step.Title);
                await RunStepAsync(step.Version, progress, cancellationToken);
                await WriteVersionAsync(step.Version, cancellationToken);
            }
            progress?.Report($"The database has version {_stored}.");
            return true;
        }
        finally
        {
            IsRunning = false;
            _lock.Release();
        }
    }

    private async Task RunStepAsync(int version, IProgress<string>? progress, CancellationToken cancellationToken)
    {
        switch (version)
        {
            case 1:
                int changed = await listService.ApplyLegacyIntervalAsync(cancellationToken);
                progress?.Report(changed == 0 ? "No list needed an interval." : $"{changed:N0} {(changed == 1 ? "list got" : "lists got")} the former global interval.");
                break;
            case 2:
                // The update of the lists waits for an update that runs at this time (the automatic one, for example).
                while (!await listService.UpdateAsync(null, new SynchronousProgress<SubscribedListProgress>(p =>
                       {
                           if (p.IsDone) progress?.Report($"{p.Address}: {p.Message}");
                       }), cancellationToken))
                {
                    progress?.Report("An update of the lists runs at this time. The step waits for its end.");
                    await Task.Delay(TimeSpan.FromSeconds(2), cancellationToken);
                }
                break;
        }
    }

    /// <summary>Writes the version if it is still the version that this process read: a version that another server wrote in the meantime stays.</summary>
    private async Task WriteVersionAsync(int version, CancellationToken cancellationToken)
    {
        string? current = await io.GetValueAsync(Store, VersionKey, cancellationToken);
        if (Parse(current) < version)
            await io.CompareAndSetValueAsync(Store, VersionKey, current, version.ToString(CultureInfo.InvariantCulture), cancellationToken);
        await RefreshAsync(cancellationToken);
    }

    private sealed class SynchronousProgress<T>(Action<T> action) : IProgress<T>
    {
        public void Report(T value) => action(value);
    }
}

/// <summary>The choice "later" on the page of the database update: a cookie for the browser session.</summary>
public static class UpgradeLater
{
    public const string Cookie = "tedd-dns-upgrade-later";

    /// <summary>
    /// A return address that stays on this site: a path that starts with one "/", in the form "~/…" that the redirect
    /// resolves under the base path. Any other value gives the dashboard.
    /// </summary>
    public static string SafeReturnUrl(string? returnUrl) =>
        returnUrl is { Length: > 0 } url && url[0] == '/' && (url.Length == 1 || url[1] is not ('/' or '\\')) && url.IndexOf('\\') < 0 && !url.Contains("://", StringComparison.Ordinal) ? "~" + url : "~/";
}
