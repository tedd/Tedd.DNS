using Microsoft.AspNetCore.Components;
using Tedd.DNS.Web.Services;

namespace Tedd.DNS.Web.Components.Pages.SettingsPages;

/// <summary>
/// The common part of the settings pages: the forms of the page follow the store when another administrator or
/// another server changes a value, the times follow the time zone of the browser, and a save shows its result.
/// </summary>
public abstract class SettingsPageBase : ComponentBase, IDisposable
{
    private readonly List<SettingsDraft> _drafts = [];
    private Timer? _timer;
    private bool _saving;

    [Inject] protected SettingsService Settings { get; set; } = default!;
    [Inject] protected ToastService Toasts { get; set; } = default!;
    [Inject] protected BrowserClock Clock { get; set; } = default!;

    /// <summary>True while a save or another action of the page runs. The buttons of the page are off then.</summary>
    protected bool Busy { get; private set; }

    protected override void OnInitialized()
    {
        Settings.Changed += OnSettingsChanged;
        Clock.Changed += OnClockChanged;
    }

    /// <summary>Makes a form whose fields follow the store.</summary>
    protected SettingsDraft NewDraft()
    {
        var draft = new SettingsDraft(Settings);
        _drafts.Add(draft);
        return draft;
    }

    /// <summary>Called after the forms took new stored values. A page with an editor that is built from a field (a list, rows) builds it again here.</summary>
    protected virtual void OnStoredValuesChanged() { }

    /// <summary>Called on the render thread at each tick of the timer that <see cref="StartTimer"/> started.</summary>
    /// <returns>True if the page must render.</returns>
    protected virtual bool OnTick() => true;

    /// <summary>Renders the page at an interval, for values that change without an event (counters, a countdown).</summary>
    protected void StartTimer(TimeSpan interval) => _timer ??= new Timer(_ => _ = InvokeAsync(() =>
    {
        if (OnTick()) StateHasChanged();
    }), null, interval, interval);

    // SettingsService raises the event on the thread of the writer, and one time for each key of a save.
    private void OnSettingsChanged() => _ = InvokeAsync(() =>
    {
        if (_saving) return;
        RefreshDrafts();
        StateHasChanged();
    });

    private void OnClockChanged() => _ = InvokeAsync(StateHasChanged);

    private void RefreshDrafts()
    {
        foreach (SettingsDraft draft in _drafts) draft.Refresh();
        OnStoredValuesChanged();
    }

    /// <summary>Stores the edits of a form and shows the result as a toast.</summary>
    /// <returns>True if all values were stored.</returns>
    protected Task<bool> SaveAsync(SettingsDraft draft, string message) => RunAsync(() => draft.SaveAsync(), message, "The settings were not saved");

    /// <summary>Runs an action that writes settings. The page does not follow the store until the action ends, so a save of several keys is seen as one change.</summary>
    /// <param name="message">The toast after success. Null shows none.</param>
    /// <param name="failure">The start of the toast after a failure; the reason follows it.</param>
    protected async Task<bool> RunAsync(Func<Task> action, string? message, string failure)
    {
        if (Busy) return false;
        Busy = _saving = true;
        try
        {
            await action();
            if (message is not null) Toasts.Show(message);
            return true;
        }
        catch (Exception e)
        {
            Toasts.Error($"{failure}: {e.Message}");
            return false;
        }
        finally
        {
            Busy = _saving = false;
            RefreshDrafts();
        }
    }

    /// <summary>Removes the edits of a form.</summary>
    protected void Discard(SettingsDraft draft)
    {
        draft.Discard();
        OnStoredValuesChanged();
    }

    protected virtual void Dispose(bool disposing)
    {
        if (!disposing) return;
        Settings.Changed -= OnSettingsChanged;
        Clock.Changed -= OnClockChanged;
        _timer?.Dispose();
    }

    public void Dispose()
    {
        Dispose(true);
        GC.SuppressFinalize(this);
    }
}
