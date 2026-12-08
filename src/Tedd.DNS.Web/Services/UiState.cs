using System.Globalization;

namespace Tedd.DNS.Web.Services;

/// <summary>
/// The time zone of the browser of one session. The server does not know it until the page has asked the browser, so
/// times show as UTC for a moment after the first load.
/// </summary>
public sealed class BrowserClock
{
    /// <summary>The offset of the local time of the browser from UTC.</summary>
    public TimeSpan Offset { get; private set; }

    /// <summary>True after the browser gave its offset.</summary>
    public bool IsKnown { get; private set; }

    /// <summary>Raised when the offset becomes known or changes.</summary>
    public event Action? Changed;

    public void Set(int offsetMinutes)
    {
        var offset = TimeSpan.FromMinutes(Math.Clamp(offsetMinutes, -14 * 60, 14 * 60));
        if (IsKnown && offset == Offset) return;
        Offset = offset;
        IsKnown = true;
        Changed?.Invoke();
    }

    public DateTimeOffset ToLocal(DateTimeOffset time) => time.ToOffset(Offset);

    /// <summary>Formats a time in the time zone of the browser.</summary>
    public string Format(DateTimeOffset time, string format = "yyyy-MM-dd HH:mm:ss") => ToLocal(time).ToString(format, CultureInfo.InvariantCulture);

    /// <summary>A short text such as "5 min ago" or "in 2 h".</summary>
    public static string Relative(DateTimeOffset time)
    {
        TimeSpan span = DateTimeOffset.UtcNow - time;
        bool future = span < TimeSpan.Zero;
        span = span.Duration();
        string text = span.TotalSeconds < 45 ? "moments" : span.TotalMinutes < 60 ? $"{Math.Max(1, (int)span.TotalMinutes)} min" : span.TotalHours < 48 ? $"{(int)span.TotalHours} h" : $"{(int)span.TotalDays} days";
        return span.TotalSeconds < 45 ? (future ? "in a moment" : "just now") : future ? "in " + text : text + " ago";
    }

    /// <summary>A short text for a duration such as "3 d 4 h" or "12 min".</summary>
    public static string Duration(TimeSpan span) =>
        span.TotalDays >= 1 ? $"{(int)span.TotalDays} d {span.Hours} h" : span.TotalHours >= 1 ? $"{(int)span.TotalHours} h {span.Minutes} min" : span.TotalMinutes >= 1 ? $"{(int)span.TotalMinutes} min" : $"{Math.Max(0, (int)span.TotalSeconds)} s";
}

/// <summary>A short message at the edge of the page.</summary>
public sealed record Toast(long Id, string Message, bool IsError);

/// <summary>The messages of one session. A page calls <see cref="Show"/> or <see cref="Error"/>; the layout shows the messages.</summary>
public sealed class ToastService
{
    private readonly List<Toast> _toasts = [];
    private long _next;

    public event Action? Changed;

    public IReadOnlyList<Toast> Current
    {
        get { lock (_toasts) return [.. _toasts]; }
    }

    public void Show(string message) => Add(message, false);
    public void Error(string message) => Add(message, true);

    private void Add(string message, bool isError)
    {
        Toast toast;
        lock (_toasts)
        {
            toast = new Toast(++_next, message, isError);
            _toasts.Add(toast);
            if (_toasts.Count > 5) _toasts.RemoveAt(0);
        }
        Changed?.Invoke();
        // An error stays longer, because the user must read what to do.
        _ = Task.Delay(isError ? 9000 : 4000).ContinueWith(_ => Dismiss(toast.Id), TaskScheduler.Default);
    }

    public void Dismiss(long id)
    {
        bool removed;
        lock (_toasts) removed = _toasts.RemoveAll(t => t.Id == id) > 0;
        if (removed) Changed?.Invoke();
    }
}
