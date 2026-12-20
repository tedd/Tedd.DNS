namespace Tedd.DNS.Modular;

/// <summary>
/// Waits of any length. One call of the runtime (<see cref="SemaphoreSlim.WaitAsync(TimeSpan)"/>,
/// <see cref="Task.Delay(TimeSpan)"/>, <see cref="Timer"/>) takes at most 49.7 days and fails for more (measured on
/// .NET 10), so these methods wait in steps until the time is over. An interval of a setting therefore has no limit
/// below the range of its number.
/// </summary>
internal static class LongWait
{
    /// <summary>
    /// The longest step in milliseconds. The interval is read again after each step, so a change of a setting applies
    /// in this time and not at the end of a long wait.
    /// </summary>
    public const int StepMilliseconds = 30_000;

    /// <summary>The longest step of a script timer in milliseconds (24.8 days): less than one <see cref="Timer"/> call takes.</summary>
    public const long MaxTimerMilliseconds = int.MaxValue;

    /// <summary>Waits for the signal, at most for the interval.</summary>
    /// <param name="interval">The time to wait. It is read again after each step: a new value counts from the start of the wait.</param>
    /// <returns>True if the signal came, false if the time is over.</returns>
    public static async Task<bool> WaitAsync(SemaphoreSlim signal, Func<TimeSpan> interval, CancellationToken cancellationToken, int stepMilliseconds = StepMilliseconds)
    {
        long start = Environment.TickCount64;
        while (true)
        {
            long left = TimeLeft(start, interval());
            if (left <= 0) return false;
            if (await signal.WaitAsync((int)Math.Min(left, stepMilliseconds), cancellationToken).ConfigureAwait(false)) return true;
        }
    }

    /// <summary>Waits for the interval.</summary>
    /// <param name="interval">The time to wait. It is read again after each step: a new value counts from the start of the wait.</param>
    public static async Task DelayAsync(Func<TimeSpan> interval, CancellationToken cancellationToken, int stepMilliseconds = StepMilliseconds)
    {
        long start = Environment.TickCount64;
        while (true)
        {
            long left = TimeLeft(start, interval());
            if (left <= 0) return;
            await Task.Delay((int)Math.Min(left, stepMilliseconds), cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>The milliseconds from now to the end of an interval that started at <paramref name="start"/> (<see cref="Environment.TickCount64"/>).</summary>
    private static long TimeLeft(long start, TimeSpan interval)
    {
        // Whole milliseconds, up: a wait is never shorter than the interval. The largest TimeSpan has 9.2e14 ms, so the sum fits.
        long milliseconds = (long)Math.Ceiling(Math.Max(0, interval.TotalMilliseconds));
        return start + milliseconds - Environment.TickCount64;
    }
}
