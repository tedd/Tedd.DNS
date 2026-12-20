using System.Diagnostics;

namespace Tedd.DNS.ModularServer.Tests;

/// <summary>
/// Intervals of settings have no upper limit below the range of their number. One call of the runtime (a semaphore,
/// a delay, a timer) waits at most 49.7 days and fails for more, so the server waits in steps.
/// </summary>
[TestClass]
public sealed class LongWaitTests
{
    /// <summary>The largest interval of a setting: 2147483647 seconds, about 68 years.</summary>
    private static readonly TimeSpan Largest = TimeSpan.FromSeconds(int.MaxValue);

    [TestMethod]
    [DataRow(2_419_200, DisplayName = "4 weeks")]
    [DataRow(int.MaxValue, DisplayName = "the largest number of seconds")]
    public async Task WaitAsync_TakesALongInterval_AndEndsAtTheSignal(int seconds)
    {
        using var signal = new SemaphoreSlim(0);
        Task<bool> wait = LongWait.WaitAsync(signal, () => TimeSpan.FromSeconds(seconds), CancellationToken.None);
        await Task.Delay(50);
        Assert.IsFalse(wait.IsCompleted, wait.Exception?.ToString());
        signal.Release();
        Assert.IsTrue(await wait.WaitAsync(TimeSpan.FromSeconds(10)));
    }

    [TestMethod]
    public async Task WaitAsync_WaitsTheIntervalInSteps()
    {
        using var signal = new SemaphoreSlim(0);
        var watch = Stopwatch.StartNew();
        Assert.IsFalse(await LongWait.WaitAsync(signal, () => TimeSpan.FromMilliseconds(300), CancellationToken.None, stepMilliseconds: 20));
        // The clock of the wait has steps of about 16 ms.
        Assert.IsGreaterThanOrEqualTo(250L, watch.ElapsedMilliseconds, "The wait continues after a step, to the end of the interval.");
    }

    [TestMethod]
    public async Task WaitAsync_AShorterIntervalAppliesDuringALongWait()
    {
        using var signal = new SemaphoreSlim(0);
        TimeSpan interval = Largest;
        Task<bool> wait = LongWait.WaitAsync(signal, () => interval, CancellationToken.None, stepMilliseconds: 20);
        await Task.Delay(60);
        Assert.IsFalse(wait.IsCompleted, wait.Exception?.ToString());
        // The setting changes from 68 years to 100 ms: the wait ends, without a signal and without a restart.
        interval = TimeSpan.FromMilliseconds(100);
        Assert.IsFalse(await wait.WaitAsync(TimeSpan.FromSeconds(10)));
    }

    [TestMethod]
    public async Task WaitAsync_EndsAtTheStopOfTheServer()
    {
        using var signal = new SemaphoreSlim(0);
        using var stop = new CancellationTokenSource();
        Task<bool> wait = LongWait.WaitAsync(signal, () => Largest, stop.Token);
        stop.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(() => wait.WaitAsync(TimeSpan.FromSeconds(10)));
    }

    [TestMethod]
    public async Task DelayAsync_TakesTheLargestInterval_AndAShorterIntervalApplies()
    {
        TimeSpan interval = Largest;
        Task delay = LongWait.DelayAsync(() => interval, CancellationToken.None, stepMilliseconds: 20);
        await Task.Delay(60);
        Assert.IsFalse(delay.IsCompleted, delay.Exception?.ToString());
        interval = TimeSpan.FromMilliseconds(100);
        await delay.WaitAsync(TimeSpan.FromSeconds(10));

        using var stop = new CancellationTokenSource();
        Task stopped = LongWait.DelayAsync(() => Largest, stop.Token);
        stop.Cancel();
        await Assert.ThrowsAsync<OperationCanceledException>(() => stopped.WaitAsync(TimeSpan.FromSeconds(10)));
    }

    [TestMethod]
    public async Task DelayAsync_WaitsTheIntervalInSteps()
    {
        var watch = Stopwatch.StartNew();
        await LongWait.DelayAsync(() => TimeSpan.FromMilliseconds(300), CancellationToken.None, stepMilliseconds: 20);
        Assert.IsGreaterThanOrEqualTo(250L, watch.ElapsedMilliseconds);
    }

    [TestMethod]
    public async Task AScriptTimer_TakesAnIntervalOfAnyLength()
    {
        // Before, an interval above 49.7 days made the timer of the runtime throw, and the script did not start.
        (ModularDnsServer server, MemoryIoModule io) = await TestHost.StartAsync(("timers", """
            public sealed class T : DnsScript
            {
                public override ValueTask StartupAsync(CancellationToken cancellationToken)
                {
                    Host.Timers.Add("weeks", TimeSpan.FromDays(28));
                    Host.Timers.Add("years", TimeSpan.FromSeconds(int.MaxValue));
                    Host.Timers.Add("largest", TimeSpan.MaxValue);
                    Host.Timers.Add("short", TimeSpan.FromMilliseconds(20));
                    return default;
                }

                public override ValueTask OnTimerAsync(IDnsScriptTimer timer, CancellationToken cancellationToken)
                {
                    Host.Shared.AddOrUpdate(timer.Name, 1, (_, old) => (int)old + 1);
                    return default;
                }
            }
            """, 100));
        try
        {
            TestHost.AssertAllLoaded(server);
            var shared = TestHost.Shared(server);
            await TestHost.WaitForAsync(() => shared.TryGetValue("short", out object? count) && (int)count >= 5);
            Assert.IsFalse(shared.ContainsKey("weeks"));
            Assert.IsFalse(shared.ContainsKey("years"));
            Assert.IsFalse(shared.ContainsKey("largest"));
            Assert.AreEqual(0, server.GetStatistics().ScriptErrors);
        }
        finally
        {
            await server.DisposeAsync();
            await io.DisposeAsync();
        }
    }

    [TestMethod]
    public async Task TheLogFlushInterval_HasNoUpperLimit_AndAShorterValueAppliesAtOnce()
    {
        var io = new MemoryIoModule();
        await io.SetConfigAsync(DnsConfigKeys.LogFlushSeconds, int.MaxValue.ToString());
        await io.SaveScriptAsync(new DnsScriptSource("log", """
            public sealed class L : DnsScript
            {
                public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
                {
                    response.SetAddress(IPAddress.Parse("10.9.9.9"));
                    Host.Log.Write(request, response);
                    return default;
                }
            }
            """));
        ModularDnsServer server = await TestHost.StartAsync(io);
        try
        {
            TestHost.AssertAllLoaded(server);
            Assert.AreEqual("10.9.9.9", TestHost.AddressOf(await TestHost.AskAsync(server, "a.example")));
            await Task.Delay(400);
            // 2147483647 seconds in milliseconds does not fit a 32-bit number: a wrong conversion would store the record at once.
            Assert.AreEqual(0, server.GetStatistics().LogRecordsWritten, "The record waits for the interval in memory.");

            await io.SetConfigAsync(DnsConfigKeys.LogFlushSeconds, "1");
            await server.PollAsync();
            await TestHost.WaitForAsync(() => server.GetStatistics().LogRecordsWritten == 1, 5_000);
        }
        finally
        {
            await server.DisposeAsync();
            await io.DisposeAsync();
        }
    }
}
