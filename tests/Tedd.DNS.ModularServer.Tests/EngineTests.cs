using System.Net;
using static Tedd.DNS.ModularServer.Tests.TestHost;

namespace Tedd.DNS.ModularServer.Tests;

[TestClass]
public sealed class EngineTests
{
    public TestContext TestContext { get; set; } = null!;

    [TestMethod]
    public async Task ScriptAnswersWithAddress()
    {
        (ModularDnsServer server, _) = await StartAsync(("a", """
            public sealed class A : DnsScript
            {
                public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
                {
                    if (request.QuestionName.SequenceEqual("host.example")) response.SetAddress(IPAddress.Parse("10.1.2.3"), 300);
                    return default;
                }
            }
            """, 10));
        await using (server)
        {
            AssertAllLoaded(server);
            DnsMessage answer = (await AskAsync(server, "Host.Example"))!;
            Assert.AreEqual(DnsResponseCode.NoError, answer.ResponseCode);
            Assert.AreEqual("10.1.2.3", AddressOf(answer));
            Assert.AreEqual(300u, answer.Answers[0].Ttl);
            Assert.IsEmpty((await AskAsync(server, "host.example", DnsRecordType.AAAA))!.Answers, "An IPv4 address does not answer an AAAA question.");

            DnsMessage other = (await AskAsync(server, "other.example"))!;
            Assert.AreEqual(DnsResponseCode.Refused, other.ResponseCode, "A request that no script handles is refused by default.");
            ModularServerStatistics statistics = server.GetStatistics();
            Assert.AreEqual(3, statistics.Requests);
            Assert.AreEqual(2, statistics[DnsQueryStatus.Local]);
            Assert.AreEqual(1, statistics[DnsQueryStatus.Refused]);
        }
    }

    [TestMethod]
    public async Task ChainRunsInOrderAndStopsAtTheHandler()
    {
        const string template = """
            public sealed class S__N__ : DnsScript
            {
                public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
                {
                    var calls = (List<string>)Host.Shared.GetOrAdd("calls", _ => new List<string>());
                    lock (calls) calls.Add("req__N__");
                    if (__HANDLE__) response.SetNxDomain();
                    return default;
                }
                public override ValueTask OnResponseAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
                {
                    var calls = (List<string>)Host.Shared["calls"];
                    lock (calls) calls.Add("resp__N__");
                    return default;
                }
            }
            """;
        // The names sort against the order numbers on purpose: the order number decides.
        (ModularDnsServer server, _) = await StartAsync(
            ("z-first", template.Replace("__N__", "1").Replace("__HANDLE__", "false"), 10),
            ("m-second", template.Replace("__N__", "2").Replace("__HANDLE__", "true"), 20),
            ("a-third", template.Replace("__N__", "3").Replace("__HANDLE__", "true"), 30));
        await using (server)
        {
            AssertAllLoaded(server);
            Assert.AreEqual(DnsResponseCode.NameError, (await AskAsync(server, "x.example"))!.ResponseCode);
            Assert.AreEqual("req1,req2,resp1,resp2,resp3", string.Join(",", (List<string>)Shared(server)["calls"]),
                "The third script gets no request event, but every script gets the response event.");
        }
    }

    [TestMethod]
    public async Task AScriptThatThrowsDoesNotStopTheChain()
    {
        (ModularDnsServer server, _) = await StartAsync(
            ("bad", """
                public sealed class Bad : DnsScript
                {
                    public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
                    {
                        response.SetNxDomain();
                        throw new InvalidOperationException("script defect");
                    }
                }
                """, 10),
            ("good", """
                public sealed class Good : DnsScript
                {
                    public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
                    {
                        response.SetAddress(IPAddress.Parse("10.0.0.1"));
                        return default;
                    }
                }
                """, 20));
        await using (server)
        {
            DnsMessage answer = (await AskAsync(server, "x.example"))!;
            Assert.AreEqual(DnsResponseCode.NoError, answer.ResponseCode, "The half-written response of the failed script is discarded.");
            Assert.HasCount(1, answer.Answers);
            ScriptStatus bad = server.GetScriptStatus().Single(s => s.Name == "bad");
            Assert.AreEqual(1, bad.Errors);
            Assert.Contains("script defect", bad.LastError!);
            Assert.AreEqual(1, server.GetStatistics().ScriptErrors);
            Assert.IsTrue(server.GetTrace().Any(t => t.IsError && t.Script == "bad"));
        }
    }

    [TestMethod]
    public async Task CompileErrorsAreReportedAndOtherScriptsStillLoad()
    {
        (ModularDnsServer server, _) = await StartAsync(
            ("broken", "public sealed class Broken : DnsScript\n{\n    public int X => undefinedName;\n}\n", 10),
            ("ok", "public sealed class Ok : DnsScript { public override ValueTask OnRequestAsync(DnsScriptRequest q, DnsScriptResponse r, CancellationToken c) { r.SetRefused(); return default; } }", 20),
            ("startup-fails", "public sealed class F : DnsScript { public override ValueTask StartupAsync(CancellationToken c) => throw new InvalidOperationException(\"no start\"); }", 30));
        await using (server)
        {
            IReadOnlyList<ScriptStatus> status = server.GetScriptStatus();
            ScriptStatus broken = status.Single(s => s.Name == "broken");
            Assert.IsFalse(broken.Loaded);
            ScriptDiagnostic error = broken.Diagnostics.Single(d => d.Severity == ScriptDiagnosticSeverity.Error);
            Assert.AreEqual("CS0103", error.Id);
            Assert.AreEqual(3, error.Line);
            Assert.AreEqual(21, error.Column);
            Assert.IsTrue(status.Single(s => s.Name == "ok").Loaded);
            ScriptStatus failed = status.Single(s => s.Name == "startup-fails");
            Assert.IsFalse(failed.Loaded);
            Assert.Contains("no start", failed.Diagnostics.Single().Message);
            Assert.AreEqual(DnsResponseCode.Refused, (await AskAsync(server, "x.example"))!.ResponseCode);
        }
    }

    [TestMethod]
    public void CompilerCheckReportsMissingPluginClass()
    {
        ScriptCompilation none = ScriptCompiler.Compile("empty", "public class NotAPlugin { }", emit: false);
        Assert.IsTrue(none.Success);
        Assert.IsNull(none.Image);
        Assert.AreEqual("TDNS001", none.Diagnostics.Single().Id);

        ScriptCompilation good = ScriptCompiler.Compile("good", "public sealed class P : IDnsScript { }");
        Assert.IsTrue(good.Success, string.Join("; ", good.Diagnostics));
        Assert.IsEmpty(good.Diagnostics);
        Assert.IsNotNull(good.Image);
    }

    [TestMethod]
    public void DefaultForwardScriptCompilesWithoutWarnings()
    {
        ScriptCompilation result = ScriptCompiler.Compile("forward", ModularDnsServer.DefaultForwardScript);
        Assert.IsEmpty(result.Diagnostics, string.Join("; ", result.Diagnostics));
        Assert.IsNotNull(result.Image);
    }

    [TestMethod]
    public async Task StoresListsAndSyncEvents()
    {
        var io = new MemoryIoModule();
        await io.SetValueAsync("hosts", "printer.lan", "10.0.0.9");
        await io.ReplaceListAsync("blocked", ["ads.example", "*.tracker.example.", "# comment", ""]);
        await io.ReplaceListAsync("patterns", [@"^ad[0-9]+\.", "(unclosed", @"(?<=x)lookbehind\.example$"]);
        await io.SaveScriptAsync(new DnsScriptSource("filter", """
            public sealed class Filter : DnsScript
            {
                private IKeyValueStore _hosts = null!;
                private IValueList _blocked = null!, _patterns = null!;
                private readonly List<string> _events = new();

                public override async ValueTask StartupAsync(CancellationToken cancellationToken)
                {
                    _hosts = await Host.GetStoreAsync("hosts", cancellationToken);
                    _blocked = await Host.GetListAsync("blocked", cancellationToken);
                    _patterns = await Host.GetListAsync("patterns", cancellationToken);
                    Host.Shared["events"] = _events;
                    Host.Shared["patterns"] = _patterns;
                }

                public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
                {
                    if (_blocked.ContainsDomain(request.QuestionName)) response.SetAddress(NetAddress.Parse("0.0.0.0"), 2, DnsQueryStatus.BlockedList);
                    else if (_patterns.IsRegexMatch(request.QuestionName)) response.SetNxDomain(DnsQueryStatus.BlockedRegex);
                    else if (_hosts.TryGetValue(request.QuestionName, out string address)) response.SetAddress(NetAddress.Parse(address), 60);
                    return default;
                }

                public override ValueTask OnSyncAsync(DnsSyncEvent syncEvent, CancellationToken cancellationToken)
                {
                    lock (_events) _events.Add($"{syncEvent.Token}:{(syncEvent.IsStartup ? "startup" : "change")}");
                    return default;
                }
            }
            """));
        ModularDnsServer server = await StartAsync(io);
        await using (server)
        {
            AssertAllLoaded(server);
            var events = (List<string>)Shared(server)["events"];
            CollectionAssert.AreEquivalent(new[] { "kv:hosts:startup", "list:blocked:startup", "list:patterns:startup", "scripts:startup" }, events.ToArray(),
                "At startup each existing token is reported one time with the startup flag.");

            Assert.AreEqual("0.0.0.0", AddressOf(await AskAsync(server, "ads.example")));
            Assert.HasCount(1, (await AskAsync(server, "a.b.TRACKER.example"))!.Answers, "A subdomain of a listed domain is blocked.");
            Assert.AreEqual(DnsResponseCode.Refused, (await AskAsync(server, "notads.example"))!.ResponseCode, "A name that only ends with the same text is not a subdomain.");
            Assert.AreEqual(DnsResponseCode.NameError, (await AskAsync(server, "ad42.cdn.example"))!.ResponseCode);
            Assert.AreEqual(DnsResponseCode.NameError, (await AskAsync(server, "xlookbehind.example"))!.ResponseCode, "A pattern that needs the backtracking engine still works.");
            Assert.AreEqual("10.0.0.9", AddressOf(await AskAsync(server, "printer.lan")));
            CollectionAssert.AreEqual(new[] { "(unclosed" }, ((IValueList)Shared(server)["patterns"]).InvalidPatterns.ToArray());
            ModularServerStatistics statistics = server.GetStatistics();
            Assert.AreEqual(2, statistics[DnsQueryStatus.BlockedList]);
            Assert.AreEqual(2, statistics[DnsQueryStatus.BlockedRegex]);
            Assert.AreEqual(4, statistics.Blocked);

            // A change by another server of the cluster: the store changes, the token changes, the poll finds it.
            events.Clear();
            await io.SetValueAsync("hosts", "nas.lan", "10.0.0.8");
            await io.RemoveListValuesAsync("blocked", ["ads.example"]);
            await io.TouchSyncTokenAsync("custom-token");
            Assert.AreEqual(DnsResponseCode.Refused, (await AskAsync(server, "nas.lan"))!.ResponseCode, "The local copy is used until the poll.");
            Assert.AreEqual(3, await server.PollAsync());
            CollectionAssert.AreEquivalent(new[] { "kv:hosts:change", "list:blocked:change", "custom-token:change" }, events.ToArray());
            Assert.AreEqual("10.0.0.8", AddressOf(await AskAsync(server, "nas.lan")));
            Assert.AreEqual(DnsResponseCode.Refused, (await AskAsync(server, "ads.example"))!.ResponseCode);
            Assert.AreEqual(0, await server.PollAsync(), "Without a change the poll reports nothing.");
            Assert.HasCount(3, events);
        }
    }

    [TestMethod]
    public async Task ScriptWritesAreVisibleAtOnceAndReachTheStore()
    {
        (ModularDnsServer server, MemoryIoModule io) = await StartAsync(("learn", """
            public sealed class Learn : DnsScript
            {
                private IKeyValueStore _seen = null!;
                private IValueList _names = null!;
                public override async ValueTask StartupAsync(CancellationToken cancellationToken)
                {
                    _seen = await Host.GetStoreAsync("seen", cancellationToken);
                    _names = await Host.GetListAsync("names", cancellationToken);
                }
                public override async ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
                {
                    string name = request.QuestionNameString;
                    if (_seen.ContainsKey(name)) { response.SetAddress(IPAddress.Parse("10.0.0.2")); return; }
                    await _seen.SetAsync(name, request.RemoteAddress.ToString(), cancellationToken);
                    await _names.AddAsync(name, cancellationToken);
                    await Host.TouchSyncTokenAsync("learned", cancellationToken);
                    response.SetAddress(IPAddress.Parse("10.0.0.1"));
                }
            }
            """, 10));
        await using (server)
        {
            Assert.AreEqual("10.0.0.1", AddressOf(await AskAsync(server, "new.example")));
            Assert.AreEqual("10.0.0.2", AddressOf(await AskAsync(server, "new.example")), "The script sees its own write without a poll.");
            Assert.AreEqual("192.0.2.10", await io.GetValueAsync("seen", "new.example"));
            Assert.AreEqual("new.example", (await io.GetListAsync("names")).Single().Value);
            CollectionAssert.IsSubsetOf(new[] { "kv:seen", "list:names", "learned" }, (await io.GetSyncTokensAsync()).Select(t => t.Name).ToArray());
        }
    }

    [TestMethod]
    public async Task ScriptChangeLoadsANewGeneration()
    {
        const string code = """
            public sealed class V : DnsScript
            {
                private static int _calls;
                public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
                {
                    response.SetAddress(new NetAddress(new byte[] { 10, 0, __VERSION__, (byte)Interlocked.Increment(ref _calls) }));
                    return default;
                }
            }
            """;
        (ModularDnsServer server, MemoryIoModule io) = await StartAsync(("v", code.Replace("__VERSION__", "1"), 10));
        await using (server)
        {
            await AskAsync(server, "x.example");
            Assert.AreEqual("10.0.1.2", AddressOf(await AskAsync(server, "x.example")), "Static fields are shared by all requests.");

            await io.SaveScriptAsync(new DnsScriptSource("v", code.Replace("__VERSION__", "2"), Order: 10));
            Assert.AreEqual(1, await server.PollAsync());
            Assert.AreEqual("10.0.2.1", AddressOf(await AskAsync(server, "x.example")), "The new code runs, and its static state starts new.");
            Assert.AreEqual(2, server.GetStatistics().ScriptReloads);

            await io.SaveScriptAsync(new DnsScriptSource("v", code.Replace("__VERSION__", "3"), Enabled: false, Order: 10));
            await server.PollAsync();
            Assert.AreEqual(DnsResponseCode.Refused, (await AskAsync(server, "x.example"))!.ResponseCode, "A disabled script is not loaded.");
            Assert.IsFalse(server.GetScriptStatus().Single().Loaded);
        }
    }

    [TestMethod]
    public async Task TimersRunStopAndStart()
    {
        (ModularDnsServer server, _) = await StartAsync(("timers", """
            public sealed class T : DnsScript
            {
                private int _fast, _late;
                public override ValueTask StartupAsync(CancellationToken cancellationToken)
                {
                    Host.Timers.Add("fast", TimeSpan.FromMilliseconds(20));
                    Host.Timers.Add("late", TimeSpan.FromMilliseconds(20), start: false);
                    Host.Shared["fast"] = (Func<int>)(() => _fast);
                    Host.Shared["late"] = (Func<int>)(() => _late);
                    Host.Shared["timers"] = Host.Timers;
                    return default;
                }
                public override ValueTask OnTimerAsync(IDnsScriptTimer timer, CancellationToken cancellationToken)
                {
                    if (timer.Name == "fast")
                    {
                        // The third call stops this timer and starts the other one.
                        if (Interlocked.Increment(ref _fast) == 3) { timer.Stop(); Host.Timers.Get("late")!.Start(); }
                    }
                    else if (timer.Name == "late") Interlocked.Increment(ref _late);
                    else if (timer.Name == "added") Host.Shared["added"] = true;
                    return default;
                }
            }
            """, 10));
        await using (server)
        {
            AssertAllLoaded(server);
            var shared = Shared(server);
            var fast = (Func<int>)shared["fast"];
            var late = (Func<int>)shared["late"];
            var timers = (IDnsScriptTimers)shared["timers"];
            await WaitForAsync(() => late() >= 3);
            Assert.AreEqual(3, fast(), "The stopped timer does not run again.");
            Assert.IsFalse(timers.Get("fast")!.IsRunning);
            Assert.IsTrue(timers.Get("late")!.IsRunning);
            Assert.AreEqual(3, timers.Get("fast")!.Count);

            timers.Add("added", TimeSpan.FromMilliseconds(20));
            await WaitForAsync(() => shared.ContainsKey("added"));
            Assert.IsTrue(timers.Remove("late"));
            await Task.Delay(60);
            int count = late();
            await Task.Delay(150);
            Assert.AreEqual(count, late(), "A removed timer stops.");
            Assert.HasCount(2, timers.All);
        }
    }

    [TestMethod]
    public async Task QueryLogIsBufferedAndStoredOnFlush()
    {
        (ModularDnsServer server, MemoryIoModule io) = await StartAsync(("log", """
            public sealed class L : DnsScript
            {
                public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
                {
                    if (request.QuestionName.StartsWith("blocked.")) { response.SetNxDomain(DnsQueryStatus.BlockedExact); response.Tag = 7; }
                    else response.SetAddress(IPAddress.Parse("10.9.9.9"));
                    return default;
                }
                public override ValueTask OnResponseAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
                {
                    if (!request.QuestionName.StartsWith("secret.")) Host.Log.Write(request, response);
                    return default;
                }
            }
            """, 10));
        await using (server)
        {
            var v6 = new NetEndPoint(IPAddress.Parse("2001:db8::5"), 5000);
            long before = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            await AskAsync(server, "One.Example");
            await AskAsync(server, "blocked.example", DnsRecordType.AAAA, v6, DnsTransportProtocol.Tls);
            await AskAsync(server, "secret.example");

            Assert.IsEmpty(await ReadLogAsync(io), "Nothing reaches the store before a flush.");
            await server.FlushLogAsync();
            List<LogLine> lines = await ReadLogAsync(io);
            Assert.HasCount(2, lines, "The script did not log the third request.");

            LogLine one = lines.Single(l => l.Name == "one.example");
            Assert.AreEqual("192.0.2.10", one.Source);
            Assert.AreEqual(DnsTransportProtocol.Udp, one.Protocol);
            Assert.AreEqual(DnsQueryStatus.Local, one.Status);
            Assert.AreEqual(DnsRecordType.A, one.Type);
            Assert.AreEqual(DnsResponseCode.NoError, one.ResponseCode);
            Assert.IsTrue(one.Time >= before && one.Time <= before + 60);
            Assert.AreEqual("10.9.9.9", AddressOf(DnsMessage.Parse(one.Response)), "The log holds the full binary response.");

            LogLine blocked = lines.Single(l => l.Name == "blocked.example");
            Assert.AreEqual("2001:db8::5", blocked.Source);
            Assert.AreEqual(DnsTransportProtocol.Tls, blocked.Protocol);
            Assert.AreEqual(DnsQueryStatus.BlockedExact, blocked.Status);
            Assert.AreEqual(7, blocked.Tag);
            Assert.AreEqual(DnsRecordType.AAAA, blocked.Type);
            Assert.AreEqual(DnsResponseCode.NameError, blocked.ResponseCode);
            Assert.AreEqual(2, server.GetStatistics().LogRecordsWritten);
        }
    }

    [TestMethod]
    public async Task LogIsStoredWhenTheBufferIsFullAndAtShutdown()
    {
        var io = new MemoryIoModule();
        // A long flush interval and the smallest buffer: only "full" and "shutdown" can store data.
        await io.SetConfigAsync(DnsConfigKeys.LogFlushSeconds, "3600");
        await io.SetConfigAsync(DnsConfigKeys.LogBufferBytes, "1");
        await io.SetConfigAsync(DnsConfigKeys.LogResponseBytes, "0");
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
        ModularDnsServer server = await StartAsync(io);
        const int count = 6000;
        // One thread, so that all records go to one buffer stripe and fill it.
        byte[] response = new byte[1232];
        DnsRequestContext context = DnsRequestContext.Create(Remote, Local, DnsTransportProtocol.Udp);
        for (int i = 0; i < count; i++)
        {
            byte[] request = DnsMessage.CreateQuery($"host{i}.some-long-label-to-fill-the-buffer-faster.example", DnsRecordType.A).ToArray();
            ValueTask<int> task = server.HandleAsync(context, request, response, CancellationToken.None);
            Assert.IsTrue(task.IsCompletedSuccessfully);
        }
        await WaitForAsync(() => server.GetStatistics().LogRecordsWritten > 0);
        Assert.IsLessThan(count, server.GetStatistics().LogRecordsWritten, "A part of the records is still in memory.");
        await server.DisposeAsync();

        List<LogLine> lines = await ReadLogAsync(io);
        Assert.HasCount(count, lines, "Shutdown stores the records that were still in memory.");
        Assert.AreEqual(count, lines.Select(l => l.Name).Distinct().Count());
        Assert.IsTrue(lines.All(l => l.Response.Length == DnsHeader.Size), "With log.responseBytes = 0 only the response header is stored.");
    }

    [TestMethod]
    public async Task RequestPathDoesNotAllocate()
    {
        (ModularDnsServer server, _) = await StartAsync(("fast", """
            public sealed class Fast : DnsScript
            {
                private IValueList _blocked = null!;
                private static readonly NetAddress Answer = NetAddress.Parse("10.1.1.1");
                public override async ValueTask StartupAsync(CancellationToken cancellationToken)
                {
                    _blocked = await Host.GetListAsync("blocked", cancellationToken);
                    await _blocked.ReplaceAsync(new[] { "ads.example", "tracker.example" }, cancellationToken);
                }
                public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
                {
                    if (_blocked.ContainsDomain(request.QuestionName)) response.SetNxDomain(DnsQueryStatus.BlockedList);
                    else response.SetAddress(Answer, 60);
                    return default;
                }
                public override ValueTask OnResponseAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
                {
                    Host.Log.Write(request, response);
                    return default;
                }
            }
            """, 10));
        await using (server)
        {
            AssertAllLoaded(server);
            byte[] allowed = DnsMessage.CreateQuery("www.example.org", DnsRecordType.A).ToArray();
            byte[] blocked = DnsMessage.CreateQuery("x.ads.example", DnsRecordType.A).ToArray();
            byte[] response = new byte[1232];
            DnsRequestContext context = DnsRequestContext.Create(Remote, Local, DnsTransportProtocol.Udp);

            int Run(int iterations)
            {
                int total = 0;
                for (int i = 0; i < iterations; i++)
                {
                    ValueTask<int> task = server.HandleAsync(context, (i & 1) == 0 ? allowed : blocked, response, CancellationToken.None);
                    if (!task.IsCompletedSuccessfully) throw new InvalidOperationException("A script chain without I/O must complete synchronously.");
                    total += task.Result;
                }
                return total;
            }

            Run(20_000);
            const int iterations = 100_000;
            // Log buffers are rented a few times in 100 000 requests; that is far below one byte for each request.
            // An unoptimized (Debug) build makes each async state machine an object, so the strict limit applies to optimized code only.
            bool optimized = typeof(ModularDnsServer).Assembly.GetCustomAttributes(typeof(System.Diagnostics.DebuggableAttribute), false)
                .Cast<System.Diagnostics.DebuggableAttribute>().All(a => !a.IsJITOptimizerDisabled);
            double limit = optimized ? 1.0 : 512.0;

            // The lowest of some measurements is the result. An allocation on the request path is in each measurement (the
            // smallest object is 24 bytes). On a busy test host the log writer is late and the request thread rents new
            // log buffers; that is back-pressure of the log, not an allocation for each request, and it is not in each measurement.
            double perRequest = double.MaxValue;
            for (int attempt = 1; attempt <= 5 && perRequest >= limit; attempt++)
            {
                long before = GC.GetAllocatedBytesForCurrentThread();
                int bytes = Run(iterations);
                double measured = (GC.GetAllocatedBytesForCurrentThread() - before) / (double)iterations;
                Assert.IsGreaterThan(0, bytes);
                TestContext.WriteLine($"Measurement {attempt}: {measured:F3} bytes for each request");
                perRequest = Math.Min(perRequest, measured);
            }
            Assert.IsLessThan(limit, perRequest, "The request path allocated memory for each request.");
        }
    }

    [TestMethod]
    public async Task ConfigChangeIsAppliedAtThePoll()
    {
        (ModularDnsServer server, MemoryIoModule io) = await StartAsync(("cfg", """
            public sealed class C : DnsScript
            {
                public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
                {
                    if (Host.Config.GetBoolean("demo.answer", false)) response.SetAddress(IPAddress.Parse(Host.Config.Get("demo.address", "10.0.0.1")));
                    return default;
                }
            }
            """, 10));
        await using (server)
        {
            Assert.AreEqual(DnsResponseCode.Refused, (await AskAsync(server, "x.example"))!.ResponseCode);
            await io.SetConfigAsync("demo.answer", "true");
            await io.SetConfigAsync("demo.address", "10.7.7.7");
            await io.SetConfigAsync(DnsConfigKeys.Unhandled, "drop");
            Assert.AreEqual(1, await server.PollAsync(), "Three changes of one token are one event.");
            Assert.AreEqual("10.7.7.7", AddressOf(await AskAsync(server, "x.example")));

            await server.Config.SetAsync("demo.answer", "false");
            Assert.IsNull(await AskAsync(server, "x.example"), "The server applies its own change at once, and 'drop' sends no response.");
            Assert.AreEqual("false", (await io.GetConfigAsync())["demo.answer"]);
        }
    }

    [TestMethod]
    public async Task InstallDefaultScriptOnlyInAnEmptyStore()
    {
        var io = new MemoryIoModule();
        Assert.IsTrue(await ModularDnsServer.InstallDefaultScriptAsync(io));
        Assert.IsFalse(await ModularDnsServer.InstallDefaultScriptAsync(io));
        Assert.AreEqual("forward", (await io.GetScriptsAsync()).Single().Name);
    }

    [TestMethod]
    public void TryParseReverseAddress_ParsesIPv4AndIPv6AndRejectsInvalid()
    {
        Assert.IsTrue(ModularDnsServer.TryParseReverseAddress("10.1.168.192.in-addr.arpa.", out IPAddress v4));
        Assert.AreEqual(IPAddress.Parse("192.168.1.10"), v4);

        Assert.IsTrue(ModularDnsServer.TryParseReverseAddress("  1.0.0.127.IN-ADDR.ARPA  ", out IPAddress lo));
        Assert.AreEqual(IPAddress.Loopback, lo);

        Assert.IsTrue(ModularDnsServer.TryParseReverseAddress("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.", out IPAddress v6));
        Assert.AreEqual(IPAddress.Parse("2001:db8::1"), v6);

        Assert.IsFalse(ModularDnsServer.TryParseReverseAddress("1.2.3.in-addr.arpa", out _));
        Assert.IsFalse(ModularDnsServer.TryParseReverseAddress("1.2.3.4.5.in-addr.arpa", out _));
        Assert.IsFalse(ModularDnsServer.TryParseReverseAddress("256.0.0.1.in-addr.arpa", out _));
        Assert.IsFalse(ModularDnsServer.TryParseReverseAddress("z.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa", out _));
        Assert.IsFalse(ModularDnsServer.TryParseReverseAddress("example.com", out _));
    }

    [TestMethod]
    public async Task StoreAndListFastPath_AndTrimmedConfigBooleans_WorkCorrectly()
    {
        var io = new MemoryIoModule();
        await io.SetConfigAsync("flag.true", "  TRUE  ");
        await io.SetConfigAsync("flag.false", "  off  ");
        await io.SetValueAsync("kv1", "k", "v");
        await io.AddListValuesAsync("list1", ["a.example"]);

        await using ModularDnsServer server = await StartAsync(io);
        Assert.IsTrue(server.Config.GetBoolean("flag.true", false));
        Assert.IsFalse(server.Config.GetBoolean("flag.false", true));

        IKeyValueStore s1 = await server.GetStoreAsync("kv1", CancellationToken.None);
        IKeyValueStore s2 = await server.GetStoreAsync("kv1", CancellationToken.None);
        Assert.AreSame(s1, s2);

        IValueList l1 = await server.GetListAsync("list1", CancellationToken.None);
        IValueList l2 = await server.GetListAsync("list1", CancellationToken.None);
        Assert.AreSame(l1, l2);
    }
}
