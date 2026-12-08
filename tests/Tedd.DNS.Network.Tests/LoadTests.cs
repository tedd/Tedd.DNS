using System.Collections.Concurrent;
using System.Diagnostics;
using Tedd.DNS.Network.Tests.Infrastructure;

namespace Tedd.DNS.Network.Tests;

/// <summary>
/// Load and allocation measurements. They run alone, after the parallel tests: the allocation counter is process-wide.
/// </summary>
[TestClass]
[DoNotParallelize]
public sealed class LoadTests
{
    public TestContext TestContext { get; set; } = null!;

    /// <summary>True if the client library was compiled without optimization, where every async call allocates its state machine.</summary>
    private static bool IsDebugBuild
        => typeof(DnsClient).Assembly.GetCustomAttributes(typeof(DebuggableAttribute), false)
            .Cast<DebuggableAttribute>().Any(a => a.IsJITOptimizerDisabled);

    private async Task RunLoadAsync(TestServer server, FastHandler handler, DnsClient client, int total, int concurrency, string label)
    {
        int next = -1, answered = 0;
        var failures = new ConcurrentQueue<string>();
        var stopwatch = Stopwatch.StartNew();

        Task[] workers = Enumerable.Range(0, concurrency).Select(_ => Task.Run(async () =>
        {
            int i;
            while ((i = Interlocked.Increment(ref next)) < total)
            {
                try
                {
                    DnsMessage response = await client.QueryAsync($"q{i}.load.test", DnsRecordType.A);
                    if (response.ResponseCode == DnsResponseCode.NoError && response.Answers.Count == 1
                        && response.Answers[0].Data is ARecordData a && a.Address.Equals(FastHandler.AddressFor(i))
                        && response.Questions.Count == 1 && response.Questions[0].Name == DnsName.Parse($"q{i}.load.test"))
                        Interlocked.Increment(ref answered);
                    else failures.Enqueue($"Query {i}: wrong response{Environment.NewLine}{response}");
                }
                catch (Exception e)
                {
                    failures.Enqueue($"Query {i}: {e.GetType().Name}: {e.Message}");
                }
            }
        })).ToArray();
        await Task.WhenAll(workers);
        stopwatch.Stop();

        TestContext.WriteLine($"{label}: {total} queries, concurrency {concurrency}, {stopwatch.ElapsedMilliseconds} ms, " +
                              $"{total / stopwatch.Elapsed.TotalSeconds:F0} queries/s. Handler calls: {handler.Calls} " +
                              $"({handler.Calls - total} repeated after a timeout). Server: received {server.Server.RequestsReceived}, " +
                              $"dropped {server.Server.RequestsDropped}, errors {server.Server.Errors}.");
        Assert.IsEmpty(failures, string.Join(Environment.NewLine, failures.Take(10)));
        Assert.AreEqual(total, answered);
        Assert.AreEqual(0, server.Server.Errors);
        await TestNet.WaitUntilAsync(() => server.Server.ResponsesSent == server.Server.RequestsReceived, "every request has a response");
    }

    [TestMethod]
    public async Task Udp_20000Queries_Concurrency256_AllAnsweredCorrectly()
    {
        const int total = 20_000, concurrency = 256;
        var handler = new FastHandler();
        await using TestServer server = TestServer.Start(handler);
        await using DnsClient client = server.CreateClient(o =>
        {
            o.Timeout = TimeSpan.FromSeconds(5);
            o.Attempts = 3;
            o.MaxConcurrentQueriesPerServer = concurrency;
        });

        await RunLoadAsync(server, handler, client, total, concurrency, "UDP");
    }

    [TestMethod]
    public async Task Tcp_10000Queries_Concurrency64_AllAnsweredCorrectly()
    {
        const int total = 10_000, concurrency = 64;
        var handler = new FastHandler();
        await using TestServer server = TestServer.Start(handler);
        await using DnsClient client = TestServer.CreateClient(server.TcpAddress, o => o.MaxTcpConnectionsPerServer = 16);

        await RunLoadAsync(server, handler, client, total, concurrency, "TCP");

        Assert.AreEqual(total, handler.Calls);
        Assert.IsLessThanOrEqualTo(16, server.Server.OpenTcpConnections);
    }

    /// <summary>Sends <paramref name="count"/> queries one after the other through the buffer interface.</summary>
    private static async Task<int> QueryLoopAsync(IDnsClient client, ReadOnlyMemory<byte> query, Memory<byte> response, int count)
    {
        int length = 0;
        for (int i = 0; i < count; i++) length = await client.QueryAsync(query, response).ConfigureAwait(false);
        return length;
    }

    private async Task MeasureAllocationAsync(string label, IDnsClient client, FastHandler handler, long boundPerQuery)
    {
        const int warmUp = 5_000, measured = 20_000, rounds = 5;
        byte[] queryBuffer = new byte[DnsQuery.MaxLength];
        int queryLength = DnsQuery.Write(queryBuffer, DnsName.Parse("q70000.alloc.test"), DnsRecordType.A);
        ReadOnlyMemory<byte> query = queryBuffer.AsMemory(0, queryLength);
        Memory<byte> response = new byte[4096];

        // The warm-up fills the pools and lets the tiered compiler finish.
        await QueryLoopAsync(client, query, response, warmUp);
        double best = double.MaxValue;
        int length = 0;
        for (int round = 0; round < rounds; round++)
        {
            long before = GC.GetTotalAllocatedBytes(precise: true);
            length = await QueryLoopAsync(client, query, response, measured);
            long after = GC.GetTotalAllocatedBytes(precise: true);
            double perQuery = (after - before) / (double)measured;
            TestContext.WriteLine($"{label}, round {round + 1}: {after - before} bytes for {measured} queries = {perQuery:F2} bytes per query.");
            best = Math.Min(best, perQuery);
        }

        // Other threads of the process (timers, the test framework) can allocate during a round, so the best round counts.
        TestContext.WriteLine($"{label}: {best:F2} bytes allocated per query in the steady state (client and server in one process, " +
                              $"{(IsDebugBuild ? "Debug" : "Release")} build, bound {boundPerQuery}).");
        DnsMessage message = DnsMessage.Parse(response.Span[..length]);
        Assert.AreEqual(FastHandler.AddressFor(70000), TestNet.SingleAddress(message));
        Assert.IsGreaterThanOrEqualTo((long)(warmUp + rounds * measured), handler.Calls);
        Assert.IsLessThan(boundPerQuery, best, $"{label}: {best:F2} bytes per query.");
    }

    [TestMethod]
    public async Task Udp_BufferPath_SteadyStateAllocationPerQuery()
    {
        var handler = new FastHandler();
        await using TestServer server = TestServer.Start(handler);
        await using DnsClient client = server.CreateClient();

        // An optimized build allocates only when a UDP socket is replaced after 256 queries. A Debug build also
        // allocates the state machine of each async method, because the compiler makes it a class there.
        await MeasureAllocationAsync("UDP buffer path", client, handler, IsDebugBuild ? 2048 : 64);
    }

    [TestMethod]
    public async Task Tcp_BufferPath_SteadyStateAllocationPerQuery()
    {
        var handler = new FastHandler();
        await using TestServer server = TestServer.Start(handler);
        await using DnsClient client = TestServer.CreateClient(server.TcpAddress);

        await MeasureAllocationAsync("TCP buffer path", client, handler, IsDebugBuild ? 2048 : 64);
    }
}
