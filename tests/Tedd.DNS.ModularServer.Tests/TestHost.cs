using System.Collections.Concurrent;
using System.Net;
using System.Reflection;

namespace Tedd.DNS.ModularServer.Tests;

/// <summary>Helpers that the engine tests share.</summary>
internal static class TestHost
{
    public static readonly NetEndPoint Remote = new(IPAddress.Parse("192.0.2.10"), 40000);
    public static readonly NetEndPoint Local = new(IPAddress.Parse("192.0.2.1"), 53);

    /// <summary>Starts a server without sockets and without a poll timer on a new in-memory store.</summary>
    public static async Task<(Modular.ModularDnsServer Server, MemoryIoModule Io)> StartAsync(params (string Name, string Code, int Order)[] scripts)
    {
        var io = new MemoryIoModule();
        foreach ((string name, string code, int order) in scripts) await io.SaveScriptAsync(new DnsScriptSource(name, code, Order: order));
        return (await StartAsync(io), io);
    }

    public static async Task<Modular.ModularDnsServer> StartAsync(IDnsIoModule io)
    {
        var server = new Modular.ModularDnsServer(io, new ModularDnsServerOptions { StartListeners = false, SyncIntervalOverride = TimeSpan.FromHours(1) });
        await server.StartAsync();
        return server;
    }

    /// <summary>Sends one question through the script chain. Null means that the server sent no response.</summary>
    public static async Task<DnsMessage?> AskAsync(Modular.ModularDnsServer server, string name, DnsRecordType type = DnsRecordType.A, NetEndPoint? remote = null,
        DnsTransportProtocol protocol = DnsTransportProtocol.Udp)
    {
        byte[] request = DnsMessage.CreateQuery(name, type).ToArray();
        byte[] response = new byte[4096];
        int length = await server.HandleAsync(DnsRequestContext.Create(remote ?? Remote, Local, protocol), request, response, CancellationToken.None);
        return length == 0 ? null : DnsMessage.Parse(response.AsSpan(0, length));
    }

    public static string AddressOf(DnsMessage? message) => ((ARecordData)message!.Answers.Single().Data).Address.ToString();

    public static void AssertAllLoaded(Modular.ModularDnsServer server)
    {
        foreach (ScriptStatus status in server.GetScriptStatus())
            Assert.IsTrue(status.Loaded, $"{status.Name}: {string.Join("; ", status.Diagnostics)}");
    }

    /// <summary>
    /// The dictionary that the scripts of the current generation share (<c>Host.Shared</c>). The generation is internal to
    /// the engine; reflection keeps the product API free of a member that only tests need.
    /// </summary>
    public static ConcurrentDictionary<string, object> Shared(Modular.ModularDnsServer server)
    {
        object generation = typeof(Modular.ModularDnsServer).GetField("_generation", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(server)!;
        return (ConcurrentDictionary<string, object>)generation.GetType().GetField("Shared")!.GetValue(generation)!;
    }

    public static async Task WaitForAsync(Func<bool> condition, int timeoutMilliseconds = 10_000)
    {
        long end = Environment.TickCount64 + timeoutMilliseconds;
        while (!condition())
        {
            Assert.IsLessThan(end, Environment.TickCount64, "The condition did not become true in time.");
            await Task.Delay(10);
        }
    }

    public sealed record LogLine(long Time, string Source, DnsTransportProtocol Protocol, DnsQueryStatus Status, byte Tag, DnsRecordType Type, string Name,
        DnsResponseCode? ResponseCode, byte[] Response);

    /// <summary>Reads and decodes the full stored query log.</summary>
    public static async Task<List<LogLine>> ReadLogAsync(IDnsIoModule io)
    {
        var lines = new List<LogLine>();
        await foreach (QueryLogBatch batch in io.ReadQueryLogAsync(0))
        {
            Assert.AreEqual(batch.RecordCount, DnsQueryLogFormat.Count(batch.Data.Span));
            int offset = 0;
            while (DnsQueryLogFormat.TryRead(batch.Data.Span[offset..], out DnsQueryLogRecord record, out int consumed))
            {
                lines.Add(new LogLine(record.UnixSeconds, record.Source.ToString(), record.Protocol, record.Status, record.Tag, record.QuestionType,
                    record.GetQuestionName(), record.ResponseCode, record.Response.ToArray()));
                offset += consumed;
            }
            Assert.AreEqual(batch.Data.Length, offset, "The batch has no malformed tail.");
        }
        return lines;
    }
}
