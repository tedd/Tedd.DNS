using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Tedd.DNS.Modular;
using Tedd.DNS.Web.Data;
using Tedd.DNS.Web.Services;

namespace Tedd.DNS.Web.Tests;

[TestClass]
public sealed class QueryLogIndexTests
{
    private static readonly UserScope AdminScope = UserScope.For(new ApplicationUser { Role = AppRoles.Admin }, null);

    private static (MemoryIoModule Io, QueryLogIndex Index) CreateIndex(int capacity = 1_000)
    {
        var io = new MemoryIoModule();
        IConfiguration config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Ui:QueryLogRecords"] = capacity.ToString(),
        }).Build();
        var watcher = new StoreWatcher(io, config, NullLogger<StoreWatcher>.Instance);
        var host = new DnsServerHost(io, watcher, config, NullLoggerFactory.Instance, NullLogger<DnsServerHost>.Instance);
        var index = new QueryLogIndex(io, host, config, NullLogger<QueryLogIndex>.Instance);
        return (io, index);
    }

    private static async Task AppendBatchAsync(MemoryIoModule io, long writtenAt, IReadOnlyList<(long TimestampMs, string Domain, DnsQueryStatus Status)> records)
    {
        var buffer = new byte[Math.Max(4096, records.Count * 128)];
        int pos = 0;
        NetAddress client = NetAddress.Parse("192.0.2.55");
        foreach ((long ts, string domain, DnsQueryStatus status) in records)
        {
            DnsName name = DnsName.Parse(domain);
            int written = DnsQueryLogFormat.Write(
                buffer.AsSpan(pos),
                ts,
                TimeSpan.FromMilliseconds(2.5).Ticks,
                client,
                DnsTransportProtocol.Udp,
                status,
                tag: 0,
                DnsRecordType.A,
                name.Wire,
                response: default);
            Assert.IsGreaterThan(0, written);
            pos += written;
        }
        await io.AppendQueryLogAsync(writtenAt, records.Count, buffer.AsMemory(0, pos));
    }

    [TestMethod]
    public async Task EvictsAndReclaimsInternedDomainsOnRingWraparound()
    {
        (MemoryIoModule io, QueryLogIndex index) = CreateIndex(capacity: 1_000);
        using (index)
        {
            long baseMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - 10_000;

            // Push 3,500 unique domains through a 1,000-entry ring buffer in batches.
            for (int batch = 0; batch < 7; batch++)
            {
                var rows = new List<(long, string, DnsQueryStatus)>(500);
                for (int i = 0; i < 500; i++)
                {
                    int id = batch * 500 + i;
                    rows.Add((baseMs + id, $"host-{id}.wrap.example", DnsQueryStatus.Forwarded));
                }
                await AppendBatchAsync(io, baseMs + (batch + 1) * 500, rows);
                await index.RefreshAsync();
            }

            Assert.AreEqual(1_000, index.Count);
            // Only the 1,000 domains currently in the ring should remain interned (all 2,500 older ones reclaimed).
            Assert.AreEqual(1_000, index.UniqueDomainCount);

            List<QueryEntry> newest = index.Query(AdminScope, new QueryFilter(), 0, 5, out int total);
            Assert.AreEqual(1_000, total);
            Assert.AreEqual("host-3499.wrap.example", newest[0].Domain);
            Assert.AreEqual("host-3495.wrap.example", newest[4].Domain);

            // Evicted domains must not be found; surviving domains must be found case-insensitively.
            List<QueryEntry> evicted = index.Query(AdminScope, new QueryFilter(Domain: "host-0.wrap"), 0, 10, out int evictedTotal);
            Assert.AreEqual(0, evictedTotal);
            Assert.IsEmpty(evicted);

            List<QueryEntry> surviving = index.Query(AdminScope, new QueryFilter(Domain: "HOST-2500.WRAP"), 0, 10, out int survivingTotal);
            Assert.AreEqual(1, survivingTotal);
            Assert.AreEqual("host-2500.wrap.example", surviving[0].Domain);
        }
    }

    [TestMethod]
    public async Task PreservesRefCountsAcrossOutOfOrderBatchesAndRepeatedDomains()
    {
        (MemoryIoModule io, QueryLogIndex index) = CreateIndex(capacity: 1_000);
        using (index)
        {
            long baseMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - 5_000;

            // Batch 1 arrives with newer timestamps (t+200..t+204).
            await AppendBatchAsync(io, baseMs + 1_000,
            [
                (baseMs + 200, "shared.example", DnsQueryStatus.Forwarded),
                (baseMs + 201, "shared.example", DnsQueryStatus.BlockedList),
                (baseMs + 202, "alpha.example", DnsQueryStatus.Cached),
            ]);
            await index.RefreshAsync();

            // Batch 2 arrives later with older timestamps (t+100..t+102), forcing Commit to re-sort ring entries.
            await AppendBatchAsync(io, baseMs + 2_000,
            [
                (baseMs + 100, "shared.example", DnsQueryStatus.Forwarded),
                (baseMs + 101, "beta.example", DnsQueryStatus.BlockedExact),
            ]);
            await index.RefreshAsync();

            Assert.AreEqual(5, index.Count);
            Assert.AreEqual(3, index.UniqueDomainCount);

            DashboardData dashboard = index.GetDashboard(AdminScope, hours: 1, bucketMinutes: 10, top: 5);
            Assert.AreEqual(5, dashboard.Total);
            Assert.AreEqual(3, dashboard.UniqueDomains);
            Assert.AreEqual("shared.example", dashboard.TopPermitted[0].Name);
            Assert.AreEqual(2, dashboard.TopPermitted[0].Count);
            Assert.AreEqual(2, dashboard.Blocked);

            // Now fill the ring with 1,000 new unique domains so all 5 earlier entries are evicted.
            var fill = new List<(long, string, DnsQueryStatus)>(1_000);
            for (int i = 0; i < 1_000; i++)
                fill.Add((baseMs + 1_000 + i, $"fill-{i}.example", DnsQueryStatus.Forwarded));
            await AppendBatchAsync(io, baseMs + 3_000, fill);
            await index.RefreshAsync();

            Assert.AreEqual(1_000, index.Count);
            // If refcounts were exact through re-sorting, shared/alpha/beta are all released -> exactly 1,000 unique domains.
            Assert.AreEqual(1_000, index.UniqueDomainCount);
        }
    }

    [TestMethod]
    public async Task FiltersByDomainClientTypeStatusAndPaginates()
    {
        (MemoryIoModule io, QueryLogIndex index) = CreateIndex(capacity: 1_000);
        using (index)
        {
            long baseMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - 5_000;
            var buffer = new byte[4096];
            int pos = 0;

            void Add(long ts, string ip, DnsRecordType type, DnsQueryStatus status, string domain)
            {
                ReadOnlySpan<byte> wire = domain == "." ? [(byte)0] : DnsName.Parse(domain).Wire;
                int written = DnsQueryLogFormat.Write(
                    buffer.AsSpan(pos), ts, TimeSpan.FromMilliseconds(1).Ticks,
                    NetAddress.Parse(ip), DnsTransportProtocol.Udp, status, tag: 0, type, wire, response: default);
                Assert.IsGreaterThan(0, written);
                pos += written;
            }

            Add(baseMs + 1, "192.0.2.1", DnsRecordType.A, DnsQueryStatus.Forwarded, "Api.Example.COM");
            Add(baseMs + 2, "192.0.2.10", DnsRecordType.AAAA, DnsQueryStatus.BlockedList, "cdn.example.com");
            Add(baseMs + 3, "192.0.2.1", DnsRecordType.A, DnsQueryStatus.Cached, "other.test");
            Add(baseMs + 4, "192.0.2.1", DnsRecordType.NS, DnsQueryStatus.Forwarded, ".");
            await io.AppendQueryLogAsync(baseMs + 100, 4, buffer.AsMemory(0, pos));
            await index.RefreshAsync();

            Assert.AreEqual(4, index.Count);
            Assert.AreEqual(4, index.UniqueDomainCount);

            // Root domain "." round-trips cleanly.
            List<QueryEntry> rootMatches = index.Query(AdminScope, new QueryFilter(Type: DnsRecordType.NS), 0, 10, out int rootTotal);
            Assert.AreEqual(1, rootTotal);
            Assert.AreEqual(".", rootMatches[0].Domain);

            // Exact client IP does not match 192.0.2.10, while prefix "192.0.2.1" matches both.
            List<QueryEntry> exactClient = index.Query(AdminScope, new QueryFilter(Client: "192.0.2.1"), 0, 10, out int exactTotal);
            Assert.AreEqual(3, exactTotal);
            Assert.HasCount(3, exactClient);

            // Case-insensitive domain substring filter + pagination.
            List<QueryEntry> page1 = index.Query(AdminScope, new QueryFilter(Domain: "EXAMPLE"), 0, 1, out int exampleTotal);
            List<QueryEntry> page2 = index.Query(AdminScope, new QueryFilter(Domain: "EXAMPLE"), 1, 1, out _);
            Assert.AreEqual(2, exampleTotal);
            Assert.AreEqual("cdn.example.com", page1[0].Domain);
            Assert.AreEqual("Api.Example.COM", page2[0].Domain);

            // GetClients aggregates per client accurately.
            List<ClientActivity> clients = index.GetClients(AdminScope);
            Assert.HasCount(2, clients);
            Assert.AreEqual(NetAddress.Parse("192.0.2.1"), clients[0].Client);
            Assert.AreEqual(3, clients[0].Queries);
            Assert.AreEqual(1, clients[1].Blocked);
        }
    }
}
