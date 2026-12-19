using System.IO.Compression;
using Microsoft.Data.Sqlite;
using Tedd.DNS.Modules.Sqlite;

namespace Tedd.DNS.Web.Tests;

/// <summary>The import of a Pi-hole teleporter file: the read of gravity.db from the zip file, and the merge with the stored data.</summary>
[TestClass]
public sealed class PiHoleImportTests
{
    // The schema of the tables that a Pi-hole 6 teleporter file has, with test data only.
    private const string Schema = """
        CREATE TABLE "group"(id INT, enabled NUM, name TEXT, date_added INT, date_modified INT, description TEXT);
        CREATE TABLE adlist(id INT, address TEXT, enabled NUM, date_added INT, date_modified INT, comment TEXT, date_updated INT, number INT, invalid_domains INT, status INT, abp_entries INT, type INT);
        CREATE TABLE adlist_by_group(adlist_id INT, group_id INT);
        CREATE TABLE domainlist(id INT, type INT, domain TEXT, enabled NUM, date_added INT, date_modified INT, comment TEXT);
        CREATE TABLE domainlist_by_group(domainlist_id INT, group_id INT);
        CREATE TABLE client(id INT, ip TEXT, date_added INT, date_modified INT, comment TEXT);
        CREATE TABLE client_by_group(client_id INT, group_id INT);
        INSERT INTO "group" VALUES (0, 1, 'Default', 0, 0, 'The default group'), (1, 1, 'Unlimited', 0, 0, NULL), (2, 0, 'Children', 0, 0, 'Off in Pi-hole');
        INSERT INTO adlist VALUES
            (1, 'https://lists.example/hosts', 1, 0, 0, 'Migrated', 0, 10, 0, 1, 0, 0),
            (2, 'https://lists.example/allow.txt', 0, 0, 0, NULL, 0, 10, 0, 1, 0, 1),
            (3, 'file:///etc/pihole/local.list', 1, 0, 0, NULL, 0, 0, 0, 1, 0, 0),
            (4, 'https://Lists.Example/hosts', 1, 0, 0, 'Twice in the file', 0, 0, 0, 1, 0, 0);
        INSERT INTO adlist_by_group VALUES (1, 0), (2, 1), (2, 2), (4, 0);
        INSERT INTO domainlist VALUES
            (1, 0, 'Good.Example', 1, 0, 0, NULL),
            (2, 1, 'ads.example', 1, 0, 0, 'blocked'),
            (3, 2, '^((t|bit)\.ly)$', 1, 0, 0, NULL),
            (4, 3, '(\.|^)tracker\.example$', 0, 0, 0, NULL),
            (5, 3, '([a-', 1, 0, 0, 'not an expression'),
            (6, 3, 'ads;querytype=AAAA', 1, 0, 0, NULL),
            (7, 1, 'no group.example', 1, 0, 0, NULL),
            (8, 1, 'nogroup.example', 1, 0, 0, NULL),
            (9, 1, 'stored.example', 1, 0, 0, NULL);
        INSERT INTO domainlist_by_group VALUES (1, 0), (2, 0), (2, 1), (3, 0), (4, 2), (5, 0), (6, 0), (9, 0);
        INSERT INTO client VALUES (1, '04:D9:F5:63:35:19', 0, 0, NULL), (2, '192.0.2.50', 0, 0, 'Laptop'), (3, '192.0.2.0/255', 0, 0, NULL), (4, '2001:db8::/64', 0, 0, NULL);
        INSERT INTO client_by_group VALUES (1, 1), (2, 1), (4, 0);
        """;

    private static byte[] Gravity(string sql)
    {
        SqliteIoModule.EnsureProviderRegistered();
        string tempFile = Path.Combine(Path.GetTempPath(), $"tedd-dns-pihole-test-{Guid.NewGuid():N}.db");
        try
        {
            using (var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = tempFile, Pooling = false }.ToString()))
            {
                db.Open();
                using SqliteCommand cmd = db.CreateCommand();
                cmd.CommandText = sql;
                cmd.ExecuteNonQuery();
            }
            return File.ReadAllBytes(tempFile);
        }
        finally
        {
            try { if (File.Exists(tempFile)) File.Delete(tempFile); }
            catch (IOException) { }
        }
    }

    private static byte[] Zip(params (string Name, byte[] Content)[] entries)
    {
        using var buffer = new MemoryStream();
        using (var archive = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
            foreach ((string name, byte[] content) in entries)
            {
                using Stream stream = archive.CreateEntry(name).Open();
                stream.Write(content);
            }
        return buffer.ToArray();
    }

    private static byte[] Teleporter() => Zip(("etc/hosts", "127.0.0.1 localhost\n"u8.ToArray()), ("etc/pihole/gravity.db", Gravity(Schema)), ("etc/pihole/pihole.toml", "[dns]\n"u8.ToArray()));

    [TestMethod]
    public void ReadsTheTablesOfGravity()
    {
        PiHoleImportService.TeleporterFile file = PiHoleImportService.Read(Teleporter());

        Assert.HasCount(3, file.Groups);
        Assert.IsFalse(file.Groups.Single(g => g.Name == "Children").Enabled);

        Assert.HasCount(3, file.Lists, "The file list on the Pi-hole computer is skipped.");
        PiHoleImportService.PiHoleList allow = file.Lists.Single(l => l.Address.EndsWith("allow.txt", StringComparison.Ordinal));
        Assert.AreEqual(ListKind.Allow, allow.Kind);
        Assert.IsFalse(allow.Enabled);
        Assert.AreEqual("", allow.Comment, "A NULL comment is an empty text.");
        CollectionAssert.AreEqual(new long[] { 1, 2 }, allow.Groups.ToArray());

        PiHoleImportService.PiHoleRule good = file.Rules.Single(r => r.Domain == "good.example");
        Assert.AreEqual((DomainKind.Allow, DomainMatch.Exact), (good.Kind, good.Match), "Type 0 is an exact allow rule, in lower case.");
        Assert.AreEqual((DomainKind.Deny, DomainMatch.Exact), (file.Rules.Single(r => r.Domain == "ads.example").Kind, DomainMatch.Exact));
        Assert.AreEqual(DomainKind.Allow, file.Rules.Single(r => r.Match == DomainMatch.Regex && r.Domain.StartsWith('^')).Kind, "Type 2 is an allow expression.");
        PiHoleImportService.PiHoleRule tracker = file.Rules.Single(r => r.Domain == @"(\.|^)tracker\.example$");
        Assert.AreEqual(DomainKind.Deny, tracker.Kind, "Type 3 is a deny expression.");
        Assert.IsFalse(tracker.Enabled);

        Assert.HasCount(6, file.Rules);
        Assert.IsTrue(file.Skipped.Any(s => s.Value == "([a-"), "An expression that .NET refuses is skipped.");
        Assert.IsTrue(file.Skipped.Any(s => s.Value == "ads;querytype=AAAA"), "An expression with a Pi-hole option is skipped.");
        Assert.IsTrue(file.Skipped.Any(s => s.Value == "no group.example"), "A name that is not a host name is skipped.");

        CollectionAssert.AreEquivalent(new[] { "192.0.2.50", "2001:db8::/64" }, file.Clients.Select(c => c.Address).ToArray());
        Assert.AreEqual(2, file.Skipped.Count(s => s.Part == "Client"), "A MAC address and a bad network are skipped.");
    }

    [TestMethod]
    public void RefusesAFileThatIsNotATeleporterFile()
    {
        Assert.ThrowsExactly<InvalidOperationException>(() => PiHoleImportService.Read("not a zip file"u8.ToArray()));
        Assert.ThrowsExactly<InvalidOperationException>(() => PiHoleImportService.Read(Zip(("etc/hosts", "127.0.0.1 localhost"u8.ToArray()))));
        Assert.ThrowsExactly<InvalidOperationException>(() => PiHoleImportService.Read(Zip(("etc/pihole/gravity.db", "not a database"u8.ToArray()))));
        Assert.ThrowsExactly<InvalidOperationException>(() => PiHoleImportService.Read(Zip(("etc/pihole/gravity.db", Gravity("CREATE TABLE other(id INT);")))));
    }

    [TestMethod]
    public async Task AddsOnlyWhatIsNotStored()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        var service = new PiHoleImportService(host.Data);

        // Stored data that is also in the file, with other case and spaces, and data that is not in the file.
        await host.Data.Groups.SaveAsync(new DnsGroup { Id = "kids", Name = "children", Enabled = true });
        await host.Data.Lists.SaveAsync(new SubscribedList { Address = " HTTPS://lists.example/allow.txt ", Kind = ListKind.Allow, Comment = "mine", GroupIds = [DnsGroup.DefaultId] });
        await host.AddRuleAsync("Stored.Example");
        await host.AddRuleAsync("own.example");
        await host.Data.Clients.SaveAsync(new DnsClientEntry { Address = "2001:0db8::/64", Comment = "mine" });

        PiHoleImportService.TeleporterFile file = PiHoleImportService.Read(Teleporter());
        PiHoleImportService.ImportPlan plan = await service.ImportAsync(file);

        Assert.HasCount(1, plan.NewGroups, "Only 'Unlimited' is new; 'Children' has the name of a stored group, and 'Default' is the default group.");
        Assert.HasCount(1, plan.NewLists, "The allow list is stored, and the second hosts address differs only in case.");
        Assert.AreEqual(2, plan.ExistingLists);
        Assert.AreEqual(1, plan.ExistingRules);
        Assert.HasCount(1, plan.NewClients);

        List<DnsGroup> groups = await host.Data.GetGroupsAsync();
        Assert.HasCount(3, groups);
        string unlimited = groups.Single(g => g.Name == "Unlimited").Id;
        Assert.IsTrue(groups.Single(g => g.Id == "kids").Enabled, "A stored group stays as it is.");

        List<SubscribedList> lists = await host.Data.Lists.GetAllAsync();
        Assert.HasCount(2, lists);
        Assert.AreEqual("mine", lists.Single(l => l.Kind == ListKind.Allow).Comment, "A stored list stays as it is.");
        SubscribedList hosts = lists.Single(l => l.Kind == ListKind.Block);
        Assert.AreEqual("https://lists.example/hosts", hosts.Address);
        CollectionAssert.AreEqual(new[] { DnsGroup.DefaultId }, hosts.GroupIds);
        Assert.AreEqual(SubscribedList.DefaultUpdateEvery, hosts.UpdateEvery);
        Assert.AreEqual(ListFormat.Domains, hosts.Format);

        List<DomainRule> rules = await host.Data.Domains.GetAllAsync();
        Assert.AreEqual(1, rules.Count(r => r.Domain == "stored.example"), "The stored rule is not added a second time.");
        Assert.IsTrue(rules.Any(r => r.Domain == "own.example"), "The import deletes nothing.");
        CollectionAssert.AreEquivalent(new[] { DnsGroup.DefaultId, unlimited }, rules.Single(r => r.Domain == "ads.example").GroupIds);
        Assert.IsEmpty(rules.Single(r => r.Domain == "nogroup.example").GroupIds, "A rule without a group in Pi-hole applies to no group.");
        CollectionAssert.AreEqual(new[] { "kids" }, rules.Single(r => r.Domain == @"(\.|^)tracker\.example$").GroupIds, "The Pi-hole group maps to the stored group with the same name.");

        List<DnsClientEntry> clients = await host.Data.Clients.GetAllAsync();
        Assert.HasCount(2, clients);
        CollectionAssert.AreEqual(new[] { unlimited }, clients.Single(c => c.Address == "192.0.2.50").GroupIds);

        // The rules work at once.
        Assert.AreEqual("0.0.0.0", await host.AddressAsync("ads.example"));

        // A second import of the same file adds nothing.
        PiHoleImportService.ImportPlan again = await service.ImportAsync(PiHoleImportService.Read(Teleporter()));
        Assert.AreEqual(0, again.Added);
        Assert.HasCount(3, await host.Data.GetGroupsAsync());
        Assert.HasCount(2, await host.Data.Lists.GetAllAsync());
        Assert.HasCount(rules.Count, await host.Data.Domains.GetAllAsync());
        Assert.HasCount(2, await host.Data.Clients.GetAllAsync());
    }

    /// <summary>A real teleporter file, if the variable TEDD_DNS_TEST_PIHOLE_TELEPORTER names one. The file is not part of the repository.</summary>
    [TestMethod]
    public void ReadsARealTeleporterFile()
    {
        string? path = Environment.GetEnvironmentVariable("TEDD_DNS_TEST_PIHOLE_TELEPORTER");
        if (string.IsNullOrEmpty(path) || !File.Exists(path)) Assert.Inconclusive("TEDD_DNS_TEST_PIHOLE_TELEPORTER does not name a file.");
        PiHoleImportService.TeleporterFile file = PiHoleImportService.Read(File.ReadAllBytes(path));
        Assert.IsNotEmpty(file.Groups);
        Assert.IsGreaterThan(0, file.Lists.Count + file.Rules.Count);
        Console.WriteLine($"Groups {file.Groups.Count}, lists {file.Lists.Count}, rules {file.Rules.Count}, clients {file.Clients.Count}, skipped {file.Skipped.Count}");
        foreach (PiHoleImportService.Skipped skipped in file.Skipped) Console.WriteLine($"  {skipped.Part} {skipped.Value}: {skipped.Reason}");
    }
}
