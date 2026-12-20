namespace Tedd.DNS.Web.Tests;

/// <summary>Zone files on the disk of the server: the setting "zones.paths", the built-in script "zones", and the description for the page Zones.</summary>
[TestClass]
public sealed class ZoneDiskTests
{
    private const string Upstream = "10.5.5.5";
    private const string Soa = "@ 300 IN SOA ns1 hostmaster 1 1h 15m 1w 60\n";

    private static string NewDirectory()
    {
        string directory = Path.Combine(Environment.GetEnvironmentVariable("TEDD_DNS_TEST_ROOT") is { Length: > 0 } root ? root : Path.Combine(Path.GetTempPath(), "tedd-dns-tests"), "web-zones", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        return directory;
    }

    private static void Delete(string directory)
    {
        try
        {
            Directory.Delete(directory, recursive: true);
        }
        catch (IOException)
        {
            // A scanner of the system can hold a file open. The directory is under the test root, which is deleted later.
        }
    }

    /// <summary>Asks until the answer is the expected one. The script looks at the files at an interval, and reads them after the second look.</summary>
    private static async Task WaitForAddressAsync(WebTestHost host, string name, string expected, string message)
    {
        string last = "";
        for (int i = 0; i < 150; i++)
        {
            last = await host.AddressAsync(name);
            if (last == expected) return;
            await Task.Delay(200);
        }
        Assert.AreEqual(expected, last, message);
    }

    [TestMethod]
    public async Task ZoneFilesOnDiskAreAnsweredFromStartup()
    {
        string directory = NewDirectory();
        try
        {
            File.WriteAllText(Path.Combine(directory, "disk.test.zone"), Soa + "www 60 IN A 192.0.2.50\n$INCLUDE hosts.inc\n");
            File.WriteAllText(Path.Combine(directory, "hosts.inc"), "host1 60 IN A 192.0.2.51\n*.apps 60 IN A 192.0.2.52\n");
            // Stock file names of BIND: the directory does not give them, and a file gets its zone name from the list.
            File.WriteAllText(Path.Combine(directory, "db.local"), Soa + "www 60 IN A 192.0.2.66\n");
            string named = Path.Combine(directory, "db.named");
            File.WriteAllText(named, Soa + "www 60 IN A 192.0.2.60\n");

            // The setting is stored before the DNS server starts: the script reads the files in its startup.
            await using WebTestHost host = await WebTestHost.StartAsync(h => h.Settings.SetAsync(UiConfigKeys.ZonePaths, $"# zones of the test\n{directory}\nnamed.test={named}"));

            DnsMessage? answer = await host.AskAsync("www.disk.test");
            Assert.IsTrue(answer!.IsAuthoritative);
            Assert.AreEqual("192.0.2.50", ((ARecordData)answer.Answers.Single().Data).Address.ToString());
            Assert.AreEqual("192.0.2.51", await host.AddressAsync("host1.disk.test"), "A record of an included file.");
            Assert.AreEqual("192.0.2.52", await host.AddressAsync("wiki.apps.disk.test"));
            DnsMessage? absent = await host.AskAsync("absent.disk.test");
            Assert.AreEqual(DnsResponseCode.NameError, absent!.ResponseCode);
            Assert.AreEqual(DnsRecordType.SOA, absent.Authorities.Single().Type);
            Assert.AreEqual("192.0.2.60", await host.AddressAsync("www.named.test"));
            Assert.AreEqual(0, host.UpstreamRequests);

            // "db.local" did not make the server the authority for "local".
            Assert.AreEqual(Upstream, await host.AddressAsync("www.local"));
        }
        finally
        {
            Delete(directory);
        }
    }

    [TestMethod]
    [DataRow("2419200", DisplayName = "4 weeks")]
    [DataRow("2147483647", DisplayName = "the largest number of seconds")]
    public async Task ThePollIntervalHasNoUpperLimit(string seconds)
    {
        string directory = NewDirectory();
        try
        {
            File.WriteAllText(Path.Combine(directory, "disk.test.zone"), Soa + "www 60 IN A 192.0.2.50\n");
            // Before, the timer of the runtime refused an interval above 49.7 days, and the script did not start.
            // StartAsync fails the test if a script is not loaded.
            await using WebTestHost host = await WebTestHost.StartAsync(async h =>
            {
                await h.Settings.SetAsync(UiConfigKeys.ZonePaths, directory);
                await h.Settings.SetAsync(UiConfigKeys.ZonePollSeconds, seconds);
            });
            Assert.AreEqual("192.0.2.50", await host.AddressAsync("www.disk.test"));
            Assert.AreEqual(0, host.Server.GetStatistics().ScriptErrors);

            // A shorter interval applies without a restart: the script replaces its timer.
            await host.Settings.SetAsync(UiConfigKeys.ZonePollSeconds, "1");
            await host.Host.NotifyChangedAsync();
            File.WriteAllText(Path.Combine(directory, "disk.test.zone"), Soa + "www 60 IN A 192.0.2.77\nmail 60 IN A 192.0.2.25\n");
            await WaitForAddressAsync(host, "www.disk.test", "192.0.2.77", "The file changed.");
        }
        finally
        {
            Delete(directory);
        }
    }

    [TestMethod]
    public async Task AChangedZoneFileIsReadAgain()
    {
        string directory = NewDirectory();
        try
        {
            string file = Path.Combine(directory, "disk.test.zone");
            File.WriteAllText(file, Soa + "www 60 IN A 192.0.2.50\n");
            await using WebTestHost host = await WebTestHost.StartAsync(async h =>
            {
                await h.Settings.SetAsync(UiConfigKeys.ZonePaths, directory);
                await h.Settings.SetAsync(UiConfigKeys.ZonePollSeconds, "1");
            });
            Assert.AreEqual("192.0.2.50", await host.AddressAsync("www.disk.test"));

            // Each change has another file size: the time of a file can have a coarse resolution.
            File.WriteAllText(file, Soa + "www 60 IN A 192.0.2.77\nmail 60 IN A 192.0.2.25\n");
            await WaitForAddressAsync(host, "www.disk.test", "192.0.2.77", "The file changed.");
            Assert.AreEqual("192.0.2.25", await host.AddressAsync("mail.disk.test"));

            File.WriteAllText(Path.Combine(directory, "second.test.zone"), Soa + "www 60 IN A 192.0.2.88\n");
            await WaitForAddressAsync(host, "www.second.test", "192.0.2.88", "The directory has a new zone file.");
            Assert.AreEqual("192.0.2.77", await host.AddressAsync("www.disk.test"));

            // A file with an error is not a zone: the server is not the authority, and the name goes upstream.
            File.WriteAllText(file, Soa + "www 60 IN A 192.0.2.77\nbad 60 IN A 300.1.1.1\n");
            await WaitForAddressAsync(host, "www.disk.test", Upstream, "The file has an error.");
            Assert.AreEqual("192.0.2.88", await host.AddressAsync("www.second.test"), "The other file is not changed.");
        }
        finally
        {
            Delete(directory);
        }
    }

    [TestMethod]
    public async Task AZoneOfThePageWinsOverAZoneFileOnDisk()
    {
        string directory = NewDirectory();
        try
        {
            string file = Path.Combine(directory, "example.test.zone");
            File.WriteAllText(file, Soa + "www 60 IN A 192.0.2.99\n");
            await using WebTestHost host = await WebTestHost.StartAsync();
            var stored = new LocalZone { Name = "example.test", Text = Soa + "www 60 IN A 192.0.2.10\n" };
            await host.Data.Zones.SaveAsync(stored);
            await host.Data.RebuildRuntimeAsync();

            // The setting changes while the server runs.
            await host.Settings.SetAsync(UiConfigKeys.ZonePaths, file);
            await host.Host.NotifyChangedAsync();
            Assert.AreEqual("192.0.2.10", await host.AddressAsync("www.example.test"), "The zone of the page wins.");
            DiskZone shadowed = DnsData.ReadDiskZones(file, [DnsName.Parse("example.test")]).Files.Single();
            Assert.Contains("exists already", shadowed.Check.Errors.Single().Message, "The page shows the same state.");

            // A zone of the page that is off is not in the runtime store: the file answers.
            stored.Enabled = false;
            await host.Data.Zones.SaveAsync(stored);
            await host.Data.RebuildRuntimeAsync();
            Assert.AreEqual("192.0.2.99", await host.AddressAsync("www.example.test"));
            Assert.IsTrue(DnsData.ReadDiskZones(file, []).Files.Single().Check.IsValid);

            // Without the setting, no file is a zone.
            await host.Settings.SetAsync(UiConfigKeys.ZonePaths, null);
            await host.Host.NotifyChangedAsync();
            Assert.AreEqual(Upstream, await host.AddressAsync("www.example.test"));
        }
        finally
        {
            Delete(directory);
        }
    }

    [TestMethod]
    public void TheZoneFilesOnDiskAreDescribedAsTheServerLoadsThem()
    {
        string directory = NewDirectory();
        try
        {
            File.WriteAllText(Path.Combine(directory, "good.test.zone"), "$TTL 300\n@ IN SOA ns1 hostmaster 2026120801 1h 15m 1w 60\nwww IN A 192.0.2.1\nwww IN CNAME other\n$INCLUDE more.inc\n");
            File.WriteAllText(Path.Combine(directory, "more.inc"), "more IN A 192.0.2.2\n");
            File.WriteAllText(Path.Combine(directory, "bad.test.zone"), Soa + "bad 60 IN A 300.1.1.1\n");
            File.WriteAllText(Path.Combine(directory, "db.local"), Soa);
            string unnamed = Path.Combine(directory, "db.unnamed");
            File.WriteAllText(unnamed, Soa);

            DiskZones disk = DnsData.ReadDiskZones($"relative.zone\n{directory}\n{unnamed}\n{Path.Combine(directory, "absent.zone")}", []);

            Assert.AreEqual(1, disk.Errors.Single().Line);
            CollectionAssert.AreEqual(new[] { "bad.test.zone", "good.test.zone", "db.unnamed", "absent.zone" }, disk.Files.Select(f => Path.GetFileName(f.Path)).ToArray());

            DiskZone bad = disk.Files[0];
            Assert.IsFalse(bad.Check.IsValid);
            Assert.AreEqual("bad.test", bad.Check.Name);
            Assert.AreEqual(2, bad.Check.Errors.Single().Line);

            DiskZone good = disk.Files[1];
            Assert.IsTrue(good.Check.IsValid, string.Join("; ", good.Check.Errors));
            Assert.AreEqual("good.test", good.Check.Name);
            Assert.AreEqual(DnsZoneNameSource.FileName, good.NameSource);
            Assert.AreEqual(2026120801u, good.Check.Serial);
            Assert.HasCount(4, good.Check.Records);
            Assert.AreEqual(1, good.Includes);
            Assert.IsNotNull(good.Changed);
            Assert.HasCount(1, good.Check.Warnings, "A CNAME record with another record at the same name.");

            DiskZone noName = disk.Files[2];
            Assert.AreEqual(DnsZoneNameSource.None, noName.NameSource);
            Assert.AreEqual("", noName.Check.Name);
            Assert.Contains("does not give the zone name", noName.Check.Errors.Single().Message);

            DiskZone absent = disk.Files[3];
            Assert.IsNull(absent.Changed);
            Assert.Contains("does not exist", absent.Check.Errors.Single().Message);

            Assert.AreSame(DiskZones.Empty, DnsData.ReadDiskZones("  \n", []));
            Assert.AreSame(DiskZones.Empty, DnsData.ReadDiskZones(null, []));
        }
        finally
        {
            Delete(directory);
        }
    }
}
