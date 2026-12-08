namespace Tedd.DNS.ZoneFiles.Tests;

/// <summary>
/// Zone files on disk: the rules of a complete zone, the zone name of a file, <c>$INCLUDE</c>, and the list of paths
/// of <see cref="DnsZoneFileSet"/> with its detection of changes.
/// </summary>
[TestClass]
public sealed class DnsZoneFileDiskTests
{
    private const string Soa = "@ 300 IN SOA ns1 hostmaster 1 1h 15m 1w 60\n";

    /// <summary>A directory for the files of one test. Dispose deletes it.</summary>
    private sealed class TestDirectory : IDisposable
    {
        // The full form of the path, as the reader gives it: a test root such as "D:\a\_temp/test-data" has mixed separators.
        public string Root { get; } = System.IO.Path.GetFullPath(System.IO.Path.Combine(
            Environment.GetEnvironmentVariable("TEDD_DNS_TEST_ROOT") is { Length: > 0 } root ? root : System.IO.Path.Combine(System.IO.Path.GetTempPath(), "tedd-dns-tests"),
            "zone-files", Guid.NewGuid().ToString("N")));

        public TestDirectory() => Directory.CreateDirectory(Root);

        public string Path(params string[] parts) => System.IO.Path.Combine([Root, .. parts]);

        public string Write(string name, string text)
        {
            string path = Path(name.Split('/'));
            Directory.CreateDirectory(System.IO.Path.GetDirectoryName(path)!);
            File.WriteAllText(path, text);
            return path;
        }

        public void Dispose()
        {
            try
            {
                Directory.Delete(Root, recursive: true);
            }
            catch (IOException)
            {
                // A scanner of the system can hold a file open. The directory is under the test root, which is deleted later.
            }
        }
    }

    private static string[] Names(DnsZoneFile file) => [.. file.Records.Where(r => r.Type != DnsRecordType.SOA).Select(r => $"{r.Name.ToString(false)} {r.Type.ToMnemonic()} {r.Data}")];

    private static void AssertNoErrors(DnsZoneFile file) => Assert.IsTrue(file.Success, string.Join("; ", file.Errors));

    // ----- The rules of a complete zone -----

    [TestMethod]
    public void ParseZoneAcceptsACompleteZoneAndGivesTheSourceOfItsName()
    {
        DnsZoneFile named = DnsZoneFile.ParseZone(Soa + "www 60 IN A 192.0.2.1\n", DnsName.Parse("Example.Test"));
        AssertNoErrors(named);
        Assert.AreEqual(DnsZoneNameSource.Caller, named.NameSource);
        Assert.AreEqual("www.Example.Test", named.Records[1].Name.ToString(false));
        Assert.IsNull(named.Path);
        Assert.IsEmpty(named.Files);

        DnsZoneFile fromOrigin = DnsZoneFile.ParseZone("$ORIGIN Example.Test.\n" + Soa + "www 60 IN A 192.0.2.1\n");
        AssertNoErrors(fromOrigin);
        Assert.AreEqual(DnsZoneNameSource.File, fromOrigin.NameSource);
        Assert.AreEqual("example.test", fromOrigin.Origin.ToString(false), "The name from the file is in lower case.");

        DnsZoneFile fromSoa = DnsZoneFile.ParseZone("example.test. 300 IN SOA ns1 hostmaster 1 1h 15m 1w 60\nwww 60 IN A 192.0.2.1\n");
        AssertNoErrors(fromSoa);
        Assert.AreEqual(DnsZoneNameSource.File, fromSoa.NameSource);
        Assert.AreEqual("www.example.test", fromSoa.Records[1].Name.ToString(false), "A relative name is relative to the zone name.");
    }

    [TestMethod]
    public void ParseZoneRefusesATextThatIsNotACompleteZone()
    {
        DnsName zone = DnsName.Parse("example.test");

        DnsZoneFile unnamed = DnsZoneFile.ParseZone(Soa + "www 60 IN A 192.0.2.1\n");
        Assert.AreEqual(DnsZoneNameSource.None, unnamed.NameSource);
        Assert.Contains("does not give the zone name", unnamed.Errors.Single().Message);

        Assert.Contains("no SOA record", DnsZoneFile.ParseZone("www 60 IN A 192.0.2.1\n", zone).Errors.Single().Message);
        Assert.Contains("2 SOA records", DnsZoneFile.ParseZone(Soa + Soa, zone).Errors.Single().Message);
        Assert.Contains("no SOA record", DnsZoneFile.ParseZone("$ORIGIN other.test.\n" + Soa, zone).Errors.Single().Message, "The SOA record is for another name.");
        Assert.Contains("no SOA record", DnsZoneFile.ParseZone("@ 300 CH SOA ns1 hostmaster 1 1h 15m 1w 60\n", zone).Errors.Single().Message, "The SOA record has another class.");
        Assert.Contains("root", DnsZoneFile.ParseZone(Soa, DnsName.Root).Errors.Single().Message);
        Assert.Contains("can not be a zone name", DnsZoneFile.ParseZone(Soa, DnsName.Parse("*.example.test")).Errors.Single().Message);

        // An error in a line: the SOA record can be the entry that was skipped, so its absence is not a second error.
        DnsZoneFile broken = DnsZoneFile.ParseZone("@ 300 IN SOA ns1 hostmaster serial 1h 15m 1w 60\nwww 60 IN A 192.0.2.1\n", zone);
        CollectionAssert.AreEqual(new[] { 1 }, broken.Errors.Select(e => e.Line).ToArray());

        // A text has no directory for $INCLUDE.
        DnsZoneFile include = DnsZoneFile.ParseZone(Soa + "$INCLUDE more.zone\n", zone);
        Assert.AreEqual(2, include.Errors.Single().Line);
        Assert.Contains("$INCLUDE", include.Errors[0].Message);
    }

    [TestMethod]
    [DataRow("example.com", true)]
    [DataRow("lan", true)]
    [DataRow("1.168.192.in-addr.arpa", true)]
    [DataRow("_tcp.example.com", true)]
    [DataRow("xn--bcher-kva.example", true)]
    [DataRow("*.example.com", false)]
    [DataRow("two\\ words.example", false)]
    [DataRow("0/26.1.168.192.in-addr.arpa", false)]
    public void IsZoneNameAcceptsHostNames(string name, bool expected) => Assert.AreEqual(expected, DnsZoneFile.IsZoneName(DnsName.Parse(name)));

    [TestMethod]
    public void TheRootIsNotAZoneName() => Assert.IsFalse(DnsZoneFile.IsZoneName(DnsName.Root));

    [TestMethod]
    [DataRow("example.com.zone", "example.com")]
    [DataRow("EXAMPLE.Com.ZONE", "example.com")]
    [DataRow("lan.zone", "lan")]
    [DataRow("1.168.192.in-addr.arpa.zone", "1.168.192.in-addr.arpa")]
    // The stock files of BIND are not the zones "local", "127" and "empty".
    [DataRow("db.local", null)]
    [DataRow("db.127", null)]
    [DataRow("db.empty", null)]
    [DataRow("db.example.com", null)]
    [DataRow("example.com.db", null)]
    [DataRow("example.com", null)]
    [DataRow(".zone", null)]
    [DataRow("my file.zone", null)]
    public void OnlyAFileNameWithTheZoneExtensionGivesAZoneName(string file, string? expected)
    {
        Assert.AreEqual(expected, DnsZoneFile.GetZoneNameOfFile(file)?.ToString(false));
        Assert.AreEqual(expected, DnsZoneFile.GetZoneNameOfFile(System.IO.Path.Combine("zones", file))?.ToString(false));
    }

    // ----- Load -----

    [TestMethod]
    public void LoadFindsTheZoneNameInOrder()
    {
        using var directory = new TestDirectory();
        const string relative = Soa + "www 60 IN A 192.0.2.1\n";

        // 1. The name of the caller, as the zone statement of BIND gives it.
        DnsZoneFile called = DnsZoneFile.Load(directory.Write("db.example", relative), DnsName.Parse("example.test"));
        AssertNoErrors(called);
        Assert.AreEqual(DnsZoneNameSource.Caller, called.NameSource);
        Assert.AreEqual("www.example.test", called.Records[1].Name.ToString(false));
        Assert.AreEqual(directory.Path("db.example"), called.Path);
        CollectionAssert.AreEqual(new[] { called.Path }, called.Files.ToArray());

        // 2. The name that the file gives. It wins over the file name.
        DnsZoneFile fromFile = DnsZoneFile.Load(directory.Write("other.zone", "$ORIGIN example.test.\n" + relative));
        AssertNoErrors(fromFile);
        Assert.AreEqual(DnsZoneNameSource.File, fromFile.NameSource);
        Assert.AreEqual("example.test", fromFile.Origin.ToString(false));

        // 3. The file name with the extension ".zone".
        DnsZoneFile fromName = DnsZoneFile.Load(directory.Write("Example.Test.zone", relative));
        AssertNoErrors(fromName);
        Assert.AreEqual(DnsZoneNameSource.FileName, fromName.NameSource);
        Assert.AreEqual("www.example.test", fromName.Records[1].Name.ToString(false));

        // 4. No name: the file is not a zone. "db.local" must not make the server the authority for "local".
        DnsZoneFile stock = DnsZoneFile.Load(directory.Write("db.local", relative));
        Assert.AreEqual(DnsZoneNameSource.None, stock.NameSource);
        Assert.Contains("does not give the zone name", stock.Errors.Single().Message);

        // The name of the caller is the zone, also if the file is for another name.
        DnsZoneFile wrong = DnsZoneFile.Load(directory.Write("wrong.zone", "$ORIGIN other.test.\n" + relative), DnsName.Parse("example.test"));
        Assert.Contains("no SOA record for example.test", wrong.Errors.Single().Message);
    }

    [TestMethod]
    public void LoadReportsAFileThatCanNotBeRead()
    {
        using var directory = new TestDirectory();

        DnsZoneFile absent = DnsZoneFile.Load(directory.Path("absent.zone"));
        Assert.Contains("does not exist", absent.Errors.Single().Message);
        Assert.AreEqual(directory.Path("absent.zone"), absent.Path);
        Assert.HasCount(1, absent.Files, "The absent file is one of the files to look at for a change.");
        Assert.IsEmpty(absent.Records);

        DnsZoneFile binary = DnsZoneFile.Load(directory.Write("binary.zone", "\0\0\0"));
        Assert.Contains("not a text file", binary.Errors.Single().Message);

        // A directory is not a file.
        DnsZoneFile folder = DnsZoneFile.Load(directory.Root);
        Assert.IsFalse(folder.Success);

        // A file with a byte order mark and Windows line ends.
        File.WriteAllBytes(directory.Path("bom.example.zone"), [0xEF, 0xBB, 0xBF, .. System.Text.Encoding.UTF8.GetBytes(Soa.Replace("\n", "\r\n") + "www 60 IN A 192.0.2.1\r\n")]);
        AssertNoErrors(DnsZoneFile.Load(directory.Path("bom.example.zone")));
    }

    // ----- $INCLUDE -----

    [TestMethod]
    public void IncludeReadsAnotherFileAndRestoresTheOriginAndTheOwner()
    {
        using var directory = new TestDirectory();
        string main = directory.Write("example.test.zone", """
            $TTL 300
            @     IN SOA ns1 hostmaster 1 1h 15m 1w 60
                  IN NS  ns1
            ns1   IN A   192.0.2.1
            www   IN A   192.0.2.10
            $INCLUDE hosts.inc ; the hosts of the office
                  IN AAAA 2001:db8::10
            $INCLUDE sub/more.inc sub
            mail  IN A   192.0.2.25
            """);
        string hosts = directory.Write("hosts.inc", "host1 IN A 192.0.2.101\n$ORIGIN lab.example.test.\nhost2 IN A 192.0.2.102\n   IN TXT \"second\"\n");
        string more = directory.Write("sub/more.inc", "@ IN A 192.0.2.200\napi 60 IN A 192.0.2.201\n$INCLUDE deeper.inc\n");
        string deeper = directory.Write("sub/deeper.inc", "deep IN A 192.0.2.202\n");

        DnsZoneFile file = DnsZoneFile.Load(main);
        AssertNoErrors(file);
        CollectionAssert.AreEqual(new[]
        {
            "example.test NS ns1.example.test.",
            "ns1.example.test A 192.0.2.1",
            "www.example.test A 192.0.2.10",
            "host1.example.test A 192.0.2.101",
            // $ORIGIN in the included file applies to the end of that file only.
            "host2.lab.example.test A 192.0.2.102",
            "host2.lab.example.test TXT \"second\"",
            // The owner name is that of the record before the directive again.
            "www.example.test AAAA 2001:db8::10",
            // The origin of the directive, relative to the origin of the file.
            "sub.example.test A 192.0.2.200",
            "api.sub.example.test A 192.0.2.201",
            // A file name in an included file is relative to that file.
            "deep.sub.example.test A 192.0.2.202",
            "mail.example.test A 192.0.2.25",
        }, Names(file));
        CollectionAssert.AreEqual(new[] { main, hosts, more, deeper }, file.Files.ToArray());
        Assert.AreEqual(300u, file.Records.Single(r => r.Name.ToString(false) == "deep.sub.example.test").Ttl, "$TTL of the first file.");
    }

    [TestMethod]
    public void AnErrorOfAnIncludedFileHasTheLineOfTheDirective()
    {
        using var directory = new TestDirectory();
        string main = directory.Write("example.test.zone", Soa + "www 60 IN A 192.0.2.1\n$INCLUDE absent.inc\n$INCLUDE bad.inc\n$INCLUDE\n$INCLUDE loop.inc\nmail 60 IN A 192.0.2.25\n");
        directory.Write("bad.inc", "ok 60 IN A 192.0.2.2\nbad 60 IN A 300.1.1.1\n$INCLUDE worse.inc\n");
        directory.Write("worse.inc", "\n\nworse 60 IN NOTATYPE x\n");
        directory.Write("loop.inc", "loop 60 IN A 192.0.2.3\n$INCLUDE loop.inc\n");

        DnsZoneFile file = DnsZoneFile.Load(main);
        CollectionAssert.AreEqual(new[] { 3, 4, 4, 5, 6 }, file.Errors.Select(e => e.Line).ToArray());
        Assert.Contains("absent.inc", file.Errors[0].Message);
        Assert.Contains("does not exist", file.Errors[0].Message);
        Assert.StartsWith("bad.inc, line 2: ", file.Errors[1].Message);
        Assert.StartsWith("worse.inc, line 3: ", file.Errors[2].Message);
        Assert.Contains("file name", file.Errors[3].Message);
        Assert.Contains("nested", file.Errors[4].Message, "A file that includes itself stops at the depth limit.");
        // The entries without an error are read, also those after the directives.
        Assert.IsTrue(file.Records.Any(r => r.Name.ToString(false) == "mail.example.test"));
        Assert.IsTrue(file.Records.Any(r => r.Name.ToString(false) == "ok.example.test"));
        Assert.AreEqual(DnsZoneFile.MaxIncludeDepth, file.Records.Count(r => r.Name.ToString(false) == "loop.example.test"));
        // The absent file is in the list: when it comes into existence, that is a change.
        Assert.IsTrue(file.Files.Contains(directory.Path("absent.inc")));
    }

    // ----- The list of paths -----

    [TestMethod]
    public void TheListGivesFilesDirectoriesAndNamedFiles()
    {
        using var directory = new TestDirectory();
        const string relative = Soa + "www 60 IN A 192.0.2.1\n";
        string b = directory.Write("zones/b.example.zone", relative);
        string a = directory.Write("zones/A.example.ZONE", relative);
        directory.Write("zones/db.local", relative);
        directory.Write("zones/notes.txt", "not a zone");
        directory.Write("zones/deeper/c.example.zone", relative);
        string single = directory.Write("single/origin.txt", "$ORIGIN single.test.\n" + relative);
        string named = directory.Write("bind/db.named", relative);
        // A complete path can have the character "=".
        string equals = directory.Write("a=b/equals.test.zone", relative);

        DnsZoneFileSet set = DnsZoneFileSet.Load($"""
            # The zones of the test

            {directory.Path("zones")}
              "{single}"
            Named.Test = {named}
            {equals}
            """.ReplaceLineEndings("\r\n"));

        Assert.IsEmpty(set.Errors, string.Join("; ", set.Errors));
        // The files of a directory in the order of their names, without the files of its subdirectories.
        CollectionAssert.AreEqual(new[] { a, b, single, named, equals }, set.Files.Select(f => f.Path).ToArray());
        foreach (DnsZoneFile file in set.Files) AssertNoErrors(file);
        CollectionAssert.AreEqual(new[] { "a.example", "b.example", "single.test", "named.test", "equals.test" }, set.Files.Select(f => f.Origin.ToString(false)).ToArray());
        CollectionAssert.AreEqual(
            new[] { DnsZoneNameSource.FileName, DnsZoneNameSource.FileName, DnsZoneNameSource.File, DnsZoneNameSource.Caller, DnsZoneNameSource.FileName },
            set.Files.Select(f => f.NameSource).ToArray());

        // No list: no files.
        Assert.IsEmpty(DnsZoneFileSet.Load(null).Files);
        Assert.IsEmpty(DnsZoneFileSet.Load(" \n# only a comment\n").Files);
    }

    [TestMethod]
    public void TheListReportsLinesThatAreNotValid()
    {
        using var directory = new TestDirectory();
        string file = directory.Write("zones/example.test.zone", Soa);
        string absent = directory.Path("zones", "absent.test.zone");

        DnsZoneFileSet set = DnsZoneFileSet.Load(string.Join('\n',
            "zones/example.test.zone",                     // 1: not a full path
            "example.test=relative.zone",                  // 2: not a full path
            "bad name=" + file,                            // 3: not a zone name
            "*.example.test=" + file,                      // 4: not a zone name
            "example.test=" + directory.Path("zones"),     // 5: a zone name for a directory
            absent,                                        // 6: valid as a line; the file reports that it is absent
            file));                                        // 7: valid

        CollectionAssert.AreEqual(new[] { 1, 2, 3, 4, 5 }, set.Errors.Select(e => e.Line).ToArray());
        Assert.Contains("not a full path", set.Errors[0].Message);
        Assert.Contains("not a full path", set.Errors[1].Message);
        Assert.Contains("not a zone name", set.Errors[2].Message);
        Assert.Contains("not a zone name", set.Errors[3].Message);
        Assert.Contains("directory", set.Errors[4].Message);
        CollectionAssert.AreEqual(new[] { absent, file }, set.Files.Select(f => f.Path).ToArray());
        Assert.Contains("does not exist", set.Files[0].Errors.Single().Message);
        Assert.IsTrue(set.Files[1].Success);
    }

    [TestMethod]
    public void TheFirstSourceOfAZoneNameWins()
    {
        using var directory = new TestDirectory();
        string first = directory.Write("zones/example.test.zone", Soa + "www 60 IN A 192.0.2.1\n");
        string second = directory.Write("other/copy.txt", "$ORIGIN Example.Test.\n" + Soa);
        string taken = directory.Write("zones/taken.test.zone", Soa);
        string broken = directory.Write("zones/broken.test.zone", Soa + "bad 60 IN A 300.1.1.1\n");
        string again = directory.Write("other/broken-copy.txt", "$ORIGIN broken.test.\n" + Soa);

        DnsZoneFileSet set = DnsZoneFileSet.Load(string.Join('\n', directory.Path("zones"), second, again), [DnsName.Parse("Taken.Test")]);

        Dictionary<string, DnsZoneFile> files = set.Files.ToDictionary(f => f.Path!);
        Assert.IsTrue(files[first].Success);
        Assert.Contains(first, files[second].Errors.Single().Message, "The error names the file that has the zone.");
        Assert.Contains("exists already", files[taken].Errors.Single().Message, "Another source has the zone.");
        Assert.IsFalse(files[broken].Success);
        Assert.IsTrue(files[again].Success, "A file with an error does not take the zone name.");

        // One file from a directory and from a line with a zone name: one time, with the name of the line.
        string named = directory.Write("zones/db.named", Soa);
        DnsZoneFileSet twice = DnsZoneFileSet.Load(string.Join('\n', directory.Path("zones", "db.named"), "named.test=" + named, named));
        DnsZoneFile only = twice.Files.Single();
        Assert.IsTrue(only.Success, string.Join("; ", only.Errors));
        Assert.AreEqual("named.test", only.Origin.ToString(false));
    }

    [TestMethod]
    public void TheSignatureShowsAChangeOnDisk()
    {
        using var directory = new TestDirectory();
        string zone = directory.Write("zones/example.test.zone", Soa + "www 60 IN A 192.0.2.1\n$INCLUDE ../hosts.inc\n$INCLUDE ../later.inc\n");
        string hosts = directory.Write("hosts.inc", "host1 60 IN A 192.0.2.101\n");
        string paths = directory.Path("zones");

        DnsZoneFileSet set = DnsZoneFileSet.Load(paths);
        Assert.AreEqual(set.Signature, set.ReadSignature(), "Without a change, the state of the disk is that of the read.");
        Assert.AreEqual(set.Signature, DnsZoneFileSet.Load(paths).Signature);
        Assert.Contains("later.inc", set.Files.Single().Errors.Single().Message);

        // The tests change the size of a file: the time of a file can have a coarse resolution.
        File.AppendAllText(zone, "mail 60 IN A 192.0.2.25\n");
        Assert.AreNotEqual(set.Signature, set.ReadSignature(), "The zone file changed.");
        set = DnsZoneFileSet.Load(paths);
        Assert.AreEqual(set.Signature, set.ReadSignature());

        File.AppendAllText(hosts, "host2 60 IN A 192.0.2.102\n");
        Assert.AreNotEqual(set.Signature, set.ReadSignature(), "An included file changed.");
        set = DnsZoneFileSet.Load(paths);

        directory.Write("later.inc", "later 60 IN A 192.0.2.103\n");
        Assert.AreNotEqual(set.Signature, set.ReadSignature(), "An included file that was absent is there now.");
        set = DnsZoneFileSet.Load(paths);
        AssertNoErrors(set.Files.Single());
        Assert.HasCount(6, set.Files[0].Records, "SOA, www, mail, host1, host2, later.");

        string added = directory.Write("zones/new.test.zone", Soa);
        Assert.AreNotEqual(set.Signature, set.ReadSignature(), "The directory has a new zone file.");
        set = DnsZoneFileSet.Load(paths);
        Assert.HasCount(2, set.Files);

        directory.Write("zones/notes.txt", "not a zone file");
        Assert.AreEqual(set.Signature, set.ReadSignature(), "A file that is not a zone file is not a change.");

        File.Delete(added);
        Assert.AreNotEqual(set.Signature, set.ReadSignature(), "A zone file is gone.");

        // A file of the list that is absent, and then there.
        string absent = directory.Path("absent.test.zone");
        DnsZoneFileSet waiting = DnsZoneFileSet.Load(absent);
        Assert.AreEqual(waiting.Signature, waiting.ReadSignature());
        File.WriteAllText(absent, Soa);
        Assert.AreNotEqual(waiting.Signature, waiting.ReadSignature());

        // A change of the list is a change, also without a change on disk.
        Assert.AreNotEqual(DnsZoneFileSet.Load(zone).Signature, DnsZoneFileSet.Load("example.test=" + zone).Signature);
    }
}
