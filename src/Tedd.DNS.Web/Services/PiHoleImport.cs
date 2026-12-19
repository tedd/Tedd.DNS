using System.IO.Compression;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;
using Tedd.DNS.Modules.Sqlite;

namespace Tedd.DNS.Web.Services;

/// <summary>
/// Import of a Pi-hole teleporter file (the zip file that Pi-hole 6 exports under Settings, Teleporter). The import reads
/// the groups, the subscribed lists (adlists), the domain rules (allow and deny, exact and regular expressions) and the
/// clients from <c>etc/pihole/gravity.db</c>, and adds what this installation does not have. It never changes or deletes
/// stored data: an entry that is stored already stays as it is.
/// </summary>
public sealed class PiHoleImportService(DnsData data)
{
    /// <summary>The largest zip file that the page accepts.</summary>
    public const int MaxFileBytes = 64 * 1024 * 1024;
    /// <summary>The largest gravity database in the zip file. The exported database has no downloaded domains, so it is small.</summary>
    public const int MaxDatabaseBytes = 64 * 1024 * 1024;
    private const string GravityEntry = "etc/pihole/gravity.db";

    // Pi-hole adds options to a regular expression after a semicolon: ";querytype=AAAA", ";invert", ";reply=nxdomain".
    private static readonly Regex PiHoleRegexOption = new(@";\s*(querytype|invert|reply)\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    public sealed record PiHoleGroup(long Id, string Name, string Description, bool Enabled);
    public sealed record PiHoleList(string Address, ListKind Kind, bool Enabled, string Comment, IReadOnlyList<long> Groups);
    public sealed record PiHoleRule(string Domain, DomainKind Kind, DomainMatch Match, bool Enabled, string Comment, IReadOnlyList<long> Groups);
    public sealed record PiHoleClient(string Address, string Comment, IReadOnlyList<long> Groups);

    /// <summary>An entry of the file that this program cannot use.</summary>
    /// <param name="Part">"List", "Domain rule" or "Client".</param>
    public sealed record Skipped(string Part, string Value, string Reason);

    /// <summary>The content of a teleporter file, in the form of this program. The domains and addresses are in their normal form.</summary>
    public sealed class TeleporterFile
    {
        public List<PiHoleGroup> Groups { get; } = [];
        public List<PiHoleList> Lists { get; } = [];
        public List<PiHoleRule> Rules { get; } = [];
        public List<PiHoleClient> Clients { get; } = [];
        public List<Skipped> Skipped { get; } = [];
    }

    /// <summary>What an import adds, and what it leaves out because the store has it already.</summary>
    public sealed class ImportPlan
    {
        public List<DnsGroup> NewGroups { get; } = [];
        public List<SubscribedList> NewLists { get; } = [];
        public List<DomainRule> NewRules { get; } = [];
        public List<DnsClientEntry> NewClients { get; } = [];
        public int ExistingGroups { get; set; }
        public int ExistingLists { get; set; }
        public int ExistingRules { get; set; }
        public int ExistingClients { get; set; }
        public int Added => NewGroups.Count + NewLists.Count + NewRules.Count + NewClients.Count;
    }

    // ----- Read -----

    /// <summary>Reads a teleporter zip file without a change of the store.</summary>
    /// <exception cref="InvalidOperationException">The data is not a teleporter file that this program can read.</exception>
    public static TeleporterFile Read(byte[] zip)
    {
        byte[] database;
        try
        {
            using var archive = new ZipArchive(new MemoryStream(zip, writable: false), ZipArchiveMode.Read);
            ZipArchiveEntry? entry = archive.Entries.FirstOrDefault(e => string.Equals(e.FullName.Replace('\\', '/').TrimStart('/'), GravityEntry, StringComparison.OrdinalIgnoreCase))
                ?? archive.Entries.FirstOrDefault(e => string.Equals(e.Name, "gravity.db", StringComparison.OrdinalIgnoreCase));
            if (entry is null)
            {
                bool oldFormat = archive.Entries.Any(e => e.Name.EndsWith(".json", StringComparison.OrdinalIgnoreCase));
                throw new InvalidOperationException(oldFormat
                    ? "The zip file has no gravity.db. This program reads the teleporter files of Pi-hole 6."
                    : "The zip file has no gravity.db, so it is not a Pi-hole teleporter file.");
            }
            if (entry.Length > MaxDatabaseBytes) throw new InvalidOperationException($"The gravity.db in the file has {entry.Length:N0} bytes. The limit is {MaxDatabaseBytes / (1024 * 1024)} MB.");
            using Stream stream = entry.Open();
            using var buffer = new MemoryStream();
            // The length in the directory of the zip file can be false; the copy stops at the limit.
            byte[] chunk = new byte[81920];
            int read;
            while ((read = stream.Read(chunk, 0, chunk.Length)) > 0)
            {
                if (buffer.Length + read > MaxDatabaseBytes) throw new InvalidOperationException($"The gravity.db in the file is larger than {MaxDatabaseBytes / (1024 * 1024)} MB.");
                buffer.Write(chunk, 0, read);
            }
            database = buffer.ToArray();
        }
        catch (InvalidDataException e)
        {
            throw new InvalidOperationException("The file is not a zip file: " + e.Message);
        }
        return ReadGravity(database);
    }

    /// <summary>Reads the tables of a Pi-hole gravity database.</summary>
    /// <exception cref="InvalidOperationException">The data is not a gravity database.</exception>
    public static TeleporterFile ReadGravity(byte[] database)
    {
        SqliteIoModule.EnsureProviderRegistered();
        var file = new TeleporterFile();
        string tempFile = Path.Combine(Path.GetTempPath(), $"tedd-dns-pihole-{Guid.NewGuid():N}.db");
        try
        {
            File.WriteAllBytes(tempFile, database);
            using var db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = tempFile, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
            db.Open();
            HashSet<string> tables = [.. Query(db, "SELECT name FROM sqlite_master WHERE type IN ('table','view')").Select(r => Text(r[0]))];
            if (!tables.Contains("adlist") || !tables.Contains("domainlist") || !tables.Contains("group"))
                throw new InvalidOperationException("The gravity.db has not the tables of Pi-hole (adlist, domainlist, group).");

            Dictionary<long, List<long>> Members(string table, string column) =>
                !tables.Contains(table) ? [] : Query(db, $"SELECT {column}, group_id FROM {table} ORDER BY group_id")
                    .GroupBy(r => Integer(r[0])).ToDictionary(g => g.Key, g => g.Select(r => Integer(r[1])).Distinct().ToList());

            foreach (object?[] row in Query(db, "SELECT id, name, description, enabled FROM \"group\" ORDER BY id"))
                file.Groups.Add(new PiHoleGroup(Integer(row[0]), Text(row[1]).Trim(), Text(row[2]).Trim(), Flag(row[3])));

            Dictionary<long, List<long>> listGroups = Members("adlist_by_group", "adlist_id");
            foreach (object?[] row in Query(db, "SELECT id, address, enabled, comment, type FROM adlist ORDER BY id"))
            {
                string address = Text(row[1]).Trim();
                if (ValidateListAddress(address) is { } error)
                {
                    file.Skipped.Add(new Skipped("List", address, error));
                    continue;
                }
                ListKind kind = Integer(row[4]) == 1 ? ListKind.Allow : ListKind.Block;
                file.Lists.Add(new PiHoleList(address, kind, Flag(row[2]), Text(row[3]).Trim(), listGroups.GetValueOrDefault(Integer(row[0])) ?? []));
            }

            Dictionary<long, List<long>> ruleGroups = Members("domainlist_by_group", "domainlist_id");
            foreach (object?[] row in Query(db, "SELECT id, type, domain, enabled, comment FROM domainlist ORDER BY id"))
            {
                string text = Text(row[2]).Trim();
                (DomainKind kind, DomainMatch match)? form = Integer(row[1]) switch
                {
                    0 => (DomainKind.Allow, DomainMatch.Exact),
                    1 => (DomainKind.Deny, DomainMatch.Exact),
                    2 => (DomainKind.Allow, DomainMatch.Regex),
                    3 => (DomainKind.Deny, DomainMatch.Regex),
                    _ => null,
                };
                if (form is not { } f)
                {
                    file.Skipped.Add(new Skipped("Domain rule", text, $"The rule type {Integer(row[1])} is not known."));
                    continue;
                }
                if (f.match == DomainMatch.Regex && PiHoleRegexOption.IsMatch(text))
                {
                    file.Skipped.Add(new Skipped("Domain rule", text, "The expression has a Pi-hole option (;querytype, ;invert or ;reply), which this program does not have."));
                    continue;
                }
                if (DnsData.NormalizeDomainRule(text, f.match, out string? error) is not { } domain)
                {
                    file.Skipped.Add(new Skipped("Domain rule", text, error ?? "The rule is not valid."));
                    continue;
                }
                file.Rules.Add(new PiHoleRule(domain, f.kind, f.match, Flag(row[3]), Text(row[4]).Trim(), ruleGroups.GetValueOrDefault(Integer(row[0])) ?? []));
            }

            if (tables.Contains("client"))
            {
                Dictionary<long, List<long>> clientGroups = Members("client_by_group", "client_id");
                foreach (object?[] row in Query(db, "SELECT id, ip, comment FROM client ORDER BY id"))
                {
                    string text = Text(row[1]).Trim();
                    // Pi-hole also identifies a client by its MAC address, its host name, or an interface (":eth0"). The DNS server sees only the address.
                    if (DnsData.NormalizeClientAddress(text, out _) is not { } address)
                    {
                        file.Skipped.Add(new Skipped("Client", text, "Only a client with an IP address or a network is imported; the DNS server does not see MAC addresses, host names or interfaces."));
                        continue;
                    }
                    file.Clients.Add(new PiHoleClient(address, Text(row[2]).Trim(), clientGroups.GetValueOrDefault(Integer(row[0])) ?? []));
                }
            }
        }
        catch (InvalidOperationException)
        {
            throw;
        }
        catch (Exception e) when (e is not OutOfMemoryException)
        {
            throw new InvalidOperationException("The gravity.db in the file cannot be read: " + e.Message);
        }
        finally
        {
            try { if (File.Exists(tempFile)) File.Delete(tempFile); }
            catch (IOException) { }
        }
        return file;
    }

    /// <summary>The reason why the server cannot download a list from the address, or null.</summary>
    private static string? ValidateListAddress(string address)
    {
        if (address.Length == 0) return "The list has no address.";
        if (Uri.TryCreate(address, UriKind.Absolute, out Uri? uri) && uri.Scheme is "http" or "https") return null;
        return uri?.IsFile == true || address.StartsWith('/') ? "The list is a file on the Pi-hole computer." : "The address is not an http or https address.";
    }

    private static List<object?[]> Query(SqliteConnection db, string sql)
    {
        using SqliteCommand command = db.CreateCommand();
        command.CommandText = sql;
        using SqliteDataReader reader = command.ExecuteReader();
        var rows = new List<object?[]>();
        int fieldCount = reader.FieldCount;
        while (reader.Read())
        {
            object?[] values = new object?[fieldCount];
            for (int i = 0; i < fieldCount; i++) values[i] = reader.IsDBNull(i) ? null : reader.GetValue(i);
            rows.Add(values);
        }
        return rows;
    }

    private static string Text(object? value) => value switch
    {
        null or DBNull => "",
        string text => text,
        long integer => integer.ToString(System.Globalization.CultureInfo.InvariantCulture),
        double real => real.ToString(System.Globalization.CultureInfo.InvariantCulture),
        _ => Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture) ?? "",
    };

    private static long Integer(object? value) => value switch
    {
        long integer => integer,
        double real => (long)real,
        string text when long.TryParse(text, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out long number) => number,
        _ => 0,
    };

    private static bool Flag(object? value) => value is null or DBNull || Integer(value) != 0;

    // ----- Plan and import -----

    /// <summary>
    /// Compares the file with the stored data. A group with the same name (the Pi-hole group 0 is the default group), a
    /// list with the same address, a domain rule with the same kind, match and domain, and a client with the same address
    /// are stored already; the import does not add them a second time and does not change them.
    /// </summary>
    public static ImportPlan Plan(TeleporterFile file, IReadOnlyCollection<DnsGroup> groups, IReadOnlyCollection<SubscribedList> lists, IReadOnlyCollection<DomainRule> rules, IReadOnlyCollection<DnsClientEntry> clients)
    {
        var plan = new ImportPlan();

        // The groups of this installation for each Pi-hole group identifier.
        var groupMap = new Dictionary<long, string>();
        var byName = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (DnsGroup group in groups) byName.TryAdd(group.Name.Trim(), group.Id);
        foreach (PiHoleGroup group in file.Groups)
        {
            if (group.Id == 0)
            {
                groupMap[0] = DnsGroup.DefaultId;
                plan.ExistingGroups++;
                continue;
            }
            string name = group.Name.Length > 0 ? group.Name : "Pi-hole group " + group.Id.ToString(System.Globalization.CultureInfo.InvariantCulture);
            if (byName.TryGetValue(name, out string? id))
            {
                groupMap[group.Id] = id;
                if (plan.NewGroups.All(g => g.Id != id)) plan.ExistingGroups++;
                continue;
            }
            var created = new DnsGroup { Id = NewId(), Name = name, Description = group.Description, Enabled = group.Enabled };
            plan.NewGroups.Add(created);
            byName[name] = created.Id;
            groupMap[group.Id] = created.Id;
        }
        // A reference to a group that the file does not have: the Pi-hole default group exists without a row too.
        groupMap.TryAdd(0, DnsGroup.DefaultId);
        List<string> Map(IReadOnlyList<long> ids) => [.. ids.Where(groupMap.ContainsKey).Select(id => groupMap[id]).Distinct(StringComparer.Ordinal)];

        var listAddresses = lists.Select(l => l.Address.Trim()).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (PiHoleList list in file.Lists)
        {
            if (!listAddresses.Add(list.Address))
            {
                plan.ExistingLists++;
                continue;
            }
            plan.NewLists.Add(new SubscribedList
            {
                Address = list.Address,
                Kind = list.Kind,
                Format = ListFormat.Domains,
                Enabled = list.Enabled,
                Comment = list.Comment,
                GroupIds = Map(list.Groups),
                UpdateEvery = SubscribedList.DefaultUpdateEvery,
                UpdateUnit = SubscribedList.DefaultUpdateUnit,
            });
        }

        var ruleKeys = rules.Select(RuleKey).ToHashSet();
        foreach (PiHoleRule rule in file.Rules)
        {
            var created = new DomainRule { Domain = rule.Domain, Kind = rule.Kind, Match = rule.Match, Enabled = rule.Enabled, Comment = rule.Comment, GroupIds = Map(rule.Groups) };
            if (!ruleKeys.Add(RuleKey(created)))
            {
                plan.ExistingRules++;
                continue;
            }
            plan.NewRules.Add(created);
        }

        var clientAddresses = clients.Select(c => DnsData.NormalizeClientAddress(c.Address, out _) ?? c.Address).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (PiHoleClient client in file.Clients)
        {
            if (!clientAddresses.Add(client.Address))
            {
                plan.ExistingClients++;
                continue;
            }
            plan.NewClients.Add(new DnsClientEntry { Address = client.Address, Comment = client.Comment, GroupIds = Map(client.Groups) });
        }
        return plan;
    }

    // An exact domain does not depend on case; an expression is compared as it is written, as the domain rule page does.
    private static (DomainKind, DomainMatch, string) RuleKey(DomainRule rule) =>
        (rule.Kind, rule.Match, rule.Match == DomainMatch.Exact ? rule.Domain.Trim().TrimEnd('.').ToLowerInvariant() : rule.Domain.Trim());

    private static string NewId() => Guid.NewGuid().ToString("N")[..12];

    /// <summary>The plan for the file against the data that is stored now.</summary>
    public async Task<ImportPlan> PlanAsync(TeleporterFile file, CancellationToken cancellationToken = default) =>
        Plan(file, await data.GetGroupsAsync(cancellationToken), await data.Lists.GetAllAsync(cancellationToken), await data.Domains.GetAllAsync(cancellationToken), await data.Clients.GetAllAsync(cancellationToken));

    /// <summary>
    /// Adds the groups, lists, domain rules and clients of the file that the store does not have. The comparison is made
    /// again against the store at the time of the call. The new lists have no domains until their first download, which
    /// the list update service starts by itself.
    /// </summary>
    public async Task<ImportPlan> ImportAsync(TeleporterFile file, CancellationToken cancellationToken = default)
    {
        ImportPlan plan = await PlanAsync(file, cancellationToken);
        // The groups first, so that no list, rule or client refers to a group that is not stored.
        foreach (DnsGroup group in plan.NewGroups) await data.Groups.SaveAsync(group, cancellationToken);
        foreach (SubscribedList list in plan.NewLists) await data.Lists.SaveAsync(list, cancellationToken);
        foreach (DomainRule rule in plan.NewRules) await data.Domains.SaveAsync(rule, cancellationToken);
        foreach (DnsClientEntry client in plan.NewClients) await data.Clients.SaveAsync(client, cancellationToken);
        if (plan.Added > 0) await data.RebuildRuntimeAsync(cancellationToken);
        return plan;
    }
}
