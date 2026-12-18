using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Tedd.DNS.Client;
using Tedd.DNS.Modular;
using Tedd.DNS.ZoneFiles;

namespace Tedd.DNS.Web.Services;

/// <summary>An object of the web interface that is stored as one JSON value under its identifier.</summary>
public interface IEntity
{
    string Id { get; set; }
}

/// <summary>A set of rules. Clients belong to groups; domain rules and subscribed lists apply to groups.</summary>
public sealed class DnsGroup : IEntity
{
    /// <summary>The identifier of the group that every client belongs to unless it is assigned to other groups.</summary>
    public const string DefaultId = "default";

    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Description { get; set; } = "";
    public bool Enabled { get; set; } = true;
}

/// <summary>A client (one address or a network in CIDR form) and its groups.</summary>
public sealed class DnsClientEntry : IEntity
{
    public string Id { get; set; } = "";
    /// <summary>An IP address ("192.168.1.20") or a network ("192.168.1.0/24", "fd00::/64").</summary>
    public string Address { get; set; } = "";
    public string Comment { get; set; } = "";
    public List<string> GroupIds { get; set; } = [DnsGroup.DefaultId];
}

public enum DomainKind
{
    Deny,
    Allow,
}

public enum DomainMatch
{
    Exact,
    Regex,
}

/// <summary>A rule that allows or denies one domain (exact) or all names that match a regular expression.</summary>
public sealed class DomainRule : IEntity
{
    public string Id { get; set; } = "";
    /// <summary>The domain name, or the regular expression.</summary>
    public string Domain { get; set; } = "";
    public DomainKind Kind { get; set; }
    public DomainMatch Match { get; set; }
    public bool Enabled { get; set; } = true;
    public string Comment { get; set; } = "";
    public List<string> GroupIds { get; set; } = [DnsGroup.DefaultId];
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public enum ListKind
{
    Block,
    Allow,
}

/// <summary>How the lines of a subscribed list are read and matched.</summary>
public enum ListFormat
{
    /// <summary>Plain domains (hosts files, filter lists, one domain for each line; see <see cref="ListSyntax"/>). An entry matches the domain and its subdomains.</summary>
    Domains,
    /// <summary>Wildcard patterns with "*" and "?", for example "*.ads.example.com". A pattern matches the full name.</summary>
    Wildcard,
    /// <summary>Regular expressions, one for each line.</summary>
    Regex,
}

/// <summary>The unit of the update interval of a subscribed list.</summary>
public enum ListIntervalUnit
{
    Hours,
    Days,
    Months,
}

/// <summary>A list of domains, wildcard patterns, or regular expressions from a URL or a file that the server downloads at intervals.</summary>
public sealed class SubscribedList : IEntity
{
    public const int DefaultUpdateEvery = 7;
    public const ListIntervalUnit DefaultUpdateUnit = ListIntervalUnit.Days;
    public const int DefaultRetryMinutes = 10;
    public const int DefaultGiveUpDays = 7;

    public string Id { get; set; } = "";
    /// <summary>An http(s) URL, a file URL, or a file path.</summary>
    public string Address { get; set; } = "";
    public ListKind Kind { get; set; }
    public ListFormat Format { get; set; }
    /// <summary>How the server finds the entries in the lines. <see cref="ListSyntax.Auto"/> (default): the first lines of each download select it.</summary>
    public ListSyntax Syntax { get; set; }
    /// <summary>The regular expression for <see cref="ListSyntax.Custom"/>. The group "name", else the first group, else the full match, is the entry.</summary>
    public string Pattern { get; set; } = "";
    public bool Enabled { get; set; } = true;
    public string Comment { get; set; } = "";
    public List<string> GroupIds { get; set; } = [DnsGroup.DefaultId];

    // ----- Schedule (set on the list page) -----

    /// <summary>
    /// The number of <see cref="UpdateUnit"/> between two downloads. 0: the server does not download the list by itself.
    /// Null in a list from before this setting existed; <see cref="SubscribedListService"/> then stores the old global interval.
    /// </summary>
    public int? UpdateEvery { get; set; }
    public ListIntervalUnit UpdateUnit { get; set; } = DefaultUpdateUnit;
    /// <summary>The wait in minutes after the first failed download. Each more failure doubles the wait, to a maximum of one day.</summary>
    public int RetryMinutes { get; set; } = DefaultRetryMinutes;
    /// <summary>The number of days of failures after which the server stops its attempts until a person starts an update. 0: it never stops.</summary>
    public int GiveUpDays { get; set; } = DefaultGiveUpDays;

    // ----- State (written by the update service) -----

    public DateTimeOffset? LastUpdated { get; set; }
    /// <summary>The number of entries after the last update.</summary>
    public int EntryCount { get; set; }
    /// <summary>The number of lines of the last download with content from which no entry came.</summary>
    public int InvalidCount { get; set; }
    /// <summary>The syntax that the last good download had: the result of the detection for <see cref="ListSyntax.Auto"/>.</summary>
    public ListSyntax? DetectedSyntax { get; set; }
    /// <summary>The result of the last update: empty for success, else the error text.</summary>
    public string Status { get; set; } = "";
    /// <summary>The number of failed downloads since the last good one.</summary>
    public int FailureCount { get; set; }
    /// <summary>The time of the first failure since the last good download.</summary>
    public DateTimeOffset? FailingSince { get; set; }
    /// <summary>The earliest time of the next attempt after a failure.</summary>
    public DateTimeOffset? NextAttempt { get; set; }
    /// <summary>True: the failures lasted <see cref="GiveUpDays"/> days. No server tries again until a person starts an update or changes the list.</summary>
    public bool GaveUp { get; set; }

    /// <summary>The value list that holds the entries of this subscription. The name links each entry to its list.</summary>
    [JsonIgnore]
    public string StoreName => SubscribedListService.StorePrefix + Id;

    /// <summary>Removes the result of the downloads, for a list whose entries are not in the store (after an import, or a change of the format).</summary>
    public void ResetState()
    {
        EntryCount = 0;
        InvalidCount = 0;
        DetectedSyntax = null;
        LastUpdated = null;
        Status = "";
        ClearFailures();
    }

    /// <summary>Ends a series of failures, so that the schedule starts again.</summary>
    public void ClearFailures()
    {
        FailureCount = 0;
        FailingSince = null;
        NextAttempt = null;
        GaveUp = false;
    }
}

/// <summary>The schedule of the downloads of a subscribed list: the interval, the wait after a failure, and the end of the attempts.</summary>
public static class ListSchedule
{
    /// <summary>The longest wait between two attempts after a failure.</summary>
    public static readonly TimeSpan MaxRetryDelay = TimeSpan.FromDays(1);

    /// <summary>The time of the next download that the server starts by itself. Null: it starts none (list off, automatic update off, or gave up).</summary>
    public static DateTimeOffset? NextUpdate(SubscribedList list)
    {
        int every = list.UpdateEvery ?? SubscribedList.DefaultUpdateEvery;
        if (!list.Enabled || list.GaveUp || every <= 0) return null;
        if (list.FailureCount > 0) return list.NextAttempt ?? DateTimeOffset.MinValue;
        if (list.LastUpdated is not { } last) return DateTimeOffset.MinValue;
        try
        {
            return list.UpdateUnit switch
            {
                ListIntervalUnit.Hours => last.AddHours(every),
                ListIntervalUnit.Months => last.AddMonths(every),
                _ => last.AddDays(every),
            };
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    /// <summary>True if the server must download the list now.</summary>
    public static bool IsDue(SubscribedList list, DateTimeOffset now) => NextUpdate(list) is { } next && next <= now;

    /// <summary>The wait after the given number of failures in sequence: the first wait, doubled for each more failure, to a maximum of <see cref="MaxRetryDelay"/>.</summary>
    public static TimeSpan RetryDelay(int retryMinutes, int failureCount)
    {
        double minutes = Math.Max(1, retryMinutes) * Math.Pow(2, Math.Clamp(failureCount - 1, 0, 30));
        return minutes >= MaxRetryDelay.TotalMinutes ? MaxRetryDelay : TimeSpan.FromMinutes(minutes);
    }

    /// <summary>Stores a good download in the object.</summary>
    public static void RecordSuccess(SubscribedList list, DateTimeOffset now, int entryCount, int invalidCount, ListSyntax? syntax = null)
    {
        list.EntryCount = entryCount;
        list.InvalidCount = invalidCount;
        list.DetectedSyntax = syntax;
        list.Status = "";
        list.LastUpdated = now;
        list.ClearFailures();
    }

    /// <summary>Stores a failed download in the object: the time of the next attempt, or the end of the attempts.</summary>
    public static void RecordFailure(SubscribedList list, DateTimeOffset now, string message)
    {
        list.Status = message;
        list.FailureCount++;
        list.FailingSince ??= now;
        if (list.GiveUpDays > 0 && now - list.FailingSince.Value >= TimeSpan.FromDays(list.GiveUpDays))
        {
            list.GaveUp = true;
            list.NextAttempt = null;
        }
        else list.NextAttempt = now + RetryDelay(list.RetryMinutes, list.FailureCount);
    }

    /// <summary>The interval as a text, for example "day", "6 hours", "2 months".</summary>
    public static string DescribeInterval(int every, ListIntervalUnit unit)
    {
        string name = unit switch { ListIntervalUnit.Hours => "hour", ListIntervalUnit.Months => "month", _ => "day" };
        return every == 1 ? name : $"{every:N0} {name}s";
    }
}

/// <summary>The claim of one server on the download of a list. Other servers do not start the download before the claim expires.</summary>
/// <param name="Owner">The node name and an identifier of the process: "node#1a2b3c4d".</param>
public sealed record ListClaim(string Owner, DateTimeOffset Expires)
{
    /// <summary>The node name of the server that has the claim.</summary>
    public string Node => Owner.LastIndexOf('#') is var hash and > 0 ? Owner[..hash] : Owner;

    /// <summary>The stored form: the owner, "|", and the expiry time in Unix milliseconds.</summary>
    public override string ToString() => Owner + "|" + Expires.ToUnixTimeMilliseconds().ToString(CultureInfo.InvariantCulture);

    public static ListClaim? Parse(string? text)
    {
        if (text is null) return null;
        int bar = text.LastIndexOf('|');
        if (bar <= 0 || !long.TryParse(text.AsSpan(bar + 1), NumberStyles.None, CultureInfo.InvariantCulture, out long expires)) return null;
        try
        {
            return new ListClaim(text[..bar], DateTimeOffset.FromUnixTimeMilliseconds(expires));
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }
}

/// <summary>A local DNS record.</summary>
public sealed class LocalRecord : IEntity
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    /// <summary>The record type mnemonic: A, AAAA, CNAME, TXT, PTR, MX, SRV, and so on.</summary>
    public string Type { get; set; } = "A";
    /// <summary>The record data in presentation format, for example "192.168.1.10" or "10 mail.example.com.".</summary>
    public string Value { get; set; } = "";
    public uint Ttl { get; set; } = 300;

    /// <summary>The record as a zone file line.</summary>
    public string ToZoneLine() => $"{Name.TrimEnd('.')}. {Ttl.ToString(CultureInfo.InvariantCulture)} IN {Type.ToUpperInvariant()} {Value}";
}

/// <summary>A zone: a zone file in the format of BIND. The server is the authority for the names of the zone.</summary>
public sealed class LocalZone : IEntity
{
    public string Id { get; set; } = "";
    /// <summary>The zone name in lower case without the last period: "example.com".</summary>
    public string Name { get; set; } = "";
    /// <summary>The zone file.</summary>
    public string Text { get; set; } = "";
    public bool Enabled { get; set; } = true;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}

/// <summary>The result of the check of a zone file.</summary>
/// <param name="Name">The zone name in the form in which it is stored. Empty if the name is not known.</param>
/// <param name="Records">The records that the server answers: the records of the class IN in the zone.</param>
/// <param name="Errors">The reasons why the server can not load the zone. Line 0: the error is not in one line.</param>
/// <param name="Warnings">Parts of the file that the server ignores, or that have a result that the writer possibly did not intend.</param>
/// <param name="Serial">The serial number of the SOA record.</param>
public sealed record ZoneCheck(string Name, IReadOnlyList<DnsRecord> Records, IReadOnlyList<DnsZoneFileError> Errors, IReadOnlyList<string> Warnings, uint? Serial)
{
    public bool IsValid => Errors.Count == 0;
}

/// <summary>One zone file on the disk of this computer, as the built-in script "zones" loads it.</summary>
/// <param name="Path">The full path of the file.</param>
/// <param name="NameSource">Where the zone name came from: the list of paths, the file, or the file name.</param>
/// <param name="Changed">The time of the last change of the file. Null: the file is not there.</param>
/// <param name="Includes">The number of files that the file reads with <c>$INCLUDE</c>.</param>
public sealed record DiskZone(string Path, ZoneCheck Check, DnsZoneNameSource NameSource, DateTimeOffset? Changed, int Includes);

/// <summary>The zone files of the setting <see cref="UiConfigKeys.ZonePaths"/>.</summary>
/// <param name="Errors">The lines of the setting that are not valid.</param>
public sealed record DiskZones(IReadOnlyList<DnsZoneFileError> Errors, IReadOnlyList<DiskZone> Files)
{
    public static DiskZones Empty { get; } = new([], []);
}

/// <summary>One kind of <see cref="IEntity"/> in one key-value store.</summary>
public sealed class EntityStore<T>(IDnsIoModule io, string store) where T : class, IEntity
{
    private static readonly JsonSerializerOptions Json = new() { Converters = { new JsonStringEnumConverter() } };

    public string StoreName => store;

    public async Task<List<T>> GetAllAsync(CancellationToken cancellationToken = default)
    {
        var result = new List<T>();
        foreach (KeyValueEntry entry in await io.GetKeyValuesAsync(store, cancellationToken))
        {
            try
            {
                if (JsonSerializer.Deserialize<T>(entry.Value, Json) is { } item)
                {
                    item.Id = entry.Key;
                    result.Add(item);
                }
            }
            catch (JsonException)
            {
                // A value that is not an object of this kind is ignored.
            }
        }
        return result;
    }

    public async Task<T?> GetAsync(string id, CancellationToken cancellationToken = default)
    {
        string? value = await io.GetValueAsync(store, id, cancellationToken);
        if (value is null) return null;
        T? item = JsonSerializer.Deserialize<T>(value, Json);
        if (item is not null) item.Id = id;
        return item;
    }

    /// <summary>Stores the object. An object without an identifier gets a new one.</summary>
    public async Task SaveAsync(T item, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(item.Id)) item.Id = Guid.NewGuid().ToString("N")[..12];
        await io.SetValueAsync(store, item.Id, JsonSerializer.Serialize(item, Json), cancellationToken);
    }

    public async Task<bool> DeleteAsync(string id, CancellationToken cancellationToken = default) => await io.DeleteValueAsync(store, id, cancellationToken);

    /// <summary>
    /// Changes the stored object. The object is read, changed, and stored only if no other writer changed it in that time;
    /// else the sequence starts again. Two servers that change different properties of one object at the same time
    /// therefore both keep their change.
    /// </summary>
    /// <returns>The stored object, or null if no object has the identifier.</returns>
    public async Task<T?> UpdateAsync(string id, Action<T> change, CancellationToken cancellationToken = default)
    {
        for (int attempt = 1; ; attempt++)
        {
            string? value = await io.GetValueAsync(store, id, cancellationToken);
            if (value is null || JsonSerializer.Deserialize<T>(value, Json) is not { } item) return null;
            item.Id = id;
            change(item);
            if (await io.CompareAndSetValueAsync(store, id, value, JsonSerializer.Serialize(item, Json), cancellationToken)) return item;
            if (attempt >= 20) throw new IOException($"The object '{id}' of the store '{store}' changed during each of {attempt} attempts to store it.");
        }
    }
}

/// <summary>
/// The data of the web interface (groups, clients, domain rules, subscribed lists, local records, zones) and its translation
/// into the stores that the built-in scripts read.
/// </summary>
/// <remarks>
/// The web interface keeps its objects as JSON in the stores "ui.*". The DNS scripts must not parse that on the request
/// path, so each change is compiled into simple stores "rt.*":
/// <list type="bullet">
/// <item>key-value "rt.clients": address or network → group identifiers, separated by commas;</item>
/// <item>key-value "rt.groups": group identifier → "block=&lt;list ids&gt;;allow=&lt;list ids&gt;" for each enabled group, with the
/// parts "blockwc", "allowwc" (wildcard lists) and "blockrx", "allowrx" (regular expression lists) if the group has such lists;</item>
/// <item>lists "rt.g.&lt;group&gt;.deny", ".allow" (exact domains) and ".denyrx", ".allowrx" (regular expressions);</item>
/// <item>list "rt.records": local records as zone file lines;</item>
/// <item>key-value "rt.zones": zone name → zone file, for each zone that is on;</item>
/// <item>lists "list.&lt;list id&gt;": the entries of each subscribed list (written by <see cref="SubscribedListService"/>).</item>
/// </list>
/// </remarks>
public sealed class DnsData(IDnsIoModule io, DnsServerHost host)
{
    public const string ClientsStore = "rt.clients";
    public const string GroupsStore = "rt.groups";
    public const string RecordsList = "rt.records";
    public const string DiscoveredStore = "rt.discovered";
    public const string ZonesStore = "rt.zones";
    /// <summary>The largest zone file, in characters.</summary>
    public const int MaxZoneLength = 4 * 1024 * 1024;

    public EntityStore<DnsGroup> Groups { get; } = new(io, "ui.groups");
    public EntityStore<DnsClientEntry> Clients { get; } = new(io, "ui.clients");
    public EntityStore<DomainRule> Domains { get; } = new(io, "ui.domains");
    public EntityStore<SubscribedList> Lists { get; } = new(io, "ui.lists");
    public EntityStore<LocalRecord> Records { get; } = new(io, "ui.records");
    public EntityStore<LocalZone> Zones { get; } = new(io, "ui.zones");

    private static readonly (string Key, ListKind Kind, ListFormat Format)[] RuntimeListParts =
    [
        ("blockwc", ListKind.Block, ListFormat.Wildcard), ("allowwc", ListKind.Allow, ListFormat.Wildcard),
        ("blockrx", ListKind.Block, ListFormat.Regex), ("allowrx", ListKind.Allow, ListFormat.Regex),
    ];

    public static string GroupList(string groupId, DomainKind kind, DomainMatch match) =>
        $"rt.g.{groupId}.{(kind == DomainKind.Deny ? "deny" : "allow")}{(match == DomainMatch.Regex ? "rx" : "")}";

    /// <summary>All groups with the default group first. The default group is created if the store does not have it.</summary>
    public async Task<List<DnsGroup>> GetGroupsAsync(CancellationToken cancellationToken = default)
    {
        List<DnsGroup> groups = await Groups.GetAllAsync(cancellationToken);
        if (groups.All(g => g.Id != DnsGroup.DefaultId))
        {
            var created = new DnsGroup { Id = DnsGroup.DefaultId, Name = "Default", Description = "Applies to every client that is not assigned to other groups." };
            await Groups.SaveAsync(created, cancellationToken);
            groups.Add(created);
        }
        return [.. groups.OrderBy(g => g.Id != DnsGroup.DefaultId).ThenBy(g => g.Name, StringComparer.OrdinalIgnoreCase)];
    }

    // ----- Validation -----

    /// <summary>Checks a client address. Returns the normal form ("192.168.1.0/24"), or null with the reason.</summary>
    public static string? NormalizeClientAddress(string text, out string? error)
    {
        error = null;
        text = text.Trim();
        int slash = text.IndexOf('/');
        string addressText = slash < 0 ? text : text[..slash];
        if (!System.Net.IPAddress.TryParse(addressText, out System.Net.IPAddress? address) || addressText.Contains('%'))
        {
            error = "Enter an IPv4 or IPv6 address, with an optional prefix length such as /24.";
            return null;
        }
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        int bits = address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? 32 : 128;
        if (slash < 0) return address.ToString();
        if (!int.TryParse(text[(slash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out int prefix) || prefix > bits)
        {
            error = $"The prefix length must be a number from 0 to {bits}.";
            return null;
        }
        return prefix == bits ? address.ToString() : $"{address}/{prefix}";
    }

    /// <summary>Checks a domain rule. Returns the normal form of the domain or the expression, or null with the reason.</summary>
    public static string? NormalizeDomainRule(string text, DomainMatch match, out string? error)
    {
        error = null;
        text = text.Trim();
        if (text.Length == 0)
        {
            error = "Enter a value.";
            return null;
        }
        if (match == DomainMatch.Regex)
        {
            try
            {
                _ = new Regex(text, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
                return text;
            }
            catch (ArgumentException e)
            {
                error = "The regular expression is not valid: " + e.Message;
                return null;
            }
        }
        if (ToHostName(text) is not { } host || !DnsName.TryParse(host, out DnsName name) || name.LabelCount == 0)
        {
            error = "Enter a domain name such as ads.example.com.";
            return null;
        }
        return name.ToLowerInvariant().ToString(trailingDot: false);
    }

    /// <summary>
    /// Checks that a text is a host name: labels of letters, digits, '-' and '_'. A name with characters outside ASCII is
    /// changed to its "xn--" form, because that is the form in a DNS request. Returns null if the text is not a host name.
    /// </summary>
    public static string? ToHostName(ReadOnlySpan<char> text)
    {
        text = text.Trim().TrimEnd('.');
        if (text.IsEmpty || text.Length > 253) return null;
        string? converted = null;
        if (!System.Text.Ascii.IsValid(text))
        {
            try
            {
                converted = new IdnMapping().GetAscii(text.ToString());
                text = converted;
            }
            catch (ArgumentException)
            {
                return null;
            }
        }
        return IsAsciiHostName(text) ? converted ?? text.ToString() : null;
    }

    /// <summary>True for labels of ASCII letters, digits, '-' and '_' with dots between them. Does not allocate.</summary>
    public static bool IsAsciiHostName(ReadOnlySpan<char> text)
    {
        int label = 0;
        foreach (char c in text)
        {
            if (c == '.')
            {
                if (label == 0) return false;
                label = 0;
            }
            else if (!char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_') || ++label > 63) return false;
        }
        return label != 0;
    }

    /// <summary>One host entry stored by the built-in discovery script in <see cref="DiscoveredStore"/>.</summary>
    public sealed record DiscoveredHostEntry(string Key, string Label, string Address, string Protocol, string RawName, DateTimeOffset LastSeen);

    /// <summary>Reads all discovered network hosts from <see cref="DiscoveredStore"/>.</summary>
    public async Task<List<DiscoveredHostEntry>> GetDiscoveredHostsAsync(CancellationToken cancellationToken = default)
    {
        IReadOnlyList<KeyValueEntry> entries = await io.GetKeyValuesAsync(DiscoveredStore, cancellationToken);
        var result = new List<DiscoveredHostEntry>(entries.Count);
        foreach (KeyValueEntry entry in entries)
        {
            int bar = entry.Key.IndexOf('|');
            if (bar <= 0 || bar + 1 >= entry.Key.Length) continue;
            string label = entry.Key[..bar];
            string address = entry.Key[(bar + 1)..];
            string[] parts = entry.Value.Split('|');
            string protocol = parts.Length > 0 ? parts[0] : "";
            string rawName = parts.Length > 1 ? parts[1] : label;
            DateTimeOffset lastSeen = parts.Length > 2 && long.TryParse(parts[2], NumberStyles.Integer, CultureInfo.InvariantCulture, out long unix)
                ? DateTimeOffset.FromUnixTimeSeconds(unix) : DateTimeOffset.MinValue;
            result.Add(new DiscoveredHostEntry(entry.Key, label, address, protocol, rawName, lastSeen));
        }
        return [.. result.OrderBy(h => h.Label, StringComparer.OrdinalIgnoreCase).ThenBy(h => h.Address, StringComparer.Ordinal)];
    }

    /// <summary>Removes one discovered host from <see cref="DiscoveredStore"/> and notifies the server.</summary>
    public async Task RemoveDiscoveredHostAsync(string key, CancellationToken cancellationToken = default)
    {
        await io.DeleteValueAsync(DiscoveredStore, key, cancellationToken);
        await host.NotifyChangedAsync(cancellationToken);
    }

    /// <summary>Clears all discovered hosts from <see cref="DiscoveredStore"/> and notifies the server.</summary>
    public async Task ClearDiscoveredHostsAsync(CancellationToken cancellationToken = default)
    {
        await io.DeleteKeyValueStoreAsync(DiscoveredStore, cancellationToken);
        await host.NotifyChangedAsync(cancellationToken);
    }

    /// <summary>The regular expression that matches a domain and all its subdomains.</summary>
    public static string SubdomainExpression(string domain) => @"(\.|^)" + Regex.Escape(domain.Trim().TrimEnd('.').ToLowerInvariant()) + "$";

    /// <summary>True for an IPv4 address with four parts and for an IPv6 address. <see cref="IPAddress.TryParse(string, out IPAddress)"/> alone accepts a number such as "10" too.</summary>
    public static bool IsAddress(string text, [NotNullWhen(true)] out IPAddress? address) =>
        IPAddress.TryParse(text, out address)
        && (address.AddressFamily == AddressFamily.InterNetworkV6 ? text.Contains(':') : address.AddressFamily == AddressFamily.InterNetwork && text.Count(c => c == '.') == 3);

    /// <summary>The reverse-lookup name of an IP address in lower case without a trailing period, for example "10.1.168.192.in-addr.arpa".</summary>
    public static string ReverseName(IPAddress address) => DnsClientExtensions.GetReverseName(address).ToString(trailingDot: false);

    /// <summary>Parses a reverse-lookup name under <c>in-addr.arpa</c> or <c>ip6.arpa</c> back to its IP address.</summary>
    public static bool TryParseReverseName(string name, [NotNullWhen(true)] out IPAddress? address)
    {
        address = null;
        ReadOnlySpan<char> span = name.AsSpan().Trim().TrimEnd('.');
        const string V4Suffix = ".in-addr.arpa";
        const string V6Suffix = ".ip6.arpa";

        if (span.EndsWith(V4Suffix, StringComparison.OrdinalIgnoreCase))
        {
            string[] parts = span[..^V4Suffix.Length].ToString().Split('.');
            if (parts.Length != 4) return false;
            Span<byte> bytes = stackalloc byte[4];
            for (int i = 0; i < 4; i++)
                if (!byte.TryParse(parts[3 - i], NumberStyles.None, CultureInfo.InvariantCulture, out bytes[i])) return false;
            address = new IPAddress(bytes);
            return true;
        }
        if (span.EndsWith(V6Suffix, StringComparison.OrdinalIgnoreCase))
        {
            string[] parts = span[..^V6Suffix.Length].ToString().Split('.');
            if (parts.Length != 32) return false;
            Span<byte> bytes = stackalloc byte[16];
            for (int i = 0; i < 16; i++)
            {
                int p = (15 - i) * 2;
                if (parts[p].Length != 1 || parts[p + 1].Length != 1) return false;
                int lo = HexValue(parts[p][0]), hi = HexValue(parts[p + 1][0]);
                if (lo < 0 || hi < 0) return false;
                bytes[i] = (byte)((hi << 4) | lo);
            }
            address = new IPAddress(bytes);
            return true;
        }
        return false;

        static int HexValue(char c) => c switch
        {
            >= '0' and <= '9' => c - '0',
            >= 'a' and <= 'f' => c - 'a' + 10,
            >= 'A' and <= 'F' => c - 'A' + 10,
            _ => -1,
        };
    }

    /// <summary>Normalizes the owner name of a local record. For PTR records, an IPv4 or IPv6 address is converted to its reverse-lookup name.</summary>
    public static string? NormalizeRecordName(string name, string type)
    {
        name = name.Trim();
        if (type.Equals("PTR", StringComparison.OrdinalIgnoreCase) && IsAddress(name, out IPAddress? address))
            return ReverseName(address);
        return ToHostName(name)?.ToLowerInvariant();
    }

    /// <summary>Checks a local record. Returns null if it is valid, else the reason.</summary>
    public static string? ValidateRecord(LocalRecord record)
    {
        if (!DnsName.TryParse(record.Name.Trim(), out DnsName name) || name.LabelCount == 0) return "Enter a host name such as nas.home.lan.";
        if (!DnsMnemonics.TryParseRecordType(record.Type.Trim(), out DnsRecordType type)) return $"'{record.Type}' is not a record type.";
        try
        {
            DnsRecordData.Parse(type, record.Value.Trim());
            return null;
        }
        catch (Exception e) when (e is FormatException or DnsFormatException or ArgumentException or OverflowException)
        {
            return $"The value is not valid for a {type} record: {e.Message}";
        }
    }

    /// <summary>The zone name in the form in which it is stored ("example.com"), or null if the text is not a zone name.</summary>
    public static string? NormalizeZoneName(string text) =>
        !text.Contains('*') && ToHostName(text) is { } host && DnsName.TryParse(host, out DnsName name) && !name.IsRoot ? name.ToLowerInvariant().ToString(trailingDot: false) : null;

    /// <summary>
    /// Checks a zone file as the built-in script "zones" loads it. The zone name is <paramref name="name"/>; if that is
    /// empty, it is the owner name of the SOA record of the file.
    /// </summary>
    public static ZoneCheck CheckZone(string? name, string text)
    {
        static ZoneCheck Failed(string zone, string message) => new(zone, [], [new DnsZoneFileError(0, message)], [], null);

        name = name?.Trim() ?? "";
        if (string.IsNullOrWhiteSpace(text)) return Failed("", "The zone file is empty.");
        if (text.Length > MaxZoneLength) return Failed("", $"The zone file has {text.Length:N0} characters. The limit is {MaxZoneLength:N0}.");
        // Not all storage modules can hold this character.
        if (text.Contains('\0')) return Failed("", "The text has a character with the code 0. It is not a zone file.");

        DnsName? origin = null;
        if (name.Length > 0)
        {
            if (NormalizeZoneName(name) is not { } normal) return Failed("", "Enter a zone name such as example.com or 1.168.192.in-addr.arpa.");
            origin = DnsName.Parse(normal);
        }
        // DnsZoneFile.ParseZone is what the script calls: the page and the server have the same rules.
        DnsZoneFile file = DnsZoneFile.ParseZone(text, origin);
        if (file.NameSource == DnsZoneNameSource.None)
            return Failed("", "Enter the zone name. The file does not give it: there is no $ORIGIN line before the SOA record, and the SOA record has no complete name.");
        return Describe(file);
    }

    /// <summary>
    /// The description of a zone file that <see cref="DnsZoneFile.ParseZone"/> or <see cref="DnsZoneFile.Load"/> read: its
    /// errors, the records that the server answers, and warnings for the parts that the server ignores.
    /// </summary>
    public static ZoneCheck Describe(DnsZoneFile file)
    {
        DnsName origin = file.Origin;
        string zone = file.NameSource == DnsZoneNameSource.None ? "" : origin.ToLowerInvariant().ToString(trailingDot: false);
        var warnings = new List<string>();
        List<DnsRecord> records = [.. file.Records.Where(r => r.Class == DnsClass.IN && r.Name.IsSubdomainOf(origin))];
        DnsRecord? soa = zone.Length == 0 ? null : records.Find(r => r.Type == DnsRecordType.SOA && r.Name == origin);

        int otherClass = file.Records.Count(r => r.Class != DnsClass.IN);
        if (otherClass > 0) warnings.Add($"{otherClass:N0} {(otherClass == 1 ? "record has" : "records have")} a class that is not IN. The server ignores them.");
        List<DnsRecord> outside = [.. file.Records.Where(r => r.Class == DnsClass.IN && !r.Name.IsSubdomainOf(origin))];
        if (outside.Count > 0)
            warnings.Add($"{outside.Count:N0} {(outside.Count == 1 ? "record is" : "records are")} not in the zone {zone}, for example {outside[0].Name.ToString(true)} The server ignores them.");
        foreach (IGrouping<DnsName, DnsRecord> group in records.GroupBy(r => r.Name).Where(g => g.Any(r => r.Type == DnsRecordType.CNAME) && g.Any(r => r.Type != DnsRecordType.CNAME)).Take(5))
            warnings.Add($"{group.Key.ToString(true)} has a CNAME record and other records. The server answers only the CNAME record.");
        return new ZoneCheck(zone, records, file.Errors, warnings, (soa?.Data as SoaRecordData)?.Serial);
    }

    /// <summary>
    /// Reads the zone files of a list of paths (the setting <see cref="UiConfigKeys.ZonePaths"/>) from the disk of this
    /// computer, as the built-in script "zones" does. This reads and parses each file: do not call it on a request path.
    /// </summary>
    /// <param name="stored">The zone names that the script has from the page Zones. A zone of the page wins over a file.</param>
    public static DiskZones ReadDiskZones(string? paths, IEnumerable<DnsName> stored)
    {
        if (string.IsNullOrWhiteSpace(paths)) return DiskZones.Empty;
        DnsZoneFileSet set = DnsZoneFileSet.Load(paths, stored);
        return new DiskZones(set.Errors, [.. set.Files.Select(file => new DiskZone(file.Path!, Describe(file), file.NameSource, GetFileTime(file.Path!), Math.Max(0, file.Files.Count - 1)))]);
    }

    private static DateTimeOffset? GetFileTime(string path)
    {
        try
        {
            return File.Exists(path) ? new DateTimeOffset(File.GetLastWriteTimeUtc(path), TimeSpan.Zero) : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)
        {
            return null;
        }
    }

    // ----- Compilation into the runtime stores -----

    private async Task<bool> ReplaceListIfChangedAsync(string store, IReadOnlyList<string> values, CancellationToken cancellationToken)
    {
        IReadOnlyList<ListEntry> current = await io.GetListAsync(store, cancellationToken);
        if (current.Count == values.Count && current.Select(e => e.Value).SequenceEqual(values, StringComparer.Ordinal)) return false;
        await io.ReplaceListAsync(store, values, cancellationToken);
        return true;
    }

    private async Task<bool> ReplaceStoreIfChangedAsync(string store, Dictionary<string, string> values, CancellationToken cancellationToken)
    {
        IReadOnlyList<KeyValueEntry> current = await io.GetKeyValuesAsync(store, cancellationToken);
        if (current.Count == values.Count && current.All(e => values.TryGetValue(e.Key, out string? value) && value == e.Value)) return false;
        await io.SetValuesAsync(store, values, replaceStore: true, cancellationToken);
        return true;
    }

    /// <summary>
    /// Writes the runtime stores from the current objects, and tells the DNS server of this process to read them. Call
    /// this after each change of a group, client, domain rule, subscribed list, local record, or zone. Stores without a change
    /// are not written, so their synchronization tokens stay as they are.
    /// </summary>
    public async Task RebuildRuntimeAsync(CancellationToken cancellationToken = default)
    {
        List<DnsGroup> groups = await GetGroupsAsync(cancellationToken);
        var known = groups.Select(g => g.Id).ToHashSet(StringComparer.Ordinal);
        List<DnsClientEntry> clients = await Clients.GetAllAsync(cancellationToken);
        List<DomainRule> rules = await Domains.GetAllAsync(cancellationToken);
        List<SubscribedList> lists = await Lists.GetAllAsync(cancellationToken);
        List<LocalRecord> records = await Records.GetAllAsync(cancellationToken);

        var clientMap = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (DnsClientEntry client in clients)
        {
            string[] ids = [.. client.GroupIds.Where(known.Contains).Distinct(StringComparer.Ordinal)];
            // A client without a group is known, but no rule applies to it: the script must not fall back to the default group.
            if (NormalizeClientAddress(client.Address, out _) is { } address) clientMap[address] = string.Join(',', ids);
        }
        await ReplaceStoreIfChangedAsync(ClientsStore, clientMap, cancellationToken);

        var groupMap = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (DnsGroup group in groups)
        {
            if (group.Enabled)
            {
                string Ids(ListKind kind, ListFormat format) =>
                    string.Join(',', lists.Where(l => l.Enabled && l.Kind == kind && l.Format == format && l.GroupIds.Contains(group.Id)).Select(l => l.Id).Order(StringComparer.Ordinal));
                var value = new System.Text.StringBuilder($"block={Ids(ListKind.Block, ListFormat.Domains)};allow={Ids(ListKind.Allow, ListFormat.Domains)}");
                // A group without wildcard and regular expression lists keeps the value of the older versions.
                foreach ((string key, ListKind kind, ListFormat format) in RuntimeListParts)
                    if (Ids(kind, format) is { Length: > 0 } ids) value.Append(';').Append(key).Append('=').Append(ids);
                groupMap[group.Id] = value.ToString();
            }
            foreach (DomainKind kind in Enum.GetValues<DomainKind>())
                foreach (DomainMatch match in Enum.GetValues<DomainMatch>())
                {
                    string[] values = [.. rules.Where(r => r.Enabled && r.Kind == kind && r.Match == match && r.GroupIds.Contains(group.Id))
                        .Select(r => r.Domain).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)];
                    await ReplaceListIfChangedAsync(GroupList(group.Id, kind, match), group.Enabled ? values : [], cancellationToken);
                }
        }
        await ReplaceStoreIfChangedAsync(GroupsStore, groupMap, cancellationToken);

        // The lists of deleted groups and of deleted or disabled subscriptions must not stay in the store.
        foreach (string store in await io.GetListStoresAsync(cancellationToken))
        {
            if (store.StartsWith("rt.g.", StringComparison.Ordinal))
            {
                int end = store.LastIndexOf('.');
                if (end > 5 && !known.Contains(store[5..end])) await io.DeleteListAsync(store, cancellationToken);
            }
            else if (store.StartsWith(SubscribedListService.StorePrefix, StringComparison.Ordinal) && !lists.Any(l => l.Enabled && l.StoreName == store))
                await io.DeleteListAsync(store, cancellationToken);
        }

        string[] lines = [.. records.Where(r => ValidateRecord(r) is null).Select(r => r.ToZoneLine()).Order(StringComparer.Ordinal)];
        await ReplaceListIfChangedAsync(RecordsList, lines, cancellationToken);

        // The script checks each zone file when it loads it: a file with an error is stored, but not served.
        var zoneMap = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (LocalZone zone in (await Zones.GetAllAsync(cancellationToken)).Where(z => z.Enabled).OrderBy(z => z.Id, StringComparer.Ordinal))
            if (NormalizeZoneName(zone.Name) is { } zoneName) zoneMap.TryAdd(zoneName, zone.Text);
        await ReplaceStoreIfChangedAsync(ZonesStore, zoneMap, cancellationToken);

        await host.NotifyChangedAsync(cancellationToken);
    }
}
