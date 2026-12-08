using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Tedd.DNS.Modular;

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

/// <summary>A list of domains from a URL or a file that the server downloads at intervals.</summary>
public sealed class SubscribedList : IEntity
{
    public string Id { get; set; } = "";
    /// <summary>An http(s) URL, a file URL, or a file path.</summary>
    public string Address { get; set; } = "";
    public ListKind Kind { get; set; }
    public bool Enabled { get; set; } = true;
    public string Comment { get; set; } = "";
    public List<string> GroupIds { get; set; } = [DnsGroup.DefaultId];
    public DateTimeOffset? LastUpdated { get; set; }
    /// <summary>The number of domains after the last update.</summary>
    public int EntryCount { get; set; }
    /// <summary>The number of lines of the last download that were not understood.</summary>
    public int InvalidCount { get; set; }
    /// <summary>The result of the last update: empty for success, else the error text.</summary>
    public string Status { get; set; } = "";

    /// <summary>The value list that holds the domains of this subscription.</summary>
    [JsonIgnore]
    public string StoreName => "gravity." + Id;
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
}

/// <summary>
/// The data of the web interface (groups, clients, domain rules, subscribed lists, local records) and its translation
/// into the stores that the built-in scripts read.
/// </summary>
/// <remarks>
/// The web interface keeps its objects as JSON in the stores "ui.*". The DNS scripts must not parse that on the request
/// path, so each change is compiled into simple stores "rt.*":
/// <list type="bullet">
/// <item>key-value "rt.clients": address or network → group identifiers, separated by commas;</item>
/// <item>key-value "rt.groups": group identifier → "block=&lt;list ids&gt;;allow=&lt;list ids&gt;" for each enabled group;</item>
/// <item>lists "rt.g.&lt;group&gt;.deny", ".allow" (exact domains) and ".denyrx", ".allowrx" (regular expressions);</item>
/// <item>list "rt.records": local records as zone file lines;</item>
/// <item>lists "gravity.&lt;list id&gt;": the domains of each subscribed list (written by <see cref="GravityService"/>).</item>
/// </list>
/// </remarks>
public sealed class DnsData(IDnsIoModule io, DnsServerHost host)
{
    public const string ClientsStore = "rt.clients";
    public const string GroupsStore = "rt.groups";
    public const string RecordsList = "rt.records";

    public EntityStore<DnsGroup> Groups { get; } = new(io, "ui.groups");
    public EntityStore<DnsClientEntry> Clients { get; } = new(io, "ui.clients");
    public EntityStore<DomainRule> Domains { get; } = new(io, "ui.domains");
    public EntityStore<SubscribedList> Lists { get; } = new(io, "ui.lists");
    public EntityStore<LocalRecord> Records { get; } = new(io, "ui.records");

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

    /// <summary>The regular expression that matches a domain and all its subdomains.</summary>
    public static string SubdomainExpression(string domain) => @"(\.|^)" + Regex.Escape(domain.Trim().TrimEnd('.').ToLowerInvariant()) + "$";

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
    /// this after each change of a group, client, domain rule, subscribed list, or local record. Stores without a change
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
                IEnumerable<string> Ids(ListKind kind) => lists.Where(l => l.Enabled && l.Kind == kind && l.GroupIds.Contains(group.Id)).Select(l => l.Id).Order(StringComparer.Ordinal);
                groupMap[group.Id] = $"block={string.Join(',', Ids(ListKind.Block))};allow={string.Join(',', Ids(ListKind.Allow))}";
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
            else if (store.StartsWith("gravity.", StringComparison.Ordinal) && !lists.Any(l => l.Enabled && l.StoreName == store))
                await io.DeleteListAsync(store, cancellationToken);
        }

        string[] lines = [.. records.Where(r => ValidateRecord(r) is null).Select(r => r.ToZoneLine()).Order(StringComparer.Ordinal)];
        await ReplaceListIfChangedAsync(RecordsList, lines, cancellationToken);

        await host.NotifyChangedAsync(cancellationToken);
    }
}
