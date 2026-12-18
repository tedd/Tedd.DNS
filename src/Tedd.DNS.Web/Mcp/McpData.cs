using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using ModelContextProtocol;
using Tedd.DNS.Modular;
using Tedd.DNS.Web.Services;

namespace Tedd.DNS.Web.Mcp;

/// <summary>
/// The objects of the web interface as JSON for the MCP tools, with the same validation and the same follow-up steps as
/// the pages. The entity classes are serialized as they are, so a new property is available without a change here.
/// </summary>
public sealed class McpData(DnsData data, SubscribedListService listService, ILogger<McpData> logger)
{
    public static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        IndentSize = 1,
        NewLine = "\n",
        // The text goes to a language model, not into an HTML page: quotes and '+' stay readable.
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() },
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
    };

    public static readonly string[] Kinds = ["groups", "clients", "domains", "lists", "records", "zones"];

    /// <summary>The properties of a subscribed list that the download service writes. A client cannot set them.</summary>
    private static readonly string[] ListStateProperties =
        ["LastUpdated", "EntryCount", "InvalidCount", "DetectedSyntax", "Status", "FailureCount", "FailingSince", "NextAttempt", "GaveUp"];

    public static string Serialize(object? value) => JsonSerializer.Serialize(value, Json);

    private static string NormalKind(string kind)
    {
        string normal = kind.Trim().ToLowerInvariant();
        return Kinds.Contains(normal) ? normal : throw new McpException($"Unknown kind '{kind}'. Kinds: {string.Join(", ", Kinds)}.");
    }

    public async Task<string> ListAsync(string kind, CancellationToken cancellationToken)
    {
        object items = NormalKind(kind) switch
        {
            "groups" => await data.GetGroupsAsync(cancellationToken),
            "clients" => (await data.Clients.GetAllAsync(cancellationToken)).OrderBy(c => c.Address, StringComparer.Ordinal).ToList(),
            "domains" => (await data.Domains.GetAllAsync(cancellationToken)).OrderBy(d => d.Domain, StringComparer.Ordinal).ToList(),
            "lists" => (await data.Lists.GetAllAsync(cancellationToken)).Select(l => new { List = l, NextUpdate = ListSchedule.NextUpdate(l) }).ToList(),
            "records" => (await data.Records.GetAllAsync(cancellationToken)).OrderBy(r => r.Name, StringComparer.Ordinal).ToList(),
            // The zone files can be long: the list shows their size; get_data gives the text.
            _ => (await data.Zones.GetAllAsync(cancellationToken)).OrderBy(z => z.Name, StringComparer.Ordinal)
                .Select(z => new { z.Id, z.Name, z.Enabled, z.UpdatedAt, Characters = z.Text.Length, Lines = z.Text.Count(c => c == '\n') + 1 }).ToList(),
        };
        return Serialize(items);
    }

    public async Task<string> GetAsync(string kind, string id, CancellationToken cancellationToken)
    {
        object? item = NormalKind(kind) switch
        {
            "groups" => await data.Groups.GetAsync(id, cancellationToken),
            "clients" => await data.Clients.GetAsync(id, cancellationToken),
            "domains" => await data.Domains.GetAsync(id, cancellationToken),
            "lists" => await data.Lists.GetAsync(id, cancellationToken),
            "records" => await data.Records.GetAsync(id, cancellationToken),
            _ => await data.Zones.GetAsync(id, cancellationToken),
        };
        return item is null ? throw new McpException($"No object of the kind '{kind}' has the Id '{id}'.") : Serialize(item);
    }

    /// <summary>
    /// Makes or changes an object. Without an Id (or with an unknown Id) the JSON is a new object; with the Id of a stored
    /// object only the properties of the JSON change.
    /// </summary>
    /// <returns>The stored object as JSON.</returns>
    public async Task<string> SaveAsync(string kind, string json, CancellationToken cancellationToken)
    {
        kind = NormalKind(kind);
        JsonObject patch;
        try
        {
            patch = JsonNode.Parse(json) as JsonObject ?? throw new McpException("Give one JSON object.");
        }
        catch (JsonException e)
        {
            throw new McpException("The JSON is not valid: " + e.Message);
        }
        JsonNode? idNode = patch.FirstOrDefault(p => string.Equals(p.Key, "Id", StringComparison.OrdinalIgnoreCase)).Value;
        string? id = idNode is null ? null : idNode is JsonValue value && value.TryGetValue(out string? text) ? text : throw new McpException("The Id must be a string.");
        if (id is { Length: > 0 } && !DnsStoreNames.IsValid(id)) throw new McpException($"'{id}' is not a valid Id: use 1 to 128 characters from A-Z, a-z, 0-9, '.', '_', '-'.");

        return kind switch
        {
            "groups" => Serialize(await SaveGroupAsync(Merge(await Stored(data.Groups, id, cancellationToken), patch), cancellationToken)),
            "clients" => Serialize(await SaveClientAsync(Merge(await Stored(data.Clients, id, cancellationToken), patch), cancellationToken)),
            "domains" => Serialize(await SaveDomainAsync(Merge(await Stored(data.Domains, id, cancellationToken), patch), cancellationToken)),
            "lists" => Serialize(await SaveListAsync(id, patch, cancellationToken)),
            "records" => Serialize(await SaveRecordAsync(Merge(await Stored(data.Records, id, cancellationToken), patch), cancellationToken)),
            _ => Serialize(await SaveZoneAsync(Merge(await Stored(data.Zones, id, cancellationToken), patch), cancellationToken)),
        };
    }

    private static async Task<T?> Stored<T>(EntityStore<T> store, string? id, CancellationToken cancellationToken) where T : class, IEntity =>
        id is { Length: > 0 } ? await store.GetAsync(id, cancellationToken) : null;

    /// <summary>The stored object (or a new one) with the properties of the patch.</summary>
    private static T Merge<T>(T? stored, JsonObject patch, params string[] ignored) where T : class, IEntity, new()
    {
        JsonObject target = JsonSerializer.SerializeToNode(stored ?? new T(), Json)!.AsObject();
        foreach ((string name, JsonNode? value) in patch)
        {
            string? key = target.Select(p => p.Key).FirstOrDefault(k => string.Equals(k, name, StringComparison.OrdinalIgnoreCase));
            if (key is null) throw new McpException($"The kind has no property '{name}'. Properties: {string.Join(", ", target.Select(p => p.Key))}.");
            if (ignored.Contains(key, StringComparer.Ordinal)) continue;
            target[key] = value?.DeepClone();
        }
        try
        {
            T result = target.Deserialize<T>(Json) ?? throw new McpException("The JSON gives no object.");
            if (stored is not null) result.Id = stored.Id;
            return result;
        }
        catch (JsonException e)
        {
            throw new McpException("A property has a value of the wrong type: " + e.Message);
        }
    }

    private async Task CheckGroupsAsync(List<string> groupIds, CancellationToken cancellationToken)
    {
        var known = (await data.GetGroupsAsync(cancellationToken)).Select(g => g.Id).ToHashSet(StringComparer.Ordinal);
        if (groupIds.FirstOrDefault(g => !known.Contains(g)) is { } unknown) throw new McpException($"The group '{unknown}' does not exist. Groups: {string.Join(", ", known)}.");
    }

    private async Task<DnsGroup> SaveGroupAsync(DnsGroup group, CancellationToken cancellationToken)
    {
        group.Name = group.Name.Trim();
        group.Description = group.Description.Trim();
        List<DnsGroup> groups = await data.GetGroupsAsync(cancellationToken);
        if (group.Id == DnsGroup.DefaultId) group.Name = groups.First(g => g.Id == DnsGroup.DefaultId).Name;
        else if (group.Name.Length == 0) throw new McpException("Give the group a Name.");
        if (groups.Any(g => g.Id != group.Id && string.Equals(g.Name, group.Name, StringComparison.OrdinalIgnoreCase))) throw new McpException($"A group with the name '{group.Name}' exists.");
        await data.Groups.SaveAsync(group, cancellationToken);
        await data.RebuildRuntimeAsync(cancellationToken);
        return group;
    }

    private async Task<DnsClientEntry> SaveClientAsync(DnsClientEntry client, CancellationToken cancellationToken)
    {
        client.Address = DnsData.NormalizeClientAddress(client.Address, out string? error) ?? throw new McpException(error!);
        client.Comment = client.Comment.Trim();
        client.GroupIds = [.. client.GroupIds.Distinct(StringComparer.Ordinal)];
        await CheckGroupsAsync(client.GroupIds, cancellationToken);
        if ((await data.Clients.GetAllAsync(cancellationToken)).Any(c => c.Id != client.Id && DnsData.NormalizeClientAddress(c.Address, out _) == client.Address))
            throw new McpException($"A client with the address {client.Address} exists. Change that client.");
        await data.Clients.SaveAsync(client, cancellationToken);
        await data.RebuildRuntimeAsync(cancellationToken);
        return client;
    }

    private async Task<DomainRule> SaveDomainAsync(DomainRule rule, CancellationToken cancellationToken)
    {
        rule.Domain = DnsData.NormalizeDomainRule(rule.Domain, rule.Match, out string? error) ?? throw new McpException(error!);
        rule.Comment = rule.Comment.Trim();
        rule.GroupIds = [.. rule.GroupIds.Distinct(StringComparer.Ordinal)];
        await CheckGroupsAsync(rule.GroupIds, cancellationToken);
        await data.Domains.SaveAsync(rule, cancellationToken);
        await data.RebuildRuntimeAsync(cancellationToken);
        return rule;
    }

    private async Task<SubscribedList> SaveListAsync(string? id, JsonObject patch, CancellationToken cancellationToken)
    {
        SubscribedList? stored = await Stored(data.Lists, id, cancellationToken);
        SubscribedList list = Merge(stored, patch, ListStateProperties);
        list.Address = list.Address.Trim();
        list.Comment = list.Comment.Trim();
        list.GroupIds = [.. list.GroupIds.Distinct(StringComparer.Ordinal)];
        if (list.Address.Length == 0) throw new McpException("Give the Address of the list: an http or https URL, a file URL, or a full file path.");
        if (Uri.TryCreate(list.Address, UriKind.Absolute, out Uri? uri) ? uri.Scheme is not ("http" or "https" or "file") : !Path.IsPathFullyQualified(list.Address))
            throw new McpException("The Address must be an http or https URL, a file URL, or a full file path.");
        if (list.GroupIds.Count == 0) throw new McpException("Give the list one group or more in GroupIds.");
        await CheckGroupsAsync(list.GroupIds, cancellationToken);
        if (list.UpdateEvery is < 0 or > 1000) throw new McpException("UpdateEvery must be from 0 (no automatic update) to 1000.");
        if (list.RetryMinutes is < 1 or > 1440) throw new McpException("RetryMinutes must be from 1 to 1440.");
        if (list.GiveUpDays is < 0 or > 365) throw new McpException("GiveUpDays must be from 0 (never) to 365.");
        if ((await data.Lists.GetAllAsync(cancellationToken)).Any(l => l.Id != list.Id && string.Equals(l.Address, list.Address, StringComparison.OrdinalIgnoreCase)))
            throw new McpException("This list is subscribed already.");
        // As the list page: a syntax that the format does not have becomes Lines, and only Custom keeps a Pattern.
        list.Syntax = ListParser.Effective(list.Format, list.Syntax);
        list.Pattern = list.Syntax == ListSyntax.Custom ? list.Pattern.Trim() : "";
        if (list.Syntax == ListSyntax.Custom)
        {
            ListParser.CreateCustom(list.Pattern, out string? patternError);
            if (patternError is not null) throw new McpException("The Pattern is not valid: " + patternError);
        }

        // A change of the way the lines are read gives other entries: the list is downloaded again.
        bool download = stored is null || !string.Equals(stored.Address, list.Address, StringComparison.Ordinal) || stored.Format != list.Format
            || stored.Kind != list.Kind || stored.Syntax != list.Syntax || stored.Pattern != list.Pattern || (list.Enabled && !stored.Enabled);
        bool formatChanged = stored is not null && stored.Format != list.Format;
        list.UpdateEvery ??= SubscribedList.DefaultUpdateEvery;
        // A change by a person starts the schedule again: a list that gave up gets new attempts.
        list.ClearFailures();
        if (stored is null) await data.Lists.SaveAsync(list, cancellationToken);
        else
        {
            // The download service writes the state properties: only the other properties change in the stored object.
            SubscribedList changed = list;
            list = await data.Lists.UpdateAsync(stored.Id, target =>
            {
                JsonObject source = JsonSerializer.SerializeToNode(changed, Json)!.AsObject();
                JsonObject current = JsonSerializer.SerializeToNode(target, Json)!.AsObject();
                foreach (string state in ListStateProperties)
                    if (current[state] is { } value) source[state] = value.DeepClone();
                SubscribedList merged = source.Deserialize<SubscribedList>(Json)!;
                foreach (System.Reflection.PropertyInfo property in typeof(SubscribedList).GetProperties().Where(p => p.CanWrite)) property.SetValue(target, property.GetValue(merged));
                target.Id = stored.Id;
                target.ClearFailures();
            }, cancellationToken) ?? throw new McpException("The list does not exist any more. Another person deleted it.");
        }
        // The stored entries were read in the old format. They must not be used in the new one.
        if (formatChanged) await listService.ClearAsync(list.Id, cancellationToken);
        await data.RebuildRuntimeAsync(cancellationToken);
        if (download && list.Enabled) StartDownload(list.Id);
        return list;
    }

    /// <summary>Starts the download of a list in the background: a large list can take minutes.</summary>
    public void StartDownload(string? listId) => _ = Task.Run(async () =>
    {
        try
        {
            await listService.UpdateAsync(listId);
        }
        catch (Exception e)
        {
            logger.LogWarning(e, "The list update that an MCP client started failed.");
        }
    });

    private async Task<LocalRecord> SaveRecordAsync(LocalRecord record, CancellationToken cancellationToken)
    {
        record.Name = record.Name.Trim();
        record.Type = record.Type.Trim().ToUpperInvariant();
        record.Value = record.Value.Trim();
        if (record.Name.Contains('*')) throw new McpException("A name with * does not work: the server answers a record only for its exact name. Use a zone for wildcard records.");
        if (DnsData.NormalizeRecordName(record.Name, record.Type) is not { } host) throw new McpException(record.Type == "PTR" ? "Give an IP address or a reverse name under in-addr.arpa or ip6.arpa." : "Give a host name such as nas.home.lan: letters, digits, '-' and '_', with periods between the parts.");
        record.Name = host;
        // Text without quotation marks would become one string for each word.
        if (record.Type == "TXT" && !record.Value.StartsWith('"')) record.Value = '"' + record.Value.Replace("\\", "\\\\").Replace("\"", "\\\"") + '"';
        if (DnsData.ValidateRecord(record) is { } error) throw new McpException(error);
        await data.Records.SaveAsync(record, cancellationToken);
        await data.RebuildRuntimeAsync(cancellationToken);
        return record;
    }

    private async Task<LocalZone> SaveZoneAsync(LocalZone zone, CancellationToken cancellationToken)
    {
        ZoneCheck check = DnsData.CheckZone(zone.Name, zone.Text);
        if (!check.IsValid) throw new McpException("The zone file has errors:\n" + string.Join("\n", check.Errors.Select(e => e.Line > 0 ? $"line {e.Line}: {e.Message}" : e.Message)));
        if ((await data.Zones.GetAllAsync(cancellationToken)).Any(other => other.Id != zone.Id && DnsData.NormalizeZoneName(other.Name) == check.Name))
            throw new McpException($"The zone {check.Name} exists already. Change that zone, or delete it first.");
        zone.Name = check.Name;
        zone.UpdatedAt = DateTimeOffset.UtcNow;
        await data.Zones.SaveAsync(zone, cancellationToken);
        await data.RebuildRuntimeAsync(cancellationToken);
        return zone;
    }

    /// <summary>Deletes an object with the same follow-up steps as the pages.</summary>
    public async Task<string> DeleteAsync(string kind, string id, CancellationToken cancellationToken)
    {
        kind = NormalKind(kind);
        bool deleted;
        switch (kind)
        {
            case "groups":
                if (id == DnsGroup.DefaultId) throw new McpException("The default group cannot be deleted.");
                if (await data.Groups.GetAsync(id, cancellationToken) is null) throw new McpException($"No group has the Id '{id}'.");
                // The clients, rules and lists keep their other groups.
                foreach (DnsClientEntry client in (await data.Clients.GetAllAsync(cancellationToken)).Where(c => c.GroupIds.RemoveAll(g => g == id) > 0)) await data.Clients.SaveAsync(client, cancellationToken);
                foreach (DomainRule rule in (await data.Domains.GetAllAsync(cancellationToken)).Where(r => r.GroupIds.RemoveAll(g => g == id) > 0)) await data.Domains.SaveAsync(rule, cancellationToken);
                foreach (SubscribedList list in (await data.Lists.GetAllAsync(cancellationToken)).Where(l => l.GroupIds.RemoveAll(g => g == id) > 0)) await data.Lists.SaveAsync(list, cancellationToken);
                deleted = await data.Groups.DeleteAsync(id, cancellationToken);
                break;
            case "clients": deleted = await data.Clients.DeleteAsync(id, cancellationToken); break;
            case "domains": deleted = await data.Domains.DeleteAsync(id, cancellationToken); break;
            case "lists": deleted = await data.Lists.DeleteAsync(id, cancellationToken); break;
            case "records": deleted = await data.Records.DeleteAsync(id, cancellationToken); break;
            default: deleted = await data.Zones.DeleteAsync(id, cancellationToken); break;
        }
        if (!deleted) throw new McpException($"No object of the kind '{kind}' has the Id '{id}'.");
        // The rebuild also deletes the runtime lists of a deleted group or subscribed list.
        await data.RebuildRuntimeAsync(cancellationToken);
        return $"Deleted {kind} '{id}'.";
    }
}
