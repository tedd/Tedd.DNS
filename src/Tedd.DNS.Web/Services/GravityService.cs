using System.Text.RegularExpressions;
using Tedd.DNS.Modular;

namespace Tedd.DNS.Web.Services;

/// <summary>The progress of a list update, for the page that shows it.</summary>
public sealed record GravityProgress(string ListId, string Address, string Message, bool IsError, bool IsDone);

/// <summary>
/// Downloads the subscribed lists and stores their entries in the value lists "gravity.&lt;list id&gt;". A list holds plain
/// domains (hosts format "0.0.0.0 ads.example.com", one domain for each line, or the filter form "||ads.example.com^"),
/// wildcard patterns, or regular expressions; see <see cref="ListFormat"/>.
/// </summary>
/// <remarks>
/// <para>Each list has its own interval. In a cluster, each web server runs this service on the same store. Before a
/// download, a server takes the claim of the list (<see cref="ClaimStore"/>) with a compare-and-set operation, so only one
/// server gets it. The claim expires after <see cref="ClaimDuration"/>: a server that stops in the middle of a download
/// does not block the list. The server that has the claim stops its download at that time.</para>
/// <para>A failed download is tried again after a wait that doubles with each failure. The state of the failures is in the
/// stored list object, so all servers wait. After the number of days that the list sets, the servers stop the attempts.</para>
/// <para>A good download is compared with the stored entries. The entries to remove and to add go to the store in one
/// operation that also changes the synchronization token of the list, so the other servers read a complete list.</para>
/// </remarks>
public sealed class GravityService(IDnsIoModule io, DnsData data, SettingsService settings, IHttpClientFactory httpClients, ILogger<GravityService> logger,
    IConfiguration? configuration = null, TimeProvider? timeProvider = null) : BackgroundService
{
    /// <summary>The largest download in octets. A list beyond this size is refused, so a wrong URL cannot fill the memory.</summary>
    public const long MaxDownloadBytes = 256L * 1024 * 1024;
    /// <summary>The key-value store of the claims: list identifier → <see cref="ListClaim"/>.</summary>
    public const string ClaimStore = "ui.listclaims";
    /// <summary>The longest wildcard pattern or regular expression of a list.</summary>
    public const int MaxPatternLength = 1000;

    /// <summary>The time for which a claim keeps the other servers away from a list, and the time limit of one download.</summary>
    public static readonly TimeSpan ClaimDuration = TimeSpan.FromMinutes(10);
    /// <summary>The interval at which the service looks for lists that are due.</summary>
    public static readonly TimeSpan PollInterval = TimeSpan.FromMinutes(1);
    /// <summary>The time between the start of the service and its first look for lists that are due.</summary>
    public static readonly TimeSpan StartDelay = TimeSpan.FromSeconds(10);

    private readonly TimeProvider _time = timeProvider ?? TimeProvider.System;
    private readonly string _owner = (configuration?["Dns:NodeName"] is { Length: > 0 } node ? node : Environment.MachineName).Replace('|', '_') + "#" + Guid.NewGuid().ToString("N")[..8];
    private readonly SemaphoreSlim _lock = new(1, 1);
    private volatile bool _running;

    /// <summary>True while this process downloads a list.</summary>
    public bool IsRunning => _running;

    /// <summary>The end time of the last full update in this process.</summary>
    public DateTimeOffset? LastRun { get; private set; }

    /// <summary>The name of this server in a claim.</summary>
    public string NodeName => new ListClaim(_owner, default).Node;

    // ----- Parsing -----

    /// <summary>Reads one line of a list. Returns the domain in lower case, null for a line without a domain, and reports lines that are not understood.</summary>
    public static string? ParseLine(ReadOnlySpan<char> line, out bool invalid)
    {
        invalid = false;
        line = line.Trim();
        if (line.IsEmpty || line[0] is '#' or '!' or '[') return null;
        int comment = line.IndexOf(" #");
        if (comment >= 0) line = line[..comment].TrimEnd();

        if (line.StartsWith("@@||") || line.StartsWith("||"))
        {
            // Filter form: "||domain^" with optional options after "$". Rules with a path or wildcard are not domain rules.
            line = line[(line[0] == '@' ? 4 : 2)..];
            int end = line.IndexOfAny('^', '$');
            if (end >= 0)
            {
                ReadOnlySpan<char> rest = line[end..];
                if (rest.Length > 1 && rest[0] == '^' && rest[1] != '$') { invalid = true; return null; }
                line = line[..end];
            }
        }
        else
        {
            // Hosts form: an address, white space, then one or more names. Only the first name is used.
            int space = line.IndexOfAny(' ', '\t');
            if (space > 0)
            {
                if (!System.Net.IPAddress.TryParse(line[..space], out _)) { invalid = true; return null; }
                line = line[space..].TrimStart();
                space = line.IndexOfAny(' ', '\t');
                if (space > 0) line = line[..space];
            }
        }
        line = line.TrimEnd('.');
        if (line.IsEmpty) return null;
        // The entries that every hosts file has for the machine itself are not list content.
        if (line is "localhost" or "localhost.localdomain" or "local" or "broadcasthost" or "ip6-localhost" or "ip6-loopback" || System.Net.IPAddress.TryParse(line, out _)) return null;
        // A name with characters outside ASCII is changed to its "xn--" form; that path allocates, but it is rare.
        if (!System.Text.Ascii.IsValid(line)) line = DnsData.ToHostName(line);
        if (!DnsData.IsAsciiHostName(line) || !DnsName.TryParse(line, out DnsName name) || name.LabelCount < 2)
        {
            invalid = true;
            return null;
        }
        return name.ToLowerInvariant().ToString(trailingDot: false);
    }

    /// <summary>Reads a full list from a text reader. Duplicate entries are removed; the order of first appearance is kept.</summary>
    public static async Task<(List<string> Domains, int Invalid)> ParseAsync(TextReader reader, ListFormat format = ListFormat.Domains, CancellationToken cancellationToken = default)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var domains = new List<string>();
        int invalid = 0;
        while (await reader.ReadLineAsync(cancellationToken) is { } line)
        {
            string? domain = ParseLine(line, format, out bool bad);
            if (bad) invalid++;
            if (domain is not null && seen.Add(domain)) domains.Add(domain);
        }
        return (domains, invalid);
    }

    /// <summary>
    /// Reads one line of a list of wildcard patterns. A pattern has the characters of a host name and "*" (zero or more
    /// characters) and "?" (one character). Returns the pattern in lower case, or null for a line without a pattern.
    /// </summary>
    public static string? ParseWildcardLine(ReadOnlySpan<char> line, out bool invalid)
    {
        invalid = false;
        line = line.Trim();
        if (line.IsEmpty || line[0] is '#' or '!') return null;
        int comment = line.IndexOf(" #");
        if (comment >= 0) line = line[..comment].TrimEnd();
        if (line.Length > 1 && line[^1] == '.') line = line[..^1];
        if (line.IsEmpty) return null;

        bool wildcard = line.IndexOfAny('*', '?') >= 0;
        string? converted = null;
        if (!System.Text.Ascii.IsValid(line))
        {
            // The "xn--" form of a name is made from the full label, so a pattern cannot have characters outside ASCII.
            if (wildcard || (converted = DnsData.ToHostName(line)) is null) { invalid = true; return null; }
            line = converted;
        }
        bool literal = false;
        char previous = '.';
        foreach (char c in line)
        {
            if (char.IsAsciiLetterOrDigit(c)) literal = true;
            else if (c is not ('-' or '_' or '.' or '*' or '?') || (c == '.' && previous == '.')) { invalid = true; return null; }
            previous = c;
        }
        // A pattern without a letter or digit ("*", "*.*") matches every name. That is not an entry of a list.
        if (!literal || line.Length > MaxPatternLength) { invalid = true; return null; }
        return string.Create(line.Length, line, static (target, source) => source.ToLowerInvariant(target));
    }

    /// <summary>
    /// Reads one line of a list of regular expressions. Returns the expression, or null for a line without one. An
    /// expression that is not valid, or that the engine with a linear worst case cannot run (lookarounds, backreferences),
    /// is not accepted: the list comes from another party, and each such expression could cost much time for each request.
    /// </summary>
    public static string? ParseRegexLine(ReadOnlySpan<char> line, out bool invalid)
    {
        invalid = false;
        line = line.Trim();
        if (line.IsEmpty || line[0] == '#') return null;
        if (line.Length > MaxPatternLength || line.Contains('\0')) { invalid = true; return null; }
        string pattern = line.ToString();
        try
        {
            _ = new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
            return pattern;
        }
        catch (Exception e) when (e is ArgumentException or NotSupportedException)
        {
            invalid = true;
            return null;
        }
    }

    /// <summary>Reads one line of a list in the given format.</summary>
    public static string? ParseLine(ReadOnlySpan<char> line, ListFormat format, out bool invalid) => format switch
    {
        ListFormat.Wildcard => ParseWildcardLine(line, out invalid),
        ListFormat.Regex => ParseRegexLine(line, out invalid),
        _ => ParseLine(line, out invalid),
    };

    private async Task<Stream> OpenAsync(string address, CancellationToken cancellationToken)
    {
        if (Uri.TryCreate(address, UriKind.Absolute, out Uri? uri) && uri.Scheme is "http" or "https")
        {
            HttpClient client = httpClients.CreateClient("gravity");
            HttpResponseMessage response = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            response.EnsureSuccessStatusCode();
            if (response.Content.Headers.ContentLength > MaxDownloadBytes) throw new InvalidOperationException($"The list is larger than {MaxDownloadBytes / (1024 * 1024)} MB.");
            return await response.Content.ReadAsStreamAsync(cancellationToken);
        }
        string path = uri is { IsFile: true } ? uri.LocalPath : address;
        return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 64 * 1024, useAsync: true);
    }

    // ----- Claims -----

    /// <summary>The claims that have not expired, by list identifier.</summary>
    public async Task<Dictionary<string, ListClaim>> GetClaimsAsync(CancellationToken cancellationToken = default)
    {
        var result = new Dictionary<string, ListClaim>(StringComparer.Ordinal);
        DateTimeOffset now = _time.GetUtcNow();
        foreach (KeyValueEntry entry in await io.GetKeyValuesAsync(ClaimStore, cancellationToken))
            if (ListClaim.Parse(entry.Value) is { } claim && claim.Expires > now) result[entry.Key] = claim;
        return result;
    }

    /// <summary>
    /// Takes the claim of a list for <see cref="ClaimDuration"/>. The stored value changes only if it is still the value
    /// that this call read, so of two servers that try at the same time one gets the claim.
    /// </summary>
    /// <returns>The stored claim, or null if another server has a claim that has not expired.</returns>
    private async Task<string?> TryClaimAsync(string listId, CancellationToken cancellationToken)
    {
        DateTimeOffset now = _time.GetUtcNow();
        string? current = await io.GetValueAsync(ClaimStore, listId, cancellationToken);
        if (ListClaim.Parse(current) is { } claim && claim.Expires > now && claim.Owner != _owner) return null;
        string value = new ListClaim(_owner, now + ClaimDuration).ToString();
        return await io.CompareAndSetValueAsync(ClaimStore, listId, current, value, cancellationToken) ? value : null;
    }

    /// <summary>Gives the claim a new expiry time. Returns null if the claim is not the stored one any more: another server took the list.</summary>
    private async Task<string?> RenewClaimAsync(string listId, string held, CancellationToken cancellationToken)
    {
        string value = new ListClaim(_owner, _time.GetUtcNow() + ClaimDuration).ToString();
        return value == held || await io.CompareAndSetValueAsync(ClaimStore, listId, held, value, cancellationToken) ? value : null;
    }

    private async Task ReleaseClaimAsync(string listId, string held)
    {
        try
        {
            // Not cancelled with the update: a claim that stays would keep the other servers away for its full time.
            await io.CompareAndSetValueAsync(ClaimStore, listId, held, null, CancellationToken.None);
        }
        catch (Exception e)
        {
            logger.LogWarning("The claim of the list {List} was not released; it expires by itself: {Reason}", listId, e.Message);
        }
    }

    /// <summary>Removes the claims of lists that do not exist any more, and claims that expired more than a day ago (a server that stopped).</summary>
    private async Task RemoveOldClaimsAsync(List<SubscribedList> lists, CancellationToken cancellationToken)
    {
        DateTimeOffset limit = _time.GetUtcNow().AddDays(-1);
        foreach (KeyValueEntry entry in await io.GetKeyValuesAsync(ClaimStore, cancellationToken))
        {
            ListClaim? claim = ListClaim.Parse(entry.Value);
            if (claim is null || claim.Expires < limit || (claim.Expires < _time.GetUtcNow() && lists.All(l => l.Id != entry.Key)))
                await io.CompareAndSetValueAsync(ClaimStore, entry.Key, entry.Value, null, cancellationToken);
        }
    }

    // ----- Update -----

    /// <summary>
    /// The entries to remove and to add, so that the stored list gets exactly the wanted entries. A value that the store
    /// has more than one time is removed and added again, so that it is there one time.
    /// </summary>
    public static (List<string> Remove, List<string> Add) Delta(IReadOnlyList<ListEntry> stored, IReadOnlyList<string> wanted)
    {
        var wantedSet = new HashSet<string>(wanted, StringComparer.Ordinal);
        var kept = new HashSet<string>(StringComparer.Ordinal);
        var removed = new HashSet<string>(StringComparer.Ordinal);
        foreach (ListEntry entry in stored)
        {
            if (!wantedSet.Contains(entry.Value) || !kept.Add(entry.Value)) removed.Add(entry.Value);
        }
        var add = new List<string>();
        foreach (string value in wantedSet)
            if (!kept.Contains(value) || removed.Contains(value)) add.Add(value);
        return ([.. removed], add);
    }

    private enum Outcome
    {
        Updated,
        Failed,
        /// <summary>Another server has the claim, or it did the download a moment ago.</summary>
        Skipped,
    }

    /// <summary>Downloads one list under its claim, and stores the entries and the new state of the list.</summary>
    /// <param name="manual">True: a person started the update. That also ends the state "gave up".</param>
    private async Task<Outcome> UpdateListAsync(SubscribedList list, bool manual, IProgress<GravityProgress>? progress, CancellationToken cancellationToken)
    {
        string? claim = await TryClaimAsync(list.Id, cancellationToken);
        if (claim is null)
        {
            string node = (await GetClaimsAsync(cancellationToken)).GetValueOrDefault(list.Id)?.Node ?? "Another server";
            progress?.Report(new GravityProgress(list.Id, list.Address, $"{node} downloads this list at this time.", false, true));
            return Outcome.Skipped;
        }

        try
        {
            // Another server can have done the download between the look at the schedule and the claim. With the claim
            // in hand, the stored object tells the truth.
            if (!manual && (await data.Lists.GetAsync(list.Id, cancellationToken) is not { } current || !ListSchedule.IsDue(current, _time.GetUtcNow()))) return Outcome.Skipped;
            progress?.Report(new GravityProgress(list.Id, list.Address, "Downloading…", false, false));
            string? error = null;
            int entries = 0, invalid = 0;
            // When the claim expires, another server is free to start. This server must stop then.
            using var limit = new CancellationTokenSource(ClaimDuration, _time);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, limit.Token);
            try
            {
                List<string> wanted;
                await using (Stream stream = await OpenAsync(list.Address, linked.Token))
                {
                    using var reader = new StreamReader(stream);
                    (wanted, invalid) = await ParseAsync(reader, list.Format, linked.Token);
                }
                if (wanted.Count == 0 && invalid > 0) throw new InvalidOperationException($"No entry was found; {invalid:N0} lines were not understood. Does the address give a list in the format \"{FormatName(list.Format)}\"?");

                (List<string> remove, List<string> add) = Delta(await io.GetListAsync(list.StoreName, linked.Token), wanted);
                // The write of a large list can take longer than the rest of the claim, so the claim starts again here.
                // If the claim is gone, another server works on this list and this result must not be written.
                claim = await RenewClaimAsync(list.Id, claim, cancellationToken) ?? throw new InvalidOperationException("Another server took the download of this list.");
                // One operation: the other servers see the old entries or the new entries, and the token of the list changes with them.
                await io.ChangeListValuesAsync(list.StoreName, remove, add, cancellationToken);
                entries = wanted.Count;
                logger.LogInformation("The list {Address} was updated: {Count} entries, {Added} added, {Removed} removed.", list.Address, entries, add.Count, remove.Count);
            }
            catch (OperationCanceledException) when (limit.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
            {
                error = $"The download did not end in {ClaimDuration.TotalMinutes:N0} minutes.";
            }
            catch (Exception e) when (e is HttpRequestException or IOException or InvalidOperationException or UnauthorizedAccessException or TaskCanceledException && !cancellationToken.IsCancellationRequested)
            {
                error = e.Message;
            }

            // An administrator, or another server, can change the list object while the download runs. Only the result
            // goes into the stored object, and only if no other writer changed the object in the same moment.
            DateTimeOffset now = _time.GetUtcNow();
            SubscribedList? stored = await data.Lists.UpdateAsync(list.Id, item =>
            {
                if (manual && item.GaveUp) item.ClearFailures();
                if (error is null) ListSchedule.RecordSuccess(item, now, entries, invalid);
                else ListSchedule.RecordFailure(item, now, error);
            }, cancellationToken);
            // The list was deleted while the download ran: its entries must not stay.
            if (stored is null) await io.DeleteListAsync(list.StoreName, cancellationToken);

            if (error is null)
            {
                progress?.Report(new GravityProgress(list.Id, list.Address, $"{entries:N0} {(entries == 1 ? "entry" : "entries")}{(invalid > 0 ? $", {invalid:N0} {(invalid == 1 ? "line" : "lines")} ignored" : "")}", false, true));
                return Outcome.Updated;
            }
            // The entries of the last good download stay in use.
            if (stored is { GaveUp: true })
                logger.LogWarning("The list {Address} was not updated for {Days} days. The server stops its attempts. Last reason: {Reason}", list.Address, stored.GiveUpDays, error);
            else
                logger.LogWarning("The list {Address} was not updated (failure {Count}); the next attempt is at {Next:u}: {Reason}", list.Address, stored?.FailureCount, stored?.NextAttempt, error);
            progress?.Report(new GravityProgress(list.Id, list.Address, error, true, true));
            return Outcome.Failed;
        }
        finally
        {
            await ReleaseClaimAsync(list.Id, claim);
        }
    }

    private static string FormatName(ListFormat format) => format switch
    {
        ListFormat.Wildcard => "wildcard patterns",
        ListFormat.Regex => "regular expressions",
        _ => "domains",
    };

    /// <summary>Updates one list, or all enabled lists, without a look at their schedule.</summary>
    /// <param name="listId">Null: all enabled lists.</param>
    /// <param name="progress">Receives one message at the start and one at the end of each list.</param>
    /// <returns>False if another update runs in this process; nothing is done in that case.</returns>
    public async Task<bool> UpdateAsync(string? listId = null, IProgress<GravityProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        if (!await _lock.WaitAsync(0, cancellationToken)) return false;
        _running = true;
        try
        {
            List<SubscribedList> lists = await data.Lists.GetAllAsync(cancellationToken);
            foreach (SubscribedList list in lists.Where(l => l.Enabled && (listId is null || l.Id == listId)).OrderBy(l => l.Address, StringComparer.OrdinalIgnoreCase))
                await UpdateListAsync(list, manual: true, progress, cancellationToken);
            if (listId is null) LastRun = _time.GetUtcNow();
            await data.RebuildRuntimeAsync(cancellationToken);
            return true;
        }
        finally
        {
            _running = false;
            _lock.Release();
        }
    }

    /// <summary>
    /// Downloads the lists that are due: the interval of the list has passed, or the wait after a failure has ended. A
    /// list that another server has claimed is left to that server.
    /// </summary>
    /// <returns>The number of lists that this server downloaded or tried to download.</returns>
    public async Task<int> UpdateDueAsync(CancellationToken cancellationToken = default)
    {
        if (!await _lock.WaitAsync(0, cancellationToken)) return 0;
        try
        {
            List<SubscribedList> lists = await data.Lists.GetAllAsync(cancellationToken);
            await SetLegacyIntervalAsync(lists, cancellationToken);
            int attempts = 0;
            foreach (SubscribedList list in lists.OrderBy(l => l.Address, StringComparer.OrdinalIgnoreCase))
            {
                if (!ListSchedule.IsDue(list, _time.GetUtcNow())) continue;
                _running = true;
                if (await UpdateListAsync(list, manual: false, null, cancellationToken) != Outcome.Skipped) attempts++;
            }
            if (attempts > 0) await data.RebuildRuntimeAsync(cancellationToken);
            await RemoveOldClaimsAsync(lists, cancellationToken);
            return attempts;
        }
        finally
        {
            _running = false;
            _lock.Release();
        }
    }

    /// <summary>
    /// Gives each list from before the setting of an interval for each list the old global interval ("lists.updateHours"),
    /// so that an installation keeps its schedule.
    /// </summary>
    private async Task SetLegacyIntervalAsync(List<SubscribedList> lists, CancellationToken cancellationToken)
    {
        if (lists.All(l => l.UpdateEvery is not null)) return;
        int hours = Math.Max(0, settings.GetInt32(UiConfigKeys.ListUpdateHours, 168));
        (int every, ListIntervalUnit unit) = hours % 24 == 0 ? (hours / 24, ListIntervalUnit.Days) : (hours, ListIntervalUnit.Hours);
        foreach (SubscribedList list in lists.Where(l => l.UpdateEvery is null))
        {
            (list.UpdateEvery, list.UpdateUnit) = (every, unit);
            await data.Lists.UpdateAsync(list.Id, current =>
            {
                if (current.UpdateEvery is null) (current.UpdateEvery, current.UpdateUnit) = (every, unit);
            }, cancellationToken);
        }
    }

    /// <summary>Removes the entries and the download state of a list, for a change of its format: the stored entries are in the old format.</summary>
    public async Task ClearAsync(string listId, CancellationToken cancellationToken = default)
    {
        if (await data.Lists.UpdateAsync(listId, current => current.ResetState(), cancellationToken) is { } list)
            await io.DeleteListAsync(list.StoreName, cancellationToken);
    }

    // ----- Search -----

    /// <summary>
    /// The subscribed lists (with their group names) that match the name, with the entry that matches: the domain or a
    /// parent domain, the wildcard pattern, or the regular expression.
    /// </summary>
    public async Task<List<(SubscribedList List, string Match)>> SearchAsync(string domain, CancellationToken cancellationToken = default)
    {
        var result = new List<(SubscribedList, string)>();
        domain = domain.Trim().TrimEnd('.').ToLowerInvariant();
        if (domain.Length == 0) return result;
        var candidates = new List<string>();
        for (string? current = domain; current is not null; current = current.IndexOf('.') is var dot and >= 0 ? current[(dot + 1)..] : null) candidates.Add(current);
        foreach (SubscribedList list in await data.Lists.GetAllAsync(cancellationToken))
        {
            IEnumerable<string> entries = (await io.GetListAsync(list.StoreName, cancellationToken)).Select(e => e.Value);
            string? match = list.Format switch
            {
                ListFormat.Wildcard => new DnsWildcardSet(entries).FindMatch(domain),
                ListFormat.Regex => entries.FirstOrDefault(pattern => IsRegexMatch(pattern, domain)),
                _ => entries.ToHashSet(StringComparer.OrdinalIgnoreCase) is var values ? candidates.FirstOrDefault(values.Contains) : null,
            };
            if (match is not null) result.Add((list, match));
        }
        return result;
    }

    private static bool IsRegexMatch(string pattern, string name)
    {
        try
        {
            return new Regex(pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking).IsMatch(name);
        }
        catch (Exception e) when (e is ArgumentException or NotSupportedException)
        {
            return false;
        }
    }

    /// <summary>Looks for lists that are due: first after <see cref="StartDelay"/>, then at each <see cref="PollInterval"/>.</summary>
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // The first pass is soon after the start: it gives the lists of an older version their interval
        // and downloads the lists that became due while the server was stopped.
        TimeSpan wait = StartDelay;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(wait, _time, stoppingToken);
                wait = PollInterval;
                await UpdateDueAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception e)
            {
                logger.LogError(e, "The automatic list update failed.");
            }
        }
    }
}
