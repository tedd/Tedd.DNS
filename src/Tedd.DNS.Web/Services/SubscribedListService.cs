using System.Buffers;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Tedd.DNS.Modular;

namespace Tedd.DNS.Web.Services;

/// <summary>The progress of a list update, for the page that shows it.</summary>
public sealed record SubscribedListProgress(string ListId, string Address, string Message, bool IsError, bool IsDone);

/// <summary>
/// Downloads the subscribed lists and stores their entries in the value lists "list.&lt;list id&gt;". A list holds plain
/// domains, wildcard patterns, or regular expressions (<see cref="ListFormat"/>), in a syntax (<see cref="ListSyntax"/>):
/// a hosts file, a filter list, one entry for each line, or a custom expression. <see cref="ListParser"/> reads the lines.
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
public sealed class SubscribedListService(IDnsIoModule io, DnsData data, SettingsService settings, IHttpClientFactory httpClients, ILogger<SubscribedListService> logger,
    IConfiguration? configuration = null, TimeProvider? timeProvider = null, StorageStatus? storage = null) : BackgroundService
{
    /// <summary>The largest download in octets. A list beyond this size is refused, so a wrong URL cannot fill the memory.</summary>
    public const long MaxDownloadBytes = 256L * 1024 * 1024;
    /// <summary>The start of the names of the value lists that hold the entries: "list.&lt;list id&gt;".</summary>
    public const string StorePrefix = "list.";
    /// <summary>The start of the store names before version 0.4.1: "gravity.&lt;list id&gt;". <see cref="MoveLegacyStoresAsync"/> renames them.</summary>
    public const string LegacyStorePrefix = "gravity.";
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

    private async Task<Stream> OpenAsync(string address, CancellationToken cancellationToken)
    {
        if (Uri.TryCreate(address, UriKind.Absolute, out Uri? uri) && uri.Scheme is "http" or "https")
        {
            HttpClient client = httpClients.CreateClient("lists");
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
        var acc = new DeltaAccumulator(wanted);
        for (int i = 0; i < stored.Count; i++) acc.Observe(stored[i].Value);
        return acc.Finish();
    }

    private static async Task<(List<string> Remove, List<string> Add)> DeltaAsync(IDnsIoModule io, string storeName, IReadOnlyList<string> wanted, CancellationToken cancellationToken)
    {
        var acc = new DeltaAccumulator(wanted);
        await io.ReadListAsync(storeName, acc,
            static (a, utf8) => a.ObserveUtf8(utf8),
            static (a, value) => a.Observe(value),
            cancellationToken);
        return acc.Finish();
    }

    private sealed class DeltaAccumulator
    {
        // State per wanted key: 0 = not seen in stored, 1 = seen once (keep), 2 = seen 2+ times (remove & re-add once).
        private readonly Dictionary<string, byte> _state;
        private readonly Dictionary<string, byte>.AlternateLookup<ReadOnlySpan<char>> _lookup;
        private HashSet<string>? _removedSet;
        private List<string>? _removedList;

        public DeltaAccumulator(IReadOnlyList<string> wanted)
        {
            _state = new Dictionary<string, byte>(wanted.Count, StringComparer.Ordinal);
            for (int i = 0; i < wanted.Count; i++) _state[wanted[i]] = 0;
            _lookup = _state.GetAlternateLookup<ReadOnlySpan<char>>();
        }

        public void Observe(string value)
        {
            ref byte s = ref CollectionsMarshal.GetValueRefOrNullRef(_state, value);
            if (Unsafe.IsNullRef(ref s))
            {
                AddRemoved(value);
            }
            else if (s == 0)
            {
                s = 1;
            }
            else if (s == 1)
            {
                s = 2;
                AddRemoved(value);
            }
        }

        [SkipLocalsInit]
        public void ObserveUtf8(ReadOnlySpan<byte> utf8)
        {
            int maxChars = Encoding.UTF8.GetMaxCharCount(utf8.Length);
            char[]? rented = null;
            Span<char> chars = maxChars <= 512 ? stackalloc char[512] : (rented = ArrayPool<char>.Shared.Rent(maxChars));
            try
            {
                int written = Encoding.UTF8.GetChars(utf8, chars);
                ReadOnlySpan<char> text = chars[..written];
                if (!_lookup.TryGetValue(text, out byte s))
                {
                    AddRemoved(new string(text));
                }
                else if (s == 0)
                {
                    _lookup[text] = 1;
                }
                else if (s == 1)
                {
                    _lookup[text] = 2;
                    AddRemoved(new string(text));
                }
            }
            finally
            {
                if (rented is not null) ArrayPool<char>.Shared.Return(rented);
            }
        }

        private void AddRemoved(string value)
        {
            _removedSet ??= new HashSet<string>(StringComparer.Ordinal);
            if (_removedSet.Add(value)) (_removedList ??= []).Add(value);
        }

        public (List<string> Remove, List<string> Add) Finish()
        {
            var add = new List<string>();
            foreach (KeyValuePair<string, byte> pair in _state)
                if (pair.Value != 1) add.Add(pair.Key);
            return (_removedList ?? [], add);
        }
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
    private async Task<Outcome> UpdateListAsync(SubscribedList list, bool manual, IProgress<SubscribedListProgress>? progress, CancellationToken cancellationToken)
    {
        string? claim = await TryClaimAsync(list.Id, cancellationToken);
        if (claim is null)
        {
            string node = (await GetClaimsAsync(cancellationToken)).GetValueOrDefault(list.Id)?.Node ?? "Another server";
            progress?.Report(new SubscribedListProgress(list.Id, list.Address, $"{node} downloads this list at this time.", false, true));
            return Outcome.Skipped;
        }

        try
        {
            // Another server can have done the download between the look at the schedule and the claim. With the claim
            // in hand, the stored object tells the truth.
            if (!manual && (await data.Lists.GetAsync(list.Id, cancellationToken) is not { } current || !ListSchedule.IsDue(current, _time.GetUtcNow()))) return Outcome.Skipped;
            progress?.Report(new SubscribedListProgress(list.Id, list.Address, "Downloading…", false, false));
            string? error = null;
            int entries = 0, invalid = 0;
            ListSyntax syntax = list.Syntax;
            // When the claim expires, another server is free to start. This server must stop then.
            using var limit = new CancellationTokenSource(ClaimDuration, _time);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, limit.Token);
            try
            {
                ListParseResult parsed;
                await using (Stream stream = await OpenAsync(list.Address, linked.Token))
                {
                    using var reader = new StreamReader(stream);
                    parsed = await ListParser.ParseAsync(reader, list.Format, list.Kind, list.Syntax, list.Pattern, cancellationToken: linked.Token);
                }
                List<string> wanted = parsed.Entries;
                (invalid, syntax) = (parsed.Ignored, parsed.Syntax);
                if (wanted.Count == 0 && invalid > 0) throw new InvalidOperationException($"No entry was found; {invalid:N0} lines were ignored. Does the address give {FormatName(list.Format)} in the syntax \"{ListParser.Describe(syntax)}\"?");

                (List<string> remove, List<string> add) = await DeltaAsync(io, list.StoreName, wanted, linked.Token);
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
            catch (Exception e) when (e is HttpRequestException or IOException or InvalidOperationException or ArgumentException or UnauthorizedAccessException or TaskCanceledException && !cancellationToken.IsCancellationRequested)
            {
                error = e.Message;
            }

            // An administrator, or another server, can change the list object while the download runs. Only the result
            // goes into the stored object, and only if no other writer changed the object in the same moment.
            DateTimeOffset now = _time.GetUtcNow();
            SubscribedList? stored = await data.Lists.UpdateAsync(list.Id, item =>
            {
                if (manual && item.GaveUp) item.ClearFailures();
                if (error is null) ListSchedule.RecordSuccess(item, now, entries, invalid, syntax);
                else ListSchedule.RecordFailure(item, now, error);
            }, cancellationToken);
            // The list was deleted while the download ran: its entries must not stay.
            if (stored is null) await io.DeleteListAsync(list.StoreName, cancellationToken);

            if (error is null)
            {
                progress?.Report(new SubscribedListProgress(list.Id, list.Address, $"{entries:N0} {(entries == 1 ? "entry" : "entries")}{(invalid > 0 ? $", {invalid:N0} {(invalid == 1 ? "line" : "lines")} ignored" : "")}", false, true));
                return Outcome.Updated;
            }
            // The entries of the last good download stay in use.
            if (stored is { GaveUp: true })
                logger.LogWarning("The list {Address} was not updated for {Days} days. The server stops its attempts. Last reason: {Reason}", list.Address, stored.GiveUpDays, error);
            else
                logger.LogWarning("The list {Address} was not updated (failure {Count}); the next attempt is at {Next:u}: {Reason}", list.Address, stored?.FailureCount, stored?.NextAttempt, error);
            progress?.Report(new SubscribedListProgress(list.Id, list.Address, error, true, true));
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
    public Task<bool> UpdateAsync(string? listId = null, IProgress<SubscribedListProgress>? progress = null, CancellationToken cancellationToken = default) =>
        UpdateListsAsync(listId is null ? null : [listId], progress, cancellationToken);

    /// <summary>Updates the enabled lists of a set, or all enabled lists, without a look at their schedule.</summary>
    /// <param name="listIds">Null: all enabled lists.</param>
    /// <returns>False if another update runs in this process; nothing is done in that case.</returns>
    public async Task<bool> UpdateListsAsync(IReadOnlyCollection<string>? listIds, IProgress<SubscribedListProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        if (!await _lock.WaitAsync(0, cancellationToken)) return false;
        _running = true;
        try
        {
            List<SubscribedList> lists = await data.Lists.GetAllAsync(cancellationToken);
            foreach (SubscribedList list in lists.Where(l => l.Enabled && (listIds is null || listIds.Contains(l.Id))).OrderBy(l => l.Address, StringComparer.OrdinalIgnoreCase))
                await UpdateListAsync(list, manual: true, progress, cancellationToken);
            if (listIds is null) LastRun = _time.GetUtcNow();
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
    /// so that an installation keeps its schedule. A step of the database update (<see cref="DataUpgradeService"/>); the
    /// step can run again without harm. Until it runs, such a list uses the default interval.
    /// </summary>
    /// <returns>The number of lists that got the interval.</returns>
    public async Task<int> ApplyLegacyIntervalAsync(CancellationToken cancellationToken = default)
    {
        List<SubscribedList> lists = await data.Lists.GetAllAsync(cancellationToken);
        if (lists.All(l => l.UpdateEvery is not null)) return 0;
        int hours = Math.Max(0, settings.GetInt32(UiConfigKeys.ListUpdateHours, 168));
        (int every, ListIntervalUnit unit) = hours % 24 == 0 ? (hours / 24, ListIntervalUnit.Days) : (hours, ListIntervalUnit.Hours);
        int changed = 0;
        foreach (SubscribedList list in lists.Where(l => l.UpdateEvery is null))
        {
            await data.Lists.UpdateAsync(list.Id, current =>
            {
                if (current.UpdateEvery is null) (current.UpdateEvery, current.UpdateUnit) = (every, unit);
            }, cancellationToken);
            changed++;
        }
        return changed;
    }

    /// <summary>
    /// Downloads a list and reads it without a change of the store, so that the list page can show what the server
    /// finds: the syntax, the number of entries, the first entries, and the first ignored lines.
    /// </summary>
    /// <param name="maxLines">The read stops after this number of lines.</param>
    /// <exception cref="ArgumentException">The custom expression is not valid.</exception>
    public async Task<ListParseResult> PreviewAsync(string address, ListFormat format, ListKind kind, ListSyntax syntax, string? customPattern,
        int maxLines = 100_000, CancellationToken cancellationToken = default)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(TimeSpan.FromMinutes(1));
        await using Stream stream = await OpenAsync(address, limit.Token);
        using var reader = new StreamReader(stream);
        return await ListParser.ParseAsync(reader, format, kind, syntax, customPattern, maxLines, ignoredSamples: 8, limit.Token);
    }

    /// <summary>Removes the entries and the download state of a list, for a change of its format: the stored entries are in the old format.</summary>
    public async Task ClearAsync(string listId, CancellationToken cancellationToken = default)
    {
        if (await data.Lists.UpdateAsync(listId, current => current.ResetState(), cancellationToken) is { } list)
            await io.DeleteListAsync(list.StoreName, cancellationToken);
    }

    /// <summary>
    /// Moves the entries of each store "gravity.&lt;list id&gt;" of a version before 0.4.1 to "list.&lt;list id&gt;" and
    /// removes the old store. A new store that exists already (a download after the change) is kept. The program runs
    /// this at each start, before it installs the built-in scripts, which read the new names. A second run changes nothing.
    /// </summary>
    /// <returns>The number of old stores that were removed.</returns>
    public static async Task<int> MoveLegacyStoresAsync(IDnsIoModule io, CancellationToken cancellationToken = default)
    {
        IReadOnlyList<string> stores = await io.GetListStoresAsync(cancellationToken);
        var existing = new HashSet<string>(stores, StringComparer.Ordinal);
        int moved = 0;
        foreach (string store in stores)
        {
            if (!store.StartsWith(LegacyStorePrefix, StringComparison.Ordinal)) continue;
            string target = StorePrefix + store[LegacyStorePrefix.Length..];
            if (!existing.Contains(target))
                await io.ReplaceListAsync(target, (await io.GetListAsync(store, cancellationToken)).Select(e => e.Value), cancellationToken);
            await io.DeleteListAsync(store, cancellationToken);
            moved++;
        }
        return moved;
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
            string? match = list.Format switch
            {
                ListFormat.Wildcard => await FindWildcardMatchAsync(list.StoreName, domain, cancellationToken),
                ListFormat.Regex => await FindRegexMatchAsync(list.StoreName, domain, cancellationToken),
                _ => await FindMostSpecificDomainMatchAsync(list.StoreName, candidates, cancellationToken),
            };
            if (match is not null) result.Add((list, match));
        }
        return result;
    }

    private async Task<string?> FindWildcardMatchAsync(string storeName, string domain, CancellationToken cancellationToken)
    {
        var patterns = new List<string>();
        await io.ReadListAsync(storeName, patterns,
            static (p, utf8) => p.Add(Encoding.UTF8.GetString(utf8)),
            static (p, value) => p.Add(value),
            cancellationToken);
        return patterns.Count == 0 ? null : new DnsWildcardSet(patterns).FindMatch(domain);
    }

    private sealed class DomainMatchState(List<string> candidates)
    {
        public readonly List<string> Candidates = candidates;
        public int BestIndex = int.MaxValue;

        public void Check(ReadOnlySpan<char> value)
        {
            if (BestIndex == 0) return;
            int limit = Math.Min(BestIndex, Candidates.Count);
            for (int c = 0; c < limit; c++)
            {
                if (value.Equals(Candidates[c].AsSpan(), StringComparison.OrdinalIgnoreCase))
                {
                    BestIndex = c;
                    break;
                }
            }
        }

        [SkipLocalsInit]
        public void CheckUtf8(ReadOnlySpan<byte> utf8)
        {
            if (BestIndex == 0) return;
            int maxChars = Encoding.UTF8.GetMaxCharCount(utf8.Length);
            char[]? rented = null;
            Span<char> chars = maxChars <= 512 ? stackalloc char[512] : (rented = ArrayPool<char>.Shared.Rent(maxChars));
            try
            {
                int written = Encoding.UTF8.GetChars(utf8, chars);
                Check(chars[..written]);
            }
            finally
            {
                if (rented is not null) ArrayPool<char>.Shared.Return(rented);
            }
        }
    }

    private async Task<string?> FindMostSpecificDomainMatchAsync(string storeName, List<string> candidates, CancellationToken cancellationToken)
    {
        var state = new DomainMatchState(candidates);
        await io.ReadListAsync(storeName, state,
            static (s, utf8) => s.CheckUtf8(utf8),
            static (s, value) => s.Check(value.AsSpan()),
            cancellationToken);
        return state.BestIndex < candidates.Count ? candidates[state.BestIndex] : null;
    }

    private sealed class RegexMatchState(string domain)
    {
        public readonly string Domain = domain;
        public string? Match;

        public void Check(string pattern)
        {
            if (Match is null && DataBlocking.IsNonBacktrackingRegexMatch(pattern.AsSpan(), Domain.AsSpan()))
                Match = pattern;
        }

        [SkipLocalsInit]
        public void CheckUtf8(ReadOnlySpan<byte> utf8)
        {
            if (Match is not null) return;
            int maxChars = Encoding.UTF8.GetMaxCharCount(utf8.Length);
            char[]? rented = null;
            Span<char> chars = maxChars <= 512 ? stackalloc char[512] : (rented = ArrayPool<char>.Shared.Rent(maxChars));
            try
            {
                int written = Encoding.UTF8.GetChars(utf8, chars);
                ReadOnlySpan<char> pattern = chars[..written];
                if (DataBlocking.IsNonBacktrackingRegexMatch(pattern, Domain.AsSpan()))
                    Match = new string(pattern);
            }
            finally
            {
                if (rented is not null) ArrayPool<char>.Shared.Return(rented);
            }
        }
    }

    private async Task<string?> FindRegexMatchAsync(string storeName, string domain, CancellationToken cancellationToken)
    {
        var state = new RegexMatchState(domain);
        await io.ReadListAsync(storeName, state,
            static (s, utf8) => s.CheckUtf8(utf8),
            static (s, value) => s.Check(value),
            cancellationToken);
        return state.Match;
    }

    private sealed class EntrySearchState(Func<string, bool> matches, int limit, CancellationToken cancellationToken)
    {
        public readonly List<string> Shown = [];
        public int Count;
        private int _seen;

        public void Check(string value)
        {
            if ((_seen++ & 0xFFFF) == 0) cancellationToken.ThrowIfCancellationRequested();
            if (!matches(value)) return;
            if (Count++ < limit) Shown.Add(value);
        }
    }

    /// <summary>
    /// The entries of each subscribed list that pass the test (<see cref="DataSearch.CreateMatcher"/>): for each list with
    /// a match, the first <paramref name="limit"/> entries in the order of the list, and the count of all matching entries.
    /// </summary>
    public async Task<List<DataListEntries>> SearchEntriesAsync(Func<string, bool> matches, int limit = DataSearch.DefaultLimit, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(matches);
        ArgumentOutOfRangeException.ThrowIfNegative(limit);
        var result = new List<DataListEntries>();
        foreach (SubscribedList list in await data.Lists.GetAllAsync(cancellationToken))
        {
            var state = new EntrySearchState(matches, limit, cancellationToken);
            await io.ReadListAsync(list.StoreName, state,
                static (s, utf8) => s.Check(Encoding.UTF8.GetString(utf8)),
                static (s, value) => s.Check(value),
                cancellationToken);
            if (state.Count > 0) result.Add(new DataListEntries(list, state.Count, state.Shown));
        }
        return result;
    }

    /// <summary>Looks for lists that are due: first after <see cref="StartDelay"/>, then at each <see cref="PollInterval"/>.</summary>
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (storage is { IsAvailable: false }) return;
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
