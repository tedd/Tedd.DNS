using Tedd.DNS.Modular;

namespace Tedd.DNS.Web.Services;

/// <summary>The progress of a list update, for the page that shows it.</summary>
public sealed record GravityProgress(string ListId, string Address, string Message, bool IsError, bool IsDone);

/// <summary>
/// Downloads the subscribed lists and stores their domains in the value lists "gravity.&lt;list id&gt;". The lists can be
/// in hosts format ("0.0.0.0 ads.example.com"), plain domains, or the common filter form "||ads.example.com^".
/// </summary>
public sealed class GravityService(IDnsIoModule io, DnsData data, SettingsService settings, IHttpClientFactory httpClients, ILogger<GravityService> logger) : BackgroundService
{
    /// <summary>The largest download in octets. A list beyond this size is refused, so a wrong URL cannot fill the memory.</summary>
    public const long MaxDownloadBytes = 256L * 1024 * 1024;

    private readonly SemaphoreSlim _lock = new(1, 1);

    /// <summary>True while an update runs.</summary>
    public bool IsRunning => _lock.CurrentCount == 0;

    /// <summary>The end time of the last full update in this process.</summary>
    public DateTimeOffset? LastRun { get; private set; }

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

    /// <summary>Reads a full list from a text reader. Duplicate domains are removed; the order of first appearance is kept.</summary>
    public static async Task<(List<string> Domains, int Invalid)> ParseAsync(TextReader reader, CancellationToken cancellationToken = default)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var domains = new List<string>();
        int invalid = 0;
        while (await reader.ReadLineAsync(cancellationToken) is { } line)
        {
            string? domain = ParseLine(line, out bool bad);
            if (bad) invalid++;
            if (domain is not null && seen.Add(domain)) domains.Add(domain);
        }
        return (domains, invalid);
    }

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

    /// <summary>Updates one list, or all enabled lists.</summary>
    /// <param name="listId">Null: all enabled lists.</param>
    /// <param name="progress">Receives one message at the start and one at the end of each list.</param>
    /// <returns>False if another update runs; nothing is done in that case.</returns>
    public async Task<bool> UpdateAsync(string? listId = null, IProgress<GravityProgress>? progress = null, CancellationToken cancellationToken = default)
    {
        if (!await _lock.WaitAsync(0, cancellationToken)) return false;
        try
        {
            List<SubscribedList> lists = await data.Lists.GetAllAsync(cancellationToken);
            foreach (SubscribedList list in lists.Where(l => l.Enabled && (listId is null || l.Id == listId)).OrderBy(l => l.Address, StringComparer.OrdinalIgnoreCase))
            {
                progress?.Report(new GravityProgress(list.Id, list.Address, "Downloading…", false, false));
                try
                {
                    await using Stream stream = await OpenAsync(list.Address, cancellationToken);
                    using var reader = new StreamReader(stream);
                    (List<string> domains, int invalid) = await ParseAsync(reader, cancellationToken);
                    if (domains.Count == 0 && invalid > 0) throw new InvalidOperationException($"No domain was found; {invalid} lines were not understood. Is the address a domain list?");
                    await io.ReplaceListAsync(list.StoreName, domains, cancellationToken);
                    list.EntryCount = domains.Count;
                    list.InvalidCount = invalid;
                    list.Status = "";
                    list.LastUpdated = DateTimeOffset.UtcNow;
                    progress?.Report(new GravityProgress(list.Id, list.Address, $"{domains.Count:N0} {(domains.Count == 1 ? "domain" : "domains")}{(invalid > 0 ? $", {invalid:N0} {(invalid == 1 ? "line" : "lines")} ignored" : "")}", false, true));
                }
                catch (Exception e) when (e is HttpRequestException or IOException or InvalidOperationException or UnauthorizedAccessException or TaskCanceledException && !cancellationToken.IsCancellationRequested)
                {
                    // The domains of the last good download stay in use.
                    list.Status = e.Message;
                    logger.LogWarning("The list {Address} was not updated: {Reason}", list.Address, e.Message);
                    progress?.Report(new GravityProgress(list.Id, list.Address, e.Message, true, true));
                }
                // An administrator can change or delete the list while the download runs, so only the result goes into the object of the store.
                if (await data.Lists.GetAsync(list.Id, cancellationToken) is { } current)
                {
                    current.EntryCount = list.EntryCount;
                    current.InvalidCount = list.InvalidCount;
                    current.Status = list.Status;
                    current.LastUpdated = list.LastUpdated;
                    await data.Lists.SaveAsync(current, cancellationToken);
                }
                else await io.ReplaceListAsync(list.StoreName, [], cancellationToken);
            }
            if (listId is null) LastRun = DateTimeOffset.UtcNow;
            await data.RebuildRuntimeAsync(cancellationToken);
            return true;
        }
        finally
        {
            _lock.Release();
        }
    }

    /// <summary>The subscribed lists (with their group names) that have the domain or one of its parent domains.</summary>
    public async Task<List<(SubscribedList List, string Match)>> SearchAsync(string domain, CancellationToken cancellationToken = default)
    {
        var result = new List<(SubscribedList, string)>();
        domain = domain.Trim().TrimEnd('.').ToLowerInvariant();
        if (domain.Length == 0) return result;
        var candidates = new List<string>();
        for (string? current = domain; current is not null; current = current.IndexOf('.') is var dot and >= 0 ? current[(dot + 1)..] : null) candidates.Add(current);
        foreach (SubscribedList list in await data.Lists.GetAllAsync(cancellationToken))
        {
            var values = (await io.GetListAsync(list.StoreName, cancellationToken)).Select(e => e.Value).ToHashSet(StringComparer.OrdinalIgnoreCase);
            if (candidates.FirstOrDefault(values.Contains) is { } match) result.Add((list, match));
        }
        return result;
    }

    /// <summary>Updates all lists when the configured interval has passed since the oldest update.</summary>
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(TimeSpan.FromMinutes(10), stoppingToken);
                int hours = settings.GetInt32(UiConfigKeys.ListUpdateHours, 168);
                if (hours <= 0) continue;
                List<SubscribedList> lists = await data.Lists.GetAllAsync(stoppingToken);
                DateTimeOffset limit = DateTimeOffset.UtcNow.AddHours(-hours);
                // The update time is stored with each list, so only one web server of a cluster does the download.
                if (lists.Any(l => l.Enabled && (l.LastUpdated is null || l.LastUpdated < limit) && l.Status.Length == 0)
                    || lists.Any(l => l.Enabled && l.Status.Length != 0 && (LastRun is null || LastRun < DateTimeOffset.UtcNow.AddHours(-1))))
                    await UpdateAsync(null, null, stoppingToken);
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
