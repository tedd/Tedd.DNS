using System.Globalization;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Xml;
using System.Xml.Linq;

namespace Tedd.DNS.Web.Services;

/// <summary>A parsed semantic version (MAJOR.MINOR[.PATCH[.REVISION]][-prerelease]), for comparing releases.</summary>
public readonly record struct AppVersion : IComparable<AppVersion>
{
    public int Major { get; }
    public int Minor { get; }
    public int Patch { get; }
    public int Revision { get; }
    public string? Prerelease { get; }

    private AppVersion(int major, int minor, int patch, int revision, string? prerelease)
    {
        Major = major;
        Minor = minor;
        Patch = patch;
        Revision = revision;
        Prerelease = prerelease;
    }

    /// <summary>Parses a version string such as "0.3.0", "v0.4.0-beta.1", or "0.3.0+abc1234".</summary>
    public static bool TryParse(string? text, out AppVersion version)
    {
        version = default;
        if (string.IsNullOrWhiteSpace(text)) return false;

        ReadOnlySpan<char> span = text.AsSpan().Trim();
        if (span.Length > 1 && (span[0] is 'v' or 'V') && char.IsAsciiDigit(span[1])) span = span[1..];

        // Drop build metadata ("+sha").
        int plus = span.IndexOf('+');
        if (plus >= 0) span = span[..plus];

        string? prerelease = null;
        int dash = span.IndexOf('-');
        if (dash >= 0)
        {
            ReadOnlySpan<char> pre = span[(dash + 1)..];
            if (pre.IsEmpty || !IsValidPrerelease(pre)) return false;
            prerelease = pre.ToString();
            span = span[..dash];
        }

        Span<int> parts = stackalloc int[4];
        int count = 0;
        foreach (Range range in span.Split('.'))
        {
            if (count >= 4) return false;
            ReadOnlySpan<char> part = span[range];
            if (part.IsEmpty || !int.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out int number)) return false;
            parts[count++] = number;
        }
        if (count < 2) return false;

        version = new AppVersion(parts[0], parts[1], parts[2], parts[3], prerelease);
        return true;
    }

    private static bool IsValidPrerelease(ReadOnlySpan<char> span)
    {
        foreach (Range range in span.Split('.'))
        {
            ReadOnlySpan<char> identifier = span[range];
            if (identifier.IsEmpty) return false;
            foreach (char c in identifier)
            {
                if (!char.IsAsciiLetterOrDigit(c) && c != '-') return false;
            }
        }
        return true;
    }

    public int CompareTo(AppVersion other)
    {
        int c = Major.CompareTo(other.Major);
        if (c != 0) return c;
        c = Minor.CompareTo(other.Minor);
        if (c != 0) return c;
        c = Patch.CompareTo(other.Patch);
        if (c != 0) return c;
        c = Revision.CompareTo(other.Revision);
        if (c != 0) return c;

        // Per SemVer 2.0.0: a normal release has higher precedence than a pre-release of the same version.
        if (Prerelease is null && other.Prerelease is null) return 0;
        if (Prerelease is null) return 1;
        if (other.Prerelease is null) return -1;

        string[] left = Prerelease.Split('.');
        string[] right = other.Prerelease.Split('.');
        int shared = Math.Min(left.Length, right.Length);
        for (int i = 0; i < shared; i++)
        {
            bool leftNum = ulong.TryParse(left[i], NumberStyles.None, CultureInfo.InvariantCulture, out ulong l);
            bool rightNum = ulong.TryParse(right[i], NumberStyles.None, CultureInfo.InvariantCulture, out ulong r);
            if (leftNum && rightNum)
            {
                c = l.CompareTo(r);
                if (c != 0) return c;
            }
            else if (leftNum != rightNum)
            {
                // Numeric identifiers always have lower precedence than non-numeric identifiers.
                return leftNum ? -1 : 1;
            }
            else
            {
                c = StringComparer.Ordinal.Compare(left[i], right[i]);
                if (c != 0) return c;
            }
        }
        return left.Length.CompareTo(right.Length);
    }

    public static bool operator >(AppVersion left, AppVersion right) => left.CompareTo(right) > 0;
    public static bool operator <(AppVersion left, AppVersion right) => left.CompareTo(right) < 0;
    public static bool operator >=(AppVersion left, AppVersion right) => left.CompareTo(right) >= 0;
    public static bool operator <=(AppVersion left, AppVersion right) => left.CompareTo(right) <= 0;

    public override string ToString()
    {
        string core = Revision > 0 ? $"{Major}.{Minor}.{Patch}.{Revision}" : $"{Major}.{Minor}.{Patch}";
        return Prerelease is null ? core : $"{core}-{Prerelease}";
    }
}

/// <summary>The latest release discovered from the remote version source.</summary>
public sealed record UpdateReleaseInfo(string Version, string ReleaseUrl, DateTimeOffset? PublishedAt = null);

/// <summary>
/// Periodically checks whether a newer version of Tedd.DNS has been published so that both container and direct
/// installations can notify users in the web interface.
/// </summary>
/// <remarks>
/// <para>By default the service reads <c>Directory.Build.props</c> from the <c>deploy</c> branch (which triggers both
/// the container image and NuGet release workflows) and falls back to the GitHub Releases API. Both XML and JSON
/// responses are accepted, so <c>Ui:UpdateCheckUrl</c> can point to either format.</para>
/// <para>Network failures are non-fatal and logged at debug level so air-gapped servers operate cleanly.</para>
/// </remarks>
public sealed class UpdateCheckService : BackgroundService
{
    public const string HttpClientName = "updates";
    public const string DefaultPropsUrl = "https://raw.githubusercontent.com/tedd/Tedd.DNS/deploy/Directory.Build.props";
    public const string DefaultReleasesUrl = "https://api.github.com/repos/tedd/Tedd.DNS/releases/latest";
    public const string DefaultProjectUrl = "https://github.com/tedd/Tedd.DNS";
    public const int MaxResponseBytes = 256 * 1024;

    private static readonly TimeSpan StartDelay = TimeSpan.FromSeconds(5);

    private readonly SettingsService _settings;
    private readonly IHttpClientFactory _httpClients;
    private readonly IConfiguration _configuration;
    private readonly ILogger<UpdateCheckService> _logger;
    private readonly TimeProvider _time;
    private readonly SemaphoreSlim _lock = new(1, 1);
    private readonly string _currentVersionText;
    private readonly AppVersion? _currentVersion;

    private volatile UpdateReleaseInfo? _latest;
    private volatile string? _lastError;
    private volatile bool _checking;
    private long _lastCheckedTicks;

    public UpdateCheckService(
        SettingsService settings,
        IHttpClientFactory httpClients,
        IConfiguration configuration,
        ILogger<UpdateCheckService> logger,
        TimeProvider? timeProvider = null,
        string? currentVersion = null)
    {
        _settings = settings;
        _httpClients = httpClients;
        _configuration = configuration;
        _logger = logger;
        _time = timeProvider ?? TimeProvider.System;
        _currentVersionText = string.IsNullOrWhiteSpace(currentVersion) ? ReadAssemblyVersion() : currentVersion.Split('+')[0].Trim();
        _currentVersion = AppVersion.TryParse(_currentVersionText, out AppVersion parsed) ? parsed : null;
        _settings.Changed += OnSettingsChanged;
    }

    /// <summary>The version of this running server.</summary>
    public string CurrentVersion => _currentVersionText;

    /// <summary>True if automatic update checks are turned on in the store.</summary>
    public bool IsEnabled => _settings.GetBoolean(UiConfigKeys.UpdateCheckEnabled, true);

    /// <summary>The interval between automatic checks.</summary>
    public TimeSpan CheckInterval => TimeSpan.FromHours(Math.Clamp(_configuration.GetValue("Ui:UpdateCheckHours", 6), 1, 168));

    /// <summary>True while a check is in progress.</summary>
    public bool IsChecking => _checking;

    /// <summary>The latest release found by the most recent successful check, or null.</summary>
    public UpdateReleaseInfo? Latest => _latest;

    /// <summary>The version string of the latest release, or null if not yet checked.</summary>
    public string? LatestVersion => _latest?.Version;

    /// <summary>The web address with information about the latest release.</summary>
    public string ReleaseUrl => _latest?.ReleaseUrl ?? DefaultProjectUrl;

    /// <summary>True when update checking is enabled and a strictly newer version than <see cref="CurrentVersion"/> has been detected.</summary>
    public bool IsUpdateAvailable =>
        IsEnabled && _currentVersion is { } current && _latest is { } latest
        && AppVersion.TryParse(latest.Version, out AppVersion available) && available > current;

    /// <summary>The time of the last check attempt, or null if none has completed yet.</summary>
    public DateTimeOffset? LastCheckedAt
    {
        get
        {
            long ticks = Interlocked.Read(ref _lastCheckedTicks);
            return ticks == 0 ? null : new DateTimeOffset(ticks, TimeSpan.Zero);
        }
    }

    /// <summary>The error message from the last failed check, or null if the last check succeeded.</summary>
    public string? LastError => _lastError;

    /// <summary>Raised when the update state changes (a check starts or finishes, or the setting changes).</summary>
    public event Action? Changed;

    private static string ReadAssemblyVersion()
    {
        Assembly assembly = typeof(UpdateCheckService).Assembly;
        string raw = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
            ?? assembly.GetName().Version?.ToString()
            ?? "0.0.0";
        return raw.Split('+')[0];
    }

    private void OnSettingsChanged()
    {
        Changed?.Invoke();
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await Task.Delay(StartDelay, stoppingToken);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            return;
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            if (IsEnabled)
            {
                await CheckNowAsync(stoppingToken);
            }

            try
            {
                await Task.Delay(CheckInterval, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
        }
    }

    /// <summary>Checks the remote version source now and updates the cached state.</summary>
    public async Task<bool> CheckNowAsync(CancellationToken cancellationToken = default)
    {
        if (!await _lock.WaitAsync(0, cancellationToken)) return false;
        _checking = true;
        Changed?.Invoke();
        try
        {
            string? customUrl = _configuration["Ui:UpdateCheckUrl"];
            string[] urls = !string.IsNullOrWhiteSpace(customUrl)
                ? [customUrl.Trim()]
                : [DefaultPropsUrl, DefaultReleasesUrl];

            string? lastFailure = null;
            HttpClient client = _httpClients.CreateClient(HttpClientName);

            foreach (string url in urls)
            {
                try
                {
                    using HttpResponseMessage response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
                    if (!response.IsSuccessStatusCode)
                    {
                        lastFailure = $"HTTP {(int)response.StatusCode} ({response.ReasonPhrase})";
                        continue;
                    }
                    if (response.Content.Headers.ContentLength > MaxResponseBytes)
                    {
                        lastFailure = "The version response is too large.";
                        continue;
                    }

                    string body = await ReadBoundedStringAsync(response.Content, MaxResponseBytes, cancellationToken);
                    if (ParseResponse(body, DefaultProjectUrl) is { } release)
                    {
                        _latest = release;
                        _lastError = null;
                        Interlocked.Exchange(ref _lastCheckedTicks, _time.GetUtcNow().UtcTicks);
                        if (IsUpdateAvailable)
                        {
                            _logger.LogInformation("A newer version of Tedd.DNS is available: {Latest} (running {Current}).", release.Version, _currentVersionText);
                        }
                        return true;
                    }
                    lastFailure = "The response did not contain a valid version.";
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception e)
                {
                    lastFailure = e.Message;
                    _logger.LogDebug(e, "Update check against {Url} failed.", url);
                }
            }

            _lastError = lastFailure ?? "The update source could not be reached.";
            Interlocked.Exchange(ref _lastCheckedTicks, _time.GetUtcNow().UtcTicks);
            return false;
        }
        finally
        {
            _checking = false;
            _lock.Release();
            Changed?.Invoke();
        }
    }

    /// <summary>
    /// Parses a version response in either XML (<c>Directory.Build.props</c> with a <c>&lt;Version&gt;</c> element) or
    /// JSON (GitHub Releases API with <c>tag_name</c>/<c>html_url</c> or a document with <c>version</c>/<c>url</c>).
    /// </summary>
    public static UpdateReleaseInfo? ParseResponse(string content, string defaultUrl = DefaultProjectUrl)
    {
        if (string.IsNullOrWhiteSpace(content)) return null;
        string trimmed = content.TrimStart('\uFEFF').Trim();
        if (trimmed.Length == 0) return null;

        if (trimmed[0] == '{') return ParseJson(trimmed, defaultUrl);
        if (trimmed[0] == '<') return ParseXml(trimmed, defaultUrl);
        return null;
    }

    private static UpdateReleaseInfo? ParseJson(string json, string defaultUrl)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return null;
            if (root.TryGetProperty("draft", out JsonElement draft) && draft.ValueKind == JsonValueKind.True) return null;

            string? rawVersion = ReadString(root, "tag_name") ?? ReadString(root, "version");
            if (!AppVersion.TryParse(rawVersion, out AppVersion parsed)) return null;

            string? candidateUrl = ReadString(root, "html_url") ?? ReadString(root, "url");
            string url = Uri.TryCreate(candidateUrl, UriKind.Absolute, out Uri? uri) && uri.Scheme is "http" or "https"
                ? uri.ToString()
                : defaultUrl;

            DateTimeOffset? publishedAt = null;
            if (ReadString(root, "published_at") is { } publishedText
                && DateTimeOffset.TryParse(publishedText, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out DateTimeOffset ts))
            {
                publishedAt = ts;
            }

            return new UpdateReleaseInfo(parsed.ToString(), url, publishedAt);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static UpdateReleaseInfo? ParseXml(string xml, string defaultUrl)
    {
        try
        {
            XDocument doc = XDocument.Parse(xml, LoadOptions.None);
            foreach (XElement element in doc.Descendants())
            {
                if (!element.Name.LocalName.Equals("Version", StringComparison.OrdinalIgnoreCase)) continue;
                if (AppVersion.TryParse(element.Value, out AppVersion parsed))
                {
                    return new UpdateReleaseInfo(parsed.ToString(), defaultUrl);
                }
            }
            return null;
        }
        catch (XmlException)
        {
            return null;
        }
    }

    private static string? ReadString(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    private static async Task<string> ReadBoundedStringAsync(HttpContent content, int maxBytes, CancellationToken cancellationToken)
    {
        await using Stream stream = await content.ReadAsStreamAsync(cancellationToken);
        using var buffer = new MemoryStream();
        byte[] chunk = new byte[4096];
        int total = 0;
        while (true)
        {
            int read = await stream.ReadAsync(chunk, cancellationToken);
            if (read == 0) break;
            total += read;
            if (total > maxBytes) throw new InvalidOperationException("The version response is too large.");
            buffer.Write(chunk, 0, read);
        }
        return Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);
    }

    public override void Dispose()
    {
        _settings.Changed -= OnSettingsChanged;
        _lock.Dispose();
        base.Dispose();
    }
}
