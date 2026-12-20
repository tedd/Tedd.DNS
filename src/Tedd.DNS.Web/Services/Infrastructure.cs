using System.Collections.Frozen;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.Repositories;
using Tedd.DNS.Modular;
using Tedd.DNS.Web.Data;

namespace Tedd.DNS.Web.Services;

/// <summary>
/// Watches the synchronization tokens of the storage module for the web interface, so that its caches follow the changes
/// that other servers of a cluster (or other programs) make. The DNS server has its own poll with its own interval.
/// </summary>
public sealed class StoreWatcher(IDnsIoModule io, IConfiguration configuration, ILogger<StoreWatcher> logger, StorageStatus? storage = null) : BackgroundService
{
    private readonly SemaphoreSlim _lock = new(1, 1);
    private readonly Dictionary<string, long> _known = new(StringComparer.Ordinal);
    private bool _initialized;

    /// <summary>Raised one time for each changed token, with the token name. Handlers must be fast and must not throw.</summary>
    public event Action<string>? Changed;

    /// <summary>Reads the tokens now and raises <see cref="Changed"/> for each change since the last read.</summary>
    public async Task PollAsync(CancellationToken cancellationToken = default)
    {
        await _lock.WaitAsync(cancellationToken);
        try
        {
            var changed = new List<string>();
            foreach (SyncToken token in await io.GetSyncTokensAsync(cancellationToken))
            {
                if (_known.TryGetValue(token.Name, out long version) && version == token.Version) continue;
                _known[token.Name] = token.Version;
                if (_initialized) changed.Add(token.Name);
            }
            _initialized = true;
            foreach (string name in changed)
            {
                try
                {
                    Changed?.Invoke(name);
                }
                catch (Exception e)
                {
                    logger.LogError(e, "A handler for the token {Token} failed.", name);
                }
            }
        }
        finally
        {
            _lock.Release();
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (storage is { IsAvailable: false }) return;
        TimeSpan interval = TimeSpan.FromSeconds(Math.Clamp(configuration.GetValue("Ui:SyncSeconds", 5), 1, 3600));
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await PollAsync(stoppingToken);
                await Task.Delay(interval, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception e)
            {
                logger.LogError(e, "The synchronization poll of the web interface failed.");
                await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            }
        }
    }
}

/// <summary>The configuration keys that the web interface and its built-in scripts use, in addition to <see cref="DnsConfigKeys"/>.</summary>
public static class UiConfigKeys
{
    /// <summary>"true" (default) or "false": the built-in blocking script blocks.</summary>
    public const string BlockingEnabled = "blocking.enabled";
    /// <summary>Unix seconds. With blocking off, blocking is on again from this time. 0 or absent: off until it is turned on.</summary>
    public const string BlockingDisabledUntil = "blocking.disabledUntil";
    /// <summary>The answer for a blocked name: "null" (0.0.0.0 and ::, default), "nxdomain", "nodata", or "ip".</summary>
    public const string BlockingMode = "blocking.mode";
    /// <summary>The IPv4 address for the blocking mode "ip".</summary>
    public const string BlockingIPv4 = "blocking.ipv4";
    /// <summary>The IPv6 address for the blocking mode "ip".</summary>
    public const string BlockingIPv6 = "blocking.ipv6";
    /// <summary>The TTL of blocked answers in seconds. Default 2.</summary>
    public const string BlockingTtl = "blocking.ttl";
    /// <summary>Conditional forwarding: one rule for each line, "domain=server[,server]". A request for the domain or a subdomain goes to these servers.</summary>
    public const string ConditionalForwarding = "forward.conditional";
    /// <summary>The largest number of requests for each client in <see cref="RateLimitSeconds"/>. 0 (default) turns the limit off.</summary>
    public const string RateLimitCount = "ratelimit.count";
    /// <summary>The length of the rate limit window in seconds. Default 60.</summary>
    public const string RateLimitSeconds = "ratelimit.seconds";
    /// <summary>
    /// Not a setting any more: each subscribed list has its own interval. The old global interval in hours (0: off,
    /// default 168) is read one time for the lists that an older version stored, so that they keep their schedule.
    /// </summary>
    public const string ListUpdateHours = "lists.updateHours";
    /// <summary>
    /// Zone files on the disk of the server: one full path of a file or of a directory for each line, or "zone=path".
    /// <see cref="Tedd.DNS.ZoneFiles.DnsZoneFileSet"/> gives the format. The built-in script "zones" reads the files.
    /// </summary>
    public const string ZonePaths = "zones.paths";
    /// <summary>The time in seconds between two looks of the built-in script "zones" at the zone files on disk (1 to 3600). Default 5.</summary>
    public const string ZonePollSeconds = "zones.pollSeconds";
    /// <summary>"true" or "false" (default): answer reverse lookups (PTR) automatically for local A and AAAA records that have no explicit PTR record.</summary>
    public const string LocalAutoReverse = "local.autoReverse";

    public const string GoogleEnabled = "sso.google.enabled";
    public const string GoogleClientId = "sso.google.clientId";
    public const string GoogleClientSecret = "sso.google.clientSecret";
    public const string EntraEnabled = "sso.entra.enabled";
    public const string EntraTenantId = "sso.entra.tenantId";
    public const string EntraClientId = "sso.entra.clientId";
    public const string EntraClientSecret = "sso.entra.clientSecret";
    /// <summary>"true": a first sign-in through Google or Entra ID creates a user. "false" (default): an administrator must create the user with the same e-mail address first.</summary>
    public const string SsoAutoCreate = "sso.autoCreate";
    /// <summary>
    /// The e-mail domains for which <see cref="SsoAutoCreate"/> applies, separated by commas. Google needs this list,
    /// because any person can have a Google account. For Entra ID an empty list permits all accounts of the tenant.
    /// </summary>
    public const string SsoAllowedDomains = "sso.allowedDomains";
    /// <summary>"true" (default): the sign-in page offers user name and password.</summary>
    public const string PasswordSignIn = "ui.passwordSignIn";
    /// <summary>"true" (default): the sign-in page offers passkeys.</summary>
    public const string PasskeySignIn = "ui.passkeySignIn";
    /// <summary>"true" (default) or "false": the MCP server at /mcp accepts the access tokens of the users. "false" refuses all tokens.</summary>
    public const string McpEnabled = "mcp.enabled";
    /// <summary>"true" (default) or "false": periodically check GitHub for a newer version of Tedd.DNS and notify users in the web interface.</summary>
    public const string UpdateCheckEnabled = "ui.updateCheck";
}

/// <summary>Read and write access to the configuration values of the store, with a copy in memory.</summary>
public sealed class SettingsService
{
    private const string SecretPrefix = "protected:";
    private readonly IDnsIoModule _io;
    private readonly IDataProtector _protector;
    private readonly SemaphoreSlim _lock = new(1, 1);
    private volatile FrozenDictionary<string, string>? _values;

    public SettingsService(IDnsIoModule io, StoreWatcher watcher, IDataProtectionProvider protection)
    {
        _io = io;
        _protector = protection.CreateProtector("Tedd.DNS.Web.Secrets.v1");
        watcher.Changed += token =>
        {
            if (token == DnsSyncTokens.Config) _ = ReloadAsync();
        };
    }

    /// <summary>Reads the values again. The old values stay in use until the new ones are there, so <see cref="Current"/> is never empty in between.</summary>
    private async Task ReloadAsync()
    {
        try
        {
            FrozenDictionary<string, string> values = (await _io.GetConfigAsync()).ToFrozenDictionary(StringComparer.Ordinal);
            await _lock.WaitAsync();
            _values = values;
            _lock.Release();
            Changed?.Invoke();
        }
        catch (Exception)
        {
            // The store is not available at this moment. The next change of the token starts a new read.
        }
    }

    /// <summary>Raised after a configuration value changed, in this process or in another one.</summary>
    public event Action? Changed;

    public async ValueTask<FrozenDictionary<string, string>> GetAllAsync(CancellationToken cancellationToken = default)
    {
        FrozenDictionary<string, string>? values = _values;
        if (values is not null) return values;
        await _lock.WaitAsync(cancellationToken);
        try
        {
            return _values ??= (await _io.GetConfigAsync(cancellationToken)).ToFrozenDictionary(StringComparer.Ordinal);
        }
        finally
        {
            _lock.Release();
        }
    }

    /// <summary>The values that are in memory. Empty before the first <see cref="GetAllAsync"/>; the start of the program does that call.</summary>
    public FrozenDictionary<string, string> Current => _values ?? FrozenDictionary<string, string>.Empty;

    public string Get(string key, string defaultValue = "") => Current.TryGetValue(key, out string? value) && value.Length != 0 ? value : defaultValue;
    /// <summary>A boolean value, with the same words that the DNS server accepts: true/1/on/yes and false/0/off/no.</summary>
    public bool GetBoolean(string key, bool defaultValue)
    {
        if (!Current.TryGetValue(key, out string? value)) return defaultValue;
        return value.Trim().ToLowerInvariant() switch
        {
            "true" or "1" or "on" or "yes" => true,
            "false" or "0" or "off" or "no" => false,
            _ => defaultValue,
        };
    }
    // A key of a duration ("...Seconds", "...Ttl", "...Days") also accepts text such as "1h 30m" (DnsDuration).
    public int GetInt32(string key, int defaultValue) => Current.TryGetValue(key, out string? value) && DnsDuration.TryParseConfigValue(key, value, out long result) && result is >= int.MinValue and <= int.MaxValue ? (int)result : defaultValue;
    public long GetInt64(string key, long defaultValue) => Current.TryGetValue(key, out string? value) && DnsDuration.TryParseConfigValue(key, value, out long result) ? result : defaultValue;

    /// <summary>Reads a value that <see cref="SetSecretAsync"/> stored. Empty if the value is absent or cannot be decrypted.</summary>
    public string GetSecret(string key)
    {
        string value = Get(key);
        if (!value.StartsWith(SecretPrefix, StringComparison.Ordinal)) return value;
        try
        {
            return _protector.Unprotect(value[SecretPrefix.Length..]);
        }
        catch (CryptographicException)
        {
            return "";
        }
    }

    /// <summary>Stores a value. Null or empty removes the key.</summary>
    public async Task SetAsync(string key, string? value, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(value)) value = null;
        if (Current.TryGetValue(key, out string? old) ? old == value : value is null && _values is not null) return;
        await _io.SetConfigAsync(key, value, cancellationToken);
        FrozenDictionary<string, string> values = (await _io.GetConfigAsync(cancellationToken)).ToFrozenDictionary(StringComparer.Ordinal);
        await _lock.WaitAsync(cancellationToken);
        _values = values;
        _lock.Release();
        Changed?.Invoke();
    }

    /// <summary>
    /// Stores a request to remove the cached answers of a name pattern on each DNS server that uses the store
    /// (<see cref="DnsConfigKeys.CacheFlush"/>). Each server handles it at its next look at the store.
    /// </summary>
    public async Task RequestCacheFlushAsync(Tedd.DNS.Client.DnsNamePattern pattern, CancellationToken cancellationToken = default)
    {
        await DnsCacheFlushRequest.WriteAsync(_io, pattern, cancellationToken);
        FrozenDictionary<string, string> values = (await _io.GetConfigAsync(cancellationToken)).ToFrozenDictionary(StringComparer.Ordinal);
        await _lock.WaitAsync(cancellationToken);
        _values = values;
        _lock.Release();
        Changed?.Invoke();
    }

    public Task SetAsync(string key, bool value, CancellationToken cancellationToken = default) => SetAsync(key, value ? "true" : "false", cancellationToken);
    public Task SetAsync(string key, long value, CancellationToken cancellationToken = default) => SetAsync(key, value.ToString(CultureInfo.InvariantCulture), cancellationToken);

    /// <summary>Stores a value encrypted with the data protection keys of the web interface, so that the store does not hold it as clear text.</summary>
    public Task SetSecretAsync(string key, string? value, CancellationToken cancellationToken = default) =>
        SetAsync(key, string.IsNullOrEmpty(value) ? null : SecretPrefix + _protector.Protect(value), cancellationToken);

    // ----- Blocking state -----

    /// <summary>True if the built-in blocking script blocks at this time.</summary>
    public bool IsBlockingActive
    {
        get
        {
            if (GetBoolean(UiConfigKeys.BlockingEnabled, true)) return true;
            long until = GetInt64(UiConfigKeys.BlockingDisabledUntil, 0);
            return until > 0 && DateTimeOffset.UtcNow.ToUnixTimeSeconds() >= until;
        }
    }

    /// <summary>The time at which blocking turns on again, or null if blocking is on or is off without a time limit.</summary>
    public DateTimeOffset? BlockingResumesAt
    {
        get
        {
            if (IsBlockingActive) return null;
            long until = GetInt64(UiConfigKeys.BlockingDisabledUntil, 0);
            return until > 0 ? DateTimeOffset.FromUnixTimeSeconds(until) : null;
        }
    }

    /// <summary>Turns blocking on or off.</summary>
    /// <param name="duration">With <paramref name="enabled"/> false: the time after which blocking turns on again. Null: until it is turned on.</param>
    public async Task SetBlockingAsync(bool enabled, TimeSpan? duration = null, CancellationToken cancellationToken = default)
    {
        await SetAsync(UiConfigKeys.BlockingDisabledUntil, enabled || duration is null ? null : DateTimeOffset.UtcNow.Add(duration.Value).ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture), cancellationToken);
        await SetAsync(UiConfigKeys.BlockingEnabled, enabled, cancellationToken);
    }
}

/// <summary>
/// Keeps the ASP.NET Core data protection keys in the key-value store "ui.dataprotection". All web servers of a cluster
/// then accept the same sign-in cookies, and no key file is needed on a disk.
/// </summary>
public sealed class StoreXmlRepository(IDnsIoModule io) : IXmlRepository
{
    public const string Store = "ui.dataprotection";

    // The data protection system calls this interface synchronously, and only at start and at key rotation.
    public IReadOnlyCollection<XElement> GetAllElements() =>
        [.. io.GetKeyValuesAsync(Store).AsTask().GetAwaiter().GetResult().Select(entry => XElement.Parse(entry.Value))];

    public void StoreElement(XElement element, string friendlyName) =>
        io.SetValueAsync(Store, string.IsNullOrEmpty(friendlyName) ? Guid.NewGuid().ToString("N") : friendlyName, element.ToString(SaveOptions.DisableFormatting)).AsTask().GetAwaiter().GetResult();
}

/// <summary>
/// The first-time setup. While no user exists, the page /setup creates the first administrator. It asks for a key that
/// only a person with access to the server can know: the value of the environment variable TEDD_DNS_SETUP_KEY (or the
/// configuration value "SetupKey"), or else a random key that the server writes to its log at each start.
/// </summary>
public sealed class SetupService(UserDirectory users, IConfiguration configuration, ILogger<SetupService> logger, StorageStatus? storage = null) : IHostedService
{
    private string? _key;
    private bool _fromConfiguration;

    public async Task<bool> IsRequiredAsync(CancellationToken cancellationToken = default) =>
        storage is not { IsAvailable: false } && await users.CountAsync(cancellationToken) == 0;

    /// <summary>True if the key comes from the environment or the configuration, false if it was generated and logged.</summary>
    public bool KeyIsConfigured => _fromConfiguration;

    /// <summary>Compares in constant time, so that the response time does not reveal how much of a guess is right.</summary>
    public bool Verify(string? candidate)
    {
        if (_key is null || string.IsNullOrWhiteSpace(candidate)) return false;
        static byte[] Normal(string text) => Encoding.UTF8.GetBytes(text.Trim().Replace("-", "", StringComparison.Ordinal).ToUpperInvariant());
        return CryptographicOperations.FixedTimeEquals(SHA256.HashData(Normal(candidate)), SHA256.HashData(Normal(_key)));
    }

    private readonly SemaphoreSlim _gate = new(1, 1);

    /// <summary>Runs <paramref name="create"/> if no user exists. Two setup requests at the same time cannot both create an administrator.</summary>
    /// <returns>Null if a user exists already.</returns>
    public async Task<Microsoft.AspNetCore.Identity.IdentityResult?> CreateFirstUserAsync(Func<Task<Microsoft.AspNetCore.Identity.IdentityResult>> create)
    {
        await _gate.WaitAsync();
        try
        {
            return await IsRequiredAsync() ? await create() : null;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        if (storage is { IsAvailable: false }) return;
        string? configured = Environment.GetEnvironmentVariable("TEDD_DNS_SETUP_KEY") ?? configuration["SetupKey"];
        if (!string.IsNullOrWhiteSpace(configured))
        {
            _key = configured;
            _fromConfiguration = true;
        }
        else
        {
            // 20 characters without look-alike letters: about 100 bits.
            const string alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
            string raw = RandomNumberGenerator.GetString(alphabet, 20);
            _key = string.Join('-', Enumerable.Range(0, 4).Select(i => raw.Substring(i * 5, 5)));
        }
        if (!await IsRequiredAsync(cancellationToken)) return;
        if (_fromConfiguration) logger.LogWarning("First-time setup: no user exists. Open /setup in a browser and enter the setup key from TEDD_DNS_SETUP_KEY (or from the setting SetupKey).");
        else logger.LogWarning("First-time setup: no user exists. Open /setup in a browser and enter this setup key: {SetupKey}", _key);
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
