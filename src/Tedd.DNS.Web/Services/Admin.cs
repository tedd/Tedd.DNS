using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Identity;
using Tedd.DNS.Modular;
using Tedd.DNS.Server;
using Tedd.DNS.Web.Data;

namespace Tedd.DNS.Web.Services;

/// <summary>The values of a user that an administrator sets.</summary>
public sealed class UserEdit
{
    public string UserName { get; set; } = "";
    public string? Email { get; set; }
    public string Role { get; set; } = AppRoles.User;
    public bool RestrictToOwnData { get; set; }
    /// <summary>One address or network for each entry.</summary>
    public List<string> OwnAddresses { get; set; } = [];
    public bool IncludeBrowserAddress { get; set; } = true;

    public static UserEdit From(ApplicationUser user) => new()
    {
        UserName = user.UserName ?? "",
        Email = user.Email,
        Role = user.Role,
        RestrictToOwnData = user.RestrictToOwnData,
        OwnAddresses = [.. user.OwnAddresses],
        IncludeBrowserAddress = user.IncludeBrowserAddress,
    };
}

/// <summary>
/// The user administration of the web interface. The service keeps the rules that protect the installation: at least
/// one administrator stays, an administrator cannot delete or demote the own account, and a change of the permissions
/// of a user ends the open sessions of that user.
/// </summary>
public sealed class UserAdminService(UserManager<ApplicationUser> users, UserDirectory directory)
{
    private static IdentityResult Fail(string description) => IdentityResult.Failed(new IdentityError { Code = "Rule", Description = description });

    public Task<List<ApplicationUser>> GetAllAsync(CancellationToken cancellationToken = default) => directory.GetAllAsync(cancellationToken);

    private async Task<IdentityResult?> ValidateAsync(UserEdit edit, string? id)
    {
        edit.UserName = edit.UserName.Trim();
        edit.Email = string.IsNullOrWhiteSpace(edit.Email) ? null : edit.Email.Trim();
        if (edit.UserName.Length is < 2 or > 64) return Fail("The user name must have 2 to 64 characters.");
        if (edit.Role is not (AppRoles.Admin or AppRoles.User)) return Fail($"'{edit.Role}' is not a role.");
        if (edit.Email is not null)
        {
            if (!new System.ComponentModel.DataAnnotations.EmailAddressAttribute().IsValid(edit.Email)) return Fail($"'{edit.Email}' is not an e-mail address.");
            // The external sign-in finds a user by the address, so two users cannot have the same one.
            string normal = users.NormalizeEmail(edit.Email);
            if ((await directory.GetAllAsync()).Any(u => u.Id != id && u.NormalizedEmail == normal)) return Fail($"Another user has the e-mail address {edit.Email}.");
        }
        var addresses = new List<string>();
        foreach (string text in edit.OwnAddresses.Where(a => !string.IsNullOrWhiteSpace(a)))
        {
            if (DnsData.NormalizeClientAddress(text, out string? error) is not { } address) return Fail($"'{text.Trim()}': {error}");
            if (!addresses.Contains(address)) addresses.Add(address);
        }
        edit.OwnAddresses = addresses;
        return null;
    }

    private static void Apply(ApplicationUser user, UserEdit edit)
    {
        user.Role = edit.Role;
        user.RestrictToOwnData = edit.Role != AppRoles.Admin && edit.RestrictToOwnData;
        user.OwnAddresses = edit.OwnAddresses;
        user.IncludeBrowserAddress = edit.IncludeBrowserAddress;
    }

    /// <summary>Creates a user.</summary>
    /// <param name="password">Null: the user has no password and signs in through an external service only.</param>
    public async Task<IdentityResult> CreateAsync(UserEdit edit, string? password)
    {
        if (await ValidateAsync(edit, null) is { } invalid) return invalid;
        var user = new ApplicationUser { UserName = edit.UserName, Email = edit.Email, EmailConfirmed = true };
        Apply(user, edit);
        return string.IsNullOrEmpty(password) ? await users.CreateAsync(user) : await users.CreateAsync(user, password);
    }

    /// <summary>Changes a user.</summary>
    /// <param name="actingUserId">The identifier of the administrator who makes the change.</param>
    public async Task<IdentityResult> UpdateAsync(string id, UserEdit edit, string? actingUserId)
    {
        if (await users.FindByIdAsync(id) is not { } user) return Fail("The user does not exist any more.");
        if (await ValidateAsync(edit, id) is { } invalid) return invalid;
        if (user.Role == AppRoles.Admin && edit.Role != AppRoles.Admin)
        {
            if (id == actingUserId) return Fail("You cannot remove the administrator role from your own account.");
            if (await IsLastAdminAsync(id)) return Fail("This is the last administrator. Make another user an administrator first.");
        }
        bool permissionsChanged = user.Role != edit.Role || user.RestrictToOwnData != (edit.Role != AppRoles.Admin && edit.RestrictToOwnData)
            || !user.OwnAddresses.SequenceEqual(edit.OwnAddresses) || user.IncludeBrowserAddress != edit.IncludeBrowserAddress;
        Apply(user, edit);
        if (!string.Equals(user.UserName, edit.UserName, StringComparison.Ordinal))
        {
            IdentityResult renamed = await users.SetUserNameAsync(user, edit.UserName);
            if (!renamed.Succeeded) return renamed;
        }
        if (!string.Equals(user.Email, edit.Email, StringComparison.OrdinalIgnoreCase))
        {
            IdentityResult mailed = await users.SetEmailAsync(user, edit.Email);
            if (!mailed.Succeeded) return mailed;
            user.EmailConfirmed = true;
        }
        // A new security stamp ends the sessions that still have the old permissions.
        return permissionsChanged ? await users.UpdateSecurityStampAsync(user) : await users.UpdateAsync(user);
    }

    /// <summary>Sets a new password without the old one, and ends the open sessions of the user.</summary>
    public async Task<IdentityResult> SetPasswordAsync(string id, string password)
    {
        if (await users.FindByIdAsync(id) is not { } user) return Fail("The user does not exist any more.");
        foreach (IPasswordValidator<ApplicationUser> validator in users.PasswordValidators)
        {
            IdentityResult valid = await validator.ValidateAsync(users, user, password);
            if (!valid.Succeeded) return valid;
        }
        if (await users.HasPasswordAsync(user))
        {
            IdentityResult removed = await users.RemovePasswordAsync(user);
            if (!removed.Succeeded) return removed;
        }
        IdentityResult added = await users.AddPasswordAsync(user, password);
        if (!added.Succeeded) return added;
        await users.SetLockoutEndDateAsync(user, null);
        return await users.ResetAccessFailedCountAsync(user);
    }

    /// <summary>Removes the second factor of a user who lost the authenticator device.</summary>
    public async Task<IdentityResult> ResetTwoFactorAsync(string id)
    {
        if (await users.FindByIdAsync(id) is not { } user) return Fail("The user does not exist any more.");
        IdentityResult disabled = await users.SetTwoFactorEnabledAsync(user, false);
        return disabled.Succeeded ? await users.ResetAuthenticatorKeyAsync(user) : disabled;
    }

    /// <summary>Ends a lockout that too many wrong passwords caused.</summary>
    public async Task<IdentityResult> UnlockAsync(string id)
    {
        if (await users.FindByIdAsync(id) is not { } user) return Fail("The user does not exist any more.");
        await users.ResetAccessFailedCountAsync(user);
        return await users.SetLockoutEndDateAsync(user, null);
    }

    public async Task<IdentityResult> DeleteAsync(string id, string? actingUserId)
    {
        if (id == actingUserId) return Fail("You cannot delete your own account.");
        if (await users.FindByIdAsync(id) is not { } user) return IdentityResult.Success;
        if (user.Role == AppRoles.Admin && await IsLastAdminAsync(id)) return Fail("This is the last administrator.");
        return await users.DeleteAsync(user);
    }

    private async Task<bool> IsLastAdminAsync(string id) => !(await directory.GetAllAsync()).Any(u => u.Id != id && u.Role == AppRoles.Admin);
}

/// <summary>The properties of the stored TLS certificate, for display.</summary>
public sealed record CertificateInfo(string Subject, string Issuer, DateTime NotBefore, DateTime NotAfter, string Thumbprint, IReadOnlyList<string> Names, bool IsSelfSigned, int Intermediates = 0)
{
    public bool IsExpired => DateTime.UtcNow > NotAfter.ToUniversalTime();
}

/// <summary>
/// The TLS certificate of the installation (configuration key "server.certificate"). DNS over TLS, DNS over HTTPS and
/// the HTTPS port of the web interface use it. A change takes effect at the next start of each server process.
/// </summary>
public sealed class CertificateService(IDnsIoModule io, DnsServerHost host)
{
    private static CertificateInfo Describe(X509Certificate2 certificate, int intermediates)
    {
        var names = new List<string>();
        foreach (X509Extension extension in certificate.Extensions)
        {
            if (extension is not X509SubjectAlternativeNameExtension alternative) continue;
            names.AddRange(alternative.EnumerateDnsNames());
            names.AddRange(alternative.EnumerateIPAddresses().Select(a => a.ToString()));
        }
        return new CertificateInfo(certificate.Subject, certificate.Issuer, certificate.NotBefore, certificate.NotAfter, certificate.Thumbprint, names,
            certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData), intermediates);
    }

    /// <summary>The stored certificate, or null if there is none or it cannot be read.</summary>
    public async Task<CertificateInfo?> GetAsync(CancellationToken cancellationToken = default)
    {
        if (!(await io.GetConfigAsync(cancellationToken)).TryGetValue(DnsConfigKeys.Certificate, out string? stored) || stored.Length == 0) return null;
        try
        {
            using X509Certificate2 certificate = DnsCertificate.LoadPkcs12(Convert.FromBase64String(stored), null, out X509Certificate2Collection chain);
            int intermediates = chain.Count;
            foreach (X509Certificate2 other in chain) other.Dispose();
            return Describe(certificate, intermediates);
        }
        catch (Exception e) when (e is FormatException or CryptographicException)
        {
            return null;
        }
    }

    private async Task<CertificateInfo> StoreAsync(X509Certificate2 certificate, X509Certificate2Collection? chain, CancellationToken cancellationToken)
    {
        await io.SetConfigAsync(DnsConfigKeys.Certificate, Convert.ToBase64String(DnsCertificate.ExportPkcs12(certificate, chain)), cancellationToken);
        await host.NotifyChangedAsync(cancellationToken);
        return Describe(certificate, chain?.Count ?? 0);
    }

    /// <summary>
    /// Stores a certificate from a PKCS #12 file (.pfx, .p12). The other certificates of the file (the intermediate
    /// certificates of the issuer) are stored with it, and the servers send them to their clients.
    /// </summary>
    /// <exception cref="InvalidOperationException">The file cannot be read, the password is wrong, or the file has no private key.</exception>
    public async Task<CertificateInfo> ImportAsync(byte[] pkcs12, string? password, CancellationToken cancellationToken = default)
    {
        X509Certificate2 certificate;
        X509Certificate2Collection chain;
        try
        {
            certificate = DnsCertificate.LoadPkcs12(pkcs12, string.IsNullOrEmpty(password) ? null : password, out chain);
        }
        catch (CryptographicException e)
        {
            throw new InvalidOperationException("The file is not a PKCS #12 certificate with a private key, or the password is not correct. " + e.Message);
        }
        try
        {
            return await StoreAsync(certificate, chain, cancellationToken);
        }
        finally
        {
            certificate.Dispose();
            foreach (X509Certificate2 other in chain) other.Dispose();
        }
    }

    /// <summary>Replaces the certificate with a new self-signed one for the given host names.</summary>
    public async Task<CertificateInfo> CreateSelfSignedAsync(IEnumerable<string> hostNames, CancellationToken cancellationToken = default)
    {
        string[] names = [.. hostNames.Select(n => n.Trim()).Where(n => n.Length > 0).Append("localhost").Append(Environment.MachineName).Distinct(StringComparer.OrdinalIgnoreCase)];
        var dnsNames = new List<string>();
        var addresses = new List<System.Net.IPAddress> { System.Net.IPAddress.Loopback, System.Net.IPAddress.IPv6Loopback };
        foreach (string name in names)
        {
            if (System.Net.IPAddress.TryParse(name, out System.Net.IPAddress? address)) addresses.Add(address);
            else if (DnsData.ToHostName(name) is { } hostName) dnsNames.Add(hostName);
            else throw new InvalidOperationException($"'{name}' is not a host name or an IP address.");
        }
        using X509Certificate2 certificate = DnsCertificate.CreateSelfSigned("Tedd.DNS", dnsNames, addresses.Distinct());
        return await StoreAsync(certificate, null, cancellationToken);
    }
}

/// <summary>
/// Export and import of the data that an administrator made: groups, clients, domain rules, subscribed lists, local
/// records, zones, user scripts, and the settings of the DNS server. Users, all sign-in settings ("sso.*", "ui.*"), the
/// certificate, the downloaded list content, and the query log are not part of the file.
/// </summary>
public sealed class BackupService(IDnsIoModule io, DnsData data, DnsServerHost host)
{
    /// <summary>2: the run order of the scripts in the scale of version 0.2.1 (built-in scripts 5000 to 99000). A file of version 1 gets its orders multiplied by <see cref="BuiltInScripts.OrderScale"/> at the import.</summary>
    public const int FormatVersion = 2;
    private const string ProductName = "Tedd.DNS";

    // The settings that the file can carry. Secrets and the certificate are not in this list.
    private static readonly string[] SettingPrefixes = ["server.listen", "server.doh", "server.upstreams", "server.resolution", "server.syncSeconds", "server.unhandled", "cache.", "recursion.", "log.", "blocking.", "forward.", "ratelimit.", "lists.", "local.", "discovery.", "zones."];

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true, Converters = { new JsonStringEnumConverter() }, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };

    public sealed class BackupFile
    {
        public string Product { get; set; } = "";
        public int Version { get; set; }
        public DateTimeOffset Created { get; set; }
        public Dictionary<string, string> Settings { get; set; } = [];
        public List<DnsGroup> Groups { get; set; } = [];
        public List<DnsClientEntry> Clients { get; set; } = [];
        public List<DomainRule> Domains { get; set; } = [];
        public List<SubscribedList> Lists { get; set; } = [];
        public List<LocalRecord> Records { get; set; } = [];
        public List<LocalZone> Zones { get; set; } = [];
        public List<BackupScript> Scripts { get; set; } = [];
        /// <summary>The names of the built-in scripts that are turned off.</summary>
        public List<string> DisabledBuiltIns { get; set; } = [];
    }

    public sealed record BackupScript(string Name, string Code, bool Enabled, int Order);

    public sealed record ImportResult(int Settings, int Groups, int Clients, int Domains, int Lists, int Records, int Zones, int Scripts);

    private static bool IsExported(string key) => SettingPrefixes.Any(prefix => key.StartsWith(prefix, StringComparison.Ordinal)) && key != UiConfigKeys.BlockingDisabledUntil;

    public async Task<string> ExportAsync(CancellationToken cancellationToken = default)
    {
        IReadOnlyList<DnsScriptSource> scripts = await io.GetScriptsAsync(cancellationToken);
        var file = new BackupFile
        {
            Product = ProductName,
            Version = FormatVersion,
            Created = DateTimeOffset.UtcNow,
            Settings = (await io.GetConfigAsync(cancellationToken)).Where(pair => IsExported(pair.Key)).OrderBy(pair => pair.Key, StringComparer.Ordinal).ToDictionary(),
            Groups = await data.GetGroupsAsync(cancellationToken),
            Clients = await data.Clients.GetAllAsync(cancellationToken),
            Domains = await data.Domains.GetAllAsync(cancellationToken),
            Lists = await data.Lists.GetAllAsync(cancellationToken),
            Records = await data.Records.GetAllAsync(cancellationToken),
            Zones = await data.Zones.GetAllAsync(cancellationToken),
            Scripts = [.. scripts.Where(s => !s.ReadOnly && !BuiltInScripts.IsBuiltIn(s.Name)).Select(s => new BackupScript(s.Name, s.Code, s.Enabled, s.Order))],
            DisabledBuiltIns = [.. scripts.Where(s => BuiltInScripts.IsBuiltIn(s.Name) && !s.Enabled).Select(s => s.Name)],
        };
        return JsonSerializer.Serialize(file, Json);
    }

    /// <summary>Reads a backup file without a change of the store.</summary>
    /// <exception cref="InvalidOperationException">The text is not a backup file of this product.</exception>
    public static BackupFile Read(string json)
    {
        BackupFile? file;
        try
        {
            file = JsonSerializer.Deserialize<BackupFile>(json, Json);
        }
        catch (JsonException e)
        {
            throw new InvalidOperationException("The file is not a backup file: " + e.Message);
        }
        if (file is null || file.Product != ProductName || file.Version < 1) throw new InvalidOperationException("The file is not a Tedd.DNS backup file.");
        if (file.Version > FormatVersion) throw new InvalidOperationException($"The file has format version {file.Version}. This program reads up to version {FormatVersion}.");
        // A part that the file does not have is empty. An entry without content cannot be stored.
        file.Settings ??= [];
        file.Groups ??= [];
        file.Clients ??= [];
        file.Domains ??= [];
        file.Lists ??= [];
        file.Records ??= [];
        file.Zones ??= [];
        file.Scripts ??= [];
        file.DisabledBuiltIns ??= [];
        if (file.Version < 2) file.Scripts = [.. file.Scripts.Select(script => script is null ? script! : script with { Order = BuiltInScripts.ScaleOrder(script.Order) })];
        bool hasEmptyEntry = file.Groups.Contains(null!) || file.Clients.Contains(null!) || file.Domains.Contains(null!) || file.Lists.Contains(null!) || file.Records.Contains(null!)
            || file.Zones.Any(z => z?.Name is null || z.Text is null) || file.Scripts.Any(s => s?.Name is null || s.Code is null) || file.DisabledBuiltIns.Contains(null!) || file.Settings.Values.Contains(null!);
        if (hasEmptyEntry) throw new InvalidOperationException("The file has an entry without content.");
        return file;
    }

    /// <summary>
    /// Replaces the groups, clients, domain rules, subscribed lists, local records, zones, user scripts and exported settings
    /// with the content of the file. The lists have no domains until the next list update.
    /// </summary>
    public async Task<ImportResult> ImportAsync(BackupFile file, CancellationToken cancellationToken = default)
    {
        // Check all of the file first, so that a bad file changes nothing.
        foreach (BackupScript script in file.Scripts)
            if (ScriptService.ValidateName(script.Name) is { } error) throw new InvalidOperationException($"Script '{script.Name}': {error}");
        foreach (string key in file.Settings.Keys)
            if (!IsExported(key)) throw new InvalidOperationException($"The setting '{key}' cannot be imported.");
        foreach (IEntity entity in file.Groups.Cast<IEntity>().Concat(file.Clients).Concat(file.Domains).Concat(file.Lists).Concat(file.Records).Concat(file.Zones))
            if (!DnsStoreNames.IsValid(entity.Id)) throw new InvalidOperationException($"'{entity.Id}' is not a valid identifier.");

        async Task ReplaceAsync<T>(EntityStore<T> store, List<T> items) where T : class, IEntity
        {
            foreach (T old in await store.GetAllAsync(cancellationToken))
                if (items.All(item => item.Id != old.Id)) await store.DeleteAsync(old.Id, cancellationToken);
            foreach (T item in items) await store.SaveAsync(item, cancellationToken);
        }

        // The entries are not in the file, and the failures of the old installation are not those of this one.
        foreach (SubscribedList list in file.Lists) list.ResetState();
        // A file from a version before the interval of each list has the global interval in its settings.
        if (file.Lists.Any(l => l.UpdateEvery is null))
        {
            int hours = file.Settings.TryGetValue(UiConfigKeys.ListUpdateHours, out string? text) && int.TryParse(text, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out int value) ? Math.Max(0, value) : 168;
            (int every, ListIntervalUnit unit) = hours % 24 == 0 ? (hours / 24, ListIntervalUnit.Days) : (hours, ListIntervalUnit.Hours);
            foreach (SubscribedList list in file.Lists.Where(l => l.UpdateEvery is null)) (list.UpdateEvery, list.UpdateUnit) = (every, unit);
        }
        await ReplaceAsync(data.Groups, file.Groups);
        await ReplaceAsync(data.Clients, file.Clients);
        await ReplaceAsync(data.Domains, file.Domains);
        await ReplaceAsync(data.Lists, file.Lists);
        await ReplaceAsync(data.Records, file.Records);
        await ReplaceAsync(data.Zones, file.Zones);

        IReadOnlyDictionary<string, string> config = await io.GetConfigAsync(cancellationToken);
        foreach (string key in config.Keys.Where(k => IsExported(k) && !file.Settings.ContainsKey(k))) await io.SetConfigAsync(key, null, cancellationToken);
        foreach ((string key, string value) in file.Settings) await io.SetConfigAsync(key, value, cancellationToken);

        IReadOnlyList<DnsScriptSource> scripts = await io.GetScriptsAsync(cancellationToken);
        foreach (DnsScriptSource old in scripts.Where(s => !s.ReadOnly && !BuiltInScripts.IsBuiltIn(s.Name) && file.Scripts.All(n => n.Name != s.Name)))
            await io.DeleteScriptAsync(old.Name, cancellationToken);
        foreach (BackupScript script in file.Scripts) await io.SaveScriptAsync(new DnsScriptSource(script.Name, script.Code, script.Enabled, script.Order), cancellationToken);
        foreach (DnsScriptSource builtIn in scripts.Where(s => BuiltInScripts.IsBuiltIn(s.Name)))
        {
            bool enabled = !file.DisabledBuiltIns.Contains(builtIn.Name);
            if (builtIn.Enabled != enabled) await io.SaveScriptAsync(builtIn with { Enabled = enabled }, cancellationToken);
        }

        await data.RebuildRuntimeAsync(cancellationToken);
        await host.NotifyChangedAsync(cancellationToken);
        return new ImportResult(file.Settings.Count, file.Groups.Count, file.Clients.Count, file.Domains.Count, file.Lists.Count, file.Records.Count, file.Zones.Count, file.Scripts.Count);
    }
}
