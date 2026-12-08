using Microsoft.AspNetCore.Identity;

namespace Tedd.DNS.Web.Data;

/// <summary>The two access levels of the web interface.</summary>
public static class AppRoles
{
    /// <summary>Full access: settings, scripts, users, and the data of all clients.</summary>
    public const string Admin = "Admin";
    /// <summary>Read access to the dashboard and the query log, limited by <see cref="ApplicationUser.RestrictToOwnData"/>.</summary>
    public const string User = "User";
}

/// <summary>An external sign-in (Google, Microsoft Entra ID) that belongs to a user.</summary>
public sealed record StoredLogin(string LoginProvider, string ProviderKey, string? ProviderDisplayName);

/// <summary>A passkey (WebAuthn credential) of a user, in a form that serializes to JSON.</summary>
public sealed class StoredPasskey
{
    public byte[] CredentialId { get; set; } = [];
    public byte[] PublicKey { get; set; } = [];
    public string? Name { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
    public uint SignCount { get; set; }
    public string[]? Transports { get; set; }
    public bool IsUserVerified { get; set; }
    public bool IsBackupEligible { get; set; }
    public bool IsBackedUp { get; set; }
    public byte[] AttestationObject { get; set; } = [];
    public byte[] ClientDataJson { get; set; } = [];

    public UserPasskeyInfo ToInfo() => new(CredentialId, PublicKey, CreatedAt, SignCount, Transports, IsUserVerified, IsBackupEligible, IsBackedUp, AttestationObject, ClientDataJson) { Name = Name };

    public static StoredPasskey From(UserPasskeyInfo info) => new()
    {
        CredentialId = info.CredentialId, PublicKey = info.PublicKey, Name = info.Name, CreatedAt = info.CreatedAt, SignCount = info.SignCount,
        Transports = info.Transports, IsUserVerified = info.IsUserVerified, IsBackupEligible = info.IsBackupEligible, IsBackedUp = info.IsBackedUp,
        AttestationObject = info.AttestationObject, ClientDataJson = info.ClientDataJson,
    };
}

/// <summary>
/// A user of the web interface. The object is stored as one JSON value in the key-value store "ui.users" of the
/// storage module, so the user accounts need no database of their own and are shared by a cluster.
/// </summary>
public class ApplicationUser : IdentityUser
{
    /// <summary><see cref="AppRoles.Admin"/> or <see cref="AppRoles.User"/>.</summary>
    public string Role { get; set; } = AppRoles.User;

    /// <summary>True: the user sees only the queries from <see cref="OwnAddresses"/> (and from the address of the browser, if <see cref="IncludeBrowserAddress"/> is set).</summary>
    public bool RestrictToOwnData { get; set; }

    /// <summary>The client addresses that belong to the user: IP addresses or networks in CIDR form ("192.168.1.20", "10.0.0.0/24", "fd00::/64").</summary>
    public List<string> OwnAddresses { get; set; } = [];

    /// <summary>True: the address that the browser of the user connects from counts as an own address.</summary>
    public bool IncludeBrowserAddress { get; set; } = true;

    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastSignIn { get; set; }

    public List<StoredLogin> Logins { get; set; } = [];
    public List<StoredPasskey> Passkeys { get; set; } = [];
    public string? AuthenticatorKey { get; set; }
    public List<string> RecoveryCodes { get; set; } = [];
}
