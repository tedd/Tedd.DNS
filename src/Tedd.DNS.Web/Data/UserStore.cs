using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using Tedd.DNS.Modular;
using Tedd.DNS.Web.Services;

namespace Tedd.DNS.Web.Data;

/// <summary>
/// All user accounts, with a copy in memory. The accounts are JSON values in the key-value store "ui.users"; the copy is
/// loaded again when another server of the cluster changes the store.
/// </summary>
public sealed class UserDirectory
{
    public const string Store = "ui.users";
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = false };

    private readonly IDnsIoModule _io;
    private readonly SemaphoreSlim _lock = new(1, 1);
    private volatile Dictionary<string, ApplicationUser>? _users;

    public UserDirectory(IDnsIoModule io, StoreWatcher watcher)
    {
        _io = io;
        watcher.Changed += token =>
        {
            // The next read loads the store again.
            if (token == DnsSyncTokens.ForKeyValue(Store)) _users = null;
        };
    }

    private static ApplicationUser Clone(ApplicationUser user) => JsonSerializer.Deserialize<ApplicationUser>(JsonSerializer.Serialize(user, Json), Json)!;

    private async ValueTask<Dictionary<string, ApplicationUser>> LoadAsync(CancellationToken cancellationToken)
    {
        Dictionary<string, ApplicationUser>? users = _users;
        if (users is not null) return users;
        await _lock.WaitAsync(cancellationToken);
        try
        {
            if (_users is not null) return _users;
            users = new Dictionary<string, ApplicationUser>(StringComparer.Ordinal);
            foreach (KeyValueEntry entry in await _io.GetKeyValuesAsync(Store, cancellationToken))
            {
                try
                {
                    if (JsonSerializer.Deserialize<ApplicationUser>(entry.Value, Json) is { } user) users[user.Id] = user;
                }
                catch (JsonException)
                {
                    // A value that is not a user object is ignored; it cannot sign in.
                }
            }
            _users = users;
            return users;
        }
        finally
        {
            _lock.Release();
        }
    }

    /// <summary>Copies of all users, ordered by name. A change of a copy has no effect until <see cref="SaveAsync"/>.</summary>
    public async Task<List<ApplicationUser>> GetAllAsync(CancellationToken cancellationToken = default) =>
        [.. (await LoadAsync(cancellationToken)).Values.OrderBy(u => u.UserName, StringComparer.OrdinalIgnoreCase).Select(Clone)];

    public async Task<int> CountAsync(CancellationToken cancellationToken = default) => (await LoadAsync(cancellationToken)).Count;

    public async Task<ApplicationUser?> FindAsync(Func<ApplicationUser, bool> predicate, CancellationToken cancellationToken = default)
    {
        ApplicationUser? user = (await LoadAsync(cancellationToken)).Values.FirstOrDefault(predicate);
        return user is null ? null : Clone(user);
    }

    /// <summary>Stores a user. With <paramref name="expectedStamp"/>, the save fails if another change was stored in the meantime.</summary>
    /// <returns>False for a concurrency conflict.</returns>
    public async Task<bool> SaveAsync(ApplicationUser user, string? expectedStamp, CancellationToken cancellationToken = default)
    {
        await _lock.WaitAsync(cancellationToken);
        try
        {
            Dictionary<string, ApplicationUser>? users = _users;
            if (expectedStamp is not null && users is not null && users.TryGetValue(user.Id, out ApplicationUser? current) && current.ConcurrencyStamp != expectedStamp)
                return false;
            user.ConcurrencyStamp = Guid.NewGuid().ToString();
            await _io.SetValueAsync(Store, user.Id, JsonSerializer.Serialize(user, Json), cancellationToken);
            if (users is not null)
            {
                // Readers hold the old dictionary without a lock, so the change goes into a new one.
                _users = new Dictionary<string, ApplicationUser>(users, StringComparer.Ordinal) { [user.Id] = Clone(user) };
            }
            return true;
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task DeleteAsync(string id, CancellationToken cancellationToken = default)
    {
        await _lock.WaitAsync(cancellationToken);
        try
        {
            await _io.DeleteValueAsync(Store, id, cancellationToken);
            if (_users is { } users)
            {
                var copy = new Dictionary<string, ApplicationUser>(users, StringComparer.Ordinal);
                copy.Remove(id);
                _users = copy;
            }
        }
        finally
        {
            _lock.Release();
        }
    }
}

/// <summary>The ASP.NET Core Identity store over <see cref="UserDirectory"/>: no Entity Framework and no separate database.</summary>
public sealed class UserStore(UserDirectory directory) :
    IUserPasswordStore<ApplicationUser>, IUserEmailStore<ApplicationUser>, IUserSecurityStampStore<ApplicationUser>, IUserRoleStore<ApplicationUser>,
    IUserLoginStore<ApplicationUser>, IUserLockoutStore<ApplicationUser>, IUserTwoFactorStore<ApplicationUser>, IUserAuthenticatorKeyStore<ApplicationUser>,
    IUserTwoFactorRecoveryCodeStore<ApplicationUser>, IUserPasskeyStore<ApplicationUser>, IUserPhoneNumberStore<ApplicationUser>
{
    private static readonly IdentityError Conflict = new() { Code = "ConcurrencyFailure", Description = "The user was changed by another session. Load the page again and repeat the change." };

    public void Dispose()
    {
    }

    // ----- IUserStore -----

    public Task<string> GetUserIdAsync(ApplicationUser user, CancellationToken cancellationToken) => Task.FromResult(user.Id);
    public Task<string?> GetUserNameAsync(ApplicationUser user, CancellationToken cancellationToken) => Task.FromResult(user.UserName);
    public Task<string?> GetNormalizedUserNameAsync(ApplicationUser user, CancellationToken cancellationToken) => Task.FromResult(user.NormalizedUserName);

    public Task SetUserNameAsync(ApplicationUser user, string? userName, CancellationToken cancellationToken)
    {
        user.UserName = userName;
        return Task.CompletedTask;
    }

    public Task SetNormalizedUserNameAsync(ApplicationUser user, string? normalizedName, CancellationToken cancellationToken)
    {
        user.NormalizedUserName = normalizedName;
        return Task.CompletedTask;
    }

    public async Task<IdentityResult> CreateAsync(ApplicationUser user, CancellationToken cancellationToken)
    {
        if (await directory.FindAsync(u => u.NormalizedUserName == user.NormalizedUserName, cancellationToken) is not null)
            return IdentityResult.Failed(new IdentityError { Code = "DuplicateUserName", Description = $"The user name '{user.UserName}' is in use." });
        await directory.SaveAsync(user, null, cancellationToken);
        return IdentityResult.Success;
    }

    public async Task<IdentityResult> UpdateAsync(ApplicationUser user, CancellationToken cancellationToken) =>
        await directory.SaveAsync(user, user.ConcurrencyStamp, cancellationToken) ? IdentityResult.Success : IdentityResult.Failed(Conflict);

    public async Task<IdentityResult> DeleteAsync(ApplicationUser user, CancellationToken cancellationToken)
    {
        await directory.DeleteAsync(user.Id, cancellationToken);
        return IdentityResult.Success;
    }

    public Task<ApplicationUser?> FindByIdAsync(string userId, CancellationToken cancellationToken) => directory.FindAsync(u => u.Id == userId, cancellationToken);
    public Task<ApplicationUser?> FindByNameAsync(string normalizedUserName, CancellationToken cancellationToken) => directory.FindAsync(u => u.NormalizedUserName == normalizedUserName, cancellationToken);

    // ----- Password, e-mail, phone, security stamp -----

    public Task SetPasswordHashAsync(ApplicationUser user, string? passwordHash, CancellationToken cancellationToken)
    {
        user.PasswordHash = passwordHash;
        return Task.CompletedTask;
    }

    public Task<string?> GetPasswordHashAsync(ApplicationUser user, CancellationToken cancellationToken) => Task.FromResult(user.PasswordHash);
    public Task<bool> HasPasswordAsync(ApplicationUser user, CancellationToken cancellationToken) => Task.FromResult(user.PasswordHash is not null);

    public Task SetEmailAsync(ApplicationUser user, string? email, CancellationToken cancellationToken)
    {
        user.Email = email;
        return Task.CompletedTask;
    }

    public Task<string?> GetEmailAsync(ApplicationUser user, CancellationToken cancellationToken) => Task.FromResult(user.Email);
    public Task<bool> GetEmailConfirmedAsync(ApplicationUser user, CancellationToken cancellationToken) => Task.FromResult(user.EmailConfirmed);

    public Task SetEmailConfirmedAsync(ApplicationUser user, bool confirmed, CancellationToken cancellationToken)
    {
        user.EmailConfirmed = confirmed;
        return Task.CompletedTask;
    }

    public async Task<ApplicationUser?> FindByEmailAsync(string normalizedEmail, CancellationToken cancellationToken)
    {
        // An address that two users have identifies none of them.
        List<ApplicationUser> found = [.. (await directory.GetAllAsync(cancellationToken)).Where(u => u.NormalizedEmail == normalizedEmail).Take(2)];
        return found.Count == 1 ? found[0] : null;
    }
    public Task<string?> GetNormalizedEmailAsync(ApplicationUser user, CancellationToken cancellationToken) => Task.FromResult(user.NormalizedEmail);

    public Task SetNormalizedEmailAsync(ApplicationUser user, string? normalizedEmail, CancellationToken cancellationToken)
    {
        user.NormalizedEmail = normalizedEmail;
        return Task.CompletedTask;
    }

    public Task SetPhoneNumberAsync(ApplicationUser user, string? phoneNumber, CancellationToken cancellationToken)
    {
        user.PhoneNumber = phoneNumber;
        return Task.CompletedTask;
    }

    public Task<string?> GetPhoneNumberAsync(ApplicationUser user, CancellationToken cancellationToken) => Task.FromResult(user.PhoneNumber);
    public Task<bool> GetPhoneNumberConfirmedAsync(ApplicationUser user, CancellationToken cancellationToken) => Task.FromResult(user.PhoneNumberConfirmed);

    public Task SetPhoneNumberConfirmedAsync(ApplicationUser user, bool confirmed, CancellationToken cancellationToken)
    {
        user.PhoneNumberConfirmed = confirmed;
        return Task.CompletedTask;
    }

    public Task SetSecurityStampAsync(ApplicationUser user, string stamp, CancellationToken cancellationToken)
    {
        user.SecurityStamp = stamp;
        return Task.CompletedTask;
    }

    public Task<string?> GetSecurityStampAsync(ApplicationUser user, CancellationToken cancellationToken) => Task.FromResult(user.SecurityStamp);

    // ----- Roles: one role for each user -----

    public Task AddToRoleAsync(ApplicationUser user, string roleName, CancellationToken cancellationToken)
    {
        user.Role = roleName.Equals(AppRoles.Admin, StringComparison.OrdinalIgnoreCase) ? AppRoles.Admin : AppRoles.User;
        return Task.CompletedTask;
    }

    public Task RemoveFromRoleAsync(ApplicationUser user, string roleName, CancellationToken cancellationToken)
    {
        if (user.Role.Equals(roleName, StringComparison.OrdinalIgnoreCase)) user.Role = AppRoles.User;
        return Task.CompletedTask;
    }

    public Task<IList<string>> GetRolesAsync(ApplicationUser user, CancellationToken cancellationToken) => Task.FromResult<IList<string>>([user.Role]);
    public Task<bool> IsInRoleAsync(ApplicationUser user, string roleName, CancellationToken cancellationToken) => Task.FromResult(user.Role.Equals(roleName, StringComparison.OrdinalIgnoreCase));

    public async Task<IList<ApplicationUser>> GetUsersInRoleAsync(string roleName, CancellationToken cancellationToken) =>
        [.. (await directory.GetAllAsync(cancellationToken)).Where(u => u.Role.Equals(roleName, StringComparison.OrdinalIgnoreCase))];

    // ----- External sign-ins -----

    public Task AddLoginAsync(ApplicationUser user, UserLoginInfo login, CancellationToken cancellationToken)
    {
        user.Logins.RemoveAll(l => l.LoginProvider == login.LoginProvider && l.ProviderKey == login.ProviderKey);
        user.Logins.Add(new StoredLogin(login.LoginProvider, login.ProviderKey, login.ProviderDisplayName));
        return Task.CompletedTask;
    }

    public Task RemoveLoginAsync(ApplicationUser user, string loginProvider, string providerKey, CancellationToken cancellationToken)
    {
        user.Logins.RemoveAll(l => l.LoginProvider == loginProvider && l.ProviderKey == providerKey);
        return Task.CompletedTask;
    }

    public Task<IList<UserLoginInfo>> GetLoginsAsync(ApplicationUser user, CancellationToken cancellationToken) =>
        Task.FromResult<IList<UserLoginInfo>>([.. user.Logins.Select(l => new UserLoginInfo(l.LoginProvider, l.ProviderKey, l.ProviderDisplayName))]);

    public Task<ApplicationUser?> FindByLoginAsync(string loginProvider, string providerKey, CancellationToken cancellationToken) =>
        directory.FindAsync(u => u.Logins.Any(l => l.LoginProvider == loginProvider && l.ProviderKey == providerKey), cancellationToken);

    // ----- Lockout -----

    public Task<DateTimeOffset?> GetLockoutEndDateAsync(ApplicationUser user, CancellationToken cancellationToken) => Task.FromResult(user.LockoutEnd);

    public Task SetLockoutEndDateAsync(ApplicationUser user, DateTimeOffset? lockoutEnd, CancellationToken cancellationToken)
    {
        user.LockoutEnd = lockoutEnd;
        return Task.CompletedTask;
    }

    public Task<int> IncrementAccessFailedCountAsync(ApplicationUser user, CancellationToken cancellationToken) => Task.FromResult(++user.AccessFailedCount);

    public Task ResetAccessFailedCountAsync(ApplicationUser user, CancellationToken cancellationToken)
    {
        user.AccessFailedCount = 0;
        return Task.CompletedTask;
    }

    public Task<int> GetAccessFailedCountAsync(ApplicationUser user, CancellationToken cancellationToken) => Task.FromResult(user.AccessFailedCount);
    public Task<bool> GetLockoutEnabledAsync(ApplicationUser user, CancellationToken cancellationToken) => Task.FromResult(user.LockoutEnabled);

    public Task SetLockoutEnabledAsync(ApplicationUser user, bool enabled, CancellationToken cancellationToken)
    {
        user.LockoutEnabled = enabled;
        return Task.CompletedTask;
    }

    // ----- Two-factor -----

    public Task SetTwoFactorEnabledAsync(ApplicationUser user, bool enabled, CancellationToken cancellationToken)
    {
        user.TwoFactorEnabled = enabled;
        return Task.CompletedTask;
    }

    public Task<bool> GetTwoFactorEnabledAsync(ApplicationUser user, CancellationToken cancellationToken) => Task.FromResult(user.TwoFactorEnabled);

    public Task SetAuthenticatorKeyAsync(ApplicationUser user, string key, CancellationToken cancellationToken)
    {
        user.AuthenticatorKey = key;
        return Task.CompletedTask;
    }

    public Task<string?> GetAuthenticatorKeyAsync(ApplicationUser user, CancellationToken cancellationToken) => Task.FromResult(user.AuthenticatorKey);

    public Task ReplaceCodesAsync(ApplicationUser user, IEnumerable<string> recoveryCodes, CancellationToken cancellationToken)
    {
        user.RecoveryCodes = [.. recoveryCodes];
        return Task.CompletedTask;
    }

    public Task<bool> RedeemCodeAsync(ApplicationUser user, string code, CancellationToken cancellationToken) => Task.FromResult(user.RecoveryCodes.Remove(code));
    public Task<int> CountCodesAsync(ApplicationUser user, CancellationToken cancellationToken) => Task.FromResult(user.RecoveryCodes.Count);

    // ----- Passkeys -----

    public Task AddOrUpdatePasskeyAsync(ApplicationUser user, UserPasskeyInfo passkey, CancellationToken cancellationToken)
    {
        user.Passkeys.RemoveAll(p => p.CredentialId.AsSpan().SequenceEqual(passkey.CredentialId));
        user.Passkeys.Add(StoredPasskey.From(passkey));
        return Task.CompletedTask;
    }

    public Task<IList<UserPasskeyInfo>> GetPasskeysAsync(ApplicationUser user, CancellationToken cancellationToken) =>
        Task.FromResult<IList<UserPasskeyInfo>>([.. user.Passkeys.Select(p => p.ToInfo())]);

    public Task<ApplicationUser?> FindByPasskeyIdAsync(byte[] credentialId, CancellationToken cancellationToken) =>
        directory.FindAsync(u => u.Passkeys.Any(p => p.CredentialId.AsSpan().SequenceEqual(credentialId)), cancellationToken);

    public Task<UserPasskeyInfo?> FindPasskeyAsync(ApplicationUser user, byte[] credentialId, CancellationToken cancellationToken) =>
        Task.FromResult(user.Passkeys.FirstOrDefault(p => p.CredentialId.AsSpan().SequenceEqual(credentialId))?.ToInfo());

    public Task RemovePasskeyAsync(ApplicationUser user, byte[] credentialId, CancellationToken cancellationToken)
    {
        user.Passkeys.RemoveAll(p => p.CredentialId.AsSpan().SequenceEqual(credentialId));
        return Task.CompletedTask;
    }
}

/// <summary>Adds the role of the user to the sign-in identity. Identity without a role store does not do this by itself.</summary>
public sealed class AppClaimsPrincipalFactory(UserManager<ApplicationUser> userManager, IOptions<IdentityOptions> options)
    : UserClaimsPrincipalFactory<ApplicationUser>(userManager, options)
{
    protected override async Task<ClaimsIdentity> GenerateClaimsAsync(ApplicationUser user)
    {
        ClaimsIdentity identity = await base.GenerateClaimsAsync(user);
        identity.AddClaim(new Claim(Options.ClaimsIdentity.RoleClaimType, user.Role));
        // Identifies this one sign-in, so that a change of the own account can keep this session and end the others.
        identity.AddClaim(new Claim(OwnSessionKeeper.SessionClaimType, Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16))));
        return identity;
    }
}
