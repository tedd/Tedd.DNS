using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Google;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using Tedd.DNS.Web.Data;

namespace Tedd.DNS.Web.Services;

/// <summary>Reads the address of the browser from an HTTP request.</summary>
public static class ClientAddress
{
    /// <summary>The address as text, with an IPv4 address in an IPv6 socket in its IPv4 form. Null if the connection has no address.</summary>
    public static string? Of(HttpContext context)
    {
        System.Net.IPAddress? address = context.Connection.RemoteIpAddress;
        if (address is null) return null;
        return (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString();
    }
}

/// <summary>An external sign-in service that is turned on.</summary>
public readonly record struct ExternalProvider(string Scheme, string DisplayName);

/// <summary>
/// Sign-in through Google and Microsoft Entra ID. The two authentication schemes are always registered; their options
/// come from the stored settings, so an administrator can configure them in the web interface without a restart.
/// </summary>
public sealed class ExternalSignIn
{
    public const string Google = "Google";
    public const string Entra = "Entra";
    public const string GoogleCallbackPath = "/signin-google";
    public const string EntraCallbackPath = "/signin-entra";

    private readonly SettingsService _settings;

    public ExternalSignIn(SettingsService settings, IOptionsMonitorCache<GoogleOptions> googleCache, IOptionsMonitorCache<OpenIdConnectOptions> entraCache)
    {
        _settings = settings;
        // The handlers read their options from this cache. Without the removal, a change of the settings has no effect until a restart.
        settings.Changed += () =>
        {
            googleCache.TryRemove(Google);
            entraCache.TryRemove(Entra);
        };
    }

    public bool GoogleEnabled => _settings.GetBoolean(UiConfigKeys.GoogleEnabled, false)
        && _settings.Get(UiConfigKeys.GoogleClientId).Length > 0 && _settings.GetSecret(UiConfigKeys.GoogleClientSecret).Length > 0;

    public bool EntraEnabled => _settings.GetBoolean(UiConfigKeys.EntraEnabled, false) && IsValidTenant(_settings.Get(UiConfigKeys.EntraTenantId))
        && _settings.Get(UiConfigKeys.EntraClientId).Length > 0 && _settings.GetSecret(UiConfigKeys.EntraClientSecret).Length > 0;

    public bool IsEnabled(string? scheme) => scheme switch
    {
        Google => GoogleEnabled,
        Entra => EntraEnabled,
        _ => false,
    };

    /// <summary>The services that the sign-in page offers.</summary>
    public IReadOnlyList<ExternalProvider> Enabled
    {
        get
        {
            var result = new List<ExternalProvider>(2);
            if (EntraEnabled) result.Add(new ExternalProvider(Entra, "Microsoft Entra ID"));
            if (GoogleEnabled) result.Add(new ExternalProvider(Google, "Google"));
            return result;
        }
    }

    /// <summary>
    /// True for the identifier of one tenant (a GUID or a domain name). The shared endpoints "common", "organizations"
    /// and "consumers" accept accounts of any organization; their e-mail claims are not controlled by the administrator
    /// of this installation, so they cannot identify a user here.
    /// </summary>
    public static bool IsValidTenant(string? tenant)
    {
        if (string.IsNullOrWhiteSpace(tenant)) return false;
        tenant = tenant.Trim();
        if (tenant.Equals("common", StringComparison.OrdinalIgnoreCase) || tenant.Equals("organizations", StringComparison.OrdinalIgnoreCase)
            || tenant.Equals("consumers", StringComparison.OrdinalIgnoreCase)) return false;
        return Guid.TryParse(tenant, out _) || (tenant.Contains('.') && tenant.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-'));
    }

    /// <summary>
    /// The e-mail addresses that the external service confirms for the signed-in person. Empty if the service gives none
    /// that can be trusted; such a sign-in can then only use a login that is already linked to a user.
    /// </summary>
    public static IReadOnlyList<string> GetVerifiedAddresses(string scheme, ClaimsPrincipal principal)
    {
        var result = new List<string>(2);
        void Add(string? value)
        {
            if (!string.IsNullOrWhiteSpace(value) && value.Contains('@') && !result.Contains(value, StringComparer.OrdinalIgnoreCase)) result.Add(value.Trim());
        }

        if (scheme == Google)
        {
            // Google marks an address that the person has not confirmed.
            if (string.Equals(principal.FindFirstValue("email_verified"), "true", StringComparison.OrdinalIgnoreCase)) Add(principal.FindFirstValue(ClaimTypes.Email));
        }
        else if (scheme == Entra)
        {
            // Both values come from the directory of the one configured tenant.
            Add(principal.FindFirstValue(ClaimTypes.Email) ?? principal.FindFirstValue("email"));
            Add(principal.FindFirstValue("preferred_username"));
        }
        return result;
    }

    /// <summary>True if the first sign-in with this address can create a user.</summary>
    public bool MayAutoCreate(string scheme, string address)
    {
        if (!_settings.GetBoolean(UiConfigKeys.SsoAutoCreate, false)) return false;
        string[] domains = _settings.Get(UiConfigKeys.SsoAllowedDomains).Split([',', ';', ' ', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        // Any person can have a Google account, so Google always needs the list.
        if (domains.Length == 0) return scheme == Entra;
        int at = address.LastIndexOf('@');
        return at > 0 && domains.Contains(address[(at + 1)..], StringComparer.OrdinalIgnoreCase);
    }
}

/// <summary>Fills the options of the two external schemes from the stored settings.</summary>
public sealed class ExternalSignInOptions(SettingsService settings) : IConfigureNamedOptions<GoogleOptions>, IConfigureNamedOptions<OpenIdConnectOptions>
{
    // The handlers validate their options at each request for a callback path. A scheme that is off gets these values,
    // so that the validation passes; the sign-in page does not offer the scheme and the challenge endpoint refuses it.
    private const string Off = "not-configured";

    public void Configure(GoogleOptions options) { }
    public void Configure(OpenIdConnectOptions options) { }

    public void Configure(string? name, GoogleOptions options)
    {
        if (name != ExternalSignIn.Google) return;
        options.SignInScheme = IdentityConstants.ExternalScheme;
        options.CallbackPath = ExternalSignIn.GoogleCallbackPath;
        options.ClientId = settings.Get(UiConfigKeys.GoogleClientId, Off);
        string secret = settings.GetSecret(UiConfigKeys.GoogleClientSecret);
        options.ClientSecret = secret.Length == 0 ? Off : secret;
        options.ClaimActions.MapJsonKey("email_verified", "email_verified");
    }

    public void Configure(string? name, OpenIdConnectOptions options)
    {
        if (name != ExternalSignIn.Entra) return;
        string tenant = settings.Get(UiConfigKeys.EntraTenantId).Trim();
        options.SignInScheme = IdentityConstants.ExternalScheme;
        options.CallbackPath = ExternalSignIn.EntraCallbackPath;
        options.SignedOutCallbackPath = "/signout-callback-entra";
        options.Authority = $"https://login.microsoftonline.com/{(ExternalSignIn.IsValidTenant(tenant) ? tenant : "organizations")}/v2.0";
        options.ClientId = settings.Get(UiConfigKeys.EntraClientId, Off);
        string secret = settings.GetSecret(UiConfigKeys.EntraClientSecret);
        options.ClientSecret = secret.Length == 0 ? Off : secret;
        options.ResponseType = "code";
        options.UsePkce = true;
        options.SaveTokens = false;
        options.GetClaimsFromUserInfoEndpoint = false;
        if (!options.Scope.Contains("email")) options.Scope.Add("email");
        options.TokenValidationParameters.NameClaimType = "name";
    }
}

/// <summary>
/// The signed-in user of one browser session (one Blazor circuit or one HTTP request), with the limit of the data that
/// the user can see.
/// </summary>
public sealed class UserContext(AuthenticationStateProvider authentication, UserDirectory users, IOptions<IdentityOptions> identityOptions, OwnSessionKeeper sessions)
{
    /// <summary>The address that the browser connects from. The root component sets it from the HTTP request.</summary>
    public string? RemoteAddress { get; set; }

    /// <summary>The user account, or null without a sign-in. Each call reads the current state, so a change by an administrator applies at once.</summary>
    public async Task<ApplicationUser?> GetUserAsync()
    {
        ClaimsPrincipal principal = (await authentication.GetAuthenticationStateAsync()).User;
        if (principal.Identity?.IsAuthenticated != true) return null;
        string? id = principal.FindFirstValue(identityOptions.Value.ClaimsIdentity.UserIdClaimType);
        return id is null ? null : await users.FindAsync(u => u.Id == id);
    }

    /// <summary>
    /// Keeps this session after the user changed the own account on an interactive page. Without this call, the new
    /// security stamp of the account ends this session together with the other sessions of the account.
    /// </summary>
    public async Task KeepSessionAsync()
    {
        ClaimsPrincipal principal = (await authentication.GetAuthenticationStateAsync()).User;
        if (await GetUserAsync() is { } user) sessions.Keep(principal, user.Id, user.SecurityStamp);
    }

    /// <summary>The limit of the data that the user can see.</summary>
    public async Task<UserScope> GetScopeAsync() => UserScope.For(await GetUserAsync(), RemoteAddress);

    public async Task<bool> IsAdminAsync() => (await GetUserAsync())?.Role == AppRoles.Admin;
}
