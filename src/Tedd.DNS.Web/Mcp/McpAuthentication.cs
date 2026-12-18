using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.Extensions.Options;
using Tedd.DNS.Web.Data;
using Tedd.DNS.Web.Services;

namespace Tedd.DNS.Web.Mcp;

/// <summary>The names of the authentication scheme, the claims, and the policies of the MCP server.</summary>
public static class McpAuth
{
    /// <summary>The bearer token scheme. Only the endpoint /mcp uses it; the pages use the sign-in cookie.</summary>
    public const string Scheme = "McpToken";
    /// <summary>The claim with the access of the token: "read" or "write". "write" only for a user with the administrator role.</summary>
    public const string AccessClaim = "tedd.mcp.access";
    public const string TokenClaim = "tedd.mcp.token";
    public const string ReadValue = "read", WriteValue = "write";

    /// <summary>Any valid token: the tools for the dashboard and the query log, in the scope of the user.</summary>
    public const string ViewerPolicy = "mcp.viewer";
    /// <summary>A token of an administrator: read all data, settings and scripts.</summary>
    public const string AdminPolicy = "mcp.admin";
    /// <summary>A read-write token of an administrator: change all data, settings and scripts.</summary>
    public const string WritePolicy = "mcp.write";
}

public sealed class McpTokenAuthenticationOptions : AuthenticationSchemeOptions;

/// <summary>
/// Reads "Authorization: Bearer tdns_..." and signs in the owner of the token. Each request reads the user again, so a
/// changed role, a locked or deleted user, or a deleted token applies at once.
/// </summary>
public sealed class McpTokenAuthenticationHandler(IOptionsMonitor<McpTokenAuthenticationOptions> options, ILoggerFactory logger, UrlEncoder encoder,
    McpTokenService tokens, UserDirectory users, StorageStatus? storage = null) : AuthenticationHandler<McpTokenAuthenticationOptions>(options, logger, encoder)
{
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (storage is { IsAvailable: false }) return AuthenticateResult.Fail("Storage is not available.");
        string? header = Request.Headers.Authorization;
        if (string.IsNullOrEmpty(header) || !header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)) return AuthenticateResult.NoResult();
        if (!tokens.IsEnabled) return AuthenticateResult.Fail("The MCP server is turned off in the settings (mcp.enabled).");
        McpToken? token = await tokens.FindAsync(header["Bearer ".Length..].Trim(), Context.RequestAborted);
        if (token is null) return AuthenticateResult.Fail("The token is not valid, or it expired.");
        ApplicationUser? user = await users.FindAsync(u => u.Id == token.UserId, Context.RequestAborted);
        if (user is null) return AuthenticateResult.Fail("The user of the token does not exist.");
        if (user.LockoutEnd is { } end && end > DateTimeOffset.UtcNow) return AuthenticateResult.Fail("The user of the token is locked.");

        bool admin = user.Role == AppRoles.Admin;
        // A token that was made by an administrator who is now a user has only the rights of a user.
        bool write = admin && token.Access == McpAccess.ReadWrite;
        var identity = new ClaimsIdentity(
        [
            new Claim(ClaimTypes.NameIdentifier, user.Id),
            new Claim(ClaimTypes.Name, user.UserName ?? user.Id),
            new Claim(ClaimTypes.Role, admin ? AppRoles.Admin : AppRoles.User),
            new Claim(McpAuth.AccessClaim, write ? McpAuth.WriteValue : McpAuth.ReadValue),
            new Claim(McpAuth.TokenClaim, token.Id),
        ], McpAuth.Scheme);
        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), McpAuth.Scheme));
    }

    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        // A bare 401 for the client: the status code page of the web interface would answer with HTML.
        if (Context.Features.Get<IStatusCodePagesFeature>() is { } pages) pages.Enabled = false;
        Response.StatusCode = StatusCodes.Status401Unauthorized;
        Response.Headers.WWWAuthenticate = "Bearer realm=\"Tedd.DNS MCP\"";
        return Task.CompletedTask;
    }

    protected override Task HandleForbiddenAsync(AuthenticationProperties properties)
    {
        if (Context.Features.Get<IStatusCodePagesFeature>() is { } pages) pages.Enabled = false;
        Response.StatusCode = StatusCodes.Status403Forbidden;
        return Task.CompletedTask;
    }
}

/// <summary>The caller of one MCP request: the user, the rights, and the limit of the data that the user can see.</summary>
public sealed class McpCaller(IHttpContextAccessor accessor, UserDirectory users)
{
    private ClaimsPrincipal Principal => accessor.HttpContext?.User ?? new ClaimsPrincipal();

    public string UserId => Principal.FindFirstValue(ClaimTypes.NameIdentifier) ?? "";
    public string UserName => Principal.FindFirstValue(ClaimTypes.Name) ?? "";
    public bool IsAdmin => Principal.IsInRole(AppRoles.Admin);
    public bool CanWrite => IsAdmin && Principal.FindFirstValue(McpAuth.AccessClaim) == McpAuth.WriteValue;

    /// <summary>The limit of the query log data. The address of the client counts as an own address of the user if the user permits that.</summary>
    public async Task<UserScope> GetScopeAsync(CancellationToken cancellationToken)
    {
        ApplicationUser? user = await users.FindAsync(u => u.Id == UserId, cancellationToken);
        return UserScope.For(user, accessor.HttpContext is { } context ? ClientAddress.Of(context) : null);
    }

    public string Describe() => !IsAdmin ? "user (read: dashboard and query log, limited to the own client addresses if the account has that limit)"
        : CanWrite ? "administrator, read-write (all tools)" : "administrator, read-only (all read tools; no change, and no draft scripts in test_script)";
}
