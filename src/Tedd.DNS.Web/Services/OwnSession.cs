using System.Collections.Concurrent;
using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using Tedd.DNS.Web.Data;

namespace Tedd.DNS.Web.Services;

/// <summary>
/// Keeps the session of a user who changes the own account on an interactive page. A new password, name, or e-mail
/// address gives the account a new security stamp, and that ends all sessions of the account. The session that made
/// the change must stay, but an interactive page cannot write a new cookie. So the page records the session here, and
/// the two stamp checks (of the cookie and of the interactive connection) accept this one session with the old stamp.
/// The record is for one session and one stamp: a later change by another person ends this session too.
/// </summary>
/// <remarks>
/// The records are in the memory of this process. After a restart, or on another web server of a cluster, the session
/// ends and the user signs in again.
/// </remarks>
public sealed class OwnSessionKeeper
{
    /// <summary>The claim with the random identifier of one sign-in.</summary>
    public const string SessionClaimType = "tedd.dns/session";

    // As long as the sign-in cookie can live.
    private static readonly TimeSpan Lifetime = TimeSpan.FromDays(14);

    private readonly record struct Kept(string UserId, string Stamp, DateTimeOffset Until);

    private readonly ConcurrentDictionary<string, Kept> _kept = new(StringComparer.Ordinal);

    /// <summary>Records that the session of <paramref name="principal"/> stays valid while the account has <paramref name="stamp"/>.</summary>
    public void Keep(ClaimsPrincipal principal, string userId, string? stamp)
    {
        ArgumentNullException.ThrowIfNull(principal);
        if (principal.FindFirstValue(SessionClaimType) is not { Length: > 0 } session || string.IsNullOrEmpty(stamp)) return;
        DateTimeOffset now = DateTimeOffset.UtcNow;
        foreach (KeyValuePair<string, Kept> entry in _kept)
            if (entry.Value.Until <= now) _kept.TryRemove(entry);
        _kept[session] = new Kept(userId, stamp, now + Lifetime);
    }

    /// <summary>True if the session of <paramref name="principal"/> made the change that gave the account its current stamp.</summary>
    public bool IsKept(ClaimsPrincipal principal, string userId, string? stamp)
    {
        ArgumentNullException.ThrowIfNull(principal);
        return principal.FindFirstValue(SessionClaimType) is { Length: > 0 } session
               && _kept.TryGetValue(session, out Kept kept)
               && kept.UserId == userId && kept.Stamp == stamp && kept.Until > DateTimeOffset.UtcNow;
    }
}

/// <summary>The stamp check of the sign-in cookie, which accepts the session that <see cref="OwnSessionKeeper"/> recorded.</summary>
public sealed class AppSecurityStampValidator(IOptions<SecurityStampValidatorOptions> options, SignInManager<ApplicationUser> signInManager,
    ILoggerFactory logger, OwnSessionKeeper keeper)
    : SecurityStampValidator<ApplicationUser>(options, signInManager, logger)
{
    protected override async Task<ApplicationUser?> VerifySecurityStamp(ClaimsPrincipal? principal)
    {
        ApplicationUser? user = await base.VerifySecurityStamp(principal);
        if (user is not null || principal is null) return user;
        // The base class then writes a cookie with the current stamp and a new session identifier.
        user = await SignInManager.UserManager.GetUserAsync(principal);
        return user is not null && keeper.IsKept(principal, user.Id, user.SecurityStamp) ? user : null;
    }
}
