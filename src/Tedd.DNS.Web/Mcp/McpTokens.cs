using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Tedd.DNS.Modular;
using Tedd.DNS.Web.Data;
using Tedd.DNS.Web.Services;

namespace Tedd.DNS.Web.Mcp;

/// <summary>What an MCP access token permits.</summary>
public enum McpAccess
{
    /// <summary>Read the data. For a user without the administrator role: the dashboard and the query log in the scope of the user.</summary>
    Read,
    /// <summary>Read and change all data, settings and scripts. Only for administrators.</summary>
    ReadWrite,
}

/// <summary>
/// An access token of the MCP server. The store keeps only the SHA-256 hash of the token text; the text shows one time,
/// when the token is made.
/// </summary>
public sealed class McpToken
{
    /// <summary>The key in the store: a short random identifier.</summary>
    public string Id { get; set; } = "";
    public string UserId { get; set; } = "";
    /// <summary>The name that the user gave, for example "Claude Code on laptop".</summary>
    public string Name { get; set; } = "";
    /// <summary>The SHA-256 hash of the token text, in lower-case hexadecimal.</summary>
    public string Hash { get; set; } = "";
    /// <summary>The first characters of the token text, so that a user can find a token in a configuration file.</summary>
    public string Prefix { get; set; } = "";
    public McpAccess Access { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    /// <summary>Null: the token does not expire.</summary>
    public DateTimeOffset? ExpiresAt { get; set; }
    public DateTimeOffset? LastUsedAt { get; set; }

    [JsonIgnore]
    public bool IsExpired => ExpiresAt is { } expires && DateTimeOffset.UtcNow >= expires;
}

/// <summary>A token that a user made, with the text that shows one time.</summary>
public sealed record McpNewToken(McpToken Token, string Text);

/// <summary>
/// The access tokens of the MCP server, in the key-value store "ui.mcptokens" (identifier → JSON). The store is not in
/// the backup file, and no MCP tool reads or changes it.
/// </summary>
public sealed class McpTokenService(IDnsIoModule io, SettingsService settings)
{
    public const string Store = "ui.mcptokens";
    /// <summary>The start of each token text. Secret scanners can find a token by it.</summary>
    public const string TextPrefix = "tdns_";
    /// <summary>The largest number of tokens of one user.</summary>
    public const int MaxTokensPerUser = 50;
    private static readonly TimeSpan LastUseResolution = TimeSpan.FromMinutes(10);
    private static readonly JsonSerializerOptions Json = new() { Converters = { new JsonStringEnumConverter() } };

    /// <summary>"false" turns the MCP server off for all tokens. Default "true".</summary>
    public bool IsEnabled => settings.GetBoolean(UiConfigKeys.McpEnabled, true);

    public static string HashOf(string text) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    public async Task<List<McpToken>> GetAllAsync(CancellationToken cancellationToken = default)
    {
        var result = new List<McpToken>();
        foreach (KeyValueEntry entry in await io.GetKeyValuesAsync(Store, cancellationToken))
        {
            try
            {
                if (JsonSerializer.Deserialize<McpToken>(entry.Value, Json) is { } token)
                {
                    token.Id = entry.Key;
                    result.Add(token);
                }
            }
            catch (JsonException)
            {
                // A value that is not a token cannot sign in.
            }
        }
        return [.. result.OrderBy(t => t.CreatedAt)];
    }

    public async Task<List<McpToken>> GetForUserAsync(string userId, CancellationToken cancellationToken = default) =>
        [.. (await GetAllAsync(cancellationToken)).Where(t => t.UserId == userId)];

    /// <summary>Makes a token for a user. A user without the administrator role gets only <see cref="McpAccess.Read"/>.</summary>
    /// <exception cref="InvalidOperationException">The name is empty, the access is not permitted, or the user has too many tokens.</exception>
    public async Task<McpNewToken> CreateAsync(ApplicationUser user, string name, McpAccess access, DateTimeOffset? expiresAt, CancellationToken cancellationToken = default)
    {
        name = name.Trim();
        if (name.Length is 0 or > 100) throw new InvalidOperationException("Enter a name of 1 to 100 characters, for example the name of the AI client.");
        if (access == McpAccess.ReadWrite && user.Role != AppRoles.Admin) throw new InvalidOperationException("Only an administrator can make a token that can change data.");
        if (expiresAt is { } expires && expires <= DateTimeOffset.UtcNow) throw new InvalidOperationException("The expiry date is in the past.");
        if ((await GetForUserAsync(user.Id, cancellationToken)).Count >= MaxTokensPerUser) throw new InvalidOperationException($"You have {MaxTokensPerUser} tokens. Delete one first.");

        string text = TextPrefix + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var token = new McpToken
        {
            Id = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8)),
            UserId = user.Id,
            Name = name,
            Hash = HashOf(text),
            Prefix = text[..(TextPrefix.Length + 6)],
            Access = access,
            ExpiresAt = expiresAt,
        };
        await io.SetValueAsync(Store, token.Id, JsonSerializer.Serialize(token, Json), cancellationToken);
        return new McpNewToken(token, text);
    }

    /// <summary>Deletes a token. With <paramref name="userId"/>, only a token of that user.</summary>
    public async Task<bool> DeleteAsync(string id, string? userId, CancellationToken cancellationToken = default)
    {
        string? value = await io.GetValueAsync(Store, id, cancellationToken);
        if (value is null) return false;
        if (userId is not null)
        {
            McpToken? token;
            try
            {
                token = JsonSerializer.Deserialize<McpToken>(value, Json);
            }
            catch (JsonException)
            {
                token = null;
            }
            if (token?.UserId != userId) return false;
        }
        return await io.DeleteValueAsync(Store, id, cancellationToken);
    }

    /// <summary>Deletes all tokens of a user, for example of a deleted user.</summary>
    public async Task<int> DeleteForUserAsync(string userId, CancellationToken cancellationToken = default)
    {
        int count = 0;
        foreach (McpToken token in await GetForUserAsync(userId, cancellationToken))
            if (await io.DeleteValueAsync(Store, token.Id, cancellationToken)) count++;
        return count;
    }

    /// <summary>Finds the token with this text. Null if no token has it, or the token expired.</summary>
    public async Task<McpToken?> FindAsync(string text, CancellationToken cancellationToken = default)
    {
        if (!text.StartsWith(TextPrefix, StringComparison.Ordinal) || text.Length > 200) return null;
        string hash = HashOf(text);
        foreach (McpToken token in await GetAllAsync(cancellationToken))
        {
            if (!CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(token.Hash), Encoding.ASCII.GetBytes(hash))) continue;
            if (token.IsExpired) return null;
            if (token.LastUsedAt is not { } used || DateTimeOffset.UtcNow - used > LastUseResolution)
            {
                // The time of the last use is for display: one write each few minutes is enough.
                string old = JsonSerializer.Serialize(token, Json);
                token.LastUsedAt = DateTimeOffset.UtcNow;
                try
                {
                    await io.CompareAndSetValueAsync(Store, token.Id, old, JsonSerializer.Serialize(token, Json), cancellationToken);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    // The use is permitted also if the time cannot be stored.
                }
            }
            return token;
        }
        return null;
    }
}
