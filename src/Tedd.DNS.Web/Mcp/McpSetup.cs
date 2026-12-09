using System.Reflection;
using ModelContextProtocol.Protocol;
using Tedd.DNS.Web.Data;

namespace Tedd.DNS.Web.Mcp;

/// <summary>
/// The MCP server of the web interface at /mcp (Streamable HTTP, stateless). Each request carries an access token of a
/// user ("Authorization: Bearer tdns_..."); the tools that a client sees and can call follow the role of the user and the
/// access of the token. The sign-in cookie of the pages does not give access, so a web page cannot call the tools.
/// </summary>
public static class McpSetup
{
    /// <summary>The path of the endpoint.</summary>
    public const string Path = "/mcp";

    public static IServiceCollection AddTeddMcp(this IServiceCollection services)
    {
        services.AddHttpContextAccessor();
        services.AddSingleton<McpTokenService>();
        services.AddSingleton<McpData>();
        services.AddSingleton<McpScriptLab>();
        services.AddScoped<McpCaller>();

        services.AddAuthentication().AddScheme<McpTokenAuthenticationOptions, McpTokenAuthenticationHandler>(McpAuth.Scheme, _ => { });
        services.AddAuthorizationBuilder()
            .AddPolicy(McpAuth.ViewerPolicy, policy => policy.AddAuthenticationSchemes(McpAuth.Scheme).RequireAuthenticatedUser())
            .AddPolicy(McpAuth.AdminPolicy, policy => policy.AddAuthenticationSchemes(McpAuth.Scheme).RequireAuthenticatedUser().RequireRole(AppRoles.Admin))
            .AddPolicy(McpAuth.WritePolicy, policy => policy.AddAuthenticationSchemes(McpAuth.Scheme).RequireAuthenticatedUser().RequireRole(AppRoles.Admin)
                .RequireClaim(McpAuth.AccessClaim, McpAuth.WriteValue));

        string version = typeof(McpSetup).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0] ?? "1.0";
        services.AddMcpServer(options =>
            {
                options.ServerInfo = new Implementation { Name = "Tedd.DNS", Title = "Tedd.DNS server", Version = version };
                options.ServerInstructions = McpReference.Instructions;
            })
            // Stateless: each request is complete in itself, so the servers of a cluster need no shared session state.
            .WithHttpTransport(options => options.Stateless = true)
            // The tools that a token may not call are not in its tool list, and a call of one is refused.
            .AddAuthorizationFilters()
            // The SDK sends only "An error occurred invoking ..." for a missing or wrong argument; the model needs the reason.
            .WithRequestFilters(filters => filters.AddCallToolFilter(next => async (context, cancellationToken) =>
            {
                try { return await next(context, cancellationToken); }
                catch (ArgumentException ex)
                {
                    return new CallToolResult
                    {
                        IsError = true,
                        Content = [new TextContentBlock { Text = $"Invalid arguments for '{context.Params?.Name}': {ex.Message} Read the input schema of the tool (tools/list)." }],
                    };
                }
            }))
            .WithTools<McpViewerTools>()
            .WithTools<McpAdminTools>()
            .WithTools<McpAdminWriteTools>();
        return services;
    }

    public static IEndpointConventionBuilder MapTeddMcp(this IEndpointRouteBuilder endpoints) =>
        endpoints.MapMcp(Path).RequireAuthorization(McpAuth.ViewerPolicy);
}
