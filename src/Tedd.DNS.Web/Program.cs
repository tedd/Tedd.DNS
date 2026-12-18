using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Authentication.Google;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Options;
using Tedd.DNS.Modular;
using Tedd.DNS.Server;
using Tedd.DNS.Web.Components;
using Tedd.DNS.Web.Components.Account;
using Tedd.DNS.Web.Data;
using Tedd.DNS.Web.Mcp;
using Tedd.DNS.Web.Services;

// As a Windows service, the working directory is the system folder. The content root is then the program folder, so
// that the files of the web interface and the default data folder are found.
var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = args,
    ContentRootPath = WindowsServiceHelpers.IsWindowsService() ? AppContext.BaseDirectory : default,
});
// No effect unless the Service Control Manager of Windows started the process.
builder.Host.UseWindowsService(service => service.ServiceName = "Tedd.DNS");

// ----- Storage -----
// The storage module holds all data: the configuration, the scripts, the lists, the query log, and the users of the
// web interface. The module name and its configuration string are the only settings that the program itself needs.
DnsIoModules.Register("memory", () => new MemoryIoModule());
DnsIoModules.RegisterFromDirectory(AppContext.BaseDirectory);
string moduleName = Environment.GetEnvironmentVariable("TEDD_DNS_MODULE") is { Length: > 0 } environmentModule ? environmentModule : builder.Configuration["Storage:Module"] is { Length: > 0 } configuredModule ? configuredModule : "sqlite";
string? moduleConfiguration = Environment.GetEnvironmentVariable("TEDD_DNS_CONFIG") is { Length: > 0 } environmentConfiguration ? environmentConfiguration : builder.Configuration["Storage:Config"];
IDnsIoModule io;
StorageStatus storageStatus;
try
{
    if (string.IsNullOrWhiteSpace(moduleConfiguration))
    {
        string dataDirectory = Path.Combine(builder.Environment.ContentRootPath, "data");
        moduleConfiguration = moduleName.ToLowerInvariant() switch
        {
            "sqlite" => Path.Combine(dataDirectory, "tedd-dns.db"),
            "filesystem" or "file" or "fs" => dataDirectory,
            "memory" => "",
            _ => throw new InvalidOperationException($"The storage module '{moduleName}' needs a configuration string: set Storage:Config or the environment variable TEDD_DNS_CONFIG."),
        };
    }
    io = await DnsIoModules.OpenAsync(moduleName, moduleConfiguration);
    storageStatus = StorageStatus.Available(io.Name);
}
catch (Exception e)
{
    storageStatus = StorageStatus.Unavailable(moduleName, e);
    io = new UnavailableIoModule(moduleName, storageStatus.ErrorMessage!);
}
builder.Services.AddSingleton(storageStatus);
builder.Services.AddSingleton(io);

// ----- Listening addresses -----
// Without a setting from the standard keys of ASP.NET Core (ASPNETCORE_URLS, HTTP_PORTS, HTTPS_PORTS, Kestrel:Endpoints),
// the web interface listens on all addresses: HTTP on "Ui:HttpPort" and HTTPS on "Ui:HttpsPort" (0 turns one off).
// Passkeys and the external sign-in services work only over HTTPS or on localhost.
if (string.IsNullOrEmpty(builder.Configuration["urls"]) && string.IsNullOrEmpty(builder.Configuration["http_ports"])
    && string.IsNullOrEmpty(builder.Configuration["https_ports"]) && !builder.Configuration.GetSection("Kestrel:Endpoints").Exists())
{
    int httpPort = builder.Configuration.GetValue("Ui:HttpPort", 5380);
    int httpsPort = builder.Configuration.GetValue("Ui:HttpsPort", 5381);
    X509Certificate2? certificate = null;
    X509Certificate2Collection? certificateChain = null;
    if (httpsPort > 0) (certificate, certificateChain) = storageStatus.IsAvailable
        ? await GetCertificateAsync(io)
        : (DnsCertificate.CreateSelfSigned("Tedd.DNS", ["localhost", Environment.MachineName], [IPAddress.Loopback, IPAddress.IPv6Loopback]), []);
    builder.WebHost.ConfigureKestrel(kestrel =>
    {
        if (httpPort > 0) kestrel.ListenAnyIP(httpPort);
        if (certificate is not null)
        {
            kestrel.ListenAnyIP(httpsPort, listen => listen.UseHttps(https =>
            {
                https.ServerCertificate = certificate;
                // A certificate from a certificate authority needs its intermediate certificates in the handshake.
                if (certificateChain is { Count: > 0 }) https.ServerCertificateChain = certificateChain;
            }));
        }
    });
}

// ----- Services of the web interface -----
builder.Services.AddSingleton<StoreWatcher>();
builder.Services.AddSingleton<UserDirectory>();
builder.Services.AddSingleton<SettingsService>();
builder.Services.AddSingleton<SetupService>();
builder.Services.AddSingleton<DataUpgradeService>();
builder.Services.AddSingleton<DnsServerHost>();
builder.Services.AddSingleton<DnsData>();
builder.Services.AddSingleton<ScriptService>();
builder.Services.AddSingleton<SubscribedListService>();
builder.Services.AddSingleton<QueryLogIndex>();
builder.Services.AddSingleton<ExternalSignIn>();
builder.Services.AddSingleton<CertificateService>();
builder.Services.AddSingleton<BackupService>();
builder.Services.AddSingleton<PiHoleImportService>();
builder.Services.AddSingleton<OwnSessionKeeper>();
builder.Services.AddSingleton<UpdateCheckService>();
builder.Services.AddSingleton(services => new StorageMaintenanceRunner(
    services.GetRequiredService<IDnsIoModule>(),
    builder.Configuration["Dns:NodeName"] is { Length: > 0 } node ? node : Environment.MachineName,
    services.GetRequiredService<ILogger<StorageMaintenanceRunner>>()));
builder.Services.AddScoped<UserContext>();
builder.Services.AddScoped<UserAdminService>();
builder.Services.AddScoped<BrowserClock>();
builder.Services.AddScoped<ToastService>();
builder.Services.AddDataPageServices().AddAdminPageServices();
// The MCP server at /mcp, for AI clients with an access token of a user.
builder.Services.AddTeddMcp();
// The order is the start order: the caches first, the DNS server before the services that use it.
builder.Services.AddHostedService(services => services.GetRequiredService<StoreWatcher>());
builder.Services.AddHostedService(services => services.GetRequiredService<SetupService>());
builder.Services.AddHostedService(services => services.GetRequiredService<DataUpgradeService>());
builder.Services.AddHostedService(services => services.GetRequiredService<DnsServerHost>());
builder.Services.AddHostedService(services => services.GetRequiredService<SubscribedListService>());
builder.Services.AddHostedService(services => services.GetRequiredService<QueryLogIndex>());
builder.Services.AddHostedService(services => services.GetRequiredService<UpdateCheckService>());
builder.Services.AddHttpClient(UpdateCheckService.HttpClientName, client =>
    {
        client.Timeout = TimeSpan.FromSeconds(15);
        client.DefaultRequestHeaders.UserAgent.ParseAdd("Tedd.DNS");
        client.DefaultRequestHeaders.Accept.ParseAdd("application/vnd.github+json");
        client.DefaultRequestHeaders.Accept.ParseAdd("application/xml");
        client.DefaultRequestHeaders.Accept.ParseAdd("*/*");
    })
    .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
    {
        AutomaticDecompression = DecompressionMethods.All,
        MaxAutomaticRedirections = 5,
        ConnectTimeout = TimeSpan.FromSeconds(10),
        PooledConnectionLifetime = TimeSpan.FromMinutes(10),
    });
builder.Services.AddHttpClient("lists", client =>
    {
        client.Timeout = TimeSpan.FromMinutes(5);
        client.DefaultRequestHeaders.UserAgent.ParseAdd("Tedd.DNS/1.0");
    })
    .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler
    {
        AutomaticDecompression = DecompressionMethods.All,
        MaxAutomaticRedirections = 5,
        ConnectTimeout = TimeSpan.FromSeconds(20),
        PooledConnectionLifetime = TimeSpan.FromMinutes(10),
    });

// ----- Blazor -----
builder.Services.AddRazorComponents()
    .AddInteractiveServerComponents();
builder.Services.AddCascadingAuthenticationState();
builder.Services.AddScoped<IdentityRedirectManager>();
builder.Services.AddScoped<AuthenticationStateProvider, IdentityRevalidatingAuthenticationStateProvider>();

// ----- Sign-in -----
// The keys that protect the cookies are in the store, so all web servers of a cluster accept the same sign-in.
// When storage is unavailable, ephemeral keys keep the web interface running so the sign-in page can show the status.
IDataProtectionBuilder dataProtection = builder.Services.AddDataProtection().SetApplicationName("Tedd.DNS.Web");
if (storageStatus.IsAvailable)
{
    builder.Services.AddOptions<KeyManagementOptions>().Configure<IDnsIoModule>((options, module) => options.XmlRepository = new StoreXmlRepository(module));
}
else
{
    dataProtection.UseEphemeralDataProtectionProvider();
}

builder.Services.AddAuthentication(options =>
    {
        options.DefaultScheme = IdentityConstants.ApplicationScheme;
        options.DefaultSignInScheme = IdentityConstants.ExternalScheme;
    })
    // The two external schemes are always present. ExternalSignInOptions fills them from the stored settings.
    .AddGoogle(ExternalSignIn.Google, "Google", _ => { })
    .AddOpenIdConnect(ExternalSignIn.Entra, "Microsoft Entra ID", _ => { })
    .AddIdentityCookies();
builder.Services.AddSingleton<ExternalSignInOptions>();
builder.Services.AddSingleton<IConfigureOptions<GoogleOptions>>(services => services.GetRequiredService<ExternalSignInOptions>());
builder.Services.AddSingleton<IConfigureOptions<OpenIdConnectOptions>>(services => services.GetRequiredService<ExternalSignInOptions>());

builder.Services.AddIdentityCore<ApplicationUser>(options =>
    {
        // There is no e-mail service, so an account is ready when an administrator creates it.
        options.SignIn.RequireConfirmedAccount = false;
        options.User.RequireUniqueEmail = false;
        // Length gives more strength than character classes do.
        options.Password.RequiredLength = 10;
        options.Password.RequireDigit = false;
        options.Password.RequireLowercase = false;
        options.Password.RequireUppercase = false;
        options.Password.RequireNonAlphanumeric = false;
        options.Lockout.MaxFailedAccessAttempts = 10;
        options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(5);
    })
    .AddUserStore<UserStore>()
    .AddSignInManager()
    .AddClaimsPrincipalFactory<AppClaimsPrincipalFactory>()
    .AddDefaultTokenProviders();

builder.Services.ConfigureApplicationCookie(options =>
{
    options.LoginPath = "/Account/Login";
    options.LogoutPath = "/Account/Logout";
    options.AccessDeniedPath = "/Account/AccessDenied";
    options.ExpireTimeSpan = TimeSpan.FromDays(14);
    options.SlidingExpiration = true;
});
// A change of the role or of the password of a user takes effect in a signed-in browser after this time.
builder.Services.Configure<SecurityStampValidatorOptions>(options =>
{
    options.ValidationInterval = TimeSpan.FromMinutes(1);
    // Each stamp check writes the cookie again with new claims. The identifier of the sign-in must stay the same,
    // because an interactive page still has the claims from the time when its connection started.
    options.OnRefreshingPrincipal = context =>
    {
        if (context.CurrentPrincipal?.FindFirst(OwnSessionKeeper.SessionClaimType) is { } current && context.NewPrincipal is { } renewed)
        {
            foreach (System.Security.Claims.ClaimsIdentity identity in renewed.Identities)
            {
                System.Security.Claims.Claim[] made = [.. identity.FindAll(OwnSessionKeeper.SessionClaimType)];
                if (made.Length == 0) continue;
                foreach (System.Security.Claims.Claim claim in made) identity.RemoveClaim(claim);
                identity.AddClaim(new System.Security.Claims.Claim(OwnSessionKeeper.SessionClaimType, current.Value));
            }
        }
        return Task.CompletedTask;
    };
});
// After AddSignInManager, so that this validator replaces the default one.
builder.Services.AddScoped<ISecurityStampValidator, AppSecurityStampValidator>();
builder.Services.AddAuthorizationBuilder()
    .AddPolicy(AppRoles.Admin, policy => policy.RequireRole(AppRoles.Admin));

// Behind a reverse proxy, the address of the browser comes from the X-Forwarded-For header. The header is trusted
// only from the proxies that the configuration names ("Ui:TrustedProxies": addresses or networks).
string[] trustedProxies = builder.Configuration.GetSection("Ui:TrustedProxies").Get<string[]>() ?? [];
if (trustedProxies.Length > 0)
{
    builder.Services.Configure<ForwardedHeadersOptions>(options =>
    {
        options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto | ForwardedHeaders.XForwardedHost;
        foreach (string proxy in trustedProxies)
        {
            if (IPAddress.TryParse(proxy, out IPAddress? address)) options.KnownProxies.Add(address);
            else if (System.Net.IPNetwork.TryParse(proxy, out System.Net.IPNetwork network)) options.KnownIPNetworks.Add(network);
            else throw new InvalidOperationException($"Ui:TrustedProxies: '{proxy}' is not an IP address or a network.");
        }
    });
}

var app = builder.Build();

if (!storageStatus.IsAvailable)
{
    app.Logger.LogError(storageStatus.Exception, "Storage module '{Module}' is not available: {Error} The web interface is starting in degraded mode; sign-in is disabled.", storageStatus.ModuleName, storageStatus.ErrorMessage);
}
else
{
    // The settings are in memory before the first request, because the sign-in options read them synchronously.
    SettingsService settings = app.Services.GetRequiredService<SettingsService>();
    await settings.GetAllAsync();
    app.Services.GetRequiredService<ExternalSignIn>();
    DnsServerHost dnsHost = app.Services.GetRequiredService<DnsServerHost>();
    // A setting that the web interface stores takes effect in the DNS server of this process at once, not at its next poll.
    settings.Changed += () => dnsHost.Server?.RequestPoll();
}

if (trustedProxies.Length > 0) app.UseForwardedHeaders();
if (!app.Environment.IsDevelopment()) app.UseExceptionHandler("/Error", createScopeForErrors: true);
app.UseStatusCodePagesWithReExecute("/not-found", createScopeForStatusCodePages: true);
if (app.Configuration.GetValue("Ui:HttpsRedirect", false))
{
    app.UseHsts();
    app.UseHttpsRedirection();
}

// Explicit, and after the status code pages: the page that a 404 is executed again with needs both in its pipeline.
app.UseAuthentication();
app.UseAuthorization();

// While no user exists, each page leads to the first-time setup.
SetupService setup = app.Services.GetRequiredService<SetupService>();
app.Use(async (context, next) =>
{
    if (storageStatus.IsAvailable && HttpMethods.IsGet(context.Request.Method) && !context.Request.Path.StartsWithSegments("/setup")
        && context.GetEndpoint()?.Metadata.GetMetadata<Microsoft.AspNetCore.Components.Endpoints.ComponentTypeMetadata>() is not null
        && await setup.IsRequiredAsync(context.RequestAborted))
    {
        context.Response.Redirect(context.Request.PathBase + "/setup");
        return;
    }
    await next();
});

// While the data of the store has an older version, the first page after the sign-in of an administrator is the page
// that explains and starts the database update. "Later" sets a cookie that ends with the browser session.
DataUpgradeService upgrade = app.Services.GetRequiredService<DataUpgradeService>();
app.Use(async (context, next) =>
{
    PathString path = context.Request.Path;
    if (upgrade.IsPending && HttpMethods.IsGet(context.Request.Method)
        && context.GetEndpoint()?.Metadata.GetMetadata<Microsoft.AspNetCore.Components.Endpoints.ComponentTypeMetadata>() is not null
        && context.User.IsInRole(AppRoles.Admin) && !context.Request.Cookies.ContainsKey(UpgradeLater.Cookie)
        && !path.StartsWithSegments("/upgrade") && !path.StartsWithSegments("/Account") && !path.StartsWithSegments("/setup")
        && !path.StartsWithSegments("/Error") && !path.StartsWithSegments("/not-found"))
    {
        context.Response.Redirect(context.Request.PathBase + "/upgrade?returnUrl=" + Uri.EscapeDataString(path + context.Request.QueryString));
        return;
    }
    await next();
});

app.UseAntiforgery();

// A form that was open while its session ended (sign-out in another tab, a changed password) has a token for the old
// session. The browser gets the page again, with a new token, in place of a bare error text.
app.Use(async (context, next) =>
{
    if (HttpMethods.IsPost(context.Request.Method)
        && context.Features.Get<Microsoft.AspNetCore.Antiforgery.IAntiforgeryValidationFeature>() is { IsValid: false })
    {
        bool page = context.GetEndpoint()?.Metadata.GetMetadata<Microsoft.AspNetCore.Components.Endpoints.ComponentTypeMetadata>() is not null;
        if (page || context.Request.Path.StartsWithSegments("/Account"))
        {
            context.Response.Redirect(page
                ? context.Request.PathBase + context.Request.Path + context.Request.QueryString
                : context.Request.PathBase + "/Account/Login");
            return;
        }
    }
    await next();
});

app.MapStaticAssets();
app.MapRazorComponents<App>()
    .AddInteractiveServerRenderMode();

// Add additional endpoints required by the Identity /Account Razor components.
app.MapAdditionalIdentityEndpoints();
app.MapGet("/upgrade/later", (HttpContext context, string? returnUrl) =>
{
    // A session cookie: the page asks again after the next sign-in in a new browser session.
    context.Response.Cookies.Append(UpgradeLater.Cookie, "1", new CookieOptions { HttpOnly = true, SameSite = SameSiteMode.Lax, Secure = context.Request.IsHttps, Path = "/" });
    return Results.LocalRedirect(UpgradeLater.SafeReturnUrl(returnUrl), permanent: false);
}).RequireAuthorization(AppRoles.Admin);
app.MapTeddMcp();

await app.StartAsync();
if (storageStatus.IsAvailable)
{
    try
    {
        // A new store has no runtime data for the built-in scripts yet.
        if ((await io.GetKeyValuesAsync(DnsData.GroupsStore)).Count == 0) await app.Services.GetRequiredService<DnsData>().RebuildRuntimeAsync();
    }
    catch (Exception e)
    {
        app.Logger.LogError(e, "The runtime data of the built-in scripts could not be written.");
    }
}
await app.WaitForShutdownAsync();
await io.DisposeAsync();

// The certificate of the store: the same one that the DNS server uses for DNS over TLS and DNS over HTTPS. An
// administrator can replace it with a certificate that browsers trust; a new store gets a self-signed one.
static async Task<(X509Certificate2 Certificate, X509Certificate2Collection Chain)> GetCertificateAsync(IDnsIoModule io)
{
    if ((await io.GetConfigAsync()).TryGetValue(DnsConfigKeys.Certificate, out string? stored) && stored.Length > 0)
    {
        try
        {
            X509Certificate2 loaded = DnsCertificate.LoadPkcs12(Convert.FromBase64String(stored), null, out X509Certificate2Collection chain);
            return (loaded, chain);
        }
        catch (Exception e) when (e is FormatException or CryptographicException)
        {
            Console.Error.WriteLine($"The stored certificate ({DnsConfigKeys.Certificate}) is not valid: {e.Message} A new self-signed certificate replaces it.");
        }
    }
    X509Certificate2 created = DnsCertificate.CreateSelfSigned("Tedd.DNS", ["localhost", Environment.MachineName], [IPAddress.Loopback, IPAddress.IPv6Loopback]);
    await io.SetConfigAsync(DnsConfigKeys.Certificate, Convert.ToBase64String(created.Export(X509ContentType.Pfx)));
    return (created, []);
}
