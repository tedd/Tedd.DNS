namespace Tedd.DNS.Web.Services;

/// <summary>Registration of the services that only the administration pages use (settings, local DNS records, scripts).</summary>
public static class AdminPageServices
{
    public static IServiceCollection AddAdminPageServices(this IServiceCollection services) => services
        .AddSingleton<SettingsSystemInfo>();
}
