namespace Tedd.DNS.Web.Services;

/// <summary>Registration of the services that only the data pages use (query log, groups, clients, domains, lists, tools).</summary>
public static class DataPageServices
{
    public static IServiceCollection AddDataPageServices(this IServiceCollection services) => services;
}
