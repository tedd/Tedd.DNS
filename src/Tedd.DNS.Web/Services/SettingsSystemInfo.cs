using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Tedd.DNS.Modular;

namespace Tedd.DNS.Web.Services;

/// <summary>A value of the start-up configuration with the place that it comes from.</summary>
/// <param name="Source">The name of the environment variable or of the setting, or "default".</param>
public sealed record SettingsStartupValue(string Value, string Source);

/// <summary>
/// The facts about this process that the system page of the settings shows: the version, the runtime, the storage
/// module with its configuration, and the addresses of the web interface. All of it is start-up configuration; a
/// change needs a new start of the program.
/// </summary>
public sealed partial class SettingsSystemInfo(IConfiguration configuration, IWebHostEnvironment environment, IDnsIoModule io, IServer server)
{
    public const string ModuleVariable = "TEDD_DNS_MODULE";
    public const string ConfigVariable = "TEDD_DNS_CONFIG";

    [GeneratedRegex("""(?<name>[^;=]*(?:password|pwd|secret|token|accesskey|accountkey|sharedaccesssignature)[^;=]*)=\s*(?:"[^"]*"|'[^']*'|[^;]*)""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SecretPair();

    [GeneratedRegex(@"(?<start>://[^/:@\s]*):[^@/\s]+@", RegexOptions.CultureInvariant)]
    private static partial Regex UriPassword();

    /// <summary>The version of the program without the source revision.</summary>
    public string Version { get; } = InformationalVersion().Split('+')[0];

    /// <summary>The source revision that the program was built from, or null.</summary>
    public string? Revision { get; } = InformationalVersion().Split('+') is { Length: > 1 } parts ? parts[1] : null;

    /// <summary>True if this process appears to be running inside a container.</summary>
    public bool IsContainer { get; } = string.Equals(Environment.GetEnvironmentVariable("DOTNET_RUNNING_IN_CONTAINER"), "true", StringComparison.OrdinalIgnoreCase)
        || File.Exists("/.dockerenv")
        || File.Exists("/run/.containerenv");

    public string Runtime => RuntimeInformation.FrameworkDescription;
    public string OperatingSystem => $"{RuntimeInformation.OSDescription} ({RuntimeInformation.OSArchitecture.ToString().ToLowerInvariant()})";
    public string MachineName => Environment.MachineName;
    public string EnvironmentName => environment.EnvironmentName;
    public string ContentRoot => environment.ContentRootPath;

    /// <summary>The start time of this process.</summary>
    public DateTimeOffset ProcessStarted { get; } = Process.GetCurrentProcess().StartTime;

    /// <summary>The name of the storage module that is open.</summary>
    public string ModuleName => io.Name;

    private static string InformationalVersion()
    {
        Assembly assembly = typeof(SettingsSystemInfo).Assembly;
        return assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? assembly.GetName().Version?.ToString() ?? "unknown";
    }

    // Program.cs selects the module and its configuration with the same rules, but does not keep the result.

    /// <summary>The configured name of the storage module.</summary>
    public SettingsStartupValue Module
    {
        get
        {
            if (Environment.GetEnvironmentVariable(ModuleVariable) is { Length: > 0 } variable) return new SettingsStartupValue(variable, $"environment variable {ModuleVariable}");
            return configuration["Storage:Module"] is { Length: > 0 } setting ? new SettingsStartupValue(setting, "setting Storage:Module") : new SettingsStartupValue("sqlite", "default");
        }
    }

    /// <summary>The configuration string of the storage module (a directory, a file, or a connection string), with passwords replaced.</summary>
    public SettingsStartupValue ModuleConfiguration
    {
        get
        {
            if (Environment.GetEnvironmentVariable(ConfigVariable) is { Length: > 0 } variable) return new SettingsStartupValue(MaskSecrets(variable), $"environment variable {ConfigVariable}");
            if (configuration["Storage:Config"] is { } setting && !string.IsNullOrWhiteSpace(setting)) return new SettingsStartupValue(MaskSecrets(setting), "setting Storage:Config");
            string dataDirectory = Path.Combine(environment.ContentRootPath, "data");
            return Module.Value.ToLowerInvariant() switch
            {
                "sqlite" => new SettingsStartupValue(Path.Combine(dataDirectory, "tedd-dns.db"), "default"),
                "filesystem" or "file" or "fs" => new SettingsStartupValue(dataDirectory, "default"),
                _ => new SettingsStartupValue("", "default"),
            };
        }
    }

    /// <summary>The addresses that the web server listens on.</summary>
    public IReadOnlyList<string> WebAddresses => [.. server.Features.Get<IServerAddressesFeature>()?.Addresses ?? []];

    /// <summary>True if the web addresses come from the standard settings of ASP.NET Core, and not from "Ui:HttpPort" and "Ui:HttpsPort".</summary>
    public bool WebAddressesFromHostSettings => !string.IsNullOrEmpty(configuration["urls"]) || !string.IsNullOrEmpty(configuration["http_ports"])
        || !string.IsNullOrEmpty(configuration["https_ports"]) || configuration.GetSection("Kestrel:Endpoints").Exists();

    /// <summary>A start-up setting as text, or the default if it is absent.</summary>
    public string Setting(string key, string defaultValue) => configuration[key] is { Length: > 0 } value ? value : defaultValue;

    /// <summary>The proxies whose forwarded headers the web interface trusts ("Ui:TrustedProxies").</summary>
    public IReadOnlyList<string> TrustedProxies => configuration.GetSection("Ui:TrustedProxies").Get<string[]>() ?? [];

    /// <summary>Replaces the passwords and keys of a connection string, and the password of an address of the form "scheme://user:password@host".</summary>
    public static string MaskSecrets(string text)
    {
        text = UriPassword().Replace(text, match => $"{match.Groups["start"].Value}:••••@");
        return SecretPair().Replace(text, match => $"{match.Groups["name"].Value}=••••");
    }
}
