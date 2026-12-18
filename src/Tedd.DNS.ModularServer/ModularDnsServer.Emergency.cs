using Microsoft.Extensions.Logging;
using Tedd.DNS.Client;

namespace Tedd.DNS.Modular;

public sealed partial class ModularDnsServer
{
    /// <summary>The partitions of the kept answers: one for each client of the server that keeps them.</summary>
    private const byte EmergencyForward = 1, EmergencyRoot = 2, EmergencyRootDnssec = 3;

    /// <summary>
    /// The emergency cache of the server: it outlives the clients and the resolver, which are built again after a
    /// change of the configuration.
    /// </summary>
    private readonly DnsEmergencyCache _emergency = new();

    /// <summary>The emergency cache: the kept name servers and answers, and the counters of their use.</summary>
    public DnsEmergencyCache Emergency => _emergency;

    /// <summary>Reads the emergency mode settings into the options of <see cref="_emergency"/>, and removes the data that they do not keep.</summary>
    private void ApplyEmergencyOptions()
    {
        DnsEmergencyOptions options = _emergency.Options;
        bool enabled = _config.GetBoolean(DnsConfigKeys.EmergencyEnabled, DnsConfigKeys.DefaultEmergencyEnabled);
        int level = ParseEmergencyLevel(_config.Get(DnsConfigKeys.EmergencyLevel, DnsConfigKeys.DefaultEmergencyLevel));
        bool force = _config.GetBoolean(DnsConfigKeys.EmergencyForce, false);
        if (enabled == options.Enabled && level == options.Level && force == options.Force) return;
        if (force && enabled && !options.Force)
            _logger.LogWarning("Emergency mode is forced: the kept name servers and answers are used without a question to the servers that they replace.");
        options.Enabled = enabled;
        options.Level = level;
        options.Force = force;
        _emergency.ApplyOptions();
    }

    /// <summary>The level of emergency mode from its text: "1", "2", or "all". Another value is 1.</summary>
    public static int ParseEmergencyLevel(string? text) => text?.Trim().ToLowerInvariant() switch
    {
        "2" => 2,
        DnsConfigKeys.EmergencyLevelAll => DnsEmergencyOptions.AllLevels,
        _ => 1,
    };
}
