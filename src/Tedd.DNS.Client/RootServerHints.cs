using System.Net;

namespace Tedd.DNS.Client;

/// <summary>One root server: its name and its two addresses.</summary>
public sealed record RootServerHint(string Name, IPAddress IPv4, IPAddress IPv6);

/// <summary>The root servers of the internet, as IANA publishes them in the root hints file (named.root).</summary>
public static class RootServerHints
{
    /// <summary>The 13 root servers, a to m. The b root has the addresses of November 2023.</summary>
    public static IReadOnlyList<RootServerHint> Default { get; } =
    [
        new("a.root-servers.net", IPAddress.Parse("198.41.0.4"), IPAddress.Parse("2001:503:ba3e::2:30")),
        new("b.root-servers.net", IPAddress.Parse("170.247.170.2"), IPAddress.Parse("2801:1b8:10::b")),
        new("c.root-servers.net", IPAddress.Parse("192.33.4.12"), IPAddress.Parse("2001:500:2::c")),
        new("d.root-servers.net", IPAddress.Parse("199.7.91.13"), IPAddress.Parse("2001:500:2d::d")),
        new("e.root-servers.net", IPAddress.Parse("192.203.230.10"), IPAddress.Parse("2001:500:a8::e")),
        new("f.root-servers.net", IPAddress.Parse("192.5.5.241"), IPAddress.Parse("2001:500:2f::f")),
        new("g.root-servers.net", IPAddress.Parse("192.112.36.4"), IPAddress.Parse("2001:500:12::d0d")),
        new("h.root-servers.net", IPAddress.Parse("198.97.190.53"), IPAddress.Parse("2001:500:1::53")),
        new("i.root-servers.net", IPAddress.Parse("192.36.148.17"), IPAddress.Parse("2001:7fe::53")),
        new("j.root-servers.net", IPAddress.Parse("192.58.128.30"), IPAddress.Parse("2001:503:c27::2:30")),
        new("k.root-servers.net", IPAddress.Parse("193.0.14.129"), IPAddress.Parse("2001:7fd::1")),
        new("l.root-servers.net", IPAddress.Parse("199.7.83.42"), IPAddress.Parse("2001:500:9f::42")),
        new("m.root-servers.net", IPAddress.Parse("202.12.27.33"), IPAddress.Parse("2001:dc3::35")),
    ];

    /// <summary>The addresses of <see cref="Default"/> as a list: all IPv4 addresses, then all IPv6 addresses, with ", " between them.</summary>
    public static string DefaultText { get; } = string.Join(", ", Default.Select(h => h.IPv4).Concat(Default.Select(h => h.IPv6)));

    /// <summary>The name of the root server with this address, or null.</summary>
    public static string? NameOf(IPAddress address) => Default.FirstOrDefault(h => h.IPv4.Equals(address) || h.IPv6.Equals(address))?.Name;

    /// <summary>
    /// Reads a list of root server addresses: IP addresses with an optional port ("192.0.2.1", "192.0.2.1:5353",
    /// "[2001:db8::1]:53"), separated by commas, semicolons, spaces, or line breaks. Text after "#" on a line is a comment.
    /// </summary>
    /// <exception cref="FormatException">An entry is not an address.</exception>
    public static List<IPEndPoint> Parse(string? text)
    {
        var result = new List<IPEndPoint>();
        foreach (string line in (text ?? "").Split('\n'))
        {
            int hash = line.IndexOf('#');
            string content = hash < 0 ? line : line[..hash];
            foreach (string entry in content.Split([',', ';', ' ', '\t', '\r'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                IPEndPoint endPoint = ParseEntry(entry);
                if (!result.Contains(endPoint)) result.Add(endPoint);
            }
        }
        return result;
    }

    /// <summary>Reads one address with an optional port. The default port is 53.</summary>
    /// <exception cref="FormatException">The entry is not an address.</exception>
    public static IPEndPoint ParseEntry(string entry)
    {
        string s = entry.Trim();
        if (!s.Contains('[') && IPAddress.TryParse(s, out IPAddress? address) && !s.Contains('%')) return new IPEndPoint(address, 53);
        if (s.StartsWith('[') && s.Contains("]:") && IPEndPoint.TryParse(s, out IPEndPoint? endPoint) && endPoint.Port > 0) return endPoint;
        if (!s.Contains('[') && s.Count(c => c == ':') == 1 && IPEndPoint.TryParse(s, out endPoint) && endPoint.Port > 0) return endPoint;
        throw new FormatException($"'{entry}' is not the address of a root server. Use an IP address with an optional port, for example 198.41.0.4 or [2001:503:ba3e::2:30]:53.");
    }
}
