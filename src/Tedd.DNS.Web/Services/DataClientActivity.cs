namespace Tedd.DNS.Web.Services;

/// <summary>What the query log in memory knows about one client address.</summary>
public sealed record DataClientSeen(NetAddress Client, string Address, long Queries, long Blocked, DateTimeOffset LastSeen);

/// <summary>The clients of the query log.</summary>
/// <param name="Scanned">The number of records that were counted.</param>
/// <param name="Total">The number of records that the scope can see.</param>
public sealed record DataClientSummary(IReadOnlyList<DataClientSeen> Clients, int Scanned, int Total)
{
    public bool IsPartial => Scanned < Total;
}

/// <summary>The clients of the query log, and the client entry that applies to an address.</summary>
public static class DataClientActivity
{
    /// <summary>The clients that the scope can see, the one with the most queries first.</summary>
    public static DataClientSummary Read(QueryLogIndex log, UserScope scope)
    {
        List<ClientActivity> clients = log.GetClients(scope);
        int total = (int)Math.Min(int.MaxValue, clients.Sum(c => c.Queries));
        return new DataClientSummary([.. clients.Select(c => new DataClientSeen(c.Client, c.Client.ToString(), c.Queries, c.Blocked, c.LastSeen))], total, total);
    }

    /// <summary>
    /// The client entry that the blocking script uses for an address: the entry with this one address, else the network
    /// with the longest prefix that has the address. Null: no entry, so the script uses the default group.
    /// </summary>
    public static DnsClientEntry? FindEntry(IEnumerable<DnsClientEntry> entries, NetAddress address)
    {
        DnsClientEntry? best = null;
        int bestPrefix = -1;
        foreach (DnsClientEntry entry in entries)
        {
            if (DnsData.NormalizeClientAddress(entry.Address, out _) is not { } normal) continue;
            int slash = normal.IndexOf('/');
            if (!NetAddress.TryParse(slash < 0 ? normal : normal.AsSpan(0, slash), out NetAddress network) || network.Length != address.Length) continue;
            if (slash < 0)
            {
                if (network == address) return entry;
                continue;
            }
            int prefix = int.Parse(normal.AsSpan(slash + 1), System.Globalization.CultureInfo.InvariantCulture);
            if (prefix > bestPrefix && address.IsInSubnet(network, prefix))
            {
                best = entry;
                bestPrefix = prefix;
            }
        }
        return best;
    }
}
