using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;

namespace Tedd.DNS.Llmnr;

/// <summary>
/// Allocation-free, lock-free-on-read LLMNR responder for a set of local host names and IP addresses.
/// Answers A, AAAA, ANY, and (when <see cref="AutoReverse"/> is enabled) PTR reverse lookups.
/// </summary>
public sealed class LlmnrHostHandler : ILlmnrRequestHandler
{
    private readonly Lock _writeLock = new();
    private readonly Dictionary<string, HostRecord> _hosts = new(StringComparer.OrdinalIgnoreCase);
    private volatile Snapshot _snapshot = Snapshot.Empty;

    /// <summary>
    /// When true (default), automatically answers PTR reverse queries (<c>in-addr.arpa</c> and <c>ip6.arpa</c>)
    /// for all registered hosts.
    /// </summary>
    public bool AutoReverse { get; set; } = true;

    /// <summary>Optional callback invoked when a conflict-notification query (C=1) is received for a registered host.</summary>
    public Action<LlmnrRequestContext, DnsName>? OnConflict { get; set; }

    /// <summary>Registers a host name with a single IPv4 or IPv6 address.</summary>
    public LlmnrHostHandler AddHost(string name, IPAddress address, uint ttl = LlmnrConstants.DefaultTtl)
    {
        ArgumentNullException.ThrowIfNull(address);
        return AddHost(name, [address], ttl);
    }

    /// <summary>Registers a host name with one or more IPv4/IPv6 addresses.</summary>
    public LlmnrHostHandler AddHost(string name, IEnumerable<IPAddress> addresses, uint ttl = LlmnrConstants.DefaultTtl)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentNullException.ThrowIfNull(addresses);

        DnsName dnsName = DnsName.Parse(name.Trim().TrimEnd('.'));
        string key = dnsName.ToLowerInvariant().ToString(trailingDot: false);
        var ipv4 = new List<byte[]>();
        var ipv6 = new List<byte[]>();
        var reverse = new List<byte[]>();

        foreach (IPAddress raw in addresses)
        {
            if (raw is null) continue;
            IPAddress address = raw.IsIPv4MappedToIPv6 ? raw.MapToIPv4() : raw;
            if (address.AddressFamily == AddressFamily.InterNetwork)
            {
                ipv4.Add(address.GetAddressBytes());
                reverse.Add(LlmnrMessage.GetReverseName(address).Wire.ToArray());
            }
            else if (address.AddressFamily == AddressFamily.InterNetworkV6)
            {
                ipv6.Add(address.GetAddressBytes());
                reverse.Add(LlmnrMessage.GetReverseName(address).Wire.ToArray());
            }
        }

        lock (_writeLock)
        {
            _hosts[key] = new HostRecord(dnsName, dnsName.Wire.ToArray(), [.. ipv4], [.. ipv6], [.. reverse], ttl);
            RebuildSnapshotLocked();
        }
        return this;
    }

    /// <summary>Removes a registered host name.</summary>
    public bool RemoveHost(string name)
    {
        if (string.IsNullOrWhiteSpace(name)) return false;
        string key = name.Trim().TrimEnd('.').ToLowerInvariant();
        lock (_writeLock)
        {
            if (!_hosts.Remove(key)) return false;
            RebuildSnapshotLocked();
            return true;
        }
    }

    /// <summary>Removes all registered hosts.</summary>
    public void Clear()
    {
        lock (_writeLock)
        {
            _hosts.Clear();
            _snapshot = Snapshot.Empty;
        }
    }

    private void RebuildSnapshotLocked()
    {
        HostRecord[] hosts = [.. _hosts.Values];
        var reverseList = new List<ReverseEntry>();
        foreach (HostRecord host in hosts)
            foreach (byte[] revWire in host.ReverseWires)
                reverseList.Add(new ReverseEntry(revWire, host.WireName, host.Ttl));
        _snapshot = new Snapshot(hosts, [.. reverseList]);
    }

    [SkipLocalsInit]
    public ValueTask<int> HandleAsync(LlmnrRequestContext context, Memory<byte> request, Memory<byte> response, CancellationToken cancellationToken)
    {
        Snapshot snap = _snapshot;
        if (snap.Hosts.Length == 0) return ValueTask.FromResult(0);

        ReadOnlySpan<byte> reqSpan = request.Span;
        if (!DnsMessageReader.TryCreate(reqSpan, out DnsMessageReader reader) || !reader.TryReadQuestion(out DnsQuestionView question))
            return ValueTask.FromResult(0);
        if (question.Class is not (DnsClass.IN or DnsClass.Any))
            return ValueTask.FromResult(0);

        // RFC 4795 §4.2: a query with C=1 is a conflict notification, not a request for an answer.
        if (context.Header.IsConflict)
        {
            if (OnConflict is { } callback)
            {
                foreach (HostRecord host in snap.Hosts)
                {
                    if (question.NameEquals(host.WireName))
                    {
                        callback(context, host.Name);
                        break;
                    }
                }
            }
            return ValueTask.FromResult(0);
        }

        // Forward lookup: match against registered hosts.
        foreach (HostRecord host in snap.Hosts)
        {
            if (!question.NameEquals(host.WireName)) continue;

            DnsMessageWriter writer = LlmnrMessage.CreateResponseWriter(response.Span, context.Header);
            if (!writer.TryAddQuestion(host.WireName, question.Type, question.Class))
                return ValueTask.FromResult(0);

            if (question.Type is DnsRecordType.A or DnsRecordType.ANY)
            {
                foreach (byte[] addr in host.IPv4)
                    if (!writer.TryAddAddress(DnsSection.Answer, host.WireName, host.Ttl, addr)) break;
            }
            if (question.Type is DnsRecordType.AAAA or DnsRecordType.ANY)
            {
                foreach (byte[] addr in host.IPv6)
                    if (!writer.TryAddAddress(DnsSection.Answer, host.WireName, host.Ttl, addr)) break;
            }
            // RFC 4795 §2.6: authoritative for the name, so answer NOERROR even with 0 answers (NODATA).
            return ValueTask.FromResult(writer.Complete());
        }

        // Reverse lookup (PTR / ANY).
        if (AutoReverse && question.Type is DnsRecordType.PTR or DnsRecordType.ANY && snap.Reverse.Length > 0)
        {
            DnsMessageWriter writer = default;
            bool started = false;
            Span<byte> qName = stackalloc byte[DnsName.MaxWireLength];
            int qNameLen = 0;

            foreach (ReverseEntry entry in snap.Reverse)
            {
                if (!question.NameEquals(entry.ReverseWire)) continue;
                if (!started)
                {
                    if (!question.TryGetName(qName, out qNameLen)) return ValueTask.FromResult(0);
                    writer = LlmnrMessage.CreateResponseWriter(response.Span, context.Header);
                    if (!writer.TryAddQuestion(qName[..qNameLen], question.Type, question.Class))
                        return ValueTask.FromResult(0);
                    started = true;
                }
                if (!writer.TryAddNameRecord(DnsSection.Answer, qName[..qNameLen], DnsRecordType.PTR, entry.Ttl, entry.TargetWire))
                    break;
            }

            if (started) return ValueTask.FromResult(writer.Complete());
        }

        return ValueTask.FromResult(0);
    }

    private sealed record HostRecord(DnsName Name, byte[] WireName, byte[][] IPv4, byte[][] IPv6, byte[][] ReverseWires, uint Ttl);
    private readonly record struct ReverseEntry(byte[] ReverseWire, byte[] TargetWire, uint Ttl);
    private sealed record Snapshot(HostRecord[] Hosts, ReverseEntry[] Reverse)
    {
        public static readonly Snapshot Empty = new([], []);
    }
}
