using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;
using Tedd.DNS.Llmnr;
using Tedd.DNS.NetBios;
using Tedd.DNS.Server;
using Tedd.DNS.Server.Mdns;

namespace Tedd.DNS.Modular;

public sealed partial class ModularDnsServer
{
    private static readonly string[] MdnsBrowseServices =
    [
        "_services._dns-sd._udp.local",
        "_workstation._tcp.local",
        "_http._tcp.local",
        "_smb._tcp.local",
        "_ssh._tcp.local",
    ];

    private MdnsServer? _mdns;
    private LlmnrServer? _llmnr;
    private NetBiosServer? _netbios;
    private CancellationTokenSource? _mdnsBrowseCts;
    private Task? _mdnsBrowseTask;

    /// <summary>True if the mDNS listener (UDP 5353) is running.</summary>
    public bool MdnsActive => _mdns is not null;

    /// <summary>True if the LLMNR listener (UDP 5355) is running.</summary>
    public bool LlmnrActive => _llmnr is not null;

    /// <summary>True if the NetBIOS Name Service listener (UDP 137) is running.</summary>
    public bool NetBiosActive => _netbios is not null;

    /// <summary>The error if mDNS failed to start, or null.</summary>
    public string? MdnsError { get; private set; }

    /// <summary>The error if LLMNR failed to start, or null.</summary>
    public string? LlmnrError { get; private set; }

    /// <summary>The error if NetBIOS Name Service failed to start, or null.</summary>
    public string? NetBiosError { get; private set; }

    /// <summary>
    /// Dispatches a discovery announcement to all loaded scripts that override <see cref="IDnsScript.OnDiscoveryAsync"/>.
    /// </summary>
    public Task DispatchDiscoveryAsync(DnsDiscoveryEvent discoveryEvent, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(discoveryEvent);
        return _generation.DispatchDiscoveryAsync(discoveryEvent, cancellationToken);
    }

    /// <summary>
    /// Sends active mDNS DNS-SD browse queries if mDNS is running, prompting devices on the local network to announce themselves.
    /// </summary>
    public async Task ScanDiscoveryAsync(CancellationToken cancellationToken = default)
    {
        MdnsServer? mdns = _mdns;
        if (mdns is null) return;
        foreach (string service in MdnsBrowseServices)
        {
            DnsMessage query = DnsMessage.CreateQuery(service, DnsRecordType.PTR);
            query.Id = 0;
            query.RecursionDesired = false;
            await mdns.AnnounceAsync(query.ToArray(), cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task ApplyDiscoveryListenersAsync(CancellationToken cancellationToken)
    {
        bool mdnsWanted = _config.GetBoolean(DnsConfigKeys.MdnsEnabled, false);
        bool llmnrWanted = _config.GetBoolean(DnsConfigKeys.LlmnrEnabled, false);
        bool netbiosWanted = _config.GetBoolean(DnsConfigKeys.NetBiosEnabled, false);

        if (mdnsWanted && _mdns is null) StartMdns();
        else if (!mdnsWanted && _mdns is not null) await StopMdnsAsync().ConfigureAwait(false);
        else if (!mdnsWanted) MdnsError = null;

        if (llmnrWanted && _llmnr is null) StartLlmnr();
        else if (!llmnrWanted && _llmnr is not null) await StopLlmnrAsync().ConfigureAwait(false);
        else if (!llmnrWanted) LlmnrError = null;

        if (netbiosWanted && _netbios is null) StartNetBios();
        else if (!netbiosWanted && _netbios is not null) await StopNetBiosAsync().ConfigureAwait(false);
        else if (!netbiosWanted) NetBiosError = null;
    }

    private async Task StopDiscoveryListenersAsync()
    {
        await StopMdnsAsync().ConfigureAwait(false);
        await StopLlmnrAsync().ConfigureAwait(false);
        await StopNetBiosAsync().ConfigureAwait(false);
    }

    private void StartMdns()
    {
        MdnsError = null;
        try
        {
            var options = new MdnsServerOptions
            {
                OnError = e => _logger.LogWarning("mDNS listener: {Error}", e.Message),
                ResponseObserver = (remote, packet) => ObserveDnsDiscoveryPacket(DnsDiscoveryProtocol.Mdns, remote, packet),
            };
            var server = new MdnsServer((IDnsRequestHandler)this, options);
            server.Start();
            _mdns = server;
            _logger.LogInformation("mDNS listener started: {Endpoints}", string.Join(", ", server.LocalEndPoints));

            var browseCts = CancellationTokenSource.CreateLinkedTokenSource(_stop.Token);
            _mdnsBrowseCts = browseCts;
            _mdnsBrowseTask = Task.Run(() => MdnsBrowseLoopAsync(browseCts.Token));
        }
        catch (Exception e) when (e is SocketException or InvalidOperationException or UnauthorizedAccessException)
        {
            MdnsError = e.InnerException?.Message ?? e.Message;
            _logger.LogError("mDNS listener did not start: {Reason}", MdnsError);
        }
    }

    private async Task StopMdnsAsync()
    {
        CancellationTokenSource? browseCts = Interlocked.Exchange(ref _mdnsBrowseCts, null);
        Task? browseTask = Interlocked.Exchange(ref _mdnsBrowseTask, null);
        if (browseCts is not null)
        {
            await browseCts.CancelAsync().ConfigureAwait(false);
            if (browseTask is not null)
            {
                try { await browseTask.ConfigureAwait(false); }
                catch (OperationCanceledException) { }
            }
            browseCts.Dispose();
        }
        MdnsServer? mdns = Interlocked.Exchange(ref _mdns, null);
        if (mdns is not null) await mdns.DisposeAsync().ConfigureAwait(false);
        MdnsError = null;
    }

    private async Task MdnsBrowseLoopAsync(CancellationToken cancellationToken)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(2), cancellationToken).ConfigureAwait(false);
            // The interval has a minimum of 10 seconds and no upper limit. 0 (passive only) looks at the setting every 30 seconds.
            // The wait reads the setting again at each step, so a shorter value applies during a long wait.
            Func<TimeSpan> wait = () =>
            {
                int configured = _config.GetInt32(DnsConfigKeys.DiscoveryBrowseSeconds, DnsConfigKeys.DefaultDiscoveryBrowseSeconds);
                return TimeSpan.FromSeconds(configured > 0 ? Math.Max(configured, 10) : 30);
            };
            while (!cancellationToken.IsCancellationRequested)
            {
                int seconds = _config.GetInt32(DnsConfigKeys.DiscoveryBrowseSeconds, DnsConfigKeys.DefaultDiscoveryBrowseSeconds);
                if (seconds > 0)
                {
                    try { await ScanDiscoveryAsync(cancellationToken).ConfigureAwait(false); }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { break; }
                    catch (Exception e) { _logger.LogDebug("mDNS browse: {Reason}", e.Message); }
                }
                await LongWait.DelayAsync(wait, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { }
    }

    private void StartLlmnr()
    {
        LlmnrError = null;
        try
        {
            var options = new LlmnrServerOptions
            {
                ErrorHandler = (e, where) => _logger.LogWarning("LLMNR listener ({Where}): {Error}", where, e.Message),
                ResponseObserver = (remote, packet) => ObserveDnsDiscoveryPacket(DnsDiscoveryProtocol.Llmnr, remote, packet),
            };
            var server = new LlmnrServer(new LlmnrDnsHandlerAdapter(this), options);
            server.Start();
            _llmnr = server;
            _logger.LogInformation("LLMNR listener started: {Endpoints}", string.Join(", ", server.LocalEndPoints));
        }
        catch (Exception e) when (e is SocketException or InvalidOperationException or UnauthorizedAccessException)
        {
            LlmnrError = e.InnerException?.Message ?? e.Message;
            _logger.LogError("LLMNR listener did not start: {Reason}", LlmnrError);
        }
    }

    private async Task StopLlmnrAsync()
    {
        LlmnrServer? llmnr = Interlocked.Exchange(ref _llmnr, null);
        if (llmnr is not null) await llmnr.DisposeAsync().ConfigureAwait(false);
        LlmnrError = null;
    }

    private void StartNetBios()
    {
        NetBiosError = null;
        try
        {
            var server = new NetBiosServer(new NetBiosDiscoveryHandler(this), new NetBiosServerOptions());
            server.Start();
            _netbios = server;
            _logger.LogInformation("NetBIOS Name Service listener started: {Endpoint}", server.LocalEndPoint);
        }
        catch (Exception e) when (e is SocketException or InvalidOperationException or UnauthorizedAccessException)
        {
            NetBiosError = e.InnerException?.Message ?? e.Message;
            _logger.LogError("NetBIOS Name Service listener did not start: {Reason}", NetBiosError);
        }
    }

    private async Task StopNetBiosAsync()
    {
        NetBiosServer? netbios = Interlocked.Exchange(ref _netbios, null);
        if (netbios is not null) await netbios.DisposeAsync().ConfigureAwait(false);
        NetBiosError = null;
    }

    private void ObserveDnsDiscoveryPacket(DnsDiscoveryProtocol protocol, NetEndPoint source, ReadOnlyMemory<byte> packet)
    {
        if (_generation.DiscoveryChain.Length == 0) return;
        if (!DnsMessage.TryParse(packet.Span, out DnsMessage? message) || message is null) return;
        if (message.ResponseCode != DnsResponseCode.NoError) return;

        List<DnsDiscoveryEvent>? events = null;
        ExtractDnsDiscoveryRecords(protocol, source, message.Answers, ref events);
        ExtractDnsDiscoveryRecords(protocol, source, message.Additionals, ref events);
        if (events is null || events.Count == 0) return;

        _ = DispatchDiscoveryBatchAsync(events);
    }

    internal static void ExtractDnsDiscoveryRecords(DnsDiscoveryProtocol protocol, NetEndPoint source, IReadOnlyList<DnsRecord> records, ref List<DnsDiscoveryEvent>? events)
    {
        foreach (DnsRecord record in records)
        {
            // Ignore records outside class IN (masking off the RFC 6762 cache-flush bit 0x8000).
            if (((ushort)record.Class & 0x7FFF) != (ushort)DnsClass.IN) continue;

            string owner = record.Name.ToString(trailingDot: false);
            if (record.Data is ARecordData a4)
            {
                if (IsHostRecordName(owner) && IsUsableDiscoveryAddress(a4.Address))
                    (events ??= []).Add(new DnsDiscoveryEvent(protocol, owner, a4.Address, record.Ttl, source, IsRemoval: record.Ttl == 0));
            }
            else if (record.Data is AaaaRecordData a6)
            {
                if (IsHostRecordName(owner) && IsUsableDiscoveryAddress(a6.Address))
                    (events ??= []).Add(new DnsDiscoveryEvent(protocol, owner, a6.Address, record.Ttl, source, IsRemoval: record.Ttl == 0));
            }
            else if (record.Type == DnsRecordType.PTR && record.Data is NameRecordData ptr && TryParseReverseAddress(owner, out IPAddress? ptrAddress) && IsUsableDiscoveryAddress(ptrAddress))
            {
                string target = ptr.Target.ToString(trailingDot: false);
                if (IsHostRecordName(target))
                    (events ??= []).Add(new DnsDiscoveryEvent(protocol, target, ptrAddress, record.Ttl, source, IsRemoval: record.Ttl == 0));
            }
        }
    }

    private void ObserveNetBiosMessage(NetEndPoint source, NetBiosMessage message)
    {
        if (_generation.DiscoveryChain.Length == 0) return;
        NetBiosOpcode opcode = message.Header.Opcode;
        bool isAnnouncement = opcode is NetBiosOpcode.Registration or NetBiosOpcode.MultiHomedRegistration or NetBiosOpcode.Refresh or NetBiosOpcode.Release
            || (message.Header.IsResponse && opcode == NetBiosOpcode.Query && message.Header.ResponseCode == NetBiosResponseCode.NoError);
        if (!isAnnouncement) return;

        bool isRelease = opcode == NetBiosOpcode.Release;
        List<DnsDiscoveryEvent>? events = null;
        ExtractNetBiosRecords(source, message.Answers, isRelease, ref events);
        ExtractNetBiosRecords(source, message.Additional, isRelease, ref events);
        if (events is null || events.Count == 0) return;

        _ = DispatchDiscoveryBatchAsync(events);
    }

    internal static void ExtractNetBiosRecords(NetEndPoint source, IReadOnlyList<NetBiosResourceRecord> records, bool isRelease, ref List<DnsDiscoveryEvent>? events)
    {
        foreach (NetBiosResourceRecord record in records)
        {
            if (record.Type != NetBiosRecordType.NB || record.Addresses is null || record.Name.IsWildcard) continue;
            // Only Workstation (0x00) and File Server (0x20) unique host names.
            if (record.Name.Suffix is not (NetBiosSuffix.Workstation or NetBiosSuffix.FileServer)) continue;
            string hostName = record.Name.Name.Trim();
            if (hostName.Length == 0 || hostName.StartsWith('_')) continue;

            foreach (NetBiosAddressEntry entry in record.Addresses)
            {
                if (entry.IsGroup) continue;
                IPAddress ip = entry.Address;
                if (!IsUsableDiscoveryAddress(ip)) continue;
                (events ??= []).Add(new DnsDiscoveryEvent(DnsDiscoveryProtocol.NetBios, hostName, ip, record.Ttl, source, IsRemoval: isRelease || record.Ttl == 0));
            }
        }
    }

    private async Task DispatchDiscoveryBatchAsync(List<DnsDiscoveryEvent> events)
    {
        CancellationToken ct = _stop.Token;
        foreach (DnsDiscoveryEvent ev in events)
        {
            if (ct.IsCancellationRequested) break;
            try
            {
                await _generation.DispatchDiscoveryAsync(ev, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception e)
            {
                _logger.LogDebug("Discovery dispatch error: {Reason}", e.Message);
            }
        }
    }

    private static bool IsHostRecordName(string name)
    {
        if (name.Length == 0 || name.StartsWith('_')) return false;
        if (name.EndsWith(".in-addr.arpa", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".ip6.arpa", StringComparison.OrdinalIgnoreCase)) return false;
        // Skip DNS-SD service instance labels like "My Printer._ipp._tcp.local"
        if (name.Contains("._tcp.", StringComparison.OrdinalIgnoreCase) || name.Contains("._udp.", StringComparison.OrdinalIgnoreCase)) return false;
        return true;
    }

    internal static bool IsUsableDiscoveryAddress(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        if (IPAddress.IsLoopback(address) || address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any)) return false;
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<byte> b = stackalloc byte[4];
            address.TryWriteBytes(b, out _);
            // Skip 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16 (APIPA), 224.0.0.0/4 (multicast/reserved)
            if (b[0] is 0 or 127 || (b[0] == 169 && b[1] == 254) || b[0] >= 224) return false;
            return true;
        }
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.IsIPv6LinkLocal || address.IsIPv6Multicast || address.IsIPv6SiteLocal) return false;
            return true;
        }
        return false;
    }

    internal static bool TryParseReverseAddress(string name, out IPAddress address)
    {
        address = IPAddress.None;
        ReadOnlySpan<char> span = name.AsSpan().Trim().TrimEnd('.');
        const string V4 = ".in-addr.arpa";
        const string V6 = ".ip6.arpa";
        if (span.EndsWith(V4, StringComparison.OrdinalIgnoreCase))
        {
            ReadOnlySpan<char> body = span[..^V4.Length];
            Span<byte> bytes = stackalloc byte[4];
            int count = 0;
            int start = 0;
            for (int i = 0; i <= body.Length; i++)
            {
                if (i < body.Length && body[i] != '.') continue;
                if (count >= 4) return false;
                if (!byte.TryParse(body[start..i], NumberStyles.None, CultureInfo.InvariantCulture, out bytes[3 - count])) return false;
                count++;
                start = i + 1;
            }
            if (count != 4) return false;
            address = new IPAddress(bytes);
            return true;
        }
        if (span.EndsWith(V6, StringComparison.OrdinalIgnoreCase))
        {
            ReadOnlySpan<char> body = span[..^V6.Length];
            // Exactly 32 single-hex labels separated by 31 dots => 63 characters.
            if (body.Length != 63) return false;
            Span<byte> bytes = stackalloc byte[16];
            for (int i = 0; i < 16; i++)
            {
                int pos = (15 - i) * 4;
                if ((pos > 0 && body[pos - 1] != '.') || body[pos + 1] != '.') return false;
                int lo = Hex(body[pos]), hi = Hex(body[pos + 2]);
                if (lo < 0 || hi < 0) return false;
                bytes[i] = (byte)((hi << 4) | lo);
            }
            address = new IPAddress(bytes);
            return true;
        }
        return false;

        static int Hex(char c) => c switch
        {
            >= '0' and <= '9' => c - '0',
            >= 'a' and <= 'f' => c - 'a' + 10,
            >= 'A' and <= 'F' => c - 'A' + 10,
            _ => -1,
        };
    }

    /// <summary>Adapts <see cref="ModularDnsServer"/> to answer LLMNR queries only when a positive answer exists (RFC 4795).</summary>
    private sealed class LlmnrDnsHandlerAdapter(ModularDnsServer server) : ILlmnrRequestHandler
    {
        public async ValueTask<int> HandleAsync(LlmnrRequestContext context, Memory<byte> request, Memory<byte> response, CancellationToken cancellationToken)
        {
            var dnsContext = DnsRequestContext.Create(context.RemoteEndPoint, context.LocalEndPoint, context.Protocol);
            int written = await server.HandleAsync(dnsContext, request, response, cancellationToken).ConfigureAwait(false);
            if (written < DnsHeader.Size) return 0;

            Span<byte> outSpan = response.Span[..written];
            ushort rawFlags = BinaryPrimitives.ReadUInt16BigEndian(outSpan[2..]);
            var rcode = (DnsResponseCode)(rawFlags & 0x0F);
            ushort anCount = BinaryPrimitives.ReadUInt16BigEndian(outSpan[6..]);
            if (rcode != DnsResponseCode.NoError || anCount == 0) return 0;

            // Format LLMNR response flags: QR=1, Opcode=0, C=0, TC=0, T=0, RCODE=0.
            var header = new LlmnrHeader { Id = context.Header.Id, IsResponse = true, ResponseCode = DnsResponseCode.NoError };
            BinaryPrimitives.WriteUInt16BigEndian(outSpan[2..], header.RawFlags);
            return written;
        }
    }

    /// <summary>Observes NetBIOS Name Service registrations, refreshes, releases, and query responses for host discovery.</summary>
    private sealed class NetBiosDiscoveryHandler(ModularDnsServer server) : NetBiosMessageHandler
    {
        protected override ValueTask<NetBiosMessage?> HandleAsync(NetBiosRequestContext context, NetBiosMessage request, CancellationToken cancellationToken)
        {
            server.ObserveNetBiosMessage(new NetEndPoint(context.RemoteEndPoint), request);
            return ValueTask.FromResult<NetBiosMessage?>(null);
        }
    }
}
