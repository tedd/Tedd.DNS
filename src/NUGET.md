# Tedd.DNS libraries

DNS client and DNS server libraries for .NET 10. They are made for very high request volumes: asynchronous, pooled, and
without allocation on the request path when you supply the buffers.

These packages are **libraries for your own programs**. The ready-made DNS server with a web interface is a separate
product in the same repository. See the [project site](https://tedd.no/Tedd.DNS/) for both.

| Package | Content |
|---|---|
| `Tedd.DNS.Client` | Client for UDP, TCP, and DNS over TLS. Multi-server upstream strategies (failover, round-robin, parallel) with per-server latency metrics, response caching with keep-fresh/refresh-ahead/grace period, DNSSEC validation, and a recursive resolver. |
| `Tedd.DNS.Client.Doh` | DNS over HTTPS (RFC 8484) transport for the client. |
| `Tedd.DNS.Client.Mdns` | Multicast DNS (RFC 6762) and DNS-SD (RFC 6763) client and passive listener. |
| `Tedd.DNS.Server` | Server for UDP, TCP, and DNS over TLS. Binds to one or many addresses or interfaces. |
| `Tedd.DNS.Server.Doh` | DNS over HTTPS endpoint for ASP.NET Core, and a standalone host. |
| `Tedd.DNS.Server.Mdns` | Multicast DNS (RFC 6762) and DNS-SD (RFC 6763) responder/server with announcements and goodbyes. |
| `Tedd.DNS.ZoneFiles` | Reader for zone files in BIND format, from text or from disk, with change detection for lists of files and directories. |
| `Tedd.DNS.Llmnr` | Low-level, high-performance LLMNR (RFC 4795) client and server for link-local multicast name resolution over IPv4/IPv6 UDP and TCP. |
| `Tedd.DNS.NetBios` | High-performance asynchronous NetBIOS Name Service (NBNS / NBSTAT, RFC 1001/1002) client and server library. |
| `Tedd.DNS.Core` | The wire format: message reader and writer, all record types, EDNS(0), and DNSSEC primitives. The other packages bring it in. |

The packages use only .NET and ASP.NET Core. They have no other dependencies.

## Client

```
dotnet add package Tedd.DNS.Client
```

```csharp
using System.Net;
using Tedd.DNS;
using Tedd.DNS.Client;

await using var client = new DnsClient("1.1.1.1", "8.8.8.8");

// Addresses of a host: A and AAAA in parallel, CNAME records followed.
IPAddress[] addresses = await client.ResolveAsync("example.com");
foreach (IPAddress address in addresses) Console.WriteLine(address);

// Any record type, with all sections of the response.
DnsMessage response = await client.QueryAsync("example.com", DnsRecordType.MX);
foreach (DnsRecord record in response.Answers) Console.WriteLine(record);
```

### Bring your own buffer

`IDnsClient` has one method. You own the query memory and the response memory.

```csharp
byte[] query = new byte[DnsQuery.MaxLength];
byte[] response = new byte[4096];

int queryLength = DnsQuery.Write(query, DnsName.Parse("example.com"), DnsRecordType.A);
int length = await client.QueryAsync(query.AsMemory(0, queryLength), response);

// Or rent the response from the shared array pool. Dispose returns the memory.
using DnsResponseLease lease = await client.QueryLeasedAsync(query.AsMemory(0, queryLength));
```

`DnsMessageReader` reads a response without allocation. `DnsMessage.Parse` gives the object model.

### Transports, cache, and DNSSEC

```csharp
// DNS over TLS first, DNS over HTTPS as the fallback, and a response cache in front of both.
await using var client = new CachingDnsClient(new FailoverDnsClient(
    new DnsClient("tls://1.1.1.1#cloudflare-dns.com"),
    new DohDnsClient("https://cloudflare-dns.com/dns-query")));   // package Tedd.DNS.Client.Doh

var validator = new DnssecValidator(client);
DnssecResult result = await validator.QueryAsync("ietf.org", DnsRecordType.A);
Console.WriteLine(result.Status);   // Secure, Insecure, Indeterminate, or Bogus
```

### DNS over HTTPS with HTTP/2 and HTTP/3

`DohDnsClient` uses HTTP/2 by default. For HTTP/3, set the version 3.0. With the default policy
`RequestVersionOrLower`, the client starts with HTTP/2 and changes to HTTP/3 when the server announces it in the
header `Alt-Svc`. If the HTTP/3 connection is refused, the query goes again over HTTP/2; if a firewall drops UDP
silently, the queries of the first seconds can time out before the client goes back to HTTP/2. With
`RequestVersionExact` it uses HTTP/3 only.

```csharp
await using var doh = new DohDnsClient(new DohClientOptions
{
    Endpoint = new Uri("https://cloudflare-dns.com/dns-query"),
    HttpVersion = HttpVersion.Version30,
});
```

HTTP/3 needs QUIC: Windows 11 or Windows Server 2022 and later, or the native library `libmsquic` on Linux and macOS.
`DohDnsClient.IsHttp3Supported` and `DohServer.IsHttp3Supported` tell if this system has it. The packages add no
NuGet dependency for it. With `BootstrapAddress`, the client uses HTTP/2 at most. A trimmed or native AOT
application (`PublishTrimmed` or `PublishAot`) has no HTTP/3 in .NET 10 unless its project sets
`<Http3Support>true</Http3Support>`.

## Server

```
dotnet add package Tedd.DNS.Server
```

```csharp
using System.Net;
using Tedd.DNS;
using Tedd.DNS.Server;

var handler = new DelegateDnsHandler(request =>
{
    DnsMessage response = DnsMessage.CreateResponse(request);
    DnsQuestion question = request.Questions[0];
    if (question.Name == "hello.test" && question.Type == DnsRecordType.A)
        response.AddAnswer(IPAddress.Parse("192.0.2.10"), ttl: 60);
    else
        response.ResponseCode = DnsResponseCode.NameError;
    return response;
});

// UDP and TCP on 127.0.0.1 and ::1. Port 53 needs administrator or root rights on most systems.
await using var server = new DnsServer(handler, DnsListenEndpoint.Loopback(5335));
server.Start();
```

A handler that returns `null` sends no response. A request that is not a well-formed DNS message gets the response
FORMERR. To change that, set `OnMalformedRequest`, or override `HandleMalformedAsync` in a class that derives from
`DnsMessageHandler`. The return value is the response length, and 0 sends no response:

```csharp
var quiet = new DelegateDnsHandler(Answer) { OnMalformedRequest = (context, request, response) => 0 };
```

For the highest volume, implement `IDnsRequestHandler`. It gets the request and the response as `Memory<byte>`, and a
forwarder then needs no copy:

```csharp
sealed class Forwarder(IDnsClient upstream) : IDnsRequestHandler
{
    public async ValueTask<int> HandleAsync(DnsRequestContext context, Memory<byte> request,
        Memory<byte> response, CancellationToken cancellationToken)
    {
        try
        {
            return await upstream.ForwardAsync(request, response, cancellationToken);
        }
        catch (DnsClientException)
        {
            return DnsResponses.WriteEmpty(request.Span, response.Span, DnsResponseCode.ServerFailure);
        }
    }
}
```

Listen endpoints accept text: `"*:53"`, `"192.0.2.1"`, `"[::1]:5335"`, `"if:eth0"`, and `"tls://*:853"` with a
certificate. `DnsCertificate` creates a self-signed certificate or loads PKCS #12 and PEM files.

DNS over HTTPS (package `Tedd.DNS.Server.Doh`) serves the same handler at `/dns-query`, over HTTP/1.1, HTTP/2 and,
if selected, HTTP/3 on the same port number over UDP. Without QUIC support or without a certificate, the server leaves
HTTP/3 out; `DohServer.Protocols` and `DohServer.Http3Unavailable` tell it.

```csharp
var options = new DohServerOptions
{
    Certificate = DnsCertificate.CreateSelfSigned("dns.example"),
    Protocols = HttpProtocols.Http1AndHttp2AndHttp3,
};
options.Endpoints.Add(new IPEndPoint(IPAddress.IPv6Any, 443));   // [::] takes IPv4 and IPv6
await using var doh = new DohServer(handler, options);
await doh.StartAsync();
```

`app.MapDnsOverHttps("/dns-query", handler)` adds the endpoint to an ASP.NET Core application instead.

## Multicast DNS (mDNS / DNS-SD)

```
dotnet add package Tedd.DNS.Client.Mdns
dotnet add package Tedd.DNS.Server.Mdns
```

`MdnsClient` implements `IDnsClient` and supports both zero-allocation buffer queries, multi-responder browsing, and
allocation-free passive packet observation. `MdnsServer` and `MdnsRecordResponder` advertise hosts and DNS-SD services
with RFC 6762 cache-flush bits, Known-Answer Suppression, unicast/multicast reply routing, announcements, and TTL=0
goodbye packets.

```csharp
using System.Net;
using Tedd.DNS.Client;
using Tedd.DNS.Client.Mdns;
using Tedd.DNS.Server.Mdns;

var responder = new MdnsRecordResponder();
responder.AddHost("nas.local", IPAddress.Parse("192.168.1.10"));
responder.AddService(new MdnsServiceDefinition
{
    InstanceName = "NAS Web",
    ServiceType = "_http._tcp.local",
    HostName = "nas.local",
    Port = 8080,
    Addresses = [IPAddress.Parse("192.168.1.10")],
    TxtRecords = ["path=/"],
});

await using var server = new MdnsServer(responder);
server.Start();
await server.AnnounceAsync(responder);

await using var client = new MdnsClient();
IPAddress[] addresses = await client.ResolveAsync("nas.local");
IReadOnlyList<MdnsServiceInstance> services = await client.BrowseServicesAsync("_http._tcp.local");
```

## Zone files

```
dotnet add package Tedd.DNS.ZoneFiles
```

The reader knows the master file format of RFC 1035 as BIND reads it: `$ORIGIN`, `$TTL`, `$GENERATE`, `$INCLUDE`
(for files on disk), `@`, relative names, parentheses, comments, and times such as `1h` or `2w`. An error does not
throw: each entry with an error is reported with its line number, and the other entries are read.

```csharp
using Tedd.DNS;
using Tedd.DNS.ZoneFiles;

// One zone file. Without a zone name, the file gives it ($ORIGIN or the SOA record), else the file name "<zone>.zone".
DnsZoneFile zone = DnsZoneFile.Load("/etc/bind/db.example.com", DnsName.Parse("example.com"));
if (!zone.Success)
    foreach (DnsZoneFileError error in zone.Errors) Console.WriteLine(error); // "Line 12: ..."
foreach (DnsRecord record in zone.Records) Console.WriteLine(record);

// A list of paths: files, "zone=path", and directories of *.zone files. The first file of a zone wins.
DnsZoneFileSet set = DnsZoneFileSet.Load("/srv/zones\nexample.net=/etc/bind/db.example.net");
// Later: a different signature means that a file was added, changed, or removed.
if (set.ReadSignature() != set.Signature) set = DnsZoneFileSet.Load("/srv/zones\nexample.net=/etc/bind/db.example.net");
```

`DnsZoneFile.Parse` reads a text without the rules of a zone; `DnsZoneFile.ParseZone` also requires one SOA record at
the zone name.

## LLMNR (RFC 4795)

```
dotnet add package Tedd.DNS.Llmnr
```

```csharp
using System.Net;
using Tedd.DNS.Llmnr;

// Respond to LLMNR queries on 224.0.0.252:5355 and [ff02::1:3]:5355 (including automatic PTR reverse lookups).
var hosts = new LlmnrHostHandler()
    .AddHost("nas", [IPAddress.Parse("192.168.1.10"), IPAddress.Parse("fd00::10")]);
await using var server = new LlmnrServer(hosts);
server.Start();

// Resolve hosts on the local link.
await using var client = new LlmnrClient();
IPAddress[] addresses = await client.ResolveAsync("nas");
string[] names = await client.ResolveReverseAsync(IPAddress.Parse("192.168.1.10"));
```

## NetBIOS Name Service (NBNS / NBSTAT, RFC 1001/1002)

```
dotnet add package Tedd.DNS.NetBios
```

```csharp
using System.Net;
using Tedd.DNS.NetBios;

// Respond to NBNS queries, NBSTAT node status requests, and dynamic registrations.
var table = new InMemoryNetBiosNameTable { UnitId = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55] };
table.Register("NAS", IPAddress.Parse("192.168.1.10"), NetBiosSuffix.FileServer);
await using var server = new NetBiosServer(table, new IPEndPoint(IPAddress.Loopback, 1137));
server.Start();

// Resolve NetBIOS names or query node status (nbtstat -A).
await using var client = new NetBiosClient(server.LocalEndPoint!);
NetBiosQueryResult res = await client.QueryNameAsync("NAS", NetBiosSuffix.FileServer);
NetBiosNodeStatus? status = await client.QueryNodeStatusAsync(IPAddress.Loopback, server.LocalEndPoint!.Port);
```

## Limits

- The target framework is .NET 10.
- DNSSEC validation supports RSA and ECDSA algorithms. Ed25519 and Ed448 are not supported.

## Links

- [Project site with more samples](https://tedd.no/Tedd.DNS/)
- [Source code](https://github.com/tedd/Tedd.DNS)
- [The Tedd.DNS server and its installation](https://github.com/tedd/Tedd.DNS/blob/main/INSTALL.md)
