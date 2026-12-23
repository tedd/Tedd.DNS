# Tedd.DNS

[![Build and test](https://github.com/tedd/Tedd.DNS/actions/workflows/nuget-publish.yml/badge.svg?branch=main)](https://github.com/tedd/Tedd.DNS/actions/workflows/nuget-publish.yml)
[![Docker image check](https://github.com/tedd/Tedd.DNS/actions/workflows/docker.yml/badge.svg?branch=main)](https://github.com/tedd/Tedd.DNS/actions/workflows/docker.yml)
[![NuGet](https://img.shields.io/nuget/v/Tedd.DNS.Client?logo=nuget&label=Tedd.DNS.Client)](https://www.nuget.org/packages/Tedd.DNS.Client)
[![NuGet](https://img.shields.io/nuget/v/Tedd.DNS.Server?logo=nuget&label=Tedd.DNS.Server)](https://www.nuget.org/packages/Tedd.DNS.Server)

DNS for .NET 10. This repository contains **two distinct things**:

| | 1. The libraries | 2. The server |
|---|---|---|
| **What it is** | NuGet packages for your own .NET programs | A complete DNS server product with a web interface |
| **For whom** | Developers who need DNS lookups or their own DNS server in code | Administrators of a home, office, or cluster network |
| **You get it as** | `dotnet add package Tedd.DNS.Client` or `Tedd.DNS.Server` | A program for Windows, a Docker image, or a Kubernetes workload |
| **Start here** | [Libraries](#1-the-libraries) | [Server](#2-the-server), then [INSTALL.md](INSTALL.md) |

The server is built on the libraries. You do not need the server to use the libraries, and you do not write code to use
the server.

> **A note on names.** `Tedd.DNS.Server` is a *library package*: the building block for a DNS server in your code.
> "The Tedd.DNS server" in this text is the *product*: the projects `Tedd.DNS.Web` and `Tedd.DNS.ModularServer.Host`.

![The dashboard of the Tedd.DNS server](site/assets/screenshots/dashboard-dark.png)

Project site with more samples: <https://tedd.no/Tedd.DNS/>

---

## 1. The libraries

Asynchronous DNS client and server libraries for very high request volumes. The request path uses pooled buffers and
allocates nothing in the steady state when you supply the memory. A simple object API is there for all other cases.

| Package | Content |
|---|---|
| `Tedd.DNS.Client` | Client for UDP, TCP, and DNS over TLS. Multi-server upstream strategies (failover, round-robin, parallel) with per-server latency metrics, a response cache with keep-fresh/refresh-ahead/grace period, DNSSEC validation, and a recursive resolver that starts at the root servers. |
| `Tedd.DNS.Client.Doh` | DNS over HTTPS (RFC 8484) transport for the client, over HTTP/1.1, HTTP/2, or HTTP/3. |
| `Tedd.DNS.Client.Mdns` | Multicast DNS (RFC 6762) and DNS-SD (RFC 6763) client and passive listener. |
| `Tedd.DNS.Server` | Server for UDP, TCP, and DNS over TLS. Binds to one or many addresses or interfaces. |
| `Tedd.DNS.Server.Doh` | DNS over HTTPS endpoint for ASP.NET Core, and a standalone host with HTTP/3 over QUIC. |
| `Tedd.DNS.Server.Mdns` | Multicast DNS (RFC 6762) and DNS-SD (RFC 6763) responder/server with announcements and goodbyes. |
| `Tedd.DNS.ZoneFiles` | Reader for zone files in BIND format: `$ORIGIN`, `$TTL`, `$GENERATE`, `$INCLUDE`, and lists of files and directories on disk with change detection. |
| `Tedd.DNS.Llmnr` | Link-Local Multicast Name Resolution (RFC 4795) client and server over IPv4/IPv6 UDP and TCP. |
| `Tedd.DNS.NetBios` | Asynchronous NetBIOS Name Service (NBNS / NBSTAT, RFC 1001/1002) client and server. |
| `Tedd.DNS.Core` | The wire format: reader and writer, all record types, EDNS(0), and DNSSEC primitives. The others bring it in. |

- IPv4 and IPv6, Windows and Linux.
- All record types of the IANA registry, with typed data for the common ones and a generic form for the others.
- No dependencies outside .NET and ASP.NET Core.
- Two API levels with the same interface for all transports: "bring your own buffer" and "give me the data".

The packages are on nuget.org. A new `<Version>` on the `deploy` branch publishes them.

### Look up names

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

Bring your own buffer:

```csharp
byte[] query = new byte[DnsQuery.MaxLength];
byte[] response = new byte[4096];

int queryLength = DnsQuery.Write(query, DnsName.Parse("example.com"), DnsRecordType.A);
int length = await client.QueryAsync(query.AsMemory(0, queryLength), response);

// Or rent the response from the shared array pool. Dispose returns the memory.
using DnsResponseLease lease = await client.QueryLeasedAsync(query.AsMemory(0, queryLength));
```

Encrypted transports, a cache, and DNSSEC:

```csharp
// DNS over TLS first, DNS over HTTPS as the fallback, and a response cache in front of both.
await using var client = new CachingDnsClient(new FailoverDnsClient(
    new DnsClient("tls://1.1.1.1#cloudflare-dns.com"),
    new DohDnsClient("https://cloudflare-dns.com/dns-query")));   // package Tedd.DNS.Client.Doh

var validator = new DnssecValidator(client);
DnssecResult result = await validator.QueryAsync("ietf.org", DnsRecordType.A);
Console.WriteLine(result.Status);   // Secure, Insecure, Indeterminate, or Bogus
```

Resolve from the root servers, without an upstream resolver:

```csharp
// Starts at the 13 root servers of IANA, follows the delegations, and keeps a cache for each zone.
// QNAME minimisation (RFC 9156): a root server sees only "com" of "www.example.com".
var resolver = new RecursiveDnsClient();
IPAddress[] addresses = await resolver.ResolveAsync("www.example.com");
```

### Answer requests in your own program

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

For the highest volume, implement `IDnsRequestHandler`. It gets the request and the response as `Memory<byte>`, so a
forwarder needs no copy:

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

[`src/Tedd.DNS.SimpleDnsServer`](src/Tedd.DNS.SimpleDnsServer) is a complete sample: a forwarding server with a cache,
local records, DNS over TLS, and DNS over HTTPS in two small files.

---

## 2. The server

A DNS server for a network, in the style of Pi-hole: it answers the DNS requests of your devices, blocks the names on
your lists, and shows what happens. Its logic is a set of C# scripts that you can read, turn off, copy, and extend.

| | |
|---|---|
| ![Query log](site/assets/screenshots/query-log-dark.png) | ![Script editor](site/assets/screenshots/scripts-dark.png) |
| ![Block lists with detected syntax](site/assets/screenshots/lists-dark.png) | ![Blocking settings](site/assets/screenshots/settings-blocking-dark.png) |
| ![Local DNS records](site/assets/screenshots/local-dns-dark.png) | ![Zone files](site/assets/screenshots/zones-dark.png) |
| ![Resolution from the root servers](site/assets/screenshots/settings-resolution-dark.png) | ![Cache with grace period and quick reply](site/assets/screenshots/settings-cache-dark.png) |
| ![DNS over HTTPS with HTTP/3](site/assets/screenshots/settings-doh-dark.png) | ![Cache flush](site/assets/screenshots/cache-flush-dark.png) |
| ![AI access (MCP)](site/assets/screenshots/mcp-dark.png) | ![Pi-hole teleporter import](site/assets/screenshots/backup-teleporter-dark.png) |
| ![Dashboard, light theme](site/assets/screenshots/dashboard-light.png) | |

- **Blocking.** Block lists and allow lists from the internet or from files, with domains, wildcard patterns, or regular
  expressions as entries. The server reads hosts files, filter lists (Adblock Plus, AdGuard), one entry for each line,
  or a custom regular expression; it detects the syntax from the first 1000 lines, or you select it. Lists are stored as
  compact UTF-8 bytes and wildcard lists compile to a zero-allocation `WildcardSet` (SwissTable exact index, compressed
  radix trees, and n-gram prefiltering). The add dialog takes many addresses, one for each line, and can check a list
  before it is saved; the list search page supports exact, subdomain, wildcard, and regex search modes. Each list has
  its own download interval (7 days by default), and in a cluster one server downloads a list for all servers. Exact and
  regular-expression rules, groups of clients with their own rules, and a pause switch.
- **Pi-hole import.** The backup page reads a Pi-hole 6 teleporter file (zip) and adds its lists, domain rules, groups,
  and clients. The import adds and never replaces; the page shows what it adds, and what it skips, before you confirm.
- **Resolution.** Two modes. *From the root servers* (default): the server resolves each name itself, from the root
  servers down through the delegations, so that no upstream resolver sees the questions. *Upstream servers*: the server
  forwards each question to upstream resolvers over UDP, TCP, DNS over TLS, or DNS over HTTPS using a selectable
  strategy (*parallel*, which is the default, *failover*, or *round-robin*), with per-server latency metrics
  (p50/p95/p99 and error counts). The default upstream servers are those of Cloudflare, Google, and OpenDNS. The
  resolution from the root servers uses QNAME minimisation (RFC 9156), a cache for each zone, and optional DNSSEC
  validation from the IANA trust anchors. The root server list is editable. A conditional forwarding rule with the
  server `root` resolves one domain from the root servers in the upstream mode; scripts can use both ways in both
  modes.
- **Cache & emergency mode.** Answers stay in pooled chunked memory for their TTL with three freshness controls:
  *Keep fresh* proactively refreshes cached answers in the last minute before expiry; *Refresh ahead* prefetches
  frequently used names in the last 10% of their TTL; and *Grace cache* keeps expired answers (three days by default) to
  serve when upstreams fail or answer SERVFAIL (RFC 8767). *Emergency mode* preserves cached answers and delegations
  during extended upstream or internet outages. **Tools > Cache** (with a shortcut on the dashboard) flushes all answers
  or names matching a pattern such as `*.example.com` across every node of a cluster.
- **Local DNS & LAN discovery.** Records for the devices of your network with automatic reverse lookup (PTR) support
  and zone-file import and export. Optional passive and active discovery over **mDNS**, **LLMNR**, and **NetBIOS Name
  Service** automatically publishes forward and reverse DNS for discovered LAN hosts.
- **Zones.** Zone files in BIND format, which you upload or write in the browser, or which the server reads from
  paths on its disk at start-up and again when a file changes. Backed by chunked unmanaged storage with direct
  wire-buffer responses for records, wildcards, delegations, and SOA records.
- **Dashboard and query log.** Live statistics, an advanced metrics view with per-upstream latency percentiles, search,
  and one-click allow or block from the log. Time settings accept human-readable durations such as `1h 30m` or `2d`.
- **C# scripts.** Each request runs through scripts with a request object and a response object, in the manner of
  Varnish VCL. The built-in scripts are visible and documented, but not editable; you can clone them or turn them off. The editor is
  Monaco. Scripts get a DNS client for forwarding, cached key-value tables and lists, timers, and start-up and
  synchronization events. The built-in scripts have the orders 5000 to 99000, in steps of 1000 or more, so that you
  can put your own scripts between them.
- **AI assistants (MCP).** An MCP server at `/mcp` lets an AI assistant such as Claude read the statistics and the
  query log, and an administrator's assistant can also change the configuration and write, test, and install scripts.
  See [Connect an AI assistant](#connect-an-ai-assistant-mcp).
- **Protocols.** UDP, TCP, DNS over TLS, and DNS over HTTPS (path `/dns-query`) over HTTP/1.1, HTTP/2, and HTTP/3
  (QUIC), with a certificate that the server creates or that you import. You turn DNS over HTTPS on, and select its
  addresses and HTTP versions, in the section **DNS over HTTPS** of **Settings > DNS**.
- **Users.** Administrators and users, sign-in with password, authenticator app, passkey, Google, or Microsoft Entra ID.
  A user can be restricted to the data of given client addresses.
- **Storage modules & maintenance.** All configuration and data go through one module: SQLite (default), files, SQL Server,
  MySQL or MariaDB, PostgreSQL. The program needs only the module name and its configuration string. Periodic storage
  maintenance (configurable from the web UI and MCP) compacts and trims old data, and if the storage backend is
  unavailable at startup the web interface enters degraded mode with login blocked until storage recovers.
- **Cluster.** Several servers can use one database. A change that one server stores reaches the others through
  synchronization tokens (poll interval 60 seconds by default).

### Install

Full instructions for Windows, Docker, and Kubernetes are in **[INSTALL.md](INSTALL.md)**. The short form:

**Linux with Docker: one command**

```bash
curl -fsSLO https://raw.githubusercontent.com/tedd/Tedd.DNS/deploy/deploy/docker/install.sh
sudo bash install.sh                        # one container, the data in a SQLite file
sudo bash install.sh --db mysql             # or: with a MySQL container as the store
sudo bash install.sh --db mysql-existing    # or: with the MySQL server that you already have
```

The script downloads the image `ghcr.io/tedd/tedd-dns`, makes a random setup key and random database passwords in a `.env` file, starts the
containers as a service, and prints the address of the web interface. See
[INSTALL.md](INSTALL.md#linux-one-command).

**Docker, by hand**

```bash
docker run -d --name tedd-dns --restart unless-stopped \
  -p 53:53/udp -p 53:53/tcp -p 5380:5380 -p 5381:5381 \
  -v tedd-dns-data:/data ghcr.io/tedd/tedd-dns
docker logs tedd-dns        # shows the setup key
```

Mount `/data` on permanent storage when using the default SQLite store (`/data/tedd-dns.db`, which holds all configuration,
users, certificates, scripts, lists, cache, and DNS query logs) or the `filesystem` store. No separate `/logs` volume is
needed: application logs go to `stdout`/`stderr` (`docker logs`), and DNS query logs are stored inside the data store.
See [INSTALL.md](INSTALL.md#persistent-storage-and-directories) for details (including optional read-only `/zones` mounts
and UID `1654` permissions).

For DNS over HTTPS, also publish `-p 443:443/tcp -p 443:443/udp` (UDP for HTTP/3), and turn it on in **Settings > DNS**.

**Windows** (PowerShell, with the .NET 10 SDK)

```powershell
git clone https://github.com/tedd/Tedd.DNS.git
dotnet publish Tedd.DNS/src/Tedd.DNS.Web -c Release -o C:\Tedd.DNS
cd C:\Tedd.DNS
.\Tedd.DNS.Web.exe          # shows the setup key
```

Then open `http://<server>:5380`, enter the setup key, and create the first administrator. Point the DNS setting of
your router or of your devices to the address of the server.

### Connect an AI assistant (MCP)

The web interface is also a [Model Context Protocol](https://modelcontextprotocol.io) server, at
`http://<server>:5380/mcp` (or the HTTPS port). An assistant connects with an access token:

1. Sign in, open **Account > AI access (MCP)**, and create a token. The token shows one time; copy it.
2. Give the assistant the address and the token. For Claude Code:

   ```bash
   claude mcp add --transport http tedd-dns http://<server>:5380/mcp --header "Authorization: Bearer tdns_..."
   ```

   The page shows this command and a JSON configuration for other clients, with your address in it.

What the assistant can do depends on the user and on the token:

| Token | Tools |
|---|---|
| A user (not administrator) | Server information, dashboard statistics, the query log and the client activity, only for the client addresses that the user may see. |
| Administrator, read-only | All of the above for all clients, plus: the configuration data (groups, clients, domain rules, lists, records, zones), the settings, the scripts and their state, a domain check that tells which rule or list blocks a name, DNS test queries, script compilation, and tests of the stored scripts in a sandbox. |
| Administrator, read-write | All of the above, plus: change the data and the settings, update the lists, pause blocking, test draft scripts in the sandbox, and save, turn on or off, and delete scripts. |

The server tells the assistant what it can do. The tool `get_guide` gives the data model, the script API (the source
of the script classes), the settings, and the order of the scripts. For scripts, the assistant uses this workflow:

- `check_script` compiles a script. `test_script` runs a draft in a sandbox: a separate DNS server with a copy of the
  configuration and the scripts, so the live server does not change. It shows the answers, the order of the scripts,
  and the trace lines.
- A built-in script (`builtin.*`) is read-only. To change one, `take_over_builtin` copies it to a user script at the
  same order and turns the built-in script off; `release_builtin` goes back. To add behavior, the assistant saves a
  new script at an order in front of or after a built-in script (for example 15000, between `builtin.zones` at 12000
  and `builtin.blocking` at 20000).

Important:

- **A read-write token can run code.** Scripts, and draft scripts in the test sandbox, run in the server process with
  all of its rights; the sandbox isolates the data, not the code. A read-only token cannot run code. Give read-write
  tokens only to assistants that you trust as you trust an administrator, and give each token an expiry date.
- Some things are not available through MCP: users and roles, tokens, passwords and other secrets, single sign-on,
  the certificate, and backup import.
- The rights come from the user at each request: if an administrator becomes a user, or is locked out, the token
  loses its rights at once. An administrator sees all tokens on the page and can revoke them, or turn MCP off.
- With the self-signed certificate of the server, use the HTTP address in a trusted network, or import a
  certificate; many clients do not accept a self-signed certificate.

### Server components

| Project | Use |
|---|---|
| `Tedd.DNS.Web` | The DNS server and the web interface in one process. The usual choice. |
| `Tedd.DNS.ModularServer.Host` | The DNS server as a console program without web interface, for more nodes on the same store. |
| `Tedd.DNS.ModularServer` | The server engine: scripts, caches, synchronization, query log. |
| `Tedd.DNS.Modules.*` | The storage modules. |
| `Tedd.DNS.SimpleDnsServer` | A small sample server that uses only the libraries. Not a part of the product. |

---

## Build and test

Requirement: the .NET 10 SDK.

```bash
dotnet build Tedd.DNS.slnx
dotnet test Tedd.DNS.slnx
```

Some tests need external programs or servers and are inconclusive without them: `dig` and `nslookup` for the external
protocol tests, SQL Server LocalDB, and the connection strings in `TEDD_DNS_TEST_MYSQL` and `TEDD_DNS_TEST_POSTGRESQL`.
The tests write their data below `TEDD_DNS_TEST_ROOT`, or below the temporary folder if the variable is not set.

## Releases

| Trigger | Result |
|---|---|
| Push to `main` or a pull request | Build and tests on Linux and Windows, and a build and start test of the Docker images. |
| Push to `deploy` | The four container images (`tedd-dns`, `tedd-dns-ui`, `tedd-dns-server`, `tedd-dns-simple`) go to `ghcr.io/tedd`, for `linux/amd64` and `linux/arm64`, with the tag `latest`. |
| Push to `deploy` with a new `<Version>` in `Directory.Build.props` | The ten library packages go to nuget.org. |
| Push to `deploy` that changes `site/` | The project site goes to GitHub Pages. |

## Status and limits

The current version is 0.5.4.

- The target framework is .NET 10.
- DNSSEC validation supports the RSA and ECDSA algorithms. Ed25519 and Ed448 are not supported.
- The server resolves from the root servers by default; it forwards to upstream resolvers when you select that mode.
  It is not a public authoritative server: no zone transfers, NOTIFY, or DNSSEC signing.
- Scripts run inside the server process with full rights. Only administrators can change them.
- The MySQL storage module is tested against MySQL 8.4, not yet against MariaDB. The PostgreSQL storage module
  compiles and passes the dialect tests, but it is not yet tested against a database server.
- The storage modules for databases use the packages MySqlConnector, Npgsql, Microsoft.Data.SqlClient, and
  Tedd.SQLite3 (with Tedd.SQLite3.PCLRaw and Microsoft.Data.Sqlite.Core). The script editor uses BlazorMonaco. The libraries have no such dependencies.

## License

[Apache License 2.0](LICENSE)
