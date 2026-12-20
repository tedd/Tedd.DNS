# Install the Tedd.DNS server

This document is about **the server**: the DNS server product with its web interface. If you want DNS in your own
.NET program, you need **the libraries** and no installation: see [README.md](README.md#1-the-libraries).

- [What you install](#what-you-install)
- [First-time setup](#first-time-setup) (the same on all platforms)
- [Windows](#windows)
- [Docker](#docker)
- [Persistent storage and directories](#persistent-storage-and-directories)
- [Kubernetes](#kubernetes)
- [Configuration reference](#configuration-reference)
- [Use the server in your network](#use-the-server-in-your-network)
- [Update, backup, and problems](#update-backup-and-problems)

## What you install

| Component | Content | Use it when |
|---|---|---|
| `Tedd.DNS.Web` | DNS server and web interface in one process | Always, for the first server. |
| `Tedd.DNS.ModularServer.Host` | DNS server only, a console program | You add more DNS nodes on the same database. |

Both keep **all** configuration and data in one store. The program itself needs two values only: the storage module
and its configuration string. The default is SQLite in one file.

Ports:

| Port | Protocol | Function |
|---|---|---|
| 53 | UDP and TCP | DNS |
| 853 | TCP | DNS over TLS (off until you add a `tls://` listen endpoint) |
| 443 | TCP, and UDP for HTTP/3 | DNS over HTTPS (off until you turn it on in **Settings > DNS**) |
| 5380 | TCP | Web interface, HTTP |
| 5381 | TCP | Web interface, HTTPS with the certificate of the store (self-signed at first) |

Passkeys and the sign-in with Google or Microsoft Entra ID work only over HTTPS or on `localhost`.

## First-time setup

1. Start the server. While no user exists, it writes a **setup key** to its log:

   ```
   First-time setup: no user exists. Open /setup in a browser and enter this setup key: XXXXX-XXXXX-XXXXX-XXXXX
   ```

   To select the key yourself, set the environment variable `TEDD_DNS_SETUP_KEY` before the first start. The log then
   does not show the key.
2. Open `http://<server>:5380`. The server sends you to `/setup`.
3. Enter the setup key and create the first administrator. The password needs 10 characters or more.
4. Sign in. The dashboard opens, and the server already resolves requests itself, from the root servers. To send the
   requests to upstream resolvers (by default those of Cloudflare, Google, and OpenDNS), change the resolution in
   **Settings > DNS**.
5. Add block lists in **Lists**, then [point your network to the server](#use-the-server-in-your-network).

The setup key has no function after the first administrator exists.

## Windows

Requirement: Windows 10, Windows 11, or Windows Server 2019 and later, 64-bit.

### 1. Build the program

No binary download exists yet, so you build the program from the source. This needs the .NET 10 SDK and Git.

```powershell
winget install Microsoft.DotNet.SDK.10
```

```powershell
git clone https://github.com/tedd/Tedd.DNS.git
```

```powershell
dotnet publish Tedd.DNS/src/Tedd.DNS.Web -c Release -o C:\Tedd.DNS
```

The folder `C:\Tedd.DNS` now contains `Tedd.DNS.Web.exe`. A computer that only runs the program needs the
ASP.NET Core Runtime 10 (`winget install Microsoft.DotNet.AspNetCore.10`), not the SDK.

### 2. First start in a console

Open PowerShell **as administrator** (port 53 needs it) and start the program from its own folder:

```powershell
cd C:\Tedd.DNS
```

```powershell
.\Tedd.DNS.Web.exe
```

The console shows the setup key. Do the [first-time setup](#first-time-setup) at `http://localhost:5380`, then stop
the program with Ctrl+C.

The program finds its files and its default data folder relative to the current folder. If you start it from a
different folder, add `--contentRoot C:\Tedd.DNS`.

### 3. Install it as a Windows service

The program contains the Windows service support of .NET. As a service it uses its own folder as the content root.

```powershell
New-Service -Name "Tedd.DNS" -DisplayName "Tedd.DNS" -Description "DNS server with web interface" -BinaryPathName "C:\Tedd.DNS\Tedd.DNS.Web.exe" -StartupType Automatic
```

```powershell
Start-Service "Tedd.DNS"
```

The service runs as Local System by default. Its warnings and errors go to the Windows event log (log
**Application**, source **Tedd.DNS.Web**).

If you did not do the first-time setup in a console: a service has no console, so set the setup key yourself before
the first start of the service.

```powershell
[Environment]::SetEnvironmentVariable("TEDD_DNS_SETUP_KEY", "<a long random text>", "Machine")
```

### 4. Open the firewall

```powershell
New-NetFirewallRule -DisplayName "Tedd.DNS (DNS, UDP)" -Direction Inbound -Protocol UDP -LocalPort 53 -Action Allow
```

```powershell
New-NetFirewallRule -DisplayName "Tedd.DNS (DNS, TCP)" -Direction Inbound -Protocol TCP -LocalPort 53 -Action Allow
```

```powershell
New-NetFirewallRule -DisplayName "Tedd.DNS (web interface)" -Direction Inbound -Protocol TCP -LocalPort 5380,5381 -Action Allow
```

### 5. Where the data is

By default the store is the file `C:\Tedd.DNS\data\tedd-dns.db`. To keep the data outside the program folder, set the
two storage values as machine environment variables and restart the service:

```powershell
[Environment]::SetEnvironmentVariable("TEDD_DNS_MODULE", "sqlite", "Machine")
```

```powershell
[Environment]::SetEnvironmentVariable("TEDD_DNS_CONFIG", "C:\ProgramData\Tedd.DNS\tedd-dns.db", "Machine")
```

You can also edit `C:\Tedd.DNS\appsettings.json` (`Storage:Module`, `Storage:Config`), but a new publish to the same
folder replaces that file.

### If port 53 is in use

Hyper-V, WSL, Docker Desktop, and Internet Connection Sharing put their own DNS on port 53 of their virtual network
adapters. The server then cannot bind "all addresses". Find the owner of the port:

```powershell
Get-NetUDPEndpoint -LocalPort 53 | Select-Object LocalAddress, OwningProcess
```

Then let the server listen only on the address of your network adapter. Set it in **Settings > System**, or as a start
argument of the service: `--Dns:Listen=192.168.1.2`.

## Docker

Requirement: Docker Engine 20.10 or later on Linux, or Docker Desktop.

### Linux: one command

The script [`deploy/docker/install.sh`](deploy/docker/install.sh) does the complete installation on a Linux computer
that has Docker with the Compose plugin. The script needs no other file. Download it, then run it with the store that
you want:

```bash
curl -fsSLO https://raw.githubusercontent.com/tedd/Tedd.DNS/deploy/deploy/docker/install.sh
```

| You want | Command |
|---|---|
| The smallest installation: one container, the data in one SQLite file | `sudo bash install.sh` |
| "Install MySQL for me": a MySQL container as the store | `sudo bash install.sh --db mysql` |
| "I already have MySQL": the script makes the database and the user in your server | `sudo bash install.sh --db mysql-existing` |

`sudo` is not necessary for a user who can use Docker (a member of the group `docker`). In a checkout of the
repository, the same script is `deploy/docker/install.sh`.

The script does these steps:

1. It downloads the image `ghcr.io/tedd/tedd-dns:latest`. With `--build`, it builds the image `tedd-dns:local` from
   the source instead: from the checkout that holds the script, from `--source`, or else from GitHub.
2. It makes a random setup key and, for MySQL, random passwords. It writes them to the file `.env` (mode 600) in the
   installation folder: `/opt/tedd-dns` for root, `~/tedd-dns` for other users, or the folder of `--dir`.
3. It writes `compose.yaml` in the same folder and starts the containers with the restart policy `unless-stopped`.
   Thus they start again after a restart of the computer, as a service does.
4. It waits until the web interface answers, then prints its address and the setup key. Continue with the
   [first-time setup](#first-time-setup).

A second run in the same folder keeps the keys and the passwords and downloads the newest image. Thus it is also the
update command: run the script again in the same way. The container restarts only if the image changed. With
`--build`, get the new source (`git pull`) first.

**One container is the web server and the DNS service.** The image `web` has the DNS server and the web interface in
one process, so they always use the same store. A change that you make in the web interface is active in that
container at once.

**Which store.** SQLite is sufficient for one server. Two processes can also share one SQLite file when they run on
the same computer and the file is on a local disk: a second container with the image `server` on the same Docker
volume works as a second DNS node. Do not put the SQLite file on a network file system, and do not share it between
computers. Use MySQL when DNS nodes on more than one computer must share the store, or when you already operate a
MySQL server. With each store, a change reaches the other nodes at their next synchronization poll: 60 seconds by
default, the setting `server.syncSeconds`.

**`--db mysql`.** The MySQL container (`mysql:8.4`) is on the private network of the installation. Its port is not
published on the computer, so it does not conflict with a MySQL server that you already have, and no other computer
can connect to it. Its data is on the volume `mysql-data`.

**`--db mysql-existing`.** The script asks for the password of a MySQL administrator (or reads it from the variable
`MYSQL_ADMIN_PASSWORD`; empty for socket authentication), then runs `CREATE DATABASE`, `CREATE USER` with a random
password, and `GRANT` for that one database.

- A server on the same computer is used through its Unix socket, which the script finds and mounts into the
  container. The server does not have to listen on a network address. The user is `tedd_dns@localhost`.
- A server on another computer: add `--mysql-host db.example.net` (and `--mysql-port`). The user is `tedd_dns@%`.
- `--mysql-database`, `--mysql-user`, and `--mysql-admin-user` change the names.

**Port 53.** If a local resolver holds port 53 (on Ubuntu, `systemd-resolved` listens on `127.0.0.53`), Docker cannot
publish the port on all addresses. The script then publishes DNS on the address of the network adapter only, and it
tells you so. `--dns-address` selects the address, `--dns-port` another port.

`bash install.sh --help` shows all options. To remove the installation:
`docker compose --project-directory /opt/tedd-dns down` (add `-v` to delete the data also).

Tested on Ubuntu 24.04 (WSL 2) with Docker 29 and MySQL 8.4: the three commands, the first-time setup, a local record
that the server answers at once, and a second DNS node on the same store. The sections below do the same steps by hand.

### 1. Get the image

Each push to the `deploy` branch publishes four images to the GitHub Container Registry, for `linux/amd64` and
`linux/arm64`, with the tag `latest`:

| Image | Content | Target |
|---|---|---|
| `ghcr.io/tedd/tedd-dns` | DNS server and web interface | `web` (default) |
| `ghcr.io/tedd/tedd-dns-ui` | Web interface only (`Dns:Enabled=false`) | `ui` |
| `ghcr.io/tedd/tedd-dns-server` | DNS server only (`Tedd.DNS.ModularServer.Host`) | `server` |
| `ghcr.io/tedd/tedd-dns-simple` | The sample server `Tedd.DNS.SimpleDnsServer` | `simple` |

```bash
docker pull ghcr.io/tedd/tedd-dns
```

Most installations need only `tedd-dns`. A cluster on a database store needs one `tedd-dns-ui` container (or one
`tedd-dns` container) and one or more `tedd-dns-server` containers. Only one web interface is necessary.

To build an image yourself, give the target. Docker can build directly from the repository:

```bash
docker build -t ghcr.io/tedd/tedd-dns https://github.com/tedd/Tedd.DNS.git#main
docker build -t ghcr.io/tedd/tedd-dns-ui --target ui .
```

For `linux/arm64` on another computer, use `docker buildx build --platform linux/arm64`.

### 2. Start the container

```bash
docker run -d --name tedd-dns --restart unless-stopped \
  -p 53:53/udp -p 53:53/tcp \
  -p 5380:5380 -p 5381:5381 \
  -v tedd-dns-data:/data \
  ghcr.io/tedd/tedd-dns
```

```bash
docker logs tedd-dns
```

The log shows the setup key. Continue with the [first-time setup](#first-time-setup) at `http://<host>:5380`.

- The store is `/data/tedd-dns.db` on the volume `tedd-dns-data`. The process runs as the user `app` (UID 1654), not
  as root. If you mount a host folder in place of a named volume, give it to that user: `sudo chown 1654 /srv/tedd-dns`.
- For DNS over TLS, add `-p 853:853` and a `tls://*:853` listen endpoint in **Settings > System**.
- For DNS over HTTPS, add `-p 443:443/tcp -p 443:443/udp` (UDP for HTTP/3) and turn it on in **Settings > DNS**,
  card **DNS over HTTPS**. The image contains `libmsquic`, which HTTP/3 needs on Linux.
- For [zone files on disk](#zone-files-on-disk), mount the folder into the container, for example
  `-v /srv/zones:/zones:ro`, and give the path `/zones` on the page **Zones**.

### Docker Compose

```yaml
services:
  tedd-dns:
    image: ghcr.io/tedd/tedd-dns
    restart: unless-stopped
    ports:
      - "53:53/udp"
      - "53:53/tcp"
      - "5380:5380"
      - "5381:5381"
    environment:
      TEDD_DNS_SETUP_KEY: "<a long random text>"
    volumes:
      - tedd-dns-data:/data

volumes:
  tedd-dns-data:
```

### If port 53 is in use on the host

On many Linux systems `systemd-resolved` listens on `127.0.0.53:53`, and Docker then cannot publish port 53 on all
addresses. Publish on the address of the network adapter only:

```bash
docker run -d --name tedd-dns --restart unless-stopped \
  -p 192.168.1.2:53:53/udp -p 192.168.1.2:53:53/tcp \
  -p 5380:5380 -p 5381:5381 -v tedd-dns-data:/data ghcr.io/tedd/tedd-dns
```

Or turn the stub listener off: set `DNSStubListener=no` in `/etc/systemd/resolved.conf` and restart
`systemd-resolved`.

### Client addresses

With published ports, Docker can replace the address of a client with the address of its own gateway. The
functions for each client (groups, the restriction of a user to client addresses, the client column of the query log)
then see one address for all devices. On Linux, host networking gives the server the real addresses:

```bash
docker run -d --name tedd-dns --restart unless-stopped --network host -v tedd-dns-data:/data ghcr.io/tedd/tedd-dns
```

With host networking no `-p` option applies: the server uses ports 53, 5380, and 5381 of the host directly.

### A database server as the store

```bash
docker run -d --name tedd-dns --restart unless-stopped \
  -p 53:53/udp -p 53:53/tcp -p 5380:5380 -p 5381:5381 \
  -e TEDD_DNS_MODULE=postgresql \
  -e TEDD_DNS_CONFIG="Host=db.example.net;Database=tedddns;Username=tedddns;Password=<password>" \
  ghcr.io/tedd/tedd-dns
```

The server creates its tables in an empty database. See the [storage modules](#storage-modules). For MySQL, the
script of [Linux: one command](#linux-one-command) makes the database, the user, and this configuration for you.

## Persistent storage and directories

Everything Tedd.DNS persists lives in its storage module. When running in a container, only `/data` needs permanent
storage (and only when using the default SQLite store or the `filesystem` store).

| Path / Stream | Permanent storage needed? | What is stored there |
|---|---|---|
| `/data` (Windows/local: `data/` below content root) | **Yes** (for `sqlite` and `filesystem`; not needed for SQL Server, MySQL, or PostgreSQL) | All persistent state: the SQLite database (`/data/tedd-dns.db` plus its `-wal`/`-shm` sidecar files) or filesystem store files. Contains configuration, users, DataProtection cookie keys, TLS certificates, C# scripts, block/allow lists, local DNS records, shared cache, and **DNS query logs**. |
| Application logs (`stdout` / `stderr`) | **No separate `/logs` directory** | Application and diagnostic logs are written to `stdout`/`stderr` and collected by your container runtime (`docker logs`, `kubectl logs`, or a configured log driver). As a Windows service, warnings and errors go to the Windows Event Log. DNS query logs are stored inside the data store (`/data/tedd-dns.db` or your database), not in separate log files. |
| Optional zone files (e.g. `/zones`) | **Optional (read-only)** | Only needed if you serve external BIND zone files from disk under **Zones > Paths** (mount read-only, for example `-v /srv/zones:/zones:ro`). |

Permissions and filesystem notes for `/data`:

- The container runs as non-root user `app` (UID `1654`). Docker named volumes (`-v tedd-dns-data:/data`) inherit ownership
  automatically. For a host bind mount, grant write access to UID `1654`: `sudo chown 1654 /srv/tedd-dns`. In Kubernetes,
  set `securityContext.fsGroup: 1654`.
- With SQLite (the default), `/data` **must be on local disk**, not on NFS/SMB or a shared multi-node network volume,
  because SQLite uses write-ahead logging (WAL).

## Kubernetes

The folder [`deploy/kubernetes`](deploy/kubernetes) contains one manifest for a single server with SQLite on a
persistent volume. It is a starting point: it was written for this release but not applied to a cluster by the
author, so examine it before you use it.

### 1. Select the image

The manifest uses `ghcr.io/tedd/tedd-dns:latest`. To use your own registry, build the image, push it, and replace the
`image:` value in `deploy/kubernetes/tedd-dns.yaml`:

```bash
docker build -t registry.example.net/tedd-dns:0.1.0 https://github.com/tedd/Tedd.DNS.git#main
docker push registry.example.net/tedd-dns:0.1.0
```

### 2. Apply

```bash
kubectl create namespace tedd-dns
kubectl -n tedd-dns create secret generic tedd-dns-setup --from-literal=key="$(openssl rand -hex 16)"
kubectl apply -f deploy/kubernetes/tedd-dns.yaml
```

```bash
kubectl -n tedd-dns get secret tedd-dns-setup -o jsonpath='{.data.key}' | base64 -d
kubectl -n tedd-dns port-forward service/tedd-dns-web 5380:5380
```

Open `http://localhost:5380` and do the [first-time setup](#first-time-setup) with the key from the secret.

### What the manifest does, and why

| Part | Reason |
|---|---|
| `Deployment`, 1 replica, strategy `Recreate` | SQLite is one file on one volume. Two pods must not open it at the same time. |
| `Dns__Listen: "*:1053"` and Service port 53 → 1053 | The container runs as a user that is not root. A port above 1024 needs no special right in any cluster. |
| `securityContext.fsGroup: 1654` | Gives the user of the image write access to the volume. |
| Service `tedd-dns` of type `LoadBalancer` with UDP and TCP | The address that your devices use as DNS server. A load balancer with both protocols on one address needs Kubernetes 1.26 or later and support in the load balancer (MetalLB has it). |
| `externalTrafficPolicy: Local` | Keeps the source address of the client. Without it, all requests come from a node address and the functions for each client do not work. |
| Service `tedd-dns-web` of type `ClusterIP` | The web interface. Put an Ingress or a Gateway with TLS before it. |
| `TEDD_DNS_SETUP_KEY` from an optional secret | Without the secret, the key is in the log: `kubectl -n tedd-dns logs deploy/tedd-dns`. |

If the web interface is behind an Ingress, tell the server which proxy it can trust, so that it reads the browser
address from `X-Forwarded-For`: set the environment variable `Ui__TrustedProxies__0` to the address or the network of
the Ingress controller pods, for example `10.42.0.0/16`.

### More than one DNS node

Use a database server as the store, then all nodes share the configuration, the lists, and the scripts. A change
reaches the other nodes at their next synchronization poll (60 seconds by default).

1. Set `TEDD_DNS_MODULE` and `TEDD_DNS_CONFIG` (from a secret) to a PostgreSQL, MySQL, or SQL Server database, and
   remove the volume.
2. Keep **one** replica of the `web` image for the web interface. The interface is Blazor Server: each browser keeps a
   connection to one pod.
3. Add DNS nodes with the `server` image and the same two storage values, as a second Deployment with as many replicas
   as you need. Give each node its own name: `TEDD_DNS_NODE` from the pod name. Use `--listen "*:1053"` as argument.

## AI assistants (MCP)

The MCP endpoint is `/mcp` on the ports of the web interface; it needs no other port or configuration. Create a token
on **Account > AI access (MCP)**; the page shows the address and the client configuration. An administrator can turn
MCP off on the same page, or with the setting `mcp.enabled`. Behind a reverse proxy, send `/mcp` to the program like
the other paths, and do not buffer the responses (they can be server-sent events). See
[README.md](README.md#connect-an-ai-assistant-mcp) for the rights of the tokens and the security note.

## Configuration reference

The program reads only the values of this section. All other settings (upstream resolvers, lists, records, scripts,
users, the certificate) are in the store, and you change them in the web interface.

### `Tedd.DNS.Web`

Each value can be a command-line argument (`--Dns:Listen=...`), an environment variable with `__` in place of `:`
(`Dns__Listen`), or an entry in `appsettings.json`.

| Value | Default | Meaning |
|---|---|---|
| `TEDD_DNS_MODULE` or `Storage:Module` | `sqlite` | The storage module. |
| `TEDD_DNS_CONFIG` or `Storage:Config` | `data/tedd-dns.db` below the content root | The configuration string of the module. |
| `TEDD_DNS_SETUP_KEY` or `SetupKey` | a random key in the log | The key for the first-time setup. |
| `Dns:Enabled` | `true` | `false`: this process is the web interface only, and other processes are the DNS servers. |
| `Dns:Listen` | the stored value, at first `*` | DNS listen endpoints for this process. See below. |
| `Dns:DohListen` | the stored value, at first none | DNS over HTTPS endpoints for this process (`address:port`). It also turns DNS over HTTPS on for this process. |
| `Dns:NodeName` | the computer name | The name of this server in a cluster. |
| `Ui:HttpPort` | `5380` | HTTP port of the web interface. `0` turns it off. |
| `Ui:HttpsPort` | `5381` | HTTPS port of the web interface. `0` turns it off. |
| `Ui:HttpsRedirect` | `false` | Send HTTP requests to HTTPS. |
| `Ui:TrustedProxies` | none | Addresses or networks of reverse proxies whose `X-Forwarded-*` headers are trusted. |

The standard keys of ASP.NET Core (`ASPNETCORE_URLS`, `HTTP_PORTS`, `HTTPS_PORTS`, `Kestrel:Endpoints`) replace
`Ui:HttpPort` and `Ui:HttpsPort` if you set them.

### `Tedd.DNS.ModularServer.Host`

```
Tedd.DNS.ModularServer.Host [options]
```

| Option | Environment variable | Default | Meaning |
|---|---|---|---|
| `-m`, `--module` | `TEDD_DNS_MODULE` | `sqlite` | The storage module. |
| `-c`, `--config` | `TEDD_DNS_CONFIG` | `data/tedd-dns.db` (`sqlite`), `data` (`filesystem`) | The configuration string of the module. Required for server databases (`sqlserver`, `mysql`, `postgresql`). |
| `-l`, `--listen` | `TEDD_DNS_LISTEN` | stored value | DNS listen endpoints for this process. |
| `--doh` | `TEDD_DNS_DOH` | stored value | DNS over HTTPS endpoints for this process. |
| `--node` | `TEDD_DNS_NODE` | machine name | The name of this server in a cluster. |
| `--set key=value` | | | Store a configuration value before start. |
| `--import-script <file>` | | | Store a C# script file before start. |
| `--stats <seconds>` | | `60` | Interval of the statistics line. `0` turns it off. |

### Listen endpoints

A list with commas between the entries.

| Form | Meaning |
|---|---|
| `*` or `*:5300` | All addresses of the computer, IPv4 and IPv6, UDP and TCP. |
| `192.168.1.2`, `192.168.1.2:5300`, `[fd00::2]:53` | One address. |
| `if:eth0` | All addresses of one network interface. |
| `udp://…`, `tcp://…` | One protocol only. |
| `tls://*:853` | DNS over TLS with the certificate of the store. |

Do not use port 5353: multicast DNS owns it.

### DNS over HTTPS

The section **DNS over HTTPS** of the page **Settings > DNS** turns it on and off, and sets its addresses and HTTP
versions. It answers at the path `/dns-query` with the certificate of the store. A failure (for example, a port in
use) stops DNS over HTTPS only; the other listeners stay open.

| Key | Default | Meaning |
|---|---|---|
| `server.dohEnabled` | `true` | `false` closes the addresses and keeps them. |
| `server.doh` | none | `*:443`, `192.168.1.2:443`, `[fd00::2]:443`; port 443 without a port. `*` is one socket for IPv4 and IPv6. |
| `server.dohProtocols` | `http1, http2` | Any of `http1`, `http2`, `http3`. |

HTTP/3 runs over QUIC on the same port number over UDP; open that UDP port in a firewall. The HTTP/1.1 and HTTP/2
responses announce it in the header `Alt-Svc`. QUIC needs Windows 11 or Windows Server 2022 and later, or the
library `libmsquic` on Linux and macOS (package `libmsquic` from packages.microsoft.com; the Docker image has it).
Without QUIC, the server serves HTTP/1.1 and HTTP/2 and shows the reason on the card.

### Storage modules

| Module | Configuration string | Example |
|---|---|---|
| `sqlite` | A file path or an SQLite connection string | `/data/tedd-dns.db` |
| `filesystem` | A folder. All data is in files that you can read and edit. | `/var/lib/tedd-dns` |
| `sqlserver` | A SQL Server connection string | `Server=sql.example.net;Database=TeddDns;User Id=tedddns;Password=…;Encrypt=true` |
| `postgresql` | A PostgreSQL (Npgsql) connection string | `Host=db.example.net;Database=tedddns;Username=tedddns;Password=…` |
| `mysql` | A MySQL or MariaDB (MySqlConnector) connection string | `Server=db.example.net;Database=tedddns;User ID=tedddns;Password=…` |

The MySQL module is tested against MySQL 8.4; it is not yet tested against MariaDB. The PostgreSQL module is not yet
tested against a database server.

## Use the server in your network

The server has an effect only on the devices that send their DNS requests to it.

- **All devices:** in the DHCP settings of your router, set the DNS server to the address of the Tedd.DNS server.
  Devices get the new value when they renew their address.
- **One device:** set the DNS server in the network settings of the device.

Test from a different computer:

```
nslookup example.com 192.168.1.2
```

The request then shows in the query log of the web interface.

## Zone files on disk

The server can answer zone files in BIND format that are on its disk. Open **Zones**, select **Paths**, and write one
entry for each line:

```
# All files *.zone of a folder. The file name gives the zone name if the file does not.
/etc/tedd-dns/zones
# One file that gives its zone name with $ORIGIN or with a complete name in the SOA record.
/etc/tedd-dns/example.net.zone
# One file with its zone name, as the zone statement of BIND gives it.
example.com=/etc/bind/db.example.com
```

- Each path must be a full path on the computer of the DNS server. In a cluster, each DNS server reads the paths on
  its own disk.
- The server does not guess the zone name of a file such as `db.example.com` that starts with `@ IN SOA`. Give the
  name with `zone=path`.
- The server reads the files at start-up. It looks at them again every 5 seconds (the setting `zones.pollSeconds`),
  and reads them again when a file changed and the next look shows the same file. A folder shows new files by itself.
- `$INCLUDE file [origin]` works in these files. A relative file name is relative to the folder of the file that has
  the line; BIND uses its working directory. The origin and the last owner name get their values back after the
  included file, as in BIND 9.
- A zone of the table **Zones** wins over a file with the same zone name. If two files give the same zone, the first
  one wins. The page shows each file that the server does not use, with the cause.
- A file with an error is not served: the server stops answering its zone, and the requests for these names go to
  the upstream servers, until the file is correct. The page shows the errors with their line numbers.
- The backup holds the paths, not the files.

**Update.** Make a backup first.

- Windows: `Stop-Service "Tedd.DNS"`, then `git pull` and the same `dotnet publish` command to the same folder, then
  `Start-Service "Tedd.DNS"`. Keep the data outside the program folder, or do not delete the `data` folder.
- Docker: build the image again, then `docker rm -f tedd-dns` and the same `docker run` command. The volume keeps the data.
- Kubernetes: push a new image tag and change `image:`.

**Backup.** **Settings > Backup** exports the configuration data as one file and imports such a file. The file holds
no password and no key. For a complete copy of an installation, copy the store itself (the database or the data
folder) while the program is stopped.

**Problems.**

| Symptom | Cause and correction |
|---|---|
| "The listeners did not start" or a bind error for port 53 | A different program owns port 53. See the port 53 sections for [Windows](#if-port-53-is-in-use) and [Docker](#if-port-53-is-in-use-on-the-host). |
| The browser warns about the certificate on port 5381 | The first certificate is self-signed. Import your own in **Settings > Certificate**. |
| Passkeys or Google and Entra ID sign-in do not work | They need HTTPS with a name that the browser trusts, or `localhost`. |
| All clients show the same address | A NAT step replaces the address. See [Client addresses](#client-addresses) and `externalTrafficPolicy: Local`. |
