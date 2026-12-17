# syntax=docker/dockerfile:1
#
# Container images of the Tedd.DNS server components. One file, four targets:
#
#   web     (default) The DNS server with its web interface in one process.   docker build -t tedd-dns .
#   ui      The web interface only, for DNS servers that share its store.     docker build -t tedd-dns-ui --target ui .
#   server  The DNS server as a console program, without web interface.       docker build -t tedd-dns-server --target server .
#   simple  The sample forwarding server Tedd.DNS.SimpleDnsServer.            docker build -t tedd-dns-simple --target simple .
#
# The client and server libraries are NuGet packages, not images. See INSTALL.md for the use of the images.

ARG DOTNET_VERSION=10.0

# ---- Build: runs on the platform of the build computer and compiles for the target architecture. ----
FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:${DOTNET_VERSION} AS build
ARG TARGETARCH
ARG SOURCE_REVISION=""
WORKDIR /source
COPY . .
# Framework-dependent, not trimmed, not single-file: the storage modules load from the program folder and the
# C# scripts compile at run time.
RUN rev_arg="${SOURCE_REVISION:+-p:SourceRevisionId=$SOURCE_REVISION}" \
 && dotnet publish src/Tedd.DNS.Web/Tedd.DNS.Web.csproj -c Release -a $TARGETARCH --self-contained false $rev_arg -o /out/web \
 && dotnet publish src/Tedd.DNS.ModularServer.Host/Tedd.DNS.ModularServer.Host.csproj -c Release -a $TARGETARCH --self-contained false $rev_arg -o /out/server \
 && dotnet publish src/Tedd.DNS.SimpleDnsServer/Tedd.DNS.SimpleDnsServer.csproj -c Release -a $TARGETARCH --self-contained false $rev_arg -o /out/simple \
 && mkdir -p /out/data

# ---- QUIC library for HTTP/3 (DNS over HTTPS) ----
# The base image has no libmsquic, and .NET needs it for QUIC on Linux. This stage downloads libmsquic and its
# dependency libnuma1 for the target architecture, from packages.microsoft.com and the Ubuntu archive of the base
# image's release, and extracts them. It runs on the platform of the build computer, like the build. The SDK image and
# the runtime image are the same Ubuntu release.
FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:${DOTNET_VERSION} AS msquic
ARG TARGETARCH
RUN set -e; . /etc/os-release; \
    if [ "$TARGETARCH" = amd64 ]; then archive=http://archive.ubuntu.com/ubuntu; else archive=http://ports.ubuntu.com/ubuntu-ports; fi; \
    curl -fsSL https://packages.microsoft.com/keys/microsoft.asc -o /usr/share/keyrings/microsoft-prod.asc; \
    { echo "deb [arch=$TARGETARCH signed-by=/usr/share/keyrings/microsoft-prod.asc] https://packages.microsoft.com/$ID/$VERSION_ID/prod $VERSION_CODENAME main"; \
      echo "deb [arch=$TARGETARCH signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] $archive $VERSION_CODENAME main"; } > /tmp/target.list; \
    dpkg --add-architecture "$TARGETARCH"; \
    sources="-o Dir::Etc::sourcelist=/tmp/target.list -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0"; \
    apt-get update $sources; \
    mkdir -p /tmp/debs /out/root; cd /tmp/debs; \
    apt-get download $sources "libmsquic:$TARGETARCH" "libnuma1:$TARGETARCH"; \
    for deb in /tmp/debs/*.deb; do dpkg-deb -x "$deb" /out/root; done; \
    rm -f /out/root/usr/lib/*/libmsquic.lttng.so*; \
    ls -l /out/root/usr/lib/*/

# ---- Common runtime base ----
FROM mcr.microsoft.com/dotnet/aspnet:${DOTNET_VERSION} AS runtime
# libmsquic and libnuma, in the library folder of the architecture, which the loader searches without ldconfig.
COPY --from=msquic /out/root/usr/lib/ /usr/lib/
# The base image sets ASPNETCORE_HTTP_PORTS=8080. Empty, the web interface uses its own ports (Ui:HttpPort, Ui:HttpsPort).
ENV ASPNETCORE_HTTP_PORTS="" \
    DOTNET_NOLOGO=1
# The data volume. The user of the image (app, UID 1654) owns it. A COPY, not a RUN: no command runs on the target
# platform, so an image for another architecture builds without emulation.
COPY --from=build --chown=$APP_UID /out/data /data
VOLUME /data
WORKDIR /app
USER $APP_UID

# ---- simple: the sample forwarding server ----
# Configuration: environment variables with the prefix SIMPLEDNS_ (for example SIMPLEDNS_Upstreams__0=9.9.9.9).
FROM runtime AS simple
COPY --from=build /out/simple .
# The two values replace the two loopback endpoints of appsettings.json.
ENV SIMPLEDNS_Listen__0="*:53" \
    SIMPLEDNS_Listen__1="127.0.0.1:5335"
EXPOSE 53/udp 53/tcp
ENTRYPOINT ["dotnet", "Tedd.DNS.SimpleDnsServer.dll"]

# ---- server: the modular DNS server without web interface ----
# It needs a storage module and its configuration string. All other configuration is in the store.
FROM runtime AS server
COPY --from=build /out/server .
ENV TEDD_DNS_MODULE=sqlite \
    TEDD_DNS_CONFIG=/data/tedd-dns.db
# DNS (UDP and TCP), DNS over TLS, DNS over HTTPS (TCP, and UDP for HTTP/3), and optional LAN discovery
# (mDNS 5353/udp, LLMNR 5355/udp, NetBIOS Name Service 137/udp). Discovery is off until enabled and requires
# host networking on the LAN (plus CAP_NET_BIND_SERVICE for port 137/udp on Linux).
EXPOSE 53/udp 53/tcp 853/tcp 443/tcp 443/udp 5353/udp 5355/udp 137/udp
ENTRYPOINT ["dotnet", "Tedd.DNS.ModularServer.Host.dll"]

# ---- ui: the web interface without a DNS server ----
# The same program as "web" with Dns:Enabled = false. A cluster has one of these and one or more "server"
# containers on the same store (a database module, not SQLite on one volume).
FROM runtime AS ui
COPY --from=build /out/web .
ENV TEDD_DNS_MODULE=sqlite \
    TEDD_DNS_CONFIG=/data/tedd-dns.db \
    Dns__Enabled=false
# Web interface over HTTP and over HTTPS.
EXPOSE 5380/tcp 5381/tcp
ENTRYPOINT ["dotnet", "Tedd.DNS.Web.dll"]

# ---- web (default): the DNS server and the web interface in one process ----
# The last target: "docker build" without --target makes this image.
FROM runtime AS web
COPY --from=build /out/web .
ENV TEDD_DNS_MODULE=sqlite \
    TEDD_DNS_CONFIG=/data/tedd-dns.db
# DNS (UDP and TCP), DNS over TLS, DNS over HTTPS (TCP, and UDP for HTTP/3), web interface over HTTP and HTTPS,
# and optional LAN discovery (mDNS 5353/udp, LLMNR 5355/udp, NetBIOS Name Service 137/udp).
# DNS over TLS, DNS over HTTPS, and LAN discovery are off until configured; LAN discovery requires host networking.
EXPOSE 53/udp 53/tcp 853/tcp 443/tcp 443/udp 5380/tcp 5381/tcp 5353/udp 5355/udp 137/udp
ENTRYPOINT ["dotnet", "Tedd.DNS.Web.dll"]
