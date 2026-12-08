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
WORKDIR /source
COPY . .
# Framework-dependent, not trimmed, not single-file: the storage modules load from the program folder and the
# C# scripts compile at run time.
RUN dotnet publish src/Tedd.DNS.Web/Tedd.DNS.Web.csproj -c Release -a $TARGETARCH --self-contained false -o /out/web \
 && dotnet publish src/Tedd.DNS.ModularServer.Host/Tedd.DNS.ModularServer.Host.csproj -c Release -a $TARGETARCH --self-contained false -o /out/server \
 && dotnet publish src/Tedd.DNS.SimpleDnsServer/Tedd.DNS.SimpleDnsServer.csproj -c Release -a $TARGETARCH --self-contained false -o /out/simple \
 && mkdir -p /out/data

# ---- Common runtime base ----
FROM mcr.microsoft.com/dotnet/aspnet:${DOTNET_VERSION} AS runtime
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
EXPOSE 53/udp 53/tcp 853/tcp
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
# DNS (UDP and TCP), DNS over TLS, web interface over HTTP and over HTTPS.
EXPOSE 53/udp 53/tcp 853/tcp 5380/tcp 5381/tcp
ENTRYPOINT ["dotnet", "Tedd.DNS.Web.dll"]
