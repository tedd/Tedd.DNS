#!/usr/bin/env bash
#
# Installs the Tedd.DNS server (DNS server and web interface in one container) on Linux with Docker.
#
#   ./install.sh                         Store: one SQLite file on a Docker volume. The smallest installation.
#   ./install.sh --db mysql              Store: a MySQL server that this script starts in a second container.
#   ./install.sh --db mysql-existing     Store: a MySQL or MariaDB server that you already have. The script makes
#                                        the database and the user in it.
#
# The script downloads the image ghcr.io/tedd/tedd-dns:latest, makes a random setup key and (for MySQL) random
# passwords, writes them to <folder>/.env, writes <folder>/compose.yaml, starts the containers, and prints the address
# of the web interface. The containers start again after a restart of the computer (restart policy "unless-stopped").
# With --build, the script builds the image from the source instead.
#
# A second run in the same folder keeps the keys and passwords of the first run and downloads the newest image. Thus it
# is also the update command.
#
# The script needs no other file: it can run from a checkout or as a single downloaded file.
# Run it as root or as a user who can use Docker. See INSTALL.md, section "Linux: one command".

set -euo pipefail

# ---------------------------------------------------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------------------------------------------------
db="sqlite"
dir=""
project="tedd-dns"
source_dir=""
build=false
image=""
registry_image="ghcr.io/tedd/tedd-dns:latest"
dns_address=""
dns_port="53"
http_port="5380"
https_port="5381"
host_network=false
mysql_image="mysql:8.4"
mysql_host="localhost"
mysql_port="3306"
mysql_socket=""
mysql_admin_user="root"
mysql_database="tedd_dns"
mysql_user="tedd_dns"
repository="https://github.com/tedd/Tedd.DNS.git#main"

usage() {
  cat <<'EOF'
Usage: install.sh [options]

Store
  --db sqlite            One SQLite file on a Docker volume (default).
  --db mysql             Start a MySQL container for the store.
  --db mysql-existing    Use a MySQL or MariaDB server that you already have.

General
  --dir DIR              Folder for compose.yaml and .env. Default: /opt/tedd-dns for root, ~/tedd-dns for other users.
  --project NAME         Name of the Docker Compose project. Default: tedd-dns.
  --image NAME           Use this image. Default: ghcr.io/tedd/tedd-dns:latest. The script downloads the newest
                         version of the image at each run; an image that is only on this computer is used as it is.
  --build                Build the image tedd-dns:local from the source. No download.
  --source DIR|URL       The source for --build. Default: the checkout that holds this script, or the main branch
                         on GitHub.
  --dns-address ADDR     Publish DNS (port 53) on this address of the computer only. Default: all addresses; if a
                         local resolver holds port 53, the address of the network adapter.
  --dns-port PORT        Published DNS port. Default: 53.
  --http-port PORT       Published port of the web interface (HTTP). Default: 5380.
  --https-port PORT      Published port of the web interface (HTTPS). Default: 5381.
  --host-network         Run tedd-dns on the host network (network_mode: host, CAP_NET_BIND_SERVICE) so LAN discovery
                         protocols (mDNS 5353/udp, LLMNR 5355/udp, NetBIOS 137/udp) can see local multicast/broadcast.

For --db mysql
  --mysql-image IMAGE    Default: mysql:8.4.

For --db mysql-existing
  --mysql-host HOST      Default: localhost. The container then uses the Unix socket of the server.
  --mysql-port PORT      Default: 3306. For a server on another computer.
  --mysql-socket PATH    The socket of a local server. Default: found automatically.
  --mysql-admin-user U   A user who can make databases and users. Default: root.
  --mysql-database NAME  Default: tedd_dns.
  --mysql-user NAME      Default: tedd_dns.
  The password of the administrator comes from the variable MYSQL_ADMIN_PASSWORD, or the script asks for it.
  An empty password uses socket authentication (the default for root on Debian and Ubuntu).
EOF
}

say()  { printf '%s\n' "$*"; }
step() { printf '\n==> %s\n' "$*"; }
die()  { printf 'install.sh: %s\n' "$*" >&2; exit 1; }

need_value() { [ $# -ge 2 ] || die "The option $1 needs a value."; }

while [ $# -gt 0 ]; do
  case "$1" in
    --db)               need_value "$@"; db="$2"; shift 2 ;;
    --dir)              need_value "$@"; dir="$2"; shift 2 ;;
    --project)          need_value "$@"; project="$2"; shift 2 ;;
    --build)            build=true; shift ;;
    --source)           need_value "$@"; source_dir="$2"; build=true; shift 2 ;;
    --image)            need_value "$@"; image="$2"; shift 2 ;;
    --dns-address)      need_value "$@"; dns_address="$2"; shift 2 ;;
    --dns-port)         need_value "$@"; dns_port="$2"; shift 2 ;;
    --http-port)        need_value "$@"; http_port="$2"; shift 2 ;;
    --https-port)       need_value "$@"; https_port="$2"; shift 2 ;;
    --host-network)     host_network=true; shift ;;
    --mysql-image)      need_value "$@"; mysql_image="$2"; shift 2 ;;
    --mysql-host)       need_value "$@"; mysql_host="$2"; shift 2 ;;
    --mysql-port)       need_value "$@"; mysql_port="$2"; shift 2 ;;
    --mysql-socket)     need_value "$@"; mysql_socket="$2"; shift 2 ;;
    --mysql-admin-user) need_value "$@"; mysql_admin_user="$2"; shift 2 ;;
    --mysql-database)   need_value "$@"; mysql_database="$2"; shift 2 ;;
    --mysql-user)       need_value "$@"; mysql_user="$2"; shift 2 ;;
    -h|--help)          usage; exit 0 ;;
    *)                  die "Unknown option: $1 (see --help)" ;;
  esac
done

case "$db" in sqlite|mysql|mysql-existing) ;; *) die "--db must be sqlite, mysql, or mysql-existing." ;; esac
if $build && [ -n "$image" ]; then die "Use --image or --build (--source), not both."; fi

# Names go into SQL statements and into a connection string, so only simple names are permitted.
is_name()   { case "$1" in ''|*[!A-Za-z0-9_]*) return 1 ;; *) return 0 ;; esac; }
is_port()   { case "$1" in ''|*[!0-9]*) return 1 ;; *) [ "$1" -ge 1 ] && [ "$1" -le 65535 ] ;; esac; }
is_simple() { case "$1" in ''|*[!A-Za-z0-9_.:/@-]*) return 1 ;; *) return 0 ;; esac; }

is_name "$mysql_database"   || die "--mysql-database: use letters, digits, and the underscore only."
is_name "$mysql_user"       || die "--mysql-user: use letters, digits, and the underscore only."
is_name "$mysql_admin_user" || die "--mysql-admin-user: use letters, digits, and the underscore only."
is_simple "$mysql_host"     || die "--mysql-host is not a host name or an address."
is_simple "$mysql_image"    || die "--mysql-image is not an image name."
is_simple "$project"        || die "--project: use letters, digits, the hyphen, and the underscore only."
[ -z "$image" ] || is_simple "$image" || die "--image is not an image name."
for p in "$dns_port" "$http_port" "$https_port" "$mysql_port"; do is_port "$p" || die "'$p' is not a port number."; done
[ -z "$dns_address" ] || is_simple "$dns_address" || die "--dns-address is not an address."

# ---------------------------------------------------------------------------------------------------------------------
# Requirements
# ---------------------------------------------------------------------------------------------------------------------
command -v docker >/dev/null 2>&1 || die "Docker is not installed. Install Docker Engine first: https://docs.docker.com/engine/install/"
docker compose version >/dev/null 2>&1 || die "The Docker Compose plugin is not installed (the command 'docker compose')."
docker info >/dev/null 2>&1 || die "Cannot use Docker. Run this script as root (sudo), or add your user to the group 'docker'."

if [ -z "$dir" ]; then
  if [ "$(id -u)" -eq 0 ]; then dir="/opt/tedd-dns"; else dir="$HOME/tedd-dns"; fi
fi
mkdir -p "$dir"
dir="$(cd "$dir" && pwd)"
env_file="$dir/.env"
compose_file="$dir/compose.yaml"

# Reads one value from the .env file of an earlier run. The values that this script writes have no quotes.
env_get() {
  [ -f "$env_file" ] || return 0
  sed -n "s/^$1=//p" "$env_file" | head -n 1
}

random_hex() { head -c "$1" /dev/urandom | od -An -tx1 | tr -d ' \n'; }

previous_db="$(env_get TEDD_DNS_DB)"
if [ -n "$previous_db" ] && [ "$previous_db" != "$db" ]; then
  die "The folder $dir holds an installation with the store '$previous_db'. Use --db $previous_db, or another --dir and --project."
fi

# ---------------------------------------------------------------------------------------------------------------------
# Port 53
# ---------------------------------------------------------------------------------------------------------------------
# Prints the local addresses that listen on the DNS port, one for each line.
listeners_on_dns_port() {
  command -v ss >/dev/null 2>&1 || return 0
  ss -Hlntu 2>/dev/null | awk -v port=":$dns_port" '{ a = $5; if (substr(a, length(a) - length(port) + 1) == port) print substr(a, 1, length(a) - length(port)) }' | sort -u
}

previous_dns_address="$(env_get TEDD_DNS_DNS_ADDRESS)"
if [ -z "$dns_address" ] && [ -n "$previous_dns_address" ]; then dns_address="$previous_dns_address"; fi

if [ -z "$dns_address" ] && [ -z "$(docker compose --project-directory "$dir" ps -q 2>/dev/null || true)" ]; then
  taken="$(listeners_on_dns_port)"
  if printf '%s\n' "$taken" | grep -Eq '^(0\.0\.0\.0|\*|\[::\])$'; then
    die "Another program listens on port $dns_port on all addresses. Stop it, or select another port with --dns-port."
  fi
  if [ -n "$taken" ]; then
    # A local resolver (systemd-resolved listens on 127.0.0.53) holds the port on some addresses. Docker then cannot
    # publish the port on all addresses, so the address of the network adapter is used.
    adapter="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit } }')"
    [ -n "$adapter" ] || die "A local resolver holds port $dns_port and the address of the network adapter was not found. Give it with --dns-address."
    if printf '%s\n' "$taken" | grep -Fxq "$adapter"; then
      die "Port $dns_port is in use on $adapter. Stop the program that holds it, or select another port with --dns-port."
    fi
    dns_address="$adapter"
    say "Note: a local resolver holds port $dns_port on this computer ($(printf '%s' "$taken" | tr '\n' ' '))."
    say "      DNS is published on $dns_address only. If this address changes, run the script again with --dns-address."
  fi
fi
dns_publish="${dns_address:+$dns_address:}$dns_port"

# ---------------------------------------------------------------------------------------------------------------------
# Image
# ---------------------------------------------------------------------------------------------------------------------
if $build; then
  image="tedd-dns:local"
  if [ -z "$source_dir" ]; then
    # The script is in deploy/docker of a checkout: build from that checkout. Otherwise Docker gets the source from GitHub.
    script_path="${BASH_SOURCE[0]:-}"
    if [ -n "$script_path" ] && [ -f "$(dirname "$script_path")/../../Dockerfile" ]; then
      source_dir="$(cd "$(dirname "$script_path")/../.." && pwd)"
    else
      source_dir="$repository"
    fi
  fi
  step "Build the image $image from $source_dir"
  docker build -t "$image" "$source_dir"
else
  image="${image:-$registry_image}"
  step "Download the image $image"
  # A pull also gets a newer version of an image that is already on this computer. If the pull fails, an image that is
  # on this computer (for example one that you built) is used as it is.
  if ! docker pull "$image"; then
    docker image inspect "$image" >/dev/null 2>&1 || die "Cannot download the image $image. Check the network connection, or use --build."
    say "Note: the download failed. The image $image that is on this computer is used."
  fi
fi

# ---------------------------------------------------------------------------------------------------------------------
# Keys and passwords: from the earlier run, or new random values (hexadecimal, so that they need no escape characters)
# ---------------------------------------------------------------------------------------------------------------------
setup_key="$(env_get TEDD_DNS_SETUP_KEY)";      [ -n "$setup_key" ]      || setup_key="$(random_hex 16)"
mysql_password="$(env_get MYSQL_PASSWORD)";     [ -n "$mysql_password" ] || mysql_password="$(random_hex 24)"
mysql_root_password="$(env_get MYSQL_ROOT_PASSWORD)"
socket_dir=""
socket_name=""

# ---------------------------------------------------------------------------------------------------------------------
# An existing MySQL or MariaDB server: make the database and the user
# ---------------------------------------------------------------------------------------------------------------------
if [ "$db" = "mysql-existing" ]; then
  local_server=false
  case "$mysql_host" in localhost|127.0.0.1|::1) local_server=true ;; esac
  [ -z "$mysql_socket" ] || local_server=true

  if $local_server; then
    if [ -z "$mysql_socket" ]; then
      for candidate in /var/run/mysqld/mysqld.sock /run/mysqld/mysqld.sock /var/lib/mysql/mysql.sock /tmp/mysql.sock; do
        if [ -S "$candidate" ]; then mysql_socket="$candidate"; break; fi
      done
    fi
    [ -n "$mysql_socket" ] || die "The socket of the local MySQL server was not found. Give it with --mysql-socket."
    [ -S "$mysql_socket" ] || die "$mysql_socket is not a socket."
    socket_dir="$(cd "$(dirname "$mysql_socket")" && pwd)"
    socket_name="$(basename "$mysql_socket")"
    account_host="localhost"
    server_text="Server=/run/tedd-dns-mysql/$socket_name;Protocol=Unix"
    say "The local MySQL server is used through its socket $socket_dir/$socket_name."
  else
    account_host="%"
    server_text="Server=$mysql_host;Port=$mysql_port"
  fi

  admin_password="${MYSQL_ADMIN_PASSWORD-}"
  if [ -z "${MYSQL_ADMIN_PASSWORD+set}" ] && [ -r /dev/tty ] && [ -w /dev/tty ]; then
    printf 'Password of the MySQL user %s (empty for socket authentication): ' "$mysql_admin_user" >/dev/tty
    IFS= read -rs admin_password </dev/tty || true
    printf '\n' >/dev/tty
  fi

  # The client of the computer, if there is one. Otherwise the client of the MySQL image, in a container.
  run_sql() {
    if command -v mysql >/dev/null 2>&1; then
      if $local_server; then
        if [ -z "$admin_password" ] && [ "$(id -u)" -ne 0 ] && [ "$mysql_admin_user" = "root" ] && command -v sudo >/dev/null 2>&1; then
          # Socket authentication accepts the system user root only.
          sudo mysql --protocol=socket --socket="$socket_dir/$socket_name" -u root
        else
          MYSQL_PWD="$admin_password" mysql --protocol=socket --socket="$socket_dir/$socket_name" -u "$mysql_admin_user"
        fi
      else
        MYSQL_PWD="$admin_password" mysql --protocol=tcp -h "$mysql_host" -P "$mysql_port" -u "$mysql_admin_user"
      fi
    elif $local_server; then
      # The container runs as root, so socket authentication of the user root functions also here.
      docker run --rm -i -e MYSQL_PWD="$admin_password" -v "$socket_dir:/run/tedd-dns-mysql" "$mysql_image" \
        mysql --protocol=socket --socket="/run/tedd-dns-mysql/$socket_name" -u "$mysql_admin_user"
    else
      docker run --rm -i -e MYSQL_PWD="$admin_password" "$mysql_image" \
        mysql --protocol=tcp -h "$mysql_host" -P "$mysql_port" -u "$mysql_admin_user"
    fi
  }

  step "Make the database $mysql_database and the user $mysql_user"
  run_sql <<SQL || die "The MySQL server refused the statements. Check the administrator name and password."
CREATE DATABASE IF NOT EXISTS \`$mysql_database\` CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;
CREATE USER IF NOT EXISTS '$mysql_user'@'$account_host' IDENTIFIED BY '$mysql_password';
ALTER USER '$mysql_user'@'$account_host' IDENTIFIED BY '$mysql_password';
GRANT ALL PRIVILEGES ON \`$mysql_database\`.* TO '$mysql_user'@'$account_host';
SQL
  store_config="$server_text;Database=$mysql_database;User ID=$mysql_user;Password=$mysql_password"
fi

if [ "$db" = "mysql" ]; then
  [ -n "$mysql_root_password" ] || mysql_root_password="$(random_hex 24)"
  if [ "$host_network" = true ]; then
    store_config="Server=127.0.0.1;Port=3306;Database=$mysql_database;User ID=$mysql_user;Password=$mysql_password"
  else
    store_config="Server=mysql;Port=3306;Database=$mysql_database;User ID=$mysql_user;Password=$mysql_password"
  fi
fi

# ---------------------------------------------------------------------------------------------------------------------
# .env and compose.yaml
# ---------------------------------------------------------------------------------------------------------------------
step "Write $env_file and $compose_file"
umask 077
{
  say "# Tedd.DNS installation, written by install.sh. Keep this file secret: it holds the setup key and the passwords."
  say "# A second run of install.sh in this folder keeps these values."
  say "TEDD_DNS_DB=$db"
  say "TEDD_DNS_IMAGE=$image"
  say "TEDD_DNS_SETUP_KEY=$setup_key"
  say "TEDD_DNS_DNS_ADDRESS=$dns_address"
  if [ "$db" != "sqlite" ]; then
    say "MYSQL_DATABASE=$mysql_database"
    say "MYSQL_USER=$mysql_user"
    say "MYSQL_PASSWORD=$mysql_password"
    say "TEDD_DNS_CONFIG=$store_config"
  fi
  if [ "$db" = "mysql" ]; then
    say "MYSQL_IMAGE=$mysql_image"
    say "MYSQL_ROOT_PASSWORD=$mysql_root_password"
  fi
} >"$env_file"
chmod 600 "$env_file"

{
  say "# Tedd.DNS, written by install.sh. The values with \${...} come from the file .env in this folder."
  say "name: $project"
  say "services:"
  if [ "$db" = "mysql" ]; then
    cat <<'YAML'
  mysql:
    image: ${MYSQL_IMAGE}
    restart: unless-stopped
    environment:
      MYSQL_DATABASE: ${MYSQL_DATABASE}
      MYSQL_USER: ${MYSQL_USER}
      MYSQL_PASSWORD: ${MYSQL_PASSWORD}
      MYSQL_ROOT_PASSWORD: ${MYSQL_ROOT_PASSWORD}
    volumes:
      - mysql-data:/var/lib/mysql
YAML
    if [ "$host_network" = true ]; then
      say "    ports:"
      say "      - \"127.0.0.1:3306:3306\""
    fi
    cat <<'YAML'
    healthcheck:
      # The first start prepares the database without a TCP listener, so this check fails until the server is ready.
      test: ["CMD", "mysqladmin", "ping", "--protocol=tcp", "-h", "127.0.0.1", "--silent"]
      interval: 5s
      timeout: 5s
      retries: 60
YAML
  fi
  cat <<'YAML'
  tedd-dns:
    image: ${TEDD_DNS_IMAGE}
    restart: unless-stopped
    environment:
      TEDD_DNS_SETUP_KEY: ${TEDD_DNS_SETUP_KEY}
YAML
  if [ "$db" != "sqlite" ]; then
    cat <<'YAML'
      TEDD_DNS_MODULE: mysql
      TEDD_DNS_CONFIG: ${TEDD_DNS_CONFIG}
YAML
  fi
  if [ "$db" = "mysql" ]; then
    cat <<'YAML'
    depends_on:
      mysql:
        condition: service_healthy
YAML
  fi
  if [ "$host_network" = true ]; then
    say "    network_mode: host"
    say "    cap_add:"
    say "      - NET_BIND_SERVICE"
  else
    say "    ports:"
    say "      - \"$dns_publish:53/udp\""
    say "      - \"$dns_publish:53/tcp\""
    say "      - \"$http_port:5380\""
    say "      - \"$https_port:5381\""
  fi
  say "    volumes:"
  say "      - tedd-dns-data:/data"
  if [ -n "$socket_dir" ]; then
    say "      - \"$socket_dir:/run/tedd-dns-mysql\""
  fi
  say "volumes:"
  say "  tedd-dns-data:"
  if [ "$db" = "mysql" ]; then
    say "  mysql-data:"
  fi
} >"$compose_file"

# ---------------------------------------------------------------------------------------------------------------------
# Start
# ---------------------------------------------------------------------------------------------------------------------
step "Start the containers"
docker compose --project-directory "$dir" up -d --remove-orphans

step "Wait for the web interface"
ready=false
for _ in $(seq 1 90); do
  # The port is open when the server listens. With curl, the page must also answer.
  if (exec 3<>"/dev/tcp/127.0.0.1/$http_port") 2>/dev/null; then
    if ! command -v curl >/dev/null 2>&1 || curl -fsS -o /dev/null --max-time 5 "http://127.0.0.1:$http_port/setup" 2>/dev/null; then
      ready=true
      break
    fi
  fi
  sleep 2
done

address="${dns_address:-$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit } }')}"
address="${address:-<address of this computer>}"
if $build; then
  update_text="get the new source, then run this script again in the same way"
else
  update_text="run this script again in the same way (it downloads the newest image)"
fi

if ! $ready; then
  say ""
  say "The web interface did not answer on port $http_port in 3 minutes. The log of the server:"
  docker compose --project-directory "$dir" logs --tail 40 tedd-dns || true
  die "The installation is not complete. Correct the cause and run the script again."
fi

cat <<EOF

Tedd.DNS runs.

  Web interface   http://$address:$http_port   (HTTPS: https://$address:$https_port, self-signed certificate)
  Setup key       $setup_key
  DNS server      $address, port $dns_port (UDP and TCP)
  Store           $db
  Folder          $dir   (compose.yaml and .env with the setup key and the passwords)

Next steps
  1. Open the web interface. It asks for the setup key and makes the first administrator.
  2. Add block lists in Lists. Set $address as the DNS server in your router or on your devices.

Commands
  Log        docker compose --project-directory $dir logs -f tedd-dns
  Stop       docker compose --project-directory $dir stop
  Update     $update_text
  Remove     docker compose --project-directory $dir down      (add -v to delete the data also)
EOF
