#!/usr/bin/env bash
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# Provisions one more school on a HOSTING host (where the maintainers run the schools' SMP stacks, each
# reaching the internet through frpc -> the shared VPS running frps; see docs/hosting.md). One school =
# one SMP stack: its own folder, so its own compose project, volumes, secrets and backups.
#
#   tools/new-school.sh SLUG --frp-server VPS[:PORT] --frp-token-file FILE (--base-domain D | --hostname H) [options]
#   tools/new-school.sh SLUG --route direct (--base-domain D | --hostname H) [options]    no frps, no token
#
# --route direct (SMP_PUBLIC_ROUTE=direct): a school whose public address reaches this host itself (a public
# address of its own, or a router that forwards TCP 443 and the WireGuard UDP port here): no frpc, no frps entry,
# no token, no public UDP port on the VPS. The stack's published ports then bind to --bind-addr (default every
# address), not to 127.0.0.1.
#
# It works out what must be unique on this host (folder, compose project, docker subnet, the school's public UDP
# port on the VPS for WireGuard, the host ports), refuses anything already taken, writes the answers for
# `install.sh --answers` (online access mode, public hostname <slug>.<base domain>, the AD domain
# ad.<public hostname>, a NetBIOS name derived from the slug, scheduled backups) and runs the installer
# unattended. At the end it prints what the VPS operator still has to do (frps port, DNS record).
# Nothing is read from stdin. --dry-run only shows the plan.
set -euo pipefail
# [A-Za-z0-9] in the checks below means ASCII only: in a UTF-8 locale bash's ranges also take é, ａ or ٣.
unset LC_ALL; export LC_COLLATE=C

here=$(cd "$(dirname "$0")/.." && pwd -P)
[ -f "$here/install.sh" ] && [ -f "$here/docker-compose.yml" ] || { echo "error: $here is not an SMP folder" >&2; exit 1; }
# The installer's helpers (is_cidr, ip_in_cidr, netbios_from, is_ad_domain, ...): sourcing it defines them and nothing else.
# shellcheck source=install.sh
source "$here/install.sh"

usage() {
    cat <<EOF
Usage: tools/new-school.sh SLUG [options]

SLUG        the school's short name: a-z, 0-9 and -, 1-30 characters (e.g. iskola)

Required (the flags, or the environment variable in brackets):
  --frp-server ADDR[:PORT]    the VPS running frps [SMP_HOSTING_FRP_SERVER], port default 7000
  --frp-token-file FILE       a file holding frps's auth.token [SMP_HOSTING_FRP_TOKEN_FILE]
                              (both only for --route frp, the default)
  --base-domain DOMAIN        the school's public hostname is SLUG.DOMAIN [SMP_HOSTING_BASE_DOMAIN]
  --hostname HOST             ... or give the whole public hostname instead of --base-domain

Options:
  --route frp|direct          how the public name reaches this host [SMP_HOSTING_ROUTE]. frp (default): through
                              frps on the VPS. direct: the school's own public address reaches this host (no
                              frpc, no frps entry, no token; the --frp-*, --udp-port and --udp-range flags are
                              refused with it)
  --bind-addr IP              direct only: the host address the stack's HTTP, HTTPS and WireGuard ports bind to
                              (default 0.0.0.0, every address: give the school's public address if the host has more;
                              the database stays on 127.0.0.1, DNS on --sinkhole-ip)
  --public-port N             the HTTPS port the PCs use on the public name, when it isn't 443 (SMP_PUBLIC_PORT).
                              frp: the VPS's frps.toml vhostHTTPSPort must be it; direct: the port the internet reaches
  --dir DIR                   the school's folder (default: /opt/smp-SLUG; its name must not be "smp")
  --udp-port N                the school's public UDP port on the VPS (WireGuard). Default: the first free
  --udp-range A-B             one of these (default 7002-7099); if several hosting hosts share one VPS,
                              give each its own range, this script only sees this host [SMP_HOSTING_UDP_RANGE]
  --subnet CIDR               the stack's docker network (default: the first free 172.31.N.0/24, N from 254 down)
  --school-name NAME          the school's name in the portal (default: SLUG)
  --admin NAME                the first administrator's username (default: admin)
  --cloudflare-token-file F   Let's Encrypt through Cloudflare DNS (a token file); implies the certificate
                              mode letsencrypt [SMP_HOSTING_CLOUDFLARE_TOKEN_FILE], needs --acme-email
  --acme-email ADDRESS        Let's Encrypt's contact address [SMP_HOSTING_ACME_EMAIL]
                              (without a token the certificate mode is manual: put fullchain.pem and
                              privkey.pem into DIR/nginx/certs/ yourself)
  --frp-ca-file FILE          check frps's certificate against this CA (docs/frps-vps.md section 3)
  --frp-tls-name NAME         the name in frps's certificate, if not the server address
  --backup off|hourly|daily|weekly   scheduled backups (default daily), --backup-keep DAYS (default 14)
  --sinkhole-ip IP            the DNS sinkhole's bind address (default 127.0.0.1)
  --ref REF | --download-url URL | --sha256 HASH    what install.sh downloads (default: its own: newest main)
  --dry-run                   show what would be done; write and start nothing
  -h, --help

The host ports (web, DNS, WireGuard, database) are picked from a free block and bound to 127.0.0.1 where the
docker-compose.yml allows (SMP_BIND_ADDR): behind frp the host needs none of them.
EOF
}

# ------------------------------------------------------------------ arguments
slug="" dir="" hostname="" base_domain=${SMP_HOSTING_BASE_DOMAIN:-} frp_server=${SMP_HOSTING_FRP_SERVER:-}
token_file=${SMP_HOSTING_FRP_TOKEN_FILE:-} udp_port="" udp_range=${SMP_HOSTING_UDP_RANGE:-7002-7099} subnet=""
school_name="" admin=admin cf_file=${SMP_HOSTING_CLOUDFLARE_TOKEN_FILE:-} acme_email=${SMP_HOSTING_ACME_EMAIL:-}
ca_file="" tls_name="" backup=daily backup_keep=14 sinkhole=127.0.0.1 dry=no
route=${SMP_HOSTING_ROUTE:-frp} bind_addr="" public_port="" frp_flags=""  # frp_flags: the first frp-only flag given
inst_args=()
while [ $# -gt 0 ]; do
    case $1 in
        -h | --help) usage; exit 0 ;;
        --dry-run) dry=yes ;;
        --dir | --hostname | --base-domain | --frp-server | --frp-token-file | --udp-port | --udp-range | --subnet | --school-name | --admin \
            | --cloudflare-token-file | --acme-email | --frp-ca-file | --frp-tls-name | --backup | --backup-keep | --sinkhole-ip | --ref | --download-url | --sha256 \
            | --route | --bind-addr | --public-port)
            [ $# -ge 2 ] && [ -n "$2" ] || die "$1 needs a value (see --help)"
            case $1 in
                --dir) dir=$2 ;;
                --hostname) hostname=${2,,} ;;
                --base-domain) base_domain=${2,,} ;;
                --frp-server) frp_server=$2 ;;
                --frp-token-file) token_file=$2 ;;
                --udp-port) udp_port=$2 ;;
                --udp-range) udp_range=$2 ;;
                --subnet) subnet=$2 ;;
                --school-name) school_name=$2 ;;
                --admin) admin=$2 ;;
                --cloudflare-token-file) cf_file=$2 ;;
                --acme-email) acme_email=$2 ;;
                --frp-ca-file) ca_file=$2 ;;
                --frp-tls-name) tls_name=$2 ;;
                --backup) backup=$2 ;;
                --backup-keep) backup_keep=$2 ;;
                --sinkhole-ip) sinkhole=$2 ;;
                --route) route=$2 ;;
                --bind-addr) bind_addr=$2 ;;
                --public-port) public_port=$2 ;;
                --ref | --download-url | --sha256) inst_args+=("$1" "$2") ;;
            esac
            case $1 in --frp-server | --frp-token-file | --udp-port | --udp-range | --frp-ca-file | --frp-tls-name) frp_flags=${frp_flags:-$1} ;; esac
            shift
            ;;
        -*) die "unknown option: $1 (see --help)" ;;
        *) [ -z "$slug" ] || die "one school at a time: got \"$slug\" and \"$1\""; slug=$1 ;;
    esac
    shift
done

[ -n "$slug" ] || { usage >&2; exit 1; }
[[ $slug =~ ^[a-z0-9]([a-z0-9-]{0,28}[a-z0-9])?$ ]] || die "the slug \"$slug\" is not valid: a-z, 0-9 and - only, 1-30 characters, no - at either end"
[ -n "$hostname" ] || {
    [ -n "$base_domain" ] || die "give --base-domain (the hostname becomes $slug.<domain>) or --hostname"
    hostname=$slug.$base_domain
}
is_public_name "$hostname" || die "the public hostname \"$hostname\" is not a valid DNS name"
ad_domain=ad.$hostname
is_ad_domain "$ad_domain" || die "the AD domain \"$ad_domain\" (ad.<public hostname>) is not valid (labels of a-z 0-9 -, each up to 63 characters, 253 in all, not .local)"
netbios=$(netbios_from "$ad_domain")
is_netbios "$netbios" || die "can't derive a valid NetBIOS name from $ad_domain (got \"$netbios\")"
case $route in frp | direct) ;; *) die "--route: frp or direct (got \"$route\")" ;; esac
frp_addr="" frp_port="" frp_token="" range_lo="" range_hi=""
if [ "$route" = direct ]; then
    [ -z "$frp_flags" ] || die "$frp_flags is for --route frp: a direct school has no frps entry, token or public UDP port on a VPS"
    [ -z "$bind_addr" ] || is_ipv4 "$bind_addr" || die "--bind-addr \"$bind_addr\" is not an IPv4 address"
else
    [ -z "$bind_addr" ] || die "--bind-addr is for --route direct (a frp stack binds to 127.0.0.1: only frpc reaches it)"
    [ -n "$frp_server" ] || die "give --frp-server (the VPS running frps)"
    frp_addr=${frp_server%:*} frp_port=7000
    [ "$frp_addr" = "$frp_server" ] || frp_port=${frp_server##*:}
    is_name "$frp_addr" || die "--frp-server \"$frp_server\": not a host name or address"
    is_port "$frp_port" || die "--frp-server \"$frp_server\": not a port number"
    [ -n "$token_file" ] || die "give --frp-token-file (a file holding frps's auth.token; never on the command line)"
    [ -f "$token_file" ] && [ -r "$token_file" ] || die "can't read the token file $token_file"
    frp_token=$(trim "$(head -n 1 "$token_file")")
    is_secret "$frp_token" || die "the token in $token_file is empty or has characters .env can't hold (use letters, digits and . _ ~ : @ / + = -)"
    [[ $udp_range =~ ^([0-9]+)-([0-9]+)$ ]] || die "--udp-range must look like 7002-7099"
    range_lo=${BASH_REMATCH[1]} range_hi=${BASH_REMATCH[2]}
    is_port "$range_lo" && is_port "$range_hi" && [ "$range_lo" -le "$range_hi" ] || die "--udp-range $udp_range is not a range of ports"
    [ -z "$udp_port" ] || is_port "$udp_port" || die "--udp-port \"$udp_port\" is not a port number"
fi
[ -z "$public_port" ] || is_port "$public_port" || die "--public-port \"$public_port\" is not a port number"
[ -z "$subnet" ] || { is_cidr "$subnet" && [ "${subnet#*/}" -le 29 ] || die "--subnet \"$subnet\" is not an IPv4 range like 172.31.7.0/24"; }
[ -n "$school_name" ] || school_name=$slug
is_backup_interval "$backup" || die "--backup: off, hourly, daily or weekly"
is_days "$backup_keep" || die "--backup-keep: a whole number of days, 1 or more"
is_ipv4 "$sinkhole" || die "--sinkhole-ip \"$sinkhole\" is not an IPv4 address"
[[ $admin =~ ^[A-Za-z0-9._@-]{1,128}$ ]] || die "--admin: letters, digits and . _ @ - only"
cert_mode=manual cf_token=""
if [ -n "$cf_file" ]; then
    [ -f "$cf_file" ] && [ -r "$cf_file" ] || die "can't read the Cloudflare token file $cf_file"
    cf_token=$(trim "$(head -n 1 "$cf_file")")
    is_secret "$cf_token" || die "the token in $cf_file is empty or has characters .env can't hold"
    is_email "$acme_email" || die "Let's Encrypt needs --acme-email (a valid address)"
    cert_mode=letsencrypt-cloudflare
fi
if [ -n "$ca_file" ]; then [ -f "$ca_file" ] && [ -r "$ca_file" ] || die "can't read the CA file $ca_file"; ca_file=$(cd "$(dirname "$ca_file")" && pwd -P)/$(basename "$ca_file"); fi
[ -z "$tls_name" ] || is_name "$tls_name" || die "--frp-tls-name \"$tls_name\" is not a host name"
[ -z "$tls_name" ] || [ -n "$ca_file" ] || die "--frp-tls-name needs --frp-ca-file"

dir=${dir:-/opt/smp-$slug}
case $dir in /*) ;; *) dir=$PWD/$dir ;; esac
dir=${dir%/}
[ "$(basename "$dir")" != smp ] || die "the folder must not be named \"smp\" (that is the default compose project of a single-school install)"
# compose's project name: the folder name, lower case, only a-z 0-9 _ -
project=$(basename "$dir" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9_-')
project=${project#[_-]}
[ -n "$project" ] || die "the folder name $(basename "$dir") gives no usable compose project name"

command -v docker >/dev/null || die "docker is not installed"
docker info </dev/null >/dev/null 2>&1 || die "can't talk to the docker daemon (is it running? are you in the docker group?)"

# ------------------------------------------------------------------ what is taken on this host
# The other stacks: sibling folders smp-* of the school's folder and every compose project docker knows
# (its working_dir label), with the default of each setting where their .env has none.
declare -A SEEN_DIR=()
stacks=()
add_stack() {
    local d=${1%/}
    [ -n "$d" ] && [ "$d" != "$dir" ] && [ -f "$d/docker-compose.yml" ] && [ -z "${SEEN_DIR[$d]:-}" ] || return 0
    SEEN_DIR[$d]=1
    stacks+=("$d")
}
for d in "$(dirname "$dir")"/smp-*; do [ ! -d "$d" ] || add_stack "$d"; done
while IFS= read -r d; do add_stack "$d"; done < <(docker ps -a --format '{{.Label "com.docker.compose.project.working_dir"}}' </dev/null 2>/dev/null | sort -u)
# shellcheck disable=SC2086  # (a list of folders, split on spaces)
for d in ${SMP_HOSTING_STACKS:-}; do add_stack "$d"; done  # (more folders to check, space separated)
stack_env() { local v=""; [ ! -f "$1/.env" ] || v=$(sed -n "s/^$2=//p" "$1/.env" | tail -n 1); printf '%s' "${v:-$3}"; }

declare -A T_HOST=() T_UDP=() T_PORT=()
t_subnets=()  # "cidr|who"
for s in "${stacks[@]}"; do
    h=$(stack_env "$s" SMP_PUBLIC_HOSTNAME "")
    [ -z "$h" ] || T_HOST[$h]=$s
    u=$(stack_env "$s" SMP_WG_PUBLIC_UDP_PORT "")
    [ -z "$u" ] || T_UDP[$u]=$s
    t_subnets+=("$(stack_env "$s" SMP_DOCKER_SUBNET 172.31.255.0/24)|the stack $s")
    T_PORT[$(stack_env "$s" SMP_HTTP_PORT 80)]="the stack $s (SMP_HTTP_PORT)"
    T_PORT[$(stack_env "$s" SMP_HTTPS_PORT 443)]="the stack $s (SMP_HTTPS_PORT)"
    T_PORT[$(stack_env "$s" SMP_DNS_PORT 53)]="the stack $s (SMP_DNS_PORT)"
    T_PORT[$(stack_env "$s" SMP_WG_PORT 51820)]="the stack $s (SMP_WG_PORT)"
    T_PORT[$(stack_env "$s" SMP_DB_PORT 5432)]="the stack $s (the database)"
done
# docker's own networks and this host's routes also own address ranges
while IFS= read -r c; do
    is_cidr "$c" && t_subnets+=("$c|a docker network") || true
done < <(docker network ls -q </dev/null 2>/dev/null | xargs -r docker network inspect -f '{{range .IPAM.Config}}{{.Subnet}} {{end}}' 2>/dev/null | tr ' ' '\n')
if command -v ip >/dev/null 2>&1; then
    while IFS= read -r c; do
        is_cidr "$c" && t_subnets+=("$c|a route of this host") || true
    done < <(ip -4 route show 2>/dev/null | awk '{print $1}')
fi
listening() {  # listening PORT: something on this host listens on it (TCP or UDP)
    command -v ss >/dev/null 2>&1 || return 1
    grep -qE "[:.]$1\$" < <(ss -H -ln -t -u 2>/dev/null | awk '{print $5}')
}
overlap() {  # overlap CIDR CIDR
    ip_in_cidr "${1%/*}" "$2" || ip_in_cidr "${2%/*}" "$1"
}
subnet_clash() {  # subnet_clash CIDR -> prints who owns an overlapping range; status 0 if there is one
    local e
    for e in "${t_subnets[@]}"; do
        if overlap "$1" "${e%%|*}"; then printf '%s (%s)' "${e%%|*}" "${e#*|}"; return 0; fi
    done
    return 1
}

# ------------------------------------------------------------------ refusals
[ ! -e "$dir" ] || [ -d "$dir" ] || die "$dir exists and is not a folder"
if [ -d "$dir" ] && [ -n "$(ls -A "$dir" 2>/dev/null)" ]; then die "the folder $dir already exists and is not empty (a school lives there already?)"; fi
[ -z "${T_HOST[$hostname]:-}" ] || die "the public hostname $hostname is already used by the stack ${T_HOST[$hostname]}"
for s in "${stacks[@]}"; do
    [ "$(basename "$s" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9_-')" != "$project" ] || die "the compose project name \"$project\" is already used by the stack $s"
done
if [ -n "$(docker ps -aq --filter "label=com.docker.compose.project=$project" </dev/null)" ] \
    || [ -n "$(docker volume ls -q --filter "label=com.docker.compose.project=$project" </dev/null)" ] \
    || [ -n "$(docker network ls -q --filter "label=com.docker.compose.project=$project" </dev/null)" ]; then
    die "docker already has containers, volumes or a network of a compose project named \"$project\" (a school removed without ./uninstall.sh?)"
fi
if [ "$route" = direct ]; then
    udp_port=""  # nothing is allocated on a VPS: PCs reach this host's own WireGuard port (wg_port below)
elif [ -n "$udp_port" ]; then
    [ -z "${T_UDP[$udp_port]:-}" ] || die "the public UDP port $udp_port is already the WireGuard port of the stack ${T_UDP[$udp_port]}"
else
    for ((p = range_lo; p <= range_hi; p++)); do
        if [ -z "${T_UDP[$p]:-}" ]; then udp_port=$p; break; fi
    done
    [ -n "$udp_port" ] || die "every UDP port of $udp_range is taken by a stack on this host: widen --udp-range"
fi
if [ -n "$subnet" ]; then
    if who=$(subnet_clash "$subnet"); then die "the docker subnet $subnet overlaps $who"; fi
else
    for ((n = 254; n >= 1; n--)); do
        if ! subnet_clash "172.31.$n.0/24" >/dev/null; then subnet=172.31.$n.0/24; break; fi
    done
    [ -n "$subnet" ] || die "no free 172.31.N.0/24 range on this host: give --subnet"
fi
# Host ports: one block of 10 per school, from 21000 up, the first block of which none is used or listened on.
port_free() { [ -z "${T_PORT[$1]:-}" ] && ! listening "$1"; }
base=0
for ((n = 21000; n < 29000; n += 10)); do
    ok=yes
    for ((i = 0; i < 5; i++)); do port_free $((n + i)) || ok=no; done
    if [ $ok = yes ]; then base=$n; break; fi
done
[ $base != 0 ] || die "no free block of 5 host ports between 21000 and 29000"
http_port=$base https_port=$((base + 1)) dns_port=$((base + 2)) wg_port=$((base + 3)) db_port=$((base + 4))
# The database port: an old docker-compose.yml publishes a fixed 127.0.0.1:5432, so a second stack can't start
# (later ones read SMP_DB_PORT, and the current one doesn't publish the database at all).
compose_db_note=""
if grep -q '127.0.0.1:5432:5432' "$here/docker-compose.yml"; then
    compose_db_note="this SMP's docker-compose.yml publishes the database on a fixed 127.0.0.1:5432 and does not read SMP_DB_PORT / SMP_BIND_ADDR yet (see docs/hosting.md, \"Several stacks on one host\")"
    if listening 5432; then die "port 5432 is already in use on this host and $compose_db_note: only one stack can run until that is changed"; fi
fi

# ------------------------------------------------------------------ the plan
step "The school $slug"
say "folder:             $dir (compose project $project)"
say "public hostname:    $hostname   (AD domain $ad_domain, NetBIOS $netbios)"
if [ "$route" = direct ]; then
    say "public route:       direct (no frps, no token): $hostname reaches this host itself${public_port:+, HTTPS on port $public_port}"
else
    say "frps:               $frp_addr:$frp_port   public UDP port for WireGuard: $udp_port${public_port:+   HTTPS port on the VPS: $public_port}"
fi
say "docker subnet:      $subnet"
if [ "$route" = direct ]; then
    say "host ports:         web $http_port/$https_port and WireGuard $wg_port/udp on ${bind_addr:-every address}, DNS $sinkhole:$dns_port, database 127.0.0.1:$db_port"
else
    say "host ports:         web $http_port/$https_port, DNS $sinkhole:$dns_port, WireGuard $wg_port/udp, database 127.0.0.1:$db_port (bound to 127.0.0.1)"
fi
say "certificate:        $([ "$cert_mode" = manual ] && echo "manual (you put a trusted certificate into $dir/nginx/certs/)" || echo "Let's Encrypt through Cloudflare ($acme_email)")"
say "backups:            $backup, kept $backup_keep days"
[ -z "$compose_db_note" ] || warn "note: $compose_db_note"
say "other stacks seen:  ${#stacks[@]}"

print_direct_notes() {
    step "For whoever runs the school's public address (direct route: no VPS, no frps)"
    say "1. DNS (the zone of ${hostname#*.}): $hostname  A  <the school's public IPv4>   DNS only (NOT proxied through Cloudflare)"
    say "2. the public address reaches this host: forward TCP ${public_port:-443} -> this host's port $https_port"
    say "   and UDP $wg_port -> this host's port $wg_port (the device tunnel: PCs use $hostname:$wg_port; change it under Settings -> Device tunnel)"
    say "   Never forward 53 or 80 (the DNS filter and the block page are for the school's network only); the host's firewall"
    say "   must allow those two ports in. Behind a router that maps ports, keep the port numbers above or adjust the settings."
    say "3. nothing is needed on any VPS; this school has no entry in frps and uses no token"
    say ""
    say "Check from outside:  curl -sS https://$hostname$([ -z "$public_port" ] || [ "$public_port" = 443 ] || printf ':%s' "$public_port")/healthz   (once the certificate is in place)"
    say "Monitoring (tools/monitor.conf.example), add on the monitoring host:"
    say "   url  school-$slug  https://$hostname$([ -z "$public_port" ] || [ "$public_port" = 443 ] || printf ':%s' "$public_port")/readyz"
    say "and on this host:"
    say "   stack  school-$slug  $dir"
}

print_operator_notes() {
    if [ "$route" = direct ]; then print_direct_notes; return; fi
    step "For the VPS operator (frps host $frp_addr)"
    say "1. frps.toml, allowPorts: make sure this port is allowed (add { single = $udp_port }, or a range that holds it), then: systemctl restart frps"
    say "2. firewall (the cloud one AND the instance's): allow $udp_port/udp   e.g. ufw allow $udp_port/udp"
    say "3. DNS (the zone of ${hostname#*.}): $hostname  A  <the VPS's public IPv4>   DNS only (NOT proxied through Cloudflare)"
    say "   nothing is needed for $ad_domain: the PCs get it from the domain controller through the tunnel"
    say "4. nothing else changes on the VPS: HTTPS ${public_port:-443} is shared by name (SNI), frpc registers $hostname by itself"
    [ -z "$public_port" ] || [ "$public_port" = 443 ] || say "   ($public_port: frps.toml's vhostHTTPSPort must be $public_port, and the firewalls must allow $public_port/tcp; one frps serves one port for all its schools)"
    say ""
    ppsuffix=$([ -z "$public_port" ] || [ "$public_port" = 443 ] || printf ':%s' "$public_port")
    say "Check from outside:  curl -sS --resolve $hostname:${public_port:-443}:<VPS IP> https://$hostname$ppsuffix/healthz   (once the certificate is in place)"
    say "Monitoring (tools/monitor.conf.example), add on the VPS / the monitoring host:"
    say "   url  school-$slug  https://$hostname$ppsuffix/readyz"
    say "and on this host:"
    say "   stack  school-$slug  $dir"
}

if [ $dry = yes ]; then
    say ""
    say "dry run: nothing was written or started."
    print_operator_notes
    exit 0
fi

# ------------------------------------------------------------------ do it
mkdir -p "$dir"
answers=$(mktemp "${TMPDIR:-/tmp}/smp-answers.XXXXXX")  # mode 600: holds the tokens
trap 'rm -f -- "$answers"' EXIT
{
    echo "# written by tools/new-school.sh for $slug"
    echo "SMP_ACCESS_MODE=online"
    echo "SMP_PUBLIC_HOSTNAME=$hostname"
    echo "SMP_PUBLIC_ROUTE=$route"
    if [ "$route" = frp ]; then
        echo "SMP_FRP_SERVER_ADDR=$frp_addr"
        echo "SMP_FRP_SERVER_PORT=$frp_port"
        echo "SMP_FRP_TOKEN=$frp_token"
        if [ -n "$ca_file" ]; then
            echo "SMP_FRP_TLS_VERIFY=yes"
            echo "SMP_FRP_CA_FILE=$ca_file"
            [ -z "$tls_name" ] || echo "SMP_FRP_TLS_SERVER_NAME=$tls_name"
        else
            echo "SMP_FRP_TLS_VERIFY=no"
        fi
    fi
    echo "SMP_CERT_MODE=$([ "$cert_mode" = manual ] && echo manual || echo letsencrypt)"
    if [ "$cert_mode" != manual ]; then
        echo "SMP_ACME_EMAIL=$acme_email"
        echo "CLOUDFLARE_API_TOKEN=$cf_token"
    fi
    echo "SMP_AD_DOMAIN=$ad_domain"
    echo "SMP_AD_NETBIOS=$netbios"
    echo "SMP_DC_LAN_ACCESS=off"
    echo "SMP_BACKUP_INTERVAL=$backup"
    echo "SMP_BACKUP_KEEP_DAYS=$backup_keep"
    echo "SMP_SINKHOLE_IP=$sinkhole"
    echo "SMP_SCHOOL_NAME=$school_name"
    echo "SMP_ADMIN_USERNAME=$admin"
    echo "SMP_DOCKER_SUBNET=$subnet"
    echo "SMP_HTTP_PORT=$http_port"
    echo "SMP_HTTPS_PORT=$https_port"
    echo "SMP_DNS_PORT=$dns_port"
    echo "SMP_WG_PORT=$wg_port"
    [ "$route" = direct ] || echo "SMP_WG_PUBLIC_UDP_PORT=$udp_port"
    [ -z "$public_port" ] || echo "SMP_PUBLIC_PORT=$public_port"
    echo "SMP_DB_PORT=$db_port"
    if [ "$route" = frp ]; then echo "SMP_BIND_ADDR=127.0.0.1"; else [ -z "$bind_addr" ] || echo "SMP_BIND_ADDR=$bind_addr"; fi
} >"$answers"

step "Installing SMP for $slug (this builds the containers: allow 5-10 minutes)"
if ! bash "$here/install.sh" --dir "$dir" --answers "$answers" "${inst_args[@]}"; then
    say ""
    warn "The installation of $slug stopped (see above). The folder $dir stays as it is: fix the cause, then either"
    warn "  cd $dir && ./install.sh --local --answers <your answers file>   (if the .env was written: ./install.sh --local)"
    warn "or remove it again (cd $dir && ./uninstall.sh; then rm -rf $dir) and re-run this script."
    exit 1
fi
print_operator_notes
