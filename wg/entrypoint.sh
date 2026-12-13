#!/bin/sh
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# Entry point of the opt-in `wg` service (docker compose --profile tunnel up -d): the
# gateway that ends the WireGuard device tunnel of approved PCs (kernel WireGuard, wg0).
# Full description: docs/tunnel-gateway.md.
#
# The gateway holds no list of its own. The SMP server writes /shared/peers.json (the
# `wgshared` volume), this script polls it every 5 seconds and, when its content changes,
# rebuilds (1) the WireGuard peers (`wg syncconf`: a full replace, so a peer removed from
# the file is cut off at the next poll) and (2) the nftables ruleset (nft-ruleset.sh).
# Every 10 seconds (and after each change) it writes /shared/status.json: the gateway's
# public key and, per peer, the last handshake and the byte counters.
#
#  - The gateway's private key is made on first start (wg genkey, mode 600) and lives only
#    in the `wgdata` volume (/data): never in .env, never in /shared, never in a log.
#  - Until the first valid peers.json arrives the gateway has no peers and drops
#    everything; SMP_WG_SUBNET (default 10.77.0.0/16) only sets its address meanwhile.
#    Afterwards the file's subnet and gateway_address win.
#  - A missing, half-written or invalid peers.json is ignored: the last good state stays
#    (logged once per change). A bad "allow" entry is skipped and logged.
#  - No NAT, with two exceptions: traffic that leaves the Docker host for the LAN (masqueraded,
#    see SMP_WG_LAN_VIA in nft-ruleset.sh) and DNS (Phase 5). A peer's UDP/TCP port 53 query to the
#    gateway's own tunnel address is DNATed to SMP_WG_DNS_UPSTREAM (default
#    dns-sinkhole:1053) and masqueraded, for that flow only (the sinkhole has no route
#    back to the tunnel subnet). The upstream NAME is resolved by docker's DNS at start and
#    on every poll: when the address changes (container recreated) the ruleset is reloaded;
#    while it does not resolve the DNS rules stay out and the gateway runs on (logged once
#    per change). It does not depend on peers.json. SMP_WG_DNS_UPSTREAM set but EMPTY
#    switches the feature off: no nat rules at all. Every other destination container
#    needs a route to the tunnel subnet via this container (docs/tunnel-gateway.md).
#  - Domain controller route (Phase 6): when SMP_DC_IP is set, the PCs reach the Samba DC at
#    that ONE address. The gateway keeps a host route `SMP_DC_IP/32 via <address of the
#    SMP_WG_DC_HOST container>` (default samba-dc, resolved by docker's DNS at start and on
#    every poll, like the DNS upstream). SMP_DC_IP is the DC's address INSIDE the tunnel
#    subnet below the PC pool (default 10.77.0.2) or a LAN address of the Docker host. The
#    /32 beats wg0's connected route, so the packets leave through eth0. While the name does
#    not resolve the route is removed and the gateway runs on (logged once per change).
#    Re-checked against the subnet whenever peers.json changes it. Empty SMP_DC_IP = off.
#    No NAT; whether a PC may reach it is the `allow` list's business (nft-ruleset.sh).
#  - Several units (peers.json v2, wg/units.sh): when peers.json carries a "units" list, ONE
#    wg0 serves several units. Each unit has its own tunnel subnet (wg0 gets one address per
#    unit), peers, allow list, DC address + DC container and DNS upstream, all from the file
#    (the SMP_DC_IP / SMP_WG_DC_HOST / SMP_WG_DNS_UPSTREAM settings above are the v1
#    single-unit feature and are not used then). nft-ruleset.sh --units keeps every unit's
#    peers to that unit's destinations. A v1 file switches back. docs/tunnel-gateway.md.
#  - Tests: SMP_WG_DRY_RUN=1 makes a configuration error exit 1 instead of waiting;
#    SMP_WG_SHARED / SMP_WG_DATA / SMP_WG_RUN override the three directories.
set -eu

here=$(dirname "$0")
# shellcheck source=lib.sh
. "$here/lib.sh"

shared=${SMP_WG_SHARED:-/shared}
data=${SMP_WG_DATA:-/data}
run=${SMP_WG_RUN:-/run/wg}
dev=wg0
# The port INSIDE the container; the host/VPS side is SMP_WG_PORT / SMP_WG_PUBLIC_UDP_PORT.
listen_port=51820
poll_seconds=5
status_every=2   # polls: 2 x 5 s = 10 s

say() { echo "smp-wg: $*"; }
warn() { echo "smp-wg: $*" >&2; }

# A configuration error is not a crash: say what is wrong, then wait (restarting would
# only repeat the message). `docker compose ps` shows the container unhealthy meanwhile.
# Fix it, then `docker compose --profile tunnel up -d` recreates it.
misconfigured() {
    while :; do
        echo "smp-wg: NOT STARTED: $*" >&2
        echo "smp-wg: fix it, then run: docker compose --profile tunnel up -d" >&2
        [ "${SMP_WG_DRY_RUN:-0}" = 1 ] && exit 1
        sleep 3600
    done
}

# ---- settings (.env) ---------------------------------------------------------------

port=${SMP_WG_PORT:-51820}
subnet=${SMP_WG_SUBNET:-10.77.0.0/16}
[ -n "$port" ] || port=51820
[ -n "$subnet" ] || subnet=10.77.0.0/16

# host_check HOST: a DNS name (letters, digits, dots, hyphens, underscores) or an IPv4
# address; fails with host_err set
host_check() {
    host_err=''
    case $1 in
        '' | *[!A-Za-z0-9._-]* | .* | *. | *..* | -*) host_err="the host is neither a DNS name nor an IPv4 address"; return 1 ;;
    esac
    case $1 in
        *[!0-9.]*) ;;
        *) v4 "$1" || { host_err="the host is not a valid IPv4 address"; return 1; } ;;
    esac
}

# resolve_v4 HOST: prints HOST's first IPv4 address (docker's DNS), nothing if it does not resolve
resolve_v4() {
    if v4 "$1"; then
        echo "$1"
    else
        timeout 4 getent ahostsv4 "$1" 2> /dev/null | awk 'NR == 1 { print $1 }'
    fi
}

# DNS upstream: unset = the default; set but empty = the DNS feature is off.
dns_up=${SMP_WG_DNS_UPSTREAM-dns-sinkhole:1053}
dns_host=''
dns_port=''
if [ -n "$dns_up" ]; then
    case $dns_up in *:*) ;; *) misconfigured "SMP_WG_DNS_UPSTREAM '$dns_up' is not host:port (like dns-sinkhole:1053; empty switches DNS off)" ;; esac
    dns_host=${dns_up%:*}
    dns_port=${dns_up##*:}
    case $dns_port in '' | *[!0-9]* | 0*) misconfigured "SMP_WG_DNS_UPSTREAM '$dns_up': the port is not a port number" ;; esac
    [ "${#dns_port}" -le 5 ] && [ "$dns_port" -le 65535 ] || misconfigured "SMP_WG_DNS_UPSTREAM '$dns_up': the port is out of range (1-65535)"
    host_check "$dns_host" || misconfigured "SMP_WG_DNS_UPSTREAM '$dns_up': $host_err"
fi

# Domain controller (Phase 6): SMP_DC_IP set = the DC's single address for the PCs; empty or
# unset = the feature is off. SMP_WG_DC_HOST is the DC container's name (default samba-dc).
dc_ip=${SMP_DC_IP:-}
dc_host=${SMP_WG_DC_HOST:-samba-dc}
if [ -n "$dc_ip" ]; then
    v4 "$dc_ip" || misconfigured "SMP_DC_IP '$dc_ip' is not an IPv4 address"
    host_check "$dc_host" || misconfigured "SMP_WG_DC_HOST '$dc_host': $host_err"
fi

case $port in '' | *[!0-9]* | 0*) misconfigured "SMP_WG_PORT '$port' is not a port number" ;; esac
[ "${#port}" -le 5 ] && [ "$port" -le 65535 ] || misconfigured "SMP_WG_PORT '$port' is out of range (1-65535)"

# What the status.json tells the server about how this gateway is published (the server compares it with
# the ports it hands to PCs): the LAN port, the public UDP port of the frp route (SMP_WG_PUBLIC_UDP_PORT,
# which frpc forwards here; null = none, or not a port number: frpc reports that) and the route. Only
# informative: a wrong value here never stops the gateway.
public_udp=${SMP_WG_PUBLIC_UDP_PORT:-}
case $public_udp in '' | *[!0-9]* | 0*) public_udp=null ;; *) [ "${#public_udp}" -le 5 ] && [ "$public_udp" -le 65535 ] || public_udp=null ;; esac
case ${SMP_ACCESS_MODE:-local} in
    hybrid | online) case ${SMP_PUBLIC_ROUTE:-frp} in direct) public_route=direct ;; *) public_route=frp ;; esac ;;
    *) public_route=local ;; # no public route at all (docs: SMP_ACCESS_MODE)
esac

# net_check CIDR: sets net_int, net_len, net_mask; fails with net_err set
net_check() {
    net_err=''
    parse_cidr "$1" 8 30 || { net_err="'$1' is not a network like 10.77.0.0/16 (prefix length 8 to 30)"; return 1; }
    net_int=$(ip2int "$cidr_ip")
    net_len=$cidr_len
    net_mask=$(prefix_mask "$net_len")
    [ $((net_int & net_mask)) -eq "$net_int" ] || { net_err="'$1' has host bits set (did you mean $(int2ip $((net_int & net_mask)))/$net_len?)"; return 1; }
}

# net_clash: prints the first route of this container that overlaps net_int/net_len
# (the docker network's own subnet, usually). wg0's own route does not count, nor do the
# routes listed in $clash_skip (space separated, like 10.77.0.2/32).
net_clash() {
    ip -4 route show | while read -r dest rest; do
        case $rest in *"dev $dev"*) continue ;; esac
        case $dest in */*) ;; *) continue ;; esac
        # clash_skip: the DC /32 routes this script installed itself (never a clash)
        case " ${clash_skip:-} " in *" $dest "*) continue ;; esac
        parse_cidr "$dest" 0 32 || continue
        l=$net_len
        [ "$cidr_len" -ge "$l" ] || l=$cidr_len
        m=$(prefix_mask "$l")
        if [ $(($(ip2int "$cidr_ip") & m)) -eq $((net_int & m)) ]; then
            echo "$dest"
            break
        fi
    done
}

# dc_check: is SMP_DC_IP usable with the current tunnel subnet ($cur_subnet, $cur_len,
# $cur_gw)? Fails with dc_err set. Inside the subnet it must be a host address below the PC
# pool (offset 0-15 from the network address; the server hands PCs offset 16 and up) that is
# neither the gateway's nor a PC's. Outside it, it must not lie in a network this container
# is attached to (the DC would then be on-link and need no route). In a unit (v2,
# dc_inside_only=1) only the inside is allowed.
dc_check() {
    dc_err=''
    dc_n=$(ip2int "$dc_ip")
    if [ $((dc_n >> 24)) -eq 0 ] || [ $((dc_n >> 24)) -eq 127 ] || [ $((dc_n >> 24)) -ge 224 ]; then
        dc_err="'$dc_ip' is a loopback, multicast, reserved or unspecified address"
        return 1
    fi
    dc_m=$(prefix_mask "$cur_len")
    dc_gw=$(ip2int "$cur_gw")
    dc_net=$((dc_gw & dc_m))
    if [ $((dc_n & dc_m)) -eq "$dc_net" ]; then
        if [ "$dc_n" -eq "$dc_gw" ]; then
            dc_err="'$dc_ip' is the gateway's own tunnel address"
        elif [ "$dc_n" -eq "$dc_net" ] || [ "$dc_n" -eq $((dc_net | (0xFFFFFFFF ^ dc_m))) ]; then
            dc_err="'$dc_ip' is the network or broadcast address of the tunnel subnet $cur_subnet"
        elif [ $((dc_n - dc_net)) -ge 16 ]; then
            dc_err="'$dc_ip' is inside the PC address pool of the tunnel subnet $cur_subnet (host offset 16 and up): use an address below .16, like $(int2ip $((dc_net + 2)))"
        elif grep -qx "$dc_ip" "${dc_peers:-$run/peers.addr}" 2> /dev/null; then
            dc_err="'$dc_ip' is already a PC's tunnel address"
        fi
        [ -z "$dc_err" ]
    elif [ "${dc_inside_only:-0}" = 1 ]; then
        # a unit's DC (peers.json v2) lives inside that unit's tunnel subnet (no LAN mode)
        dc_err="'$dc_ip' is outside the unit's tunnel subnet $cur_subnet (a unit's DC address must be inside it, below the PC pool)"
        return 1
    else
        # net_clash reads net_int/net_len (every other user runs net_check right before it)
        net_int=$dc_n
        net_len=32
        dc_clash=$(net_clash)
        [ -z "$dc_clash" ] || dc_err="'$dc_ip' lies in the network $dc_clash that this container is attached to: use an address of the tunnel subnet below the PC pool, or a LAN address outside every Docker network"
        [ -z "$dc_err" ]
    fi
}

net_check "$subnet" || misconfigured "SMP_WG_SUBNET $net_err"
clash=$(net_clash)
[ -z "$clash" ] || misconfigured "SMP_WG_SUBNET $subnet overlaps the network $clash that this container is attached to: choose another tunnel subnet (and keep it different from SMP_DOCKER_SUBNET and the school's LAN)"
cur_subnet=$subnet
cur_len=$net_len
# the gateway's address until peers.json says otherwise: the first host address
cur_gw=$(int2ip $((net_int + 1)))
[ -z "$dc_ip" ] || dc_check || misconfigured "SMP_DC_IP $dc_err"

# ---- directories and key -----------------------------------------------------------

mkdir -p "$run" 2> /dev/null || true
[ -d "$run" ] && [ -w "$run" ] || misconfigured "$run is missing or not writable (docker-compose.yml gives the container a tmpfs there)"
[ -d "$shared" ] || misconfigured "$shared is missing: docker-compose.yml mounts the wgshared volume there"
{ : > "$shared/.smp-wg-probe" && rm -f "$shared/.smp-wg-probe"; } 2> /dev/null \
    || misconfigured "$shared is not writable (the wgshared volume must be mounted read-write)"
[ -d "$data" ] && [ -w "$data" ] || misconfigured "$data is missing or not writable (the wgdata volume must be mounted read-write)"

umask 077
key=$data/private.key
if [ ! -s "$key" ]; then
    say "creating the gateway's private key in the wgdata volume"
    # shellcheck disable=SC2015  # the || part is the error path if any step fails: intended
    wg genkey > "$key.new" && mv "$key.new" "$key" || misconfigured "could not create the private key in $data"
fi
chmod 600 "$key"
pubkey=$(wg pubkey < "$key" 2> /dev/null) || misconfigured "$key is not a valid WireGuard private key (delete it only if you accept that every PC's gateway key changes)"

# ---- the interface -----------------------------------------------------------------

ip link del "$dev" 2> /dev/null || true
err=$(ip link add "$dev" type wireguard 2>&1) || {
    case $err in
        *"not permitted"*) hint="the container lacks the NET_ADMIN capability (docker-compose.yml adds it; was the service started another way?)" ;;
        *) hint="the Docker host has no WireGuard kernel support. Run 'sudo modprobe wireguard' on the HOST (Linux 5.6+ has it built in; older kernels need the wireguard module package), then restart this service. There is no userspace fallback" ;;
    esac
    misconfigured "cannot create the $dev interface ($err): $hint"
}
wg set "$dev" private-key "$key" listen-port "$listen_port" || misconfigured "wg set failed on $dev"
ip addr add "$cur_gw/$cur_len" dev "$dev" || misconfigured "cannot give $dev the address $cur_gw/$cur_len"
ip link set "$dev" up || misconfigured "cannot bring $dev up"

# ---- nftables ----------------------------------------------------------------------

# load_rules GATEWAY PEERS_FILE ALLOW_FILE [DNS_TARGET]: build and (atomically) load the
# ruleset. DNS_TARGET (ip:port) adds the DNS exception; absent or empty: none.
# Generator complaints (skipped allow entries) go to $rules_err.
rules_err=$run/rules.err
load_rules() {
    sh "$here/nft-ruleset.sh" "$1" "$2" "$3" "${4:-}" > "$run/rules.nft" 2> "$rules_err" || return 1
    nft -c -f "$run/rules.nft" 2> "$run/nft.err" || { reason="nft rejected the generated ruleset: $(head -c 300 "$run/nft.err")"; return 1; }
    nft -f "$run/rules.nft" 2> "$run/nft.err" || { reason="nft could not load the ruleset: $(head -c 300 "$run/nft.err")"; return 1; }
}

: > "$run/peers.addr"
: > "$run/allow.lst"
reason=''
# dns_cur: the DNS target (ip:port) the loaded ruleset has; empty = no DNS rules. The first
# load is always without DNS (a host without NAT support must not stop the gateway): the
# DNS rules come with the first poll_dns, right after start.
dns_cur=''
if ! load_rules "$cur_gw" "$run/peers.addr" "$run/allow.lst"; then
    # The nf_tables hint only when nft says the kernel can't do it; any other refusal is shown as nft wrote it.
    case $(cat "$run/nft.err" 2> /dev/null) in
        *"not supported"* | *"No such file or directory"*)
            hint=". The Docker host needs nf_tables ('sudo modprobe nf_tables')" ;;
        *) hint='' ;;
    esac
    misconfigured "the firewall could not be loaded: ${reason:-nft-ruleset.sh failed}$hint"
fi
# LAN destinations (an external DC, a school server): from now on every load masquerades peer
# traffic whose next hop is the container's default gateway, i.e. that leaves the Docker host
# (nft-ruleset.sh). Like DNS, not in the first load. No default route: no such rule.
SMP_WG_LAN_VIA=$(ip -4 route show default | awk '$2 == "via" { print $3; exit }')
export SMP_WG_LAN_VIA
[ -z "$SMP_WG_LAN_VIA" ] || say "LAN destinations are masqueraded (next hop $SMP_WG_LAN_VIA)"
# ...and so they come from the Docker host's own address, which the host itself and the other
# domain controllers trust (a replica DC accepts every port from it). Those addresses are never
# reachable through the tunnel, whatever `allow` says (nft-ruleset.sh, SMP_WG_DENY): the host's
# bridge address (the default gateway), its LAN address (SMP_SINKHOLE_IP) and SMP_DC_PEERS. So is
# the host's address in every other Docker network this container is attached to (several units:
# each unit's network), the first address of each network, which Docker gives the host (its gateway).
host_gws=''
for n in $(ip -4 route show scope link 2> /dev/null | awk -v dev="$dev" '$1 ~ /\// && $0 !~ (" dev " dev "( |$)") { print $1 }'); do
    parse_cidr "$n" 8 30 || continue
    host_gws="$host_gws $(int2ip $(($(ip2int "$cidr_ip") & $(prefix_mask "$cidr_len") | 1)))"
done
SMP_WG_DENY=''
for a in $SMP_WG_LAN_VIA $host_gws $(printf '%s' "${SMP_SINKHOLE_IP:-},${SMP_DC_PEERS:-}" | tr -d ' \t' | tr ',' ' '); do
    if v4 "$a"; then
        SMP_WG_DENY="${SMP_WG_DENY:+$SMP_WG_DENY,}$a"
    else
        warn "'$a' (SMP_SINKHOLE_IP or SMP_DC_PEERS) is not an IPv4 address: it is not protected from the tunnel PCs"
    fi
done
export SMP_WG_DENY
[ -z "$SMP_WG_DENY" ] || say "never reachable through the tunnel: $SMP_WG_DENY"

cleanup() {
    say "stopping"
    # wg0 first: while it exists the firewall must too (no moment of tunnel traffic without the rules)
    ip link del "$dev" 2> /dev/null || true
    nft delete table inet smp_wg 2> /dev/null || true
    exit 0
}
trap cleanup TERM INT

# ---- status.json -------------------------------------------------------------------

applied_version=0
dc_route=''       # the address SMP_DC_IP/32 is routed via now (poll_dc); empty = no route
ctx_id=''         # v2: the unit poll_dns/poll_dc work on right now (units.sh); empty in v1
ulog=''           # log prefix of that unit ("[unit a] "); empty in v1
mode=v1           # v1: one unit from the env (+ peers.json v1); v2: units from peers.json (units.sh)

# write_status: {"gateway_public_key", "updated", "peers_version", "dc_route", "ports": {lan, public_udp, route},
# "peers": {key: {last_handshake, rx, tx}} [, "units": {id: {subnet, gateway_address, dc_route, dns}}  (peers.json v2 only)]}
# peers_version, dc_route and ports are additions to the contract: the version of the last peers.json
# applied, the address of the DC container the DC's /32 route points to (null: none), and how the gateway is
# published (lan: SMP_WG_PORT; public_udp: SMP_WG_PUBLIC_UDP_PORT or null; route: frp, direct or local).
write_status() {
    dump=$(wg show "$dev" dump 2> /dev/null) || return 0
    tmp=$shared/.status.json.tmp
    if [ -n "$dc_route" ] && [ "$mode" = v1 ]; then dc_json="\"$dc_route\""; else dc_json=null; fi
    # shellcheck disable=SC2015  # the || part is the error path if any step fails: intended
    {
        printf '{"gateway_public_key":"%s","updated":%s,"peers_version":%s,"dc_route":%s,"ports":{"lan":%s,"public_udp":%s,"route":"%s"},"peers":{' \
            "$pubkey" "$(date +%s)" "$applied_version" "$dc_json" "$port" "$public_udp" "$public_route"
        # dump: first line is the interface; then per peer: key, psk, endpoint, allowed-ips,
        # latest-handshake, rx, tx, keepalive (tab separated)
        printf '%s\n' "$dump" | awk -F'\t' 'NR > 1 { printf "%s\"%s\":{\"last_handshake\":%.0f,\"rx\":%.0f,\"tx\":%.0f}", (n++ ? "," : ""), $1, $5, $6, $7 }'
        printf '}'
        # v2 only: per unit what is not per peer (dc_route is null at the top level then)
        [ "$mode" != v2 ] || units_status
        printf '}\n'
    } > "$tmp" 2> /dev/null && chmod 644 "$tmp" && mv "$tmp" "$shared/status.json" 2> /dev/null \
        || warn "could not write $shared/status.json"
}

# ---- peers.json --------------------------------------------------------------------

# apply_peers FILE: validate FILE and make the gateway match it. Returns 0 (applied),
# 1 (the content is invalid: ignore it), 2 (valid, but applying failed: try again).
# Sets $reason for 1 and 2.
apply_peers() {
    f=$1
    clash_skip=''
    if jq -e 'type == "object" and has("units")' "$f" > /dev/null 2>&1; then
        apply_units "$f"
        return $?
    fi
    jq -e '
        def ip: type == "string" and test("^(0|[1-9][0-9]{0,2})(\\.(0|[1-9][0-9]{0,2})){3}$");
        type == "object"
        and (.version | type == "number" and . >= 0 and . == floor)
        and (.subnet | type == "string" and test("^[0-9.]+/[0-9]{1,2}$"))
        and (.gateway_address | ip)
        and (.peers | type == "array")
        and all(.peers[]; type == "object"
            and (.public_key | type == "string" and test("^[A-Za-z0-9+/]{43}=$"))
            and (.address | ip))
        and (([.peers[].public_key] | unique | length) == (.peers | length))
        and (([.peers[].address] | unique | length) == (.peers | length))
        and ((.allow // []) | type == "array" and all(.[]; type == "string"))
    ' "$f" > /dev/null 2>&1 || { reason="not valid JSON of the expected shape"; return 1; }

    new_version=$(jq -r '.version' "$f")
    new_subnet=$(jq -r '.subnet' "$f")
    new_gw=$(jq -r '.gateway_address' "$f")
    case $new_version in '' | *[!0-9]*) reason="version '$new_version' is not an integer"; return 1 ;; esac
    net_check "$new_subnet" || { reason="subnet $net_err"; return 1; }
    new_len=$net_len
    new_net=$net_int
    new_mask=$net_mask
    v4 "$new_gw" || { reason="gateway_address is not an IPv4 address"; return 1; }
    gw_int=$(ip2int "$new_gw")
    bcast=$((new_net | (0xFFFFFFFF ^ new_mask)))
    [ $((gw_int & new_mask)) -eq "$new_net" ] && [ "$gw_int" -ne "$new_net" ] && [ "$gw_int" -ne "$bcast" ] \
        || { reason="gateway_address $new_gw is not a host address of $new_subnet"; return 1; }
    if [ "$mode" = v2 ]; then
        # coming back from several units: wg0 carries the units' addresses, not ours, so force
        # the re-address below; the units' DC /32 routes are not a clash
        cur_gw=''
        cur_len=0
        cur_subnet=''
        clash_skip=$(units_dc_routes)
    fi
    if [ "$new_subnet" != "$cur_subnet" ]; then
        clash=$(net_clash)
        [ -z "$clash" ] || { reason="subnet $new_subnet overlaps the network $clash of this container"; return 1; }
    fi

    jq -r '.peers[] | "\(.public_key) \(.address)"' "$f" > "$run/peers.new"
    : > "$run/peers.addr.new"
    : > "$run/wg0.peers.new"
    while read -r pk addr; do
        v4 "$addr" || { reason="peer address '$addr' is not valid"; return 1; }
        a_int=$(ip2int "$addr")
        [ $((a_int & new_mask)) -eq "$new_net" ] && [ "$a_int" -ne "$new_net" ] && [ "$a_int" -ne "$bcast" ] && [ "$a_int" -ne "$gw_int" ] \
            || { reason="peer address $addr is not a usable host address of $new_subnet (or is the gateway's)"; return 1; }
        echo "$addr" >> "$run/peers.addr.new"
        # PublicKey + AllowedIPs = its own /32 only: no endpoint (the PC dials in), no preshared key
        printf '[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n\n' "$pk" "$addr" >> "$run/wg0.peers.new"
    done < "$run/peers.new"
    jq -r '(.allow // [])[]' "$f" > "$run/allow.new"

    # firewall first (a new peer's address is in the set before its packets can arrive);
    # the previous ruleset stays if the new one is refused
    load_rules "$new_gw" "$run/peers.addr.new" "$run/allow.new" "$dns_cur" || { reason=${reason:-"could not build the firewall rules"}; return 2; }
    if [ "$new_gw/$new_len" != "$cur_gw/$cur_len" ]; then
        # shellcheck disable=SC2015  # the || part is the error path if any step fails: intended
        ip addr flush dev "$dev" && ip addr add "$new_gw/$new_len" dev "$dev" \
            || { reason="could not re-address $dev to $new_gw/$new_len"; return 2; }
        cur_gw=$new_gw
        cur_len=$new_len
        cur_subnet=$new_subnet
    fi
    # replace the peer set: peers that are no longer listed are removed
    # syncconf resets whatever the file leaves out, so the file carries the interface too.
    # The key is copied into the tmpfs (mode 600) only for this call, and removed right after.
    printf '[Interface]\nListenPort = %s\nPrivateKey = %s\n\n' "$listen_port" "$(cat "$key")" > "$run/wg0.conf.new"
    cat "$run/wg0.peers.new" >> "$run/wg0.conf.new"
    err=$(wg syncconf "$dev" "$run/wg0.conf.new" 2>&1)
    sync_rc=$?
    rm -f "$run/wg0.conf.new"
    [ "$sync_rc" -eq 0 ] || { reason="wg syncconf failed: $err"; return 2; }
    mv "$run/peers.addr.new" "$run/peers.addr"
    mv "$run/allow.new" "$run/allow.lst"
    applied_version=$new_version
    npeers=$(wc -l < "$run/peers.addr")
    nallow=$(wc -l < "$run/allow.lst")
    say "applied peers.json version $new_version: $npeers peer(s), $nallow allow entr(ies), gateway $cur_gw/$cur_len"
    if [ -s "$rules_err" ]; then
        while read -r l; do warn "peers.json: $l (skipped)"; done < "$rules_err"
    fi
    [ "$mode" != v2 ] || leave_v2
    return 0
}

# poll_peers: returns 0 when something was applied
last_sum=''
err_sum=''
missing_said=0
poll_peers() {
    src=$shared/peers.json
    if [ ! -f "$src" ]; then
        if [ "$missing_said" = 0 ]; then
            say "no $src yet or any more: keeping the current peers ($(wc -l < "$run/peers.addr") peer(s))"
            missing_said=1
        fi
        return 1
    fi
    missing_said=0
    cp "$src" "$run/peers.in" 2> /dev/null || return 1   # one snapshot: what is hashed is what is parsed
    sum=$(sha256sum "$run/peers.in" | cut -d' ' -f1)
    [ "$sum" != "$last_sum" ] || return 1
    reason=''
    rc=0
    apply_peers "$run/peers.in" || rc=$?
    # $run/apply-failed: the healthcheck (docker-compose.yml) reports the gateway unhealthy while the server's
    # newest peers.json is not applied (the PCs' changes don't reach the gateway), until one is.
    if [ "$rc" = 0 ]; then
        rm -f "$run/apply-failed"
    else
        printf '%s\n' "$reason" > "$run/apply-failed" 2> /dev/null || true
    fi
    case $rc in
        0) last_sum=$sum; return 0 ;;
        1) last_sum=$sum; warn "ignoring $src (sha256 $(printf %.8s "$sum")): $reason; keeping the last good state" ;;
        *) if [ "$err_sum" != "$sum" ]; then warn "could not apply $src: $reason; keeping the last good state, will retry"; err_sum=$sum; fi ;;
    esac
    return 1
}

# ---- DNS exception -----------------------------------------------------------------

# poll_dns: resolve the upstream name and, when the address differs from what the loaded
# ruleset has, reload the ruleset with (or, when it no longer resolves, without) the DNS
# rules. Independent of peers.json: it reloads from the applied state ($run/peers.addr,
# $run/allow.lst, $cur_gw). A failure is logged once per change and never stops the gateway.
dns_seen='-'      # the last outcome that was logged
dns_failed='-'    # the target whose rules nft refused (do not retry it every tick)
poll_dns() {
    [ -n "$dns_host" ] || return 0
    ip=$(resolve_v4 "$dns_host")
    want=''
    outcome=unresolved
    if [ -n "$ip" ] && v4 "$ip"; then
        ipn=$(ip2int "$ip")
        m=$(prefix_mask "$cur_len")
        if [ $((ipn & m)) -eq $(($(ip2int "$cur_gw") & m)) ] || [ $((ipn >> 24)) -eq 0 ] || [ $((ipn >> 24)) -eq 127 ] || [ $((ipn >> 24)) -ge 224 ] || tunnel_overlap "$ip"; then
            # inside the tunnel subnet it would loop the PCs' queries back into the tunnel
            outcome="bad:$ip"
        else
            want=$ip:$dns_port
            outcome="ok:$want"
        fi
    fi
    if [ "$outcome" != "$dns_seen" ]; then
        case $outcome in
            ok:*) [ "$want" = "$dns_cur" ] || say "${ulog}DNS upstream $dns_host is $ip" ;;
            bad:*) warn "${ulog}DNS upstream $dns_host is $ip, which cannot be used (tunnel subnet $cur_subnet, loopback or multicast): the DNS rules stay out" ;;
            *) warn "${ulog}DNS upstream $dns_host does not resolve (yet): the DNS rules stay out until it does" ;;
        esac
        dns_seen=$outcome
    fi
    [ "$want" != "$dns_cur" ] || return 0
    [ "$want" != "$dns_failed" ] || return 0
    reason=''
    if reload_rules "$want"; then
        if [ -n "$want" ]; then
            say "${ulog}DNS: queries to $cur_gw port 53 from the tunnel go to $want (masqueraded)"
        else
            say "${ulog}DNS: rules removed"
        fi
        dns_cur=$want
        dns_failed='-'
    else
        warn "${ulog}DNS: could not load the rules for '${want:-none}': ${reason:-nft-ruleset.sh failed}; the previous ruleset stays"
        dns_failed=$want
    fi
}

# ---- domain controller route -------------------------------------------------------

# poll_dc: keep `SMP_DC_IP/32 via <address of SMP_WG_DC_HOST>` in step with reality: resolve
# the name, re-check SMP_DC_IP against the current tunnel subnet, compare with the route
# that is installed and replace or remove it. Runs after poll_peers, so a subnet change is
# seen at once. The /32 is more specific than wg0's connected route (and lives on eth0, so
# re-addressing wg0 does not touch it). A failure is logged once per change and never stops
# the gateway. Sets $dc_route to the address the route points to now (empty: none).
# LAN mode (SMP_DC_IP outside the tunnel subnet: an address of the Docker host's LAN): while
# the DC container can't be found (stopped, restoring, restarting), the /32 becomes a
# blackhole instead of going away. Without it, packets to SMP_DC_IP would follow the default
# route, be masqueraded and reach the Docker host itself, which owns that address: its sshd
# and every port it listens on. (Inside the tunnel subnet no route is needed for that: wg0's
# own route takes the packets, and no peer has the address.)
dc_seen='-'      # the last outcome that was logged
dc_failed='-'    # the target whose route the kernel refused (do not retry it every tick)
poll_dc() {
    [ -n "$dc_ip" ] || return 0
    dc_want=''
    dc_via=''
    dc_hole=0
    if dc_check; then
        # LAN mode: outside the tunnel subnet (dc_check passed, so it lies in no attached network either)
        [ $(($(ip2int "$dc_ip") & $(prefix_mask "$cur_len"))) -eq $(($(ip2int "$cur_gw") & $(prefix_mask "$cur_len"))) ] || dc_hole=1
        dc_via=$(resolve_v4 "$dc_host")
        dc_out=unresolved
        if [ -n "$dc_via" ] && v4 "$dc_via"; then
            dc_n=$(ip2int "$dc_via")
            dc_m=$(prefix_mask "$cur_len")
            if [ $((dc_n & dc_m)) -eq $(($(ip2int "$cur_gw") & dc_m)) ] || [ $((dc_n >> 24)) -eq 0 ] || [ $((dc_n >> 24)) -eq 127 ] || [ $((dc_n >> 24)) -ge 224 ] || [ "$dc_via" = "$dc_ip" ] || tunnel_overlap "$dc_via"; then
                dc_out="bad:$dc_via"
            else
                dc_want=$dc_via
                dc_out="ok:$dc_via"
            fi
        fi
    else
        dc_out="invalid:$dc_err"
    fi
    if [ "$dc_out" != "$dc_seen" ]; then
        case $dc_out in
            ok:*) ;;   # said when the route is installed
            invalid:*) warn "${ulog}SMP_DC_IP ${dc_out#invalid:}: no route to the DC (the gateway keeps running)" ;;
            bad:*) warn "${ulog}DC host $dc_host is $dc_via, which cannot be used (tunnel subnet $cur_subnet, loopback, multicast or SMP_DC_IP itself): no route to the DC" ;;
            *) warn "${ulog}DC host $dc_host does not resolve (yet): no route to the DC until it does" ;;
        esac
        dc_seen=$dc_out
    fi
    [ -n "$dc_want" ] || [ "$dc_hole" = 0 ] || dc_want=blackhole
    # what is installed now: an address (via), "blackhole", or nothing
    dc_have=$(ip -4 route show exact "$dc_ip/32" 2> /dev/null | awk '$1 == "blackhole" { print "blackhole"; exit } $2 == "via" { print $3; exit }')
    dc_route=$dc_have
    [ "$dc_route" != blackhole ] || dc_route=''
    [ "$dc_want" != "$dc_have" ] || return 0
    [ "$dc_want" != "$dc_failed" ] || return 0
    case $dc_want in
        '') dc_e=$(ip route del "$dc_ip/32" 2>&1) && dc_ok=1 || dc_ok=0 ;;
        blackhole) dc_e=$(ip route replace blackhole "$dc_ip/32" 2>&1) && dc_ok=1 || dc_ok=0 ;;
        *) dc_e=$(ip route replace "$dc_ip/32" via "$dc_want" 2>&1) && dc_ok=1 || dc_ok=0 ;;
    esac
    if [ "$dc_ok" = 1 ]; then
        dc_route=$dc_want
        [ "$dc_route" != blackhole ] || dc_route=''
        dc_failed='-'
        case $dc_want in
            '') say "${ulog}DC: route to $dc_ip removed" ;;
            blackhole) say "${ulog}DC: $dc_ip is blocked (nothing reaches it) until $dc_host is back" ;;
            *) say "${ulog}DC: $dc_ip is routed via $dc_want ($dc_host)" ;;
        esac
    else
        case $dc_want in
            '') warn "${ulog}DC: could not remove the route to $dc_ip: $dc_e" ;;
            blackhole) warn "${ulog}DC: could not block $dc_ip: $dc_e" ;;
            *) warn "${ulog}DC: could not route $dc_ip via $dc_want: $dc_e" ;;
        esac
        dc_failed=$dc_want
    fi
}

# ---- several units (peers.json v2) -------------------------------------------------

# shellcheck source=units.sh
. "$here/units.sh"

# ---- main loop ---------------------------------------------------------------------

say "gateway up: $dev $cur_gw/$cur_len, UDP $listen_port (published as $port), public key $pubkey"
say "waiting for $shared/peers.json from the SMP server (no peers, everything dropped until it arrives)"
write_status

# from here on a failing command must not stop the gateway
set +e
tick=0
poll_dns
poll_dc
write_status
while :; do
    sleep "$poll_seconds" &
    wait $! || true
    tick=$((tick + 1))
    [ "$mode" = v2 ] || poll_dns
    changed=0
    poll_peers && changed=1
    if [ "$mode" = v2 ]; then
        poll_units && changed=1
    else
        dc_before=$dc_route
        poll_dc
        [ "$dc_route" = "$dc_before" ] || changed=1
    fi
    if [ "$changed" = 1 ]; then
        write_status
        tick=0
    elif [ "$tick" -ge "$status_every" ]; then
        write_status
        tick=0
    fi
done
