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
#  - No NAT, with one exception: DNS (Phase 5). A peer's UDP/TCP port 53 query to the
#    gateway's own tunnel address is DNATed to SMP_WG_DNS_UPSTREAM (default
#    dns-sinkhole:1053) and masqueraded, for that flow only (the sinkhole has no route
#    back to the tunnel subnet). The upstream NAME is resolved by docker's DNS at start and
#    on every poll: when the address changes (container recreated) the ruleset is reloaded;
#    while it does not resolve the DNS rules stay out and the gateway runs on (logged once
#    per change). It does not depend on peers.json. SMP_WG_DNS_UPSTREAM set but EMPTY
#    switches the feature off: no nat rules at all. Every other destination container
#    needs a route to the tunnel subnet via this container (docs/tunnel-gateway.md).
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
    # a DNS name (letters, digits, dots, hyphens, underscores) or an IPv4 address
    case $dns_host in
        '' | *[!A-Za-z0-9._-]* | .* | *. | *..* | -*) misconfigured "SMP_WG_DNS_UPSTREAM '$dns_up': the host is neither a DNS name nor an IPv4 address" ;;
    esac
    case $dns_host in
        *[!0-9.]*) ;;
        *) v4 "$dns_host" || misconfigured "SMP_WG_DNS_UPSTREAM '$dns_up': the host is not a valid IPv4 address" ;;
    esac
fi

case $port in '' | *[!0-9]* | 0*) misconfigured "SMP_WG_PORT '$port' is not a port number" ;; esac
[ "${#port}" -le 5 ] && [ "$port" -le 65535 ] || misconfigured "SMP_WG_PORT '$port' is out of range (1-65535)"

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
# (the docker network's own subnet, usually). wg0's own route does not count.
net_clash() {
    ip -4 route show | while read -r dest rest; do
        case $rest in *"dev $dev"*) continue ;; esac
        case $dest in */*) ;; *) continue ;; esac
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

net_check "$subnet" || misconfigured "SMP_WG_SUBNET $net_err"
clash=$(net_clash)
[ -z "$clash" ] || misconfigured "SMP_WG_SUBNET $subnet overlaps the network $clash that this container is attached to: choose another tunnel subnet (and keep it different from SMP_DOCKER_SUBNET and the school's LAN)"
cur_subnet=$subnet
cur_len=$net_len
# the gateway's address until peers.json says otherwise: the first host address
cur_gw=$(int2ip $((net_int + 1)))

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
load_rules "$cur_gw" "$run/peers.addr" "$run/allow.lst" \
    || misconfigured "the firewall could not be loaded: ${reason:-nft-ruleset.sh failed}. The Docker host needs nf_tables ('sudo modprobe nf_tables')"

cleanup() {
    say "stopping"
    nft delete table inet smp_wg 2> /dev/null || true
    ip link del "$dev" 2> /dev/null || true
    exit 0
}
trap cleanup TERM INT

# ---- status.json -------------------------------------------------------------------

applied_version=0

# write_status: {"gateway_public_key", "updated", "peers_version", "peers": {key: {last_handshake, rx, tx}}}
# peers_version is an addition to the contract: the version of the last peers.json applied.
write_status() {
    dump=$(wg show "$dev" dump 2> /dev/null) || return 0
    tmp=$shared/.status.json.tmp
    {
        printf '{"gateway_public_key":"%s","updated":%s,"peers_version":%s,"peers":{' "$pubkey" "$(date +%s)" "$applied_version"
        # dump: first line is the interface; then per peer: key, psk, endpoint, allowed-ips,
        # latest-handshake, rx, tx, keepalive (tab separated)
        printf '%s\n' "$dump" | awk -F'\t' 'NR > 1 { printf "%s\"%s\":{\"last_handshake\":%.0f,\"rx\":%.0f,\"tx\":%.0f}", (n++ ? "," : ""), $1, $5, $6, $7 }'
        printf '}}\n'
    } > "$tmp" 2> /dev/null && chmod 644 "$tmp" && mv "$tmp" "$shared/status.json" 2> /dev/null \
        || warn "could not write $shared/status.json"
}

# ---- peers.json --------------------------------------------------------------------

# apply_peers FILE: validate FILE and make the gateway match it. Returns 0 (applied),
# 1 (the content is invalid: ignore it), 2 (valid, but applying failed: try again).
# Sets $reason for 1 and 2.
apply_peers() {
    f=$1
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
    if v4 "$dns_host"; then
        ip=$dns_host
    else
        ip=$(timeout 4 getent ahostsv4 "$dns_host" 2> /dev/null | awk 'NR == 1 { print $1 }')
    fi
    want=''
    outcome=unresolved
    if [ -n "$ip" ] && v4 "$ip"; then
        ipn=$(ip2int "$ip")
        m=$(prefix_mask "$cur_len")
        if [ $((ipn & m)) -eq $(($(ip2int "$cur_gw") & m)) ] || [ $((ipn >> 24)) -eq 0 ] || [ $((ipn >> 24)) -eq 127 ] || [ $((ipn >> 24)) -ge 224 ]; then
            # inside the tunnel subnet it would loop the PCs' queries back into the tunnel
            outcome="bad:$ip"
        else
            want=$ip:$dns_port
            outcome="ok:$want"
        fi
    fi
    if [ "$outcome" != "$dns_seen" ]; then
        case $outcome in
            ok:*) [ "$want" = "$dns_cur" ] || say "DNS upstream $dns_host is $ip" ;;
            bad:*) warn "DNS upstream $dns_host is $ip, which cannot be used (tunnel subnet $cur_subnet, loopback or multicast): the DNS rules stay out" ;;
            *) warn "DNS upstream $dns_host does not resolve (yet): the DNS rules stay out until it does" ;;
        esac
        dns_seen=$outcome
    fi
    [ "$want" != "$dns_cur" ] || return 0
    [ "$want" != "$dns_failed" ] || return 0
    reason=''
    if load_rules "$cur_gw" "$run/peers.addr" "$run/allow.lst" "$want"; then
        if [ -n "$want" ]; then
            say "DNS: queries to $cur_gw port 53 from the tunnel go to $want (masqueraded)"
        else
            say "DNS: rules removed"
        fi
        dns_cur=$want
        dns_failed='-'
    else
        warn "DNS: could not load the rules for '${want:-none}': ${reason:-nft-ruleset.sh failed}; the previous ruleset stays"
        dns_failed=$want
    fi
}

# ---- main loop ---------------------------------------------------------------------

say "gateway up: $dev $cur_gw/$cur_len, UDP $listen_port (published as $port), public key $pubkey"
say "waiting for $shared/peers.json from the SMP server (no peers, everything dropped until it arrives)"
write_status

# from here on a failing command must not stop the gateway
set +e
tick=0
poll_dns
while :; do
    sleep "$poll_seconds" &
    wait $! || true
    tick=$((tick + 1))
    poll_dns
    if poll_peers; then
        write_status
        tick=0
    elif [ "$tick" -ge "$status_every" ]; then
        write_status
        tick=0
    fi
done
