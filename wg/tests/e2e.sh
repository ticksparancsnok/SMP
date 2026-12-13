#!/bin/bash
# shellcheck disable=SC2015  # `check && ok || bad`: ok and bad always return 0
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# End-to-end test of the gateway with REAL kernel WireGuard and real packets, in Docker.
#
#   bash wg/tests/e2e.sh
#
# Needs: docker, and the WireGuard kernel module on the host (Linux 5.6+), jq, and the images
# alpine (via wg/Dockerfile) and python:3-alpine. On a dev host where image downloads need the
# host network, build once yourself:  docker build --network host -t wgm-test-img wg
# Everything it creates is named wgm-*; it is all removed at the end.
#
# Story: one gateway container; a v1 peers.json (one PC, one DC, one DNS stub) is replaced
# live by a v2 file with two units (A: two PCs, B: one PC), then edited (a mistaken allow entry,
# a removed peer, a removed unit), then replaced by a v1 file again. At each step packets
# are sent from the PCs and the outcome is checked.
set -u

here=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
IMG=wgm-test-img
NET=wgm-net
GWIP=172.29.77.10
fail=0
pass=0

# wgm_down: remove the containers and the network (also before setup: a killed run leaves them)
wgm_down() {
    docker rm -f wgm-gw wgm-p0 wgm-pa1 wgm-pa2 wgm-pb1 wgm-dc0 wgm-dca wgm-dcb wgm-dns0 wgm-dnsa wgm-dnsb wgm-gw2 wgm-dclan > /dev/null 2>&1
    docker network rm "$NET" > /dev/null 2>&1
}
cleanup() {
    wgm_down
    docker run --rm -v "$T:/t" alpine sh -c 'rm -rf /t/*' > /dev/null 2>&1
    rm -rf "$T"
}
trap cleanup EXIT
# Ctrl-C or a cancelled CI job: stop here (the EXIT trap cleans up), do not carry on without containers
trap 'exit 130' INT
trap 'exit 143' TERM

ok() { pass=$((pass + 1)); echo "ok   $*"; }
bad() {
    fail=$((fail + 1))
    echo "FAIL $*"
    [ -z "${GITHUB_ACTIONS:-}" ] || printf '::error title=wg e2e test::%s\n' "${*%%$'\n'*}"  # first line only
}

# expect NAME WANT(0|1) -- command...: run in a PC container, 0 = must succeed, 1 = must fail
expect() {
    local name=$1 want=$2
    shift 3
    if "$@" > "$T/out" 2>&1; then got=0; else got=1; fi
    if [ "$got" = "$want" ]; then ok "$name"; else bad "$name (wanted exit $want, got $got: $(head -c 200 "$T/out"))"; fi
}

# px PC CMD...: docker exec in a PC
px() { local c=$1; shift; docker exec "$c" "$@"; }
ping_ok() { px "$1" ping -c2 -W2 "${@:2}"; }
tcp_banner() { px "$1" sh -c "nc -w2 $2 389 < /dev/null | grep -q '^DC-$3\$'"; }
dns_answer() { px "$1" sh -c "echo q | nc -u -w2 $2 53 | grep -q '^DNS-$3 from $GWIP\$'"; }

# wait_version N: until the gateway reports it applied peers.json version N
wait_version() {
    for _ in $(seq 1 30); do
        [ "$(jq -r .peers_version "$T/shared/status.json" 2> /dev/null)" = "$1" ] && return 0
        sleep 1
    done
    bad "gateway did not apply version $1 in 30 s"
    docker logs wgm-gw 2>&1 | tail -15
    return 1
}
# wait_route UNIT: until the unit's dc_route shows in status.json (two polls at most)
wait_dc_route() {
    for _ in $(seq 1 30); do
        [ "$(jq -r ".units.\"$1\".dc_route // empty" "$T/shared/status.json" 2> /dev/null)" != "" ] && return 0
        sleep 1
    done
    return 1
}
publish() { mv "$T/peers.new" "$T/shared/peers.json"; }

# ---- setup -------------------------------------------------------------------------

mkdir -p "$T/shared" "$T/data"
wgm_down
docker image inspect "$IMG" > /dev/null 2>&1 || docker build -q -t "$IMG" "$here" > /dev/null || { echo "cannot build the image"; exit 2; }
docker network create --subnet 172.29.77.0/24 "$NET" > /dev/null || exit 2

# stub servers: a DC (TCP 389, banner DC-<name>) and a DNS sinkhole (UDP/TCP 1053, answer
# DNS-<name> from <the source address it saw>) in one script
cat > "$T/stub.py" << 'PY'
import socket, sys, threading
name = sys.argv[1]
def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("0.0.0.0", 1053))
    while True:
        _, a = s.recvfrom(512)
        s.sendto(("DNS-%s from %s\n" % (name, a[0])).encode(), a)
def tcp(port, banner):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port)); s.listen(8)
    while True:
        c, a = s.accept()
        try: c.sendall(banner.replace("NAME", name).replace("SRC", a[0]).encode())
        finally: c.close()
threading.Thread(target=udp, daemon=True).start()
threading.Thread(target=tcp, args=(1053, "DNS-NAME from SRC\n"), daemon=True).start()
tcp(389, "DC-NAME\n")
PY
# stub NAME ADDR: an extra /32 (the DC's tunnel address; none for a sinkhole) and the route
# back to the whole tunnel space via the gateway (so a block is never just a missing return path)
stub() {
    local n=$1 addr=$2 setup="ip route add 10.77.0.0/16 via $GWIP;"
    [ -z "$addr" ] || setup="ip addr add $addr/32 dev eth0; $setup"
    docker run -d --name "wgm-$n" --network "$NET" --cap-add NET_ADMIN -v "$T/stub.py:/stub.py:ro" python:3-alpine \
        sh -c "$setup exec python -u /stub.py $n" > /dev/null || exit 2
}
stub dc0 10.77.0.2
stub dns0 ''
stub dca 10.77.1.2
stub dcb 10.77.2.2
stub dnsa ''
stub dnsb ''
# every stub serves both (a DC also answers UDP 1053): harmless

# The gateway: as in docker-compose.yml (the wg service), plus a fixed address and the v1
# settings (single-unit DC and DNS upstream) that a v2 file overrides.
docker run -d --name wgm-gw --network "$NET" --ip "$GWIP" --read-only --tmpfs /run/wg:mode=0700 \
    --cap-drop ALL --cap-add NET_ADMIN --cap-add DAC_OVERRIDE --sysctl net.ipv4.ip_forward=1 \
    -e SMP_DC_IP=10.77.0.2 -e SMP_WG_DC_HOST=wgm-dc0 -e SMP_WG_DNS_UPSTREAM=wgm-dns0:1053 \
    -e SMP_WG_PORT=51999 -e SMP_WG_PUBLIC_UDP_PORT=51888 -e SMP_ACCESS_MODE=hybrid -e SMP_PUBLIC_ROUTE=frp \
    -v "$here:/smp:ro" -v "$T/data:/data" -v "$T/shared:/shared" --entrypoint /bin/sh "$IMG" /smp/entrypoint.sh > /dev/null || exit 2
for _ in $(seq 1 20); do [ -s "$T/shared/status.json" ] && break; sleep 1; done
GWPUB=$(jq -r .gateway_public_key "$T/shared/status.json")
[ -n "$GWPUB" ] && [ "$GWPUB" != null ] || { echo "no gateway public key"; docker logs wgm-gw; exit 2; }

# pc NAME ADDRESS: a PC with its own key, dialing the gateway; it routes ALL of 10.77.0.0/16
# into the tunnel (an attacker's view: it tries everything). Sets PUB_<name>.
declare -A PUB
pc() {
    docker run -d --name "wgm-$1" --network "$NET" --cap-add NET_ADMIN "$IMG" sleep 3600 > /dev/null || exit 2
    PUB[$1]=$(px "wgm-$1" sh -c 'wg genkey > /k && wg pubkey < /k')
    px "wgm-$1" sh -c "ip link add wg0 type wireguard && wg set wg0 private-key /k peer $GWPUB endpoint $GWIP:51820 allowed-ips 10.77.0.0/16 persistent-keepalive 1 \
        && ip addr add $2/32 dev wg0 && ip link set wg0 up && ip route add 10.77.0.0/16 dev wg0" || exit 2
}
pc p0 10.77.0.20
pc pa1 10.77.1.16
pc pa2 10.77.1.17
pc pb1 10.77.2.16

# ---- peers.json writers ------------------------------------------------------------

v1_file() { # VERSION
    jq -n --argjson v "$1" --arg k "${PUB[p0]}" '{version: $v, subnet: "10.77.0.0/16", gateway_address: "10.77.0.1", port: 51820,
        peers: [{public_key: $k, address: "10.77.0.20"}], allow: ["10.77.0.2,any,any"]}' > "$T/peers.new"
    publish
}
# v2_file VERSION A_ALLOW_JSON A_PEERS(pa1 pa2...) UNITS(a b | a)
v2_file() {
    local v=$1 a_allow=$2 a_peers=$3 units=$4
    local pa='[]' pb='[]' p
    for p in $a_peers; do pa=$(jq -c --arg k "${PUB[$p]}" --arg ad "$(px "wgm-$p" sh -c "ip -4 -o addr show dev wg0 | awk '{print \$4}' | head -1 | cut -d/ -f1")" '. + [{public_key: $k, address: $ad}]' <<< "$pa"); done
    pb=$(jq -c -n --arg k "${PUB[pb1]}" '[{public_key: $k, address: "10.77.2.16"}]')
    jq -n --argjson v "$v" --argjson pa "$pa" --argjson pb "$pb" --argjson aa "$a_allow" --arg units "$units" '{
        version: $v, port: 51820,
        units: ([{id: "a", subnet: "10.77.1.0/24", gateway_address: "10.77.1.1", peers: $pa, allow: $aa,
                  dc_ip: "10.77.1.2", dc_host: "wgm-dca", dns_upstream: "wgm-dnsa:1053"}]
                + (if $units == "a b" then [{id: "b", subnet: "10.77.2.0/24", gateway_address: "10.77.2.1", peers: $pb,
                  allow: ["10.77.2.2,any,any"], dc_ip: "10.77.2.2", dc_host: "wgm-dcb", dns_upstream: "wgm-dnsb:1053"}] else [] end))}' > "$T/peers.new"
    publish
}

# ---- 1. v1: one unit, as before ------------------------------------------------------

echo "== v1 file (single unit)"
v1_file 1; wait_version 1
# the PC dialed before the gateway knew its key: WireGuard retries the handshake every 5 s
for _ in $(seq 1 12); do ping_ok wgm-p0 10.77.0.1 > /dev/null 2>&1 && break; done
expect "v1: PC pings the gateway address" 0 -- ping_ok wgm-p0 10.77.0.1
expect "v1: PC reaches the DC at SMP_DC_IP (tcp 389)" 0 -- tcp_banner wgm-p0 10.77.0.2 dc0
expect "v1: DNS to the gateway address reaches the sinkhole (masqueraded)" 0 -- dns_answer wgm-p0 10.77.0.1 dns0
[ "$(jq -r .dc_route "$T/shared/status.json")" != null ] && ok "v1: status dc_route set" || bad "v1: status dc_route"
[ "$(jq -r 'has("units")' "$T/shared/status.json")" = false ] && ok "v1: status has no units member" || bad "v1: status has units"
[ "$(jq -c .ports "$T/shared/status.json")" = '{"lan":51999,"public_udp":51888,"route":"frp"}' ] && ok "status: ports (published LAN/public UDP port, route)" || bad "status ports: $(jq -c .ports "$T/shared/status.json")"

# ---- 2. v2: two units (live switch from v1) ------------------------------------------

echo "== v2 file, two units (switch from v1)"
v2_file 2 '["10.77.1.2,any,any"]' "pa1 pa2" "a b"; wait_version 2
wait_dc_route a; wait_dc_route b
sleep 6   # the DNS rules of the units come with the first poll
st=$(cat "$T/shared/status.json")
echo "$st" | jq -c .
[ "$(jq -r '.units | keys | join(",")' <<< "$st")" = a,b ] && ok "status: units a and b" || bad "status units"
[ "$(jq -r '.dc_route' <<< "$st")" = null ] && ok "status: top-level dc_route null in v2" || bad "status top-level dc_route"
[ "$(jq -r '.peers | length' <<< "$st")" = 3 ] && ok "status: three peers in one map" || bad "status peers"
[ "$(jq -r '.units.a.dc_route' <<< "$st")" = "$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" wgm-dca)" ] && ok "status: unit a DC route is the DC container" || bad "status unit a dc_route"
addrs=$(px wgm-gw ip -4 -o addr show dev wg0 | awk '{print $4}' | sort | tr '\n' ' ')
[ "$addrs" = "10.77.1.1/24 10.77.2.1/24 " ] && ok "wg0 has one address per unit, the v1 address is gone" || bad "wg0 addresses: $addrs"
px wgm-gw ip route show exact 10.77.0.2/32 | grep -q . && bad "the v1 DC route was not removed" || ok "the v1 DC route was removed"
expect "v1 PC is cut off by the switch (ping)" 1 -- ping_ok wgm-p0 10.77.0.1

echo "-- inside a unit"
expect "A pc pings its gateway address" 0 -- ping_ok wgm-pa1 10.77.1.1
expect "A pc reaches A's DC" 0 -- tcp_banner wgm-pa1 10.77.1.2 dca
expect "A pc2 reaches A's DC" 0 -- tcp_banner wgm-pa2 10.77.1.2 dca
expect "A DNS goes to A's sinkhole" 0 -- dns_answer wgm-pa1 10.77.1.1 dnsa
expect "B pc pings its gateway address" 0 -- ping_ok wgm-pb1 10.77.2.1
expect "B pc reaches B's DC" 0 -- tcp_banner wgm-pb1 10.77.2.2 dcb
expect "B DNS goes to B's sinkhole" 0 -- dns_answer wgm-pb1 10.77.2.1 dnsb

echo "-- isolation"
expect "A pc -> B's DC: blocked" 1 -- tcp_banner wgm-pa1 10.77.2.2 dcb
expect "B pc -> A's DC: blocked" 1 -- tcp_banner wgm-pb1 10.77.1.2 dca
expect "A pc -> B's gateway address (ping): blocked" 1 -- ping_ok wgm-pa1 10.77.2.1
expect "B pc -> A's gateway address (ping): blocked" 1 -- ping_ok wgm-pb1 10.77.1.1
expect "A pc -> B pc (ping): blocked" 1 -- ping_ok wgm-pa1 10.77.2.16
expect "B pc -> A pc (ping): blocked" 1 -- ping_ok wgm-pb1 10.77.1.16
expect "A pc -> A pc2 (ping): blocked (no PC to PC)" 1 -- ping_ok wgm-pa1 10.77.1.17
expect "A pc asks B's gateway address for DNS: no answer" 1 -- dns_answer wgm-pa1 10.77.2.1 dnsb
expect "A pc asks B's gateway address for DNS: not even A's sinkhole" 1 -- dns_answer wgm-pa1 10.77.2.1 dnsa
px wgm-pa1 ip addr add 10.77.2.16/32 dev wg0
expect "A key spoofing B pc's source address: dropped by WireGuard" 1 -- ping_ok wgm-pa1 -I 10.77.2.16 10.77.2.1
px wgm-pa1 ip addr del 10.77.2.16/32 dev wg0

# ---- 3. a mistaken allow entry: a's list names B's DC ---------------------------------

echo "== v2 version 3: unit a's allow list also names B's DC (a server bug)"
v2_file 3 '["10.77.1.2,any,any","10.77.2.2,any,any","10.77.2.0/24,any,any","172.29.77.0/24,any,any"]' "pa1 pa2" "a b"; wait_version 3
# a mistaken allow entry that covers the whole docker network (every unit's DC and sinkhole container)
ip_of() { docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" "wgm-$1"; }
px wgm-pa1 sh -c "wg set wg0 peer $GWPUB allowed-ips 10.77.0.0/16,172.29.77.0/24 && ip route add $GWIP/32 dev eth0 && ip route replace 172.29.77.0/24 dev wg0"
expect "A pc -> B's DC still blocked" 1 -- tcp_banner wgm-pa1 10.77.2.2 dcb
expect "A pc -> B pc still blocked" 1 -- ping_ok wgm-pa1 10.77.2.16
expect "A pc still reaches A's DC" 0 -- tcp_banner wgm-pa1 10.77.1.2 dca
expect "A pc -> A's own DC container (named by the mistaken allow): allowed, shows the allow list is live" 0 -- tcp_banner wgm-pa1 "$(ip_of dca)" dca
expect "A pc -> B's DC container directly (mistaken allow of its network): blocked" 1 -- tcp_banner wgm-pa1 "$(ip_of dcb)" dcb
expect "A pc -> B's sinkhole container directly: blocked" 1 -- px wgm-pa1 sh -c "echo q | nc -u -w2 $(ip_of dnsb) 1053 | grep -q DNS"
expect "A pc -> A's sinkhole container directly (not DNATed): allowed only because of the mistaken allow" 0 -- px wgm-pa1 sh -c "echo q | nc -u -w2 $(ip_of dnsa) 1053 | grep -q DNS-dnsa"

# ---- 4. a peer is removed ---------------------------------------------------------------

echo "== v2 version 4: pa2 removed"
v2_file 4 '["10.77.1.2,any,any"]' "pa1" "a b"; wait_version 4
expect "removed pc2 is cut off" 1 -- ping_ok wgm-pa2 10.77.1.1
expect "pc1 of the same unit is unaffected" 0 -- ping_ok wgm-pa1 10.77.1.1
expect "B is unaffected" 0 -- tcp_banner wgm-pb1 10.77.2.2 dcb

# ---- 5. a unit is removed -----------------------------------------------------------------

echo "== v2 version 5: unit b removed"
v2_file 5 '["10.77.1.2,any,any"]' "pa1" "a"; wait_version 5
expect "B pc is cut off" 1 -- ping_ok wgm-pb1 10.77.2.1
px wgm-gw ip route show exact 10.77.2.2/32 | grep -q . && bad "unit b's DC route was not removed" || ok "unit b's DC route was removed"
addrs=$(px wgm-gw ip -4 -o addr show dev wg0 | awk '{print $4}' | tr '\n' ' ')
[ "$addrs" = "10.77.1.1/24 " ] && ok "wg0 lost unit b's address" || bad "wg0 addresses: $addrs"
[ "$(jq -r '.units | keys | join(",")' "$T/shared/status.json")" = a ] && ok "status: only unit a" || bad "status units after removal"
expect "A is unaffected" 0 -- tcp_banner wgm-pa1 10.77.1.2 dca

# ---- 6. a refused file keeps the last good state ---------------------------------------

echo "== a refused v2 file (overlapping unit subnets)"
jq '.version = 6 | .units += [{id: "c", subnet: "10.77.1.0/25", gateway_address: "10.77.1.100", peers: [], allow: []}]' "$T/shared/peers.json" > "$T/peers.new"; publish
for _ in $(seq 1 15); do docker logs wgm-gw 2>&1 | grep -q "ignoring .*overlapping subnets" && break; sleep 1; done
[ "$(jq -r .peers_version "$T/shared/status.json")" = 5 ] && ok "version 5 stays in force" || bad "refused file was applied"
docker logs wgm-gw 2>&1 | grep -q "ignoring .*overlapping subnets" && ok "refusal logged" || bad "refusal not logged"
expect "A still works" 0 -- tcp_banner wgm-pa1 10.77.1.2 dca

# ---- 7. back to v1 ----------------------------------------------------------------------

echo "== v1 file again (the server went back to one unit)"
v1_file 7; wait_version 7
sleep 6
expect "v1 PC works again (ping)" 0 -- ping_ok wgm-p0 10.77.0.1
expect "v1 PC reaches the DC again" 0 -- tcp_banner wgm-p0 10.77.0.2 dc0
expect "v1 DNS works again" 0 -- dns_answer wgm-p0 10.77.0.1 dns0
expect "A pc is cut off" 1 -- ping_ok wgm-pa1 10.77.1.1
px wgm-gw ip route show exact 10.77.1.2/32 | grep -q . && bad "unit a's DC route was not removed" || ok "unit a's DC route was removed"
[ "$(jq -r 'has("units")' "$T/shared/status.json")" = false ] && ok "status has no units member again" || bad "status has units"
addrs=$(px wgm-gw ip -4 -o addr show dev wg0 | awk '{print $4}' | tr '\n' ' ')
[ "$addrs" = "10.77.0.1/16 " ] && ok "wg0 has the v1 address again" || bad "wg0 addresses: $addrs"

# ---- 8. no unit at all ------------------------------------------------------------------

echo "== v2 file with an empty unit list"
jq -n '{version: 8, units: []}' > "$T/peers.new"; publish; wait_version 8
expect "v1 PC is cut off again" 1 -- ping_ok wgm-p0 10.77.0.1
[ -z "$(px wgm-gw ip -4 -o addr show dev wg0)" ] && ok "wg0 has no address" || bad "wg0 still has an address"
[ "$(jq -c '.units' "$T/shared/status.json")" = "{}" ] && ok "status: empty units member" || bad "status units"

# ---- 9. LAN mode: the DC's address while its container is away ---------------------------

echo "== LAN-mode DC (SMP_DC_IP outside the tunnel subnet) on a second gateway"
mkdir -p "$T/shared2" "$T/data2"
# route_of: what the second gateway routes the LAN-mode DC address to ("blackhole", "via <address>" or nothing)
route_of() { px wgm-gw2 ip -4 route show exact 192.0.2.50/32 | awk '$1 == "blackhole" { print "blackhole" } $2 == "via" { print "via " $3 }'; }
wait_route() {  # wait_route WANT: until route_of prints WANT (a few polls)
    for _ in $(seq 1 30); do
        [ "$(route_of)" != "$1" ] || return 0
        sleep 1
    done
    return 1
}
# A fixed address above the ones docker hands out to the stubs and PCs (from .2 up)
docker run -d --name wgm-gw2 --network "$NET" --ip 172.29.77.250 --read-only --tmpfs /run/wg:mode=0700 \
    --cap-drop ALL --cap-add NET_ADMIN --cap-add DAC_OVERRIDE --sysctl net.ipv4.ip_forward=1 \
    -e SMP_DC_IP=192.0.2.50 -e SMP_WG_DC_HOST=wgm-dclan -e SMP_WG_DNS_UPSTREAM= \
    -v "$here:/smp:ro" -v "$T/data2:/data" -v "$T/shared2:/shared" --entrypoint /bin/sh "$IMG" /smp/entrypoint.sh > /dev/null || exit 2
wait_route blackhole && ok "LAN mode: no DC container yet: its address is a blackhole (never the default route to the host)" \
    || bad "LAN mode: route while the DC is missing: '$(route_of)'"
docker logs wgm-gw2 2>&1 | grep -q "never reachable through the tunnel: .*172\.29\.77\.1" && ok "the Docker host's bridge address is denied" \
    || bad "deny list: $(docker logs wgm-gw2 2>&1 | grep 'never reachable')"
stub dclan 192.0.2.50
DCLAN=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}" wgm-dclan)
wait_route "via $DCLAN" && ok "LAN mode: the DC is back: routed to its container" || bad "LAN mode: route with the DC up: '$(route_of)'"
docker stop wgm-dclan > /dev/null
wait_route blackhole && ok "LAN mode: the DC stopped: blocked again, not deleted" || bad "LAN mode: route after the DC stopped: '$(route_of)'"

echo "-- gateway log"
docker logs wgm-gw 2>&1 | tail -40
echo
echo "$pass passed, $fail failed"
[ "$fail" = 0 ]
