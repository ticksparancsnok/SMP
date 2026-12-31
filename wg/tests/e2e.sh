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
# Story: one gateway container; a v1 peers.json (one PC, one DC, one DNS stub) is applied, a
# file of the removed several-schools format (v2) is refused with the last good state kept, then
# a v1 file is applied again. Packets are sent from the PC and the outcome is checked. A second
# gateway tests the LAN-mode DC.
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
    docker rm -f wgm-gw wgm-p0 wgm-dc0 wgm-dns0 wgm-gw2 wgm-dclan > /dev/null 2>&1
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
publish() { mv "$T/peers.new" "$T/shared/peers.json"; }

# ---- setup -------------------------------------------------------------------------

mkdir -p "$T/shared" "$T/data"
# The gateway looks for changes every 5 seconds; here every second, unless SMP_WG_TEST_STOCK is set (CI on main).
cp -R "$here" "$T/smp"
if [ -z "${SMP_WG_TEST_STOCK:-}" ]; then
    sed -i 's/^poll_seconds=5$/poll_seconds=1/' "$T/smp/entrypoint.sh"
    ! cmp -s "$here/entrypoint.sh" "$T/smp/entrypoint.sh" || { echo "no poll_seconds to shorten in entrypoint.sh"; exit 2; }
fi
wgm_down
docker pull -q python:3-alpine > /dev/null 2>&1 &  # the stubs' image, while the gateway's is built (`docker run` below pulls it otherwise)
docker image inspect "$IMG" > /dev/null 2>&1 || docker build -q -t "$IMG" "$here" > /dev/null || { echo "cannot build the image"; exit 2; }
wait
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
# (--init: the stub is not PID 1, so `docker stop` ends it at once instead of after its 10 s timeout)
# stub NAME ADDR: an extra /32 (the DC's tunnel address; none for a sinkhole) and the route
# back to the whole tunnel space via the gateway (so a block is never just a missing return path)
stub() {
    local n=$1 addr=$2 setup="ip route add 10.77.0.0/16 via $GWIP;"
    [ -z "$addr" ] || setup="ip addr add $addr/32 dev eth0; $setup"
    docker run -d --init --name "wgm-$n" --network "$NET" --cap-add NET_ADMIN -v "$T/stub.py:/stub.py:ro" python:3-alpine \
        sh -c "$setup exec python -u /stub.py $n" > /dev/null || exit 2
}
stub dc0 10.77.0.2
stub dns0 ''
# every stub serves both (a DC also answers UDP 1053): harmless

# The gateway: as in docker-compose.yml (the wg service), plus a fixed address and the v1
# settings (DC and DNS upstream).
docker run -d --name wgm-gw --network "$NET" --ip "$GWIP" --read-only --tmpfs /run/wg:mode=0700 \
    --cap-drop ALL --cap-add NET_ADMIN --cap-add DAC_OVERRIDE --sysctl net.ipv4.ip_forward=1 \
    -e SMP_DC_IP=10.77.0.2 -e SMP_WG_DC_HOST=wgm-dc0 -e SMP_WG_DNS_UPSTREAM=wgm-dns0:1053 \
    -e SMP_WG_PORT=51999 -e SMP_WG_PUBLIC_UDP_PORT=51888 -e SMP_ACCESS_MODE=hybrid -e SMP_PUBLIC_ROUTE=frp \
    -v "$T/smp:/smp:ro" -v "$T/data:/data" -v "$T/shared:/shared" --entrypoint /bin/sh "$IMG" /smp/entrypoint.sh > /dev/null || exit 2
# The second gateway, for the LAN mode checks at the end (it needs a few polls of its own: started here, beside the first).
mkdir -p "$T/shared2" "$T/data2"
# A fixed address above the ones docker hands out to the stubs and PCs (from .2 up)
docker run -d --name wgm-gw2 --network "$NET" --ip 172.29.77.250 --read-only --tmpfs /run/wg:mode=0700 \
    --cap-drop ALL --cap-add NET_ADMIN --cap-add DAC_OVERRIDE --sysctl net.ipv4.ip_forward=1 \
    -e SMP_DC_IP=192.0.2.50 -e SMP_WG_DC_HOST=wgm-dclan -e SMP_WG_DNS_UPSTREAM= \
    -v "$T/smp:/smp:ro" -v "$T/data2:/data" -v "$T/shared2:/shared" --entrypoint /bin/sh "$IMG" /smp/entrypoint.sh > /dev/null || exit 2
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

# ---- peers.json writers ------------------------------------------------------------

v1_file() { # VERSION
    jq -n --argjson v "$1" --arg k "${PUB[p0]}" '{version: $v, subnet: "10.77.0.0/16", gateway_address: "10.77.0.1", port: 51820,
        peers: [{public_key: $k, address: "10.77.0.20"}], allow: ["10.77.0.2,any,any"]}' > "$T/peers.new"
    publish
}
# ---- 1. v1 ------------------------------------------------------

echo "== v1 file"
v1_file 1; wait_version 1
# the PC dialed before the gateway knew its key: WireGuard retries the handshake every 5 s
for _ in $(seq 1 12); do ping_ok wgm-p0 10.77.0.1 > /dev/null 2>&1 && break; done
expect "v1: PC pings the gateway address" 0 -- ping_ok wgm-p0 10.77.0.1
expect "v1: PC reaches the DC at SMP_DC_IP (tcp 389)" 0 -- tcp_banner wgm-p0 10.77.0.2 dc0
expect "v1: DNS to the gateway address reaches the sinkhole (masqueraded)" 0 -- dns_answer wgm-p0 10.77.0.1 dns0
[ "$(jq -r .dc_route "$T/shared/status.json")" != null ] && ok "v1: status dc_route set" || bad "v1: status dc_route"
[ "$(jq -c .ports "$T/shared/status.json")" = '{"lan":51999,"public_udp":51888,"route":"frp"}' ] && ok "status: ports (published LAN/public UDP port, route)" || bad "status ports: $(jq -c .ports "$T/shared/status.json")"

# ---- 2. a v2 file (several schools) is refused, the last good state stays ------------------

echo "== a v2 file is refused"
jq -n '{version: 2, port: 51820, units: [{id: "a", subnet: "10.77.1.0/24", gateway_address: "10.77.1.1", peers: [], allow: []}]}' > "$T/peers.new"; publish
for _ in $(seq 1 15); do docker logs wgm-gw 2>&1 | grep -q "ignoring .*peers.json v2 (several schools) is not supported" && break; sleep 1; done
docker logs wgm-gw 2>&1 | grep -q "ignoring .*peers.json v2 (several schools) is not supported" && ok "refusal logged" || bad "refusal not logged"
[ "$(jq -r .peers_version "$T/shared/status.json")" = 1 ] && ok "version 1 stays in force" || bad "refused file was applied"
expect "v1 PC still works (ping)" 0 -- ping_ok wgm-p0 10.77.0.1
expect "v1 PC still reaches the DC" 0 -- tcp_banner wgm-p0 10.77.0.2 dc0
addrs=$(px wgm-gw ip -4 -o addr show dev wg0 | awk '{print $4}' | tr '\n' ' ')
[ "$addrs" = "10.77.0.1/16 " ] && ok "wg0 keeps the v1 address" || bad "wg0 addresses: $addrs"

# ---- 3. a v1 file again ----------------------------------------------------------------

echo "== v1 file again"
v1_file 3; wait_version 3
expect "v1 PC works (ping)" 0 -- ping_ok wgm-p0 10.77.0.1
expect "v1 DNS works" 0 -- dns_answer wgm-p0 10.77.0.1 dns0

# ---- 4. LAN mode: the DC's address while its container is away ---------------------------

echo "== LAN-mode DC (SMP_DC_IP outside the tunnel subnet) on a second gateway"
# route_of: what the second gateway routes the LAN-mode DC address to ("blackhole", "via <address>" or nothing)
route_of() { px wgm-gw2 ip -4 route show exact 192.0.2.50/32 | awk '$1 == "blackhole" { print "blackhole" } $2 == "via" { print "via " $3 }'; }
wait_route() {  # wait_route WANT: until route_of prints WANT (a few polls)
    for _ in $(seq 1 30); do
        [ "$(route_of)" != "$1" ] || return 0
        sleep 1
    done
    return 1
}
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
