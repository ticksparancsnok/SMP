#!/bin/sh
# shellcheck disable=SC2015  # `check && ok || bad`: ok and bad always return 0
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# Dry-run test of nft-ruleset.sh: no kernel, no root, no container needed (POSIX sh + diff).
#
#   sh wg/tests/ruleset-test.sh            run the checks
#
# 1. the output must be byte for byte the golden files in golden/.
# 2. LAN masquerade, the deny list, the allow-entry limits.
# 3. refused input: a removed mode (--units), a bad SMP_WG_LAN_VIA / SMP_WG_DENY.
# If `nft` and a way to use it are available (root, or `unshare -rn`), the rulesets are also
# syntax-checked with `nft -c`; otherwise that step is skipped (the end-to-end test does it).
set -u

here=$(cd "$(dirname "$0")" && pwd)
gen=$here/../nft-ruleset.sh
fx=$here/fixtures
golden=$here/golden
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM
fail=0

ok() { echo "ok   $*"; }
bad() {
    echo "FAIL $*"
    fail=1
    [ -z "${GITHUB_ACTIONS:-}" ] || printf '::error title=wg ruleset test::%s\n' "$*"
}

# same_as NAME ACTUAL GOLDEN
same_as() {
    if diff -u "$3" "$2" > "$tmp/diff" 2>&1; then ok "$1"; else bad "$1"; cat "$tmp/diff"; fi
}

# has NAME FILE PATTERN (fixed string, one line must contain it) / lacks
has() { if grep -qF -- "$3" "$2"; then ok "$1"; else bad "$1: missing: $3"; fi; }
lacks() { if grep -qF -- "$3" "$2"; then bad "$1: found: $3"; else ok "$1"; fi; }

# ---- 1. v1 -------------------------------------------------------------------------

sh "$gen" 10.77.0.1 "$fx/v1-peers" "$fx/v1-allow" > "$tmp/v1-nodns.nft" 2> "$tmp/v1-nodns.err"
same_as "v1 without DNS: ruleset identical to before" "$tmp/v1-nodns.nft" "$golden/v1-nodns.nft"
same_as "v1 without DNS: messages identical to before" "$tmp/v1-nodns.err" "$golden/v1-nodns.err"
sh "$gen" 10.77.0.1 "$fx/v1-peers" "$fx/v1-allow" 172.31.0.9:1053 > "$tmp/v1-dns.nft" 2> "$tmp/v1-dns.err"
same_as "v1 with DNS: ruleset identical to before" "$tmp/v1-dns.nft" "$golden/v1-dns.nft"
same_as "v1 with DNS: messages identical to before" "$tmp/v1-dns.err" "$golden/v1-dns.err"

# ---- 2. LAN masquerade, deny list, allow limits ---------------------------------------

# LAN destinations (SMP_WG_LAN_VIA): one masquerade on the next hop, off when unset
SMP_WG_LAN_VIA=172.31.0.1 sh "$gen" 10.77.0.1 "$fx/v1-peers" "$fx/v1-allow" 172.31.0.9:1053 > "$tmp/lan1.nft" 2> /dev/null
has "v1 LAN: masquerade on the default gateway" "$tmp/lan1.nft" 'iifname "wg0" oifname != "wg0" ip saddr @peers rt ip nexthop 172.31.0.1 masquerade'
lacks "LAN NAT off when unset" "$tmp/v1-dns.nft" 'chain lan_snat'
if SMP_WG_LAN_VIA=bogus sh "$gen" 10.77.0.1 "$fx/v1-peers" "$fx/v1-allow" > /dev/null 2>&1; then bad "bad SMP_WG_LAN_VIA accepted"; else ok "bad SMP_WG_LAN_VIA refused"; fi

# Never reachable (SMP_WG_DENY: the Docker host's addresses and the other DCs): one drop before the
# allow entries, after the DNS accept, without the school's own DC address; off when unset
deny='172.31.0.1,192.168.1.20,192.168.1.30,10.77.1.2,192.168.1.20'
SMP_WG_DENY=$deny SMP_DC_IP=192.168.1.30 sh "$gen" 10.77.0.1 "$fx/v1-peers" "$fx/v1-allow" 172.31.0.9:1053 > "$tmp/deny1.nft" 2> /dev/null
has "v1 deny: one drop, no duplicates, own DC left out" "$tmp/deny1.nft" 'iifname "wg0" ip daddr { 172.31.0.1, 192.168.1.20, 10.77.1.2 } drop'
d_line=$(grep -nF 'ip daddr { 172.31.0.1, 192.168.1.20, 10.77.1.2 } drop' "$tmp/deny1.nft" | cut -d: -f1)
dns_line=$(grep -nF 'ct status dnat accept' "$tmp/deny1.nft" | grep -v masquerade | tail -1 | cut -d: -f1)
first_allow=$(grep -nF 'ip daddr 172.31.255.10 tcp dport 389 accept' "$tmp/deny1.nft" | cut -d: -f1)  # the fixture's first allow entry
[ -n "$d_line" ] && [ -n "$dns_line" ] && [ -n "$first_allow" ] && [ "$dns_line" -lt "$d_line" ] && [ "$d_line" -lt "$first_allow" ] \
    && ok "v1 deny: after the DNS accept, before the allow entries" || bad "v1 deny: wrong place ($dns_line $d_line $first_allow)"
lacks "deny off when unset" "$tmp/v1-dns.nft" '192.168.1.20'
printf '0.0.0.0/1,any,any\n128.0.0.0/1,tcp,443\n10.0.0.0/8,any,any\n' > "$tmp/wide-allow"
sh "$gen" 10.77.0.1 "$fx/v1-peers" "$tmp/wide-allow" > "$tmp/wide.nft" 2> "$tmp/wide.err"
lacks "allow shorter than /8 skipped" "$tmp/wide.nft" '0.0.0/1'
has "allow shorter than /8 reported" "$tmp/wide.err" 'bad allow entry: 128.0.0.0/1,tcp,443'
has "a /8 is still fine" "$tmp/wide.nft" 'ip daddr 10.0.0.0/8 accept'
if SMP_WG_DENY=10.0.0.0/8 sh "$gen" 10.77.0.1 "$fx/v1-peers" "$fx/v1-allow" > /dev/null 2>&1; then bad "bad SMP_WG_DENY accepted"; else ok "bad SMP_WG_DENY refused"; fi

# ---- 3. refused input --------------------------------------------------------------

# the several-schools mode is gone: --units is a usage error now
if sh "$gen" --units "$tmp/units.spec" > /dev/null 2> "$tmp/err"; then bad "--units accepted"; else ok "--units refused ($(head -1 "$tmp/err"))"; fi

# ---- nft syntax check (when the host allows it) ---------------------------------------

nft_check() { # FILE
    if [ "$(id -u)" = 0 ]; then nft -c -f "$1"; else unshare -rn nft -c -f "$1"; fi
}
if command -v nft > /dev/null 2>&1 && nft_check "$golden/v1-nodns.nft" > /dev/null 2>&1; then
    for f in "$tmp/lan1.nft" "$tmp/deny1.nft"; do
        if nft_check "$f" 2> "$tmp/nft.err"; then ok "nft -c accepts $(basename "$f")"; else bad "nft -c rejects $(basename "$f")"; cat "$tmp/nft.err"; fi
    done
else
    echo "skip nft -c (no nft, or not allowed here)"
fi

[ "$fail" = 0 ] && echo "all passed" || echo "FAILED"
exit "$fail"
