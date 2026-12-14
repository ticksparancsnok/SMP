#!/bin/sh
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# Prints the gateway's nftables ruleset on stdout (entrypoint.sh loads it atomically).
#
#   nft-ruleset.sh GATEWAY_ADDRESS PEERS_FILE ALLOW_FILE [DNS_TARGET]
#
#   GATEWAY_ADDRESS  the gateway's own tunnel address (the only thing a PC may ping,
#                    and the address its DNS queries go to)
#   PEERS_FILE       one peer tunnel address per line (already validated)
#   ALLOW_FILE       the "allow" entries of peers.json, one per line:
#                    <ip-or-cidr>,<tcp|udp|icmp|any>,<port|any>
#   DNS_TARGET       optional, <ipv4>:<port> (the DNS sinkhole, already resolved by
#                    entrypoint.sh). Absent or empty: no DNS feature, no NAT rules at all.
#
# SMP_WG_LAN_VIA (environment, optional): the container's default gateway (entrypoint.sh sets
# it). When set, a peer's packet whose next hop is that address (it leaves the Docker host for
# the LAN, e.g. an external DC) is masqueraded: nothing on the LAN routes the tunnel subnet back.
# Destinations inside the Docker networks and the own DC's /32 route keep the tunnel address.
# Unset or empty: no such rule (the output is as before).
#
# SMP_WG_DENY (environment, optional): comma separated IPv4 addresses no peer may reach,
# whatever the allow list says (entrypoint.sh sets it: the Docker host's own addresses and the
# other domain controllers, SMP_DC_PEERS). Masqueraded traffic arrives there with the Docker
# host's own LAN address, which those hosts trust (a replica DC accepts every port from it).
# Dropped after the DNS accept (a DNATed DNS flow may still go to such an address) and before
# the allow entries; the unit's own DC address (SMP_DC_IP) is never denied.
# Unset or empty: no such rule (the output is as before). A bad entry is a usage error (exit 2).
#
# An invalid allow entry is skipped (fewer rights is the safe side) and reported on
# stderr as "bad allow entry: ..."; the rest is still produced. Only text that passed the
# strict checks below ever reaches the ruleset.
#
# The model (docs/tunnel-gateway.md):
#  - everything coming in through wg0 is dropped unless a rule below accepts it;
#  - INPUT from wg0: only an echo request to the gateway's address. DNS is NOT input: it
#    is DNATed in prerouting (see the DNS exception below) and then forwarded;
#  - FORWARD from wg0: only the allow entries, matched on EVERY packet (so removing an
#    entry cuts a running connection); never wg0 -> wg0 (no PC to PC); replies of those
#    connections (established/related) may go back out through wg0; nothing else
#    may start a connection toward a PC;
#  - a packet from wg0 whose source is not a current peer's address is dropped (wg's
#    AllowedIPs already pins each key to its address; this is the second lock);
#  - no NAT, with TWO exceptions: LAN destinations (SMP_WG_LAN_VIA above) and the DNS flow (Phase 5). A peer's udp/tcp 53 query to the
#    gateway's own address is DNATed to DNS_TARGET and, for that flow only, masqueraded
#    (the sinkhole has no route back to the tunnel subnet). It is forwarded like any
#    other packet: the anti-spoofing rule and the wg0 -> wg0 drop come first, and the
#    flow is accepted only when conntrack says it was DNATed. Everything else keeps the
#    tunnel address as the device's identity. The nat chains live in the same inet table
#    (needs Linux 5.2+; WireGuard itself needs 5.6+).
#
set -eu

[ $# -eq 3 ] || [ $# -eq 4 ] || {
    echo "usage: nft-ruleset.sh GATEWAY_ADDRESS PEERS_FILE ALLOW_FILE [DNS_TARGET]" >&2
    exit 2
}
gw=$1
peers=$2
allow=$3
dns=${4:-}
. "$(dirname "$0")/lib.sh"

lan_via=${SMP_WG_LAN_VIA:-}
[ -z "$lan_via" ] || v4 "$lan_via" || {
    echo "bad SMP_WG_LAN_VIA '$lan_via'" >&2
    exit 2
}

# deny: the SMP_WG_DENY addresses, checked and without duplicates, space separated
deny=''
for a in $(printf '%s' "${SMP_WG_DENY:-}" | tr ',' ' '); do
    v4 "$a" || {
        echo "bad SMP_WG_DENY entry '$a'" >&2
        exit 2
    }
    case " $deny " in *" $a "*) ;; *) deny="${deny:+$deny }$a" ;; esac
done

# deny_rule OWN_DC: sets $deny_r to the drop rule for the deny list without OWN_DC
# (empty when nothing is left).
deny_rule() {
    deny_r=''
    d_set=''
    for a in $deny; do
        [ "$a" != "$1" ] || continue
        d_set="${d_set:+$d_set, }$a"
    done
    [ -z "$d_set" ] || deny_r="        iifname \"wg0\" ip daddr { $d_set } drop
"
}

# lan_nat: the chain that masquerades peer traffic leaving the Docker host (empty: none)
lan_nat=''
[ -z "$lan_via" ] || lan_nat="
    # LAN destinations (outside the Docker networks, next hop = the container's default
    # gateway) have no route back to the tunnel subnet: the source becomes this container.
    chain lan_snat {
        type nat hook postrouting priority srcnat; policy accept;
        iifname \"wg0\" oifname != \"wg0\" ip saddr @peers rt ip nexthop $lan_via masquerade
    }
"

# check_dns TARGET: <ipv4>:<port>; sets dns_ip and dns_port (both empty for an empty TARGET);
# only the validated pieces are used below. A bad TARGET is a usage error (exit 2).
check_dns() {
    dns_ip=''
    dns_port=''
    [ -n "$1" ] || return 0
    dns_ip=${1%:*}
    dns_port=${1##*:}
    case $1 in *:*) ;; *) dns_ip='' ;; esac
    v4 "$dns_ip" || {
        echo "bad DNS target '$1'" >&2
        exit 2
    }
    case $dns_port in '' | *[!0-9]* | 0*) echo "bad DNS target '$1'" >&2; exit 2 ;; esac
    [ "${#dns_port}" -le 5 ] && [ "$dns_port" -le 65535 ] || {
        echo "bad DNS target '$1'" >&2
        exit 2
    }
}

# read_peers FILE: sets $elements to the peer addresses, "a, b, c" (empty for an empty file)
read_peers() {
    elements=''
    while IFS= read -r a || [ -n "$a" ]; do
        [ -n "$a" ] || continue
        v4 "$a" || {
            echo "bad peer address '$a'" >&2
            exit 2
        }
        elements="${elements:+$elements, }$a"
    done < "$1"
}

# allow_rules FILE: appends one rule per valid allow entry of FILE to $rules.
# A bad entry is skipped and reported.
rules=''
allow_rules() {
    while IFS= read -r line || [ -n "$line" ]; do
        [ -n "$line" ] || continue
        bad() { printf 'bad allow entry: %.80s\n' "$line" >&2; }
        case $line in *,*,*,*) bad; continue ;; *,*,*) ;; *) bad; continue ;; esac
        dst=${line%%,*}
        rest=${line#*,}
        proto=${rest%%,*}
        port=${rest#*,}

        # destination: an address, or a network (host bits are cleared so nft can't refuse it).
        # Nothing shorter than a /8: no school network is that big, the Internet in pieces is
        # (0.0.0.0/1 ...; the server refuses such a list, this is the second lock).
        case $dst in
            */*)
                parse_cidr "$dst" 8 32 || { bad; continue; }
                n=$(( $(ip2int "$cidr_ip") & $(prefix_mask "$cidr_len") ))
                if [ "$cidr_len" -eq 32 ]; then dst=$(int2ip "$n"); else dst="$(int2ip "$n")/$cidr_len"; fi
                ;;
            *) v4 "$dst" || { bad; continue; } ;;
        esac

        case $proto in
            tcp | udp)
                case $port in
                    any) m="meta l4proto $proto" ;;
                    '' | *[!0-9]* | 0*) bad; continue ;;
                    *)
                        [ "${#port}" -le 5 ] && [ "$port" -le 65535 ] || { bad; continue; }
                        m="$proto dport $port"
                        ;;
                esac
                ;;
            icmp | any)
                [ "$port" = any ] || { bad; continue; }
                if [ "$proto" = icmp ]; then m="meta l4proto icmp"; else m=''; fi
                ;;
            *) bad; continue ;;
        esac
        rules="$rules        iifname \"wg0\" ip daddr $dst ${m:+$m }accept
"
    done < "$1"
}

# ---- the ruleset ---------------------------------------------------------------------

v4 "$gw" || {
    echo "bad gateway address '$gw'" >&2
    exit 2
}

check_dns "$dns"
read_peers "$peers"
allow_rules "$allow"
deny_rule "${SMP_DC_IP:-}"
rules="$deny_r$rules"

# the DNS exception: the pieces that exist only when a DNS target is given
dns_nat=''
dns_fwd=''
if [ -n "$dns_ip" ]; then
    dns_nat="
    # The only NAT of the gateway: DNS to the gateway's address -> the sinkhole, source
    # rewritten to this container's address (the sinkhole cannot route to the tunnel subnet).
    chain dns_dnat {
        type nat hook prerouting priority dstnat; policy accept;
        iifname \"wg0\" ip saddr @peers ip daddr $gw udp dport 53 dnat ip to $dns_ip:$dns_port
        iifname \"wg0\" ip saddr @peers ip daddr $gw tcp dport 53 dnat ip to $dns_ip:$dns_port
    }

    chain dns_snat {
        type nat hook postrouting priority srcnat; policy accept;
        iifname \"wg0\" oifname != \"wg0\" ip saddr @peers ip daddr $dns_ip udp dport $dns_port ct status dnat masquerade
        iifname \"wg0\" oifname != \"wg0\" ip saddr @peers ip daddr $dns_ip tcp dport $dns_port ct status dnat masquerade
    }
"
    dns_fwd="        iifname \"wg0\" ip daddr $dns_ip udp dport $dns_port ct status dnat accept
        iifname \"wg0\" ip daddr $dns_ip tcp dport $dns_port ct status dnat accept
"
fi

cat <<NFT
# Generated by smp wg/nft-ruleset.sh. Do not edit.
add table inet smp_wg
delete table inet smp_wg
table inet smp_wg {
    set peers {
        type ipv4_addr
NFT
[ -z "$elements" ] || echo "        elements = { $elements }"
cat <<NFT
    }

    chain input {
        type filter hook input priority filter; policy drop;
        iifname != "wg0" accept
        iifname "wg0" ip saddr != @peers drop
        iifname "wg0" ct state established,related accept
        iifname "wg0" ip daddr $gw icmp type echo-request accept
        # DNS (udp/tcp 53 to the gateway address) is not accepted here: it is DNATed in
        # prerouting and arrives in the forward chain. Nothing else.
        iifname "wg0" drop
    }

    chain forward {
        type filter hook forward priority filter; policy drop;
        iifname "wg0" oifname "wg0" drop
        iifname "wg0" ip saddr != @peers drop
$dns_fwd$rules        iifname "wg0" drop
        oifname "wg0" ct state established,related accept
    }
$dns_nat$lan_nat}
NFT
