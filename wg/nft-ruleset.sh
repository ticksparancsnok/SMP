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
#  - no NAT, with ONE exception: the DNS flow (Phase 5). A peer's udp/tcp 53 query to the
#    gateway's own address is DNATed to DNS_TARGET and, for that flow only, masqueraded
#    (the sinkhole has no route back to the tunnel subnet). It is forwarded like any
#    other packet: the anti-spoofing rule and the wg0 -> wg0 drop come first, and the
#    flow is accepted only when conntrack says it was DNATed. Everything else keeps the
#    tunnel address as the device's identity. The nat chains live in the same inet table
#    (needs Linux 5.2+; WireGuard itself needs 5.6+).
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
v4 "$gw" || {
    echo "bad gateway address '$gw'" >&2
    exit 2
}

# DNS_TARGET: <ipv4>:<port>; only the validated pieces are used below
dns_ip=''
dns_port=''
if [ -n "$dns" ]; then
    dns_ip=${dns%:*}
    dns_port=${dns##*:}
    case $dns in *:*) ;; *) dns_ip='' ;; esac
    v4 "$dns_ip" || {
        echo "bad DNS target '$dns'" >&2
        exit 2
    }
    case $dns_port in '' | *[!0-9]* | 0*) echo "bad DNS target '$dns'" >&2; exit 2 ;; esac
    [ "${#dns_port}" -le 5 ] && [ "$dns_port" -le 65535 ] || {
        echo "bad DNS target '$dns'" >&2
        exit 2
    }
fi

elements=''
while IFS= read -r a || [ -n "$a" ]; do
    [ -n "$a" ] || continue
    v4 "$a" || {
        echo "bad peer address '$a'" >&2
        exit 2
    }
    elements="${elements:+$elements, }$a"
done < "$peers"

rules=''
while IFS= read -r line || [ -n "$line" ]; do
    [ -n "$line" ] || continue
    bad() { printf 'bad allow entry: %.80s\n' "$line" >&2; }
    case $line in *,*,*,*) bad; continue ;; *,*,*) ;; *) bad; continue ;; esac
    dst=${line%%,*}
    rest=${line#*,}
    proto=${rest%%,*}
    port=${rest#*,}

    # destination: an address, or a network (host bits are cleared so nft can't refuse it)
    case $dst in
        */*)
            parse_cidr "$dst" 0 32 || { bad; continue; }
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
done < "$allow"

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
$dns_nat}
NFT
