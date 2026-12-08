# shellcheck shell=sh
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# IPv4 helpers for the `wg` gateway (sourced by entrypoint.sh and nft-ruleset.sh).
# POSIX sh with 64-bit arithmetic (busybox ash). Everything here is strict on purpose:
# what passes these checks is safe to put into a firewall rule or a wg config.

# v4 ADDR: a dotted quad, four decimal octets 0-255, no leading zeros ("010" would be
# octal to some tools).
v4() {
    case $1 in '' | *[!0-9.]* | .* | *. | *..*) return 1 ;; esac
    (
        IFS=.
        # shellcheck disable=SC2086  # splitting on dots is the point; only digits and dots here
        set -- $1
        [ $# -eq 4 ] || exit 1
        for o in "$@"; do
            case $o in 0) ;; 0*) exit 1 ;; esac
            [ "${#o}" -le 3 ] && [ "$o" -le 255 ] || exit 1
        done
    )
}

# ip2int ADDR (already checked with v4) -> prints the address as a number
ip2int() {
    (
        IFS=.
        # shellcheck disable=SC2086
        set -- $1
        echo $((($1 << 24) | ($2 << 16) | ($3 << 8) | $4))
    )
}

# int2ip NUMBER -> dotted quad
int2ip() {
    echo "$((($1 >> 24) & 255)).$((($1 >> 16) & 255)).$((($1 >> 8) & 255)).$(($1 & 255))"
}

# prefix_mask LEN -> the netmask as a number (0-32)
prefix_mask() {
    echo $(((0xFFFFFFFF << (32 - $1)) & 0xFFFFFFFF))
}

# parse_cidr A.B.C.D/N MIN MAX: sets cidr_ip (the text before the slash) and cidr_len;
# fails unless it is a valid address and a prefix length of MIN..MAX (no leading zeros).
parse_cidr() {
    case $1 in */*) ;; *) return 1 ;; esac
    cidr_ip=${1%/*}
    cidr_len=${1#*/}
    v4 "$cidr_ip" || return 1
    case $cidr_len in '' | *[!0-9]* | 0?*) return 1 ;; esac
    [ "${#cidr_len}" -le 2 ] && [ "$cidr_len" -ge "$2" ] && [ "$cidr_len" -le "$3" ]
}
