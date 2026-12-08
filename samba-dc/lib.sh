# shellcheck shell=sh
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# Helpers of the `samba-dc` container (sourced by entrypoint.sh and dc-restore). POSIX sh
# with 64-bit arithmetic (dash). The IPv4 checks are strict on purpose: what passes them is
# safe to put into a firewall rule or a route.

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

# net_check CIDR: a network with no host bits set, prefix length 8 to 30. Sets net_int,
# net_len, net_mask; on failure net_err says why.
# shellcheck disable=SC2034  # net_err is read by the sourcing script
net_check() {
    net_err=''
    parse_cidr "$1" 8 30 || { net_err="'$1' is not a network like 10.77.0.0/16 (prefix length 8 to 30)"; return 1; }
    net_int=$(ip2int "$cidr_ip")
    net_len=$cidr_len
    net_mask=$(prefix_mask "$net_len")
    [ $((net_int & net_mask)) -eq "$net_int" ] || { net_err="'$1' has host bits set (did you mean $(int2ip $((net_int & net_mask)))/$net_len?)"; return 1; }
}

# in_net ADDR NET_INT NET_MASK: is the address (checked with v4) inside that network?
in_net() {
    [ $(($(ip2int "$1") & $3)) -eq "$2" ]
}

# nets_overlap INT1 LEN1 INT2 LEN2: do two networks share addresses?
nets_overlap() {
    _l=$2
    [ "$4" -ge "$_l" ] || _l=$4
    _m=$(prefix_mask "$_l")
    [ $(($1 & _m)) -eq $(($3 & _m)) ]
}

# domain_name NAME: a DNS name of at least two labels (letters, digits, hyphens)
domain_name() {
    case $1 in '' | *[!A-Za-z0-9.-]* | .* | *. | *..* | -* | *- | *.-* | *-.*) return 1 ;; esac
    case $1 in *.*) ;; *) return 1 ;; esac
    [ "${#1}" -le 253 ] || return 1
    (
        IFS=.
        # shellcheck disable=SC2086
        set -- $1
        for l in "$@"; do
            [ "${#l}" -le 63 ] || exit 1
        done
    )
}
