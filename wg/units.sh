# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# Several units on one gateway (peers.json v2). Sourced by entrypoint.sh, which owns every
# variable and helper used here (say, warn, reason, run, dev, key, listen_port, mode, net_check,
# net_clash, host_check, v4, ip2int, prefix_mask, poll_dns, poll_dc, load_rules ...).
# Full description: docs/tunnel-gateway.md, "Several units".
# shellcheck shell=sh disable=SC2154,SC2034,SC2013
#
# Per-unit state lives in files below $run/un/ (tmpfs):
#   ids                  the unit ids, one per line (the order of the file)
#   <id>/meta            SUBNET|GATEWAY|DC_IP|DC_HOST|DNS_UPSTREAM
#   <id>/peers.addr      the unit's peer addresses
#   <id>/allow.lst       the unit's allow entries
#   <id>/dns.cur ...     what poll_dns / poll_dc know: dns.cur dns.seen dns.fail dc.seen
#                        dc.fail dc.route (the address the DC /32 route points to) dc.inst
#                        (the /32 that is installed)
# poll_dns and poll_dc of entrypoint.sh work on globals; poll_units loads one unit's values
# into those globals (ctx_load), runs them and stores the result (ctx_save). The single-unit
# (v1) values of the same globals are put aside meanwhile (v1_save / v1_restore).

v1_vars='dc_ip dc_host dns_host dns_port dns_cur dns_seen dns_failed dc_seen dc_failed dc_route cur_gw cur_len cur_subnet dc_peers dc_inside_only'
v1_save() { for v in $v1_vars; do eval "v1s_$v=\${$v-}"; done; }
v1_restore() { for v in $v1_vars; do eval "$v=\${v1s_$v-}"; done; }

# fget FILE DEFAULT: the file's content, or DEFAULT when there is none
fget() { if [ -f "$1" ]; then cat "$1"; else printf '%s' "$2"; fi; }

# units_dc_routes: the DC /32 routes of the units that are installed, space separated
units_dc_routes() {
    for ud_id in $(cat "$run/un/ids" 2> /dev/null); do
        ud_i=$(fget "$run/un/$ud_id/dc.inst" '')
        [ -z "$ud_i" ] || printf '%s/32 ' "$ud_i"
    done
}

# tunnel_overlap IP: true when (inside a unit's context) IP lies in ANY unit's tunnel subnet.
# Always false in v1.
tunnel_overlap() {
    [ -n "$ctx_id" ] || return 1
    to_n=$(ip2int "$1")
    for to_id in $(cat "$run/un/ids" 2> /dev/null); do
        IFS='|' read -r to_sub _ < "$run/un/$to_id/meta"
        parse_cidr "$to_sub" 0 32 || continue
        to_m=$(prefix_mask "$cidr_len")
        [ $((to_n & to_m)) -ne $(($(ip2int "$cidr_ip") & to_m)) ] || return 0
    done
    return 1
}

# ---- the unit context --------------------------------------------------------------

ctx_load() {
    ctx_id=$1
    ctx_dir=$run/un/$1
    ulog="[unit $1] "
    IFS='|' read -r cur_subnet cur_gw dc_ip dc_host dns_up < "$ctx_dir/meta"
    cur_len=${cur_subnet#*/}
    dns_host=''
    dns_port=''
    if [ -n "$dns_up" ]; then
        dns_host=${dns_up%:*}
        dns_port=${dns_up##*:}
    fi
    dns_cur=$(fget "$ctx_dir/dns.cur" '')
    dns_seen=$(fget "$ctx_dir/dns.seen" '-')
    dns_failed=$(fget "$ctx_dir/dns.fail" '-')
    dc_seen=$(fget "$ctx_dir/dc.seen" '-')
    dc_failed=$(fget "$ctx_dir/dc.fail" '-')
    dc_route=$(fget "$ctx_dir/dc.route" '')
    dc_inst=$(fget "$ctx_dir/dc.inst" '')
    dc_peers=$ctx_dir/peers.addr
    dc_inside_only=1
}

ctx_save() {
    printf '%s' "$dns_cur" > "$ctx_dir/dns.cur"
    printf '%s' "$dns_seen" > "$ctx_dir/dns.seen"
    printf '%s' "$dns_failed" > "$ctx_dir/dns.fail"
    printf '%s' "$dc_seen" > "$ctx_dir/dc.seen"
    printf '%s' "$dc_failed" > "$ctx_dir/dc.fail"
    printf '%s' "$dc_route" > "$ctx_dir/dc.route"
    printf '%s' "$dc_inst" > "$ctx_dir/dc.inst"
}

# ---- the firewall ------------------------------------------------------------------

# write_spec DIR OUT [UNIT DNS_TARGET]: the units file nft-ruleset.sh --units reads, from the
# unit state in DIR. UNIT (optional) gets DNS_TARGET (possibly empty) instead of its dns.cur.
write_spec() {
    : > "$2"
    for sp_id in $(cat "$1/ids"); do
        IFS='|' read -r sp_sub sp_gw sp_dci _ _ < "$1/$sp_id/meta"
        if [ "$sp_id" = "${3:-}" ]; then sp_dns=${4-}; else sp_dns=$(fget "$1/$sp_id/dns.cur" ''); fi
        printf '%s|%s|%s|%s|%s|%s|%s|%s\n' "$sp_id" "$sp_gw" "$sp_sub" "$1/$sp_id/peers.addr" "$1/$sp_id/allow.lst" \
            "$sp_dns" "$sp_dci" "$(fget "$1/$sp_id/dc.route" '')" >> "$2"
    done
}

# load_spec FILE: build and (atomically) load the ruleset of a units file; sets $reason on failure
load_spec() {
    sh "$here/nft-ruleset.sh" --units "$1" > "$run/rules.nft" 2> "$rules_err" || { reason="nft-ruleset.sh failed: $(head -c 300 "$rules_err")"; return 1; }
    nft -c -f "$run/rules.nft" 2> "$run/nft.err" || { reason="nft rejected the generated ruleset: $(head -c 300 "$run/nft.err")"; return 1; }
    nft -f "$run/rules.nft" 2> "$run/nft.err" || { reason="nft could not load the ruleset: $(head -c 300 "$run/nft.err")"; return 1; }
}

# load_units_rules [DNS_TARGET]: reload from the applied state. Inside a unit's context the
# DNS_TARGET is that unit's new DNS target (and its other values are stored first).
load_units_rules() {
    if [ -n "$ctx_id" ]; then
        ctx_save
        write_spec "$run/un" "$run/units.spec" "$ctx_id" "${1-}"
    else
        write_spec "$run/un" "$run/units.spec"
    fi
    load_spec "$run/units.spec"
}

# reload_rules DNS_TARGET: what poll_dns calls to load the ruleset with another DNS target
reload_rules() {
    if [ -n "$ctx_id" ]; then
        load_units_rules "$1"
    else
        load_rules "$cur_gw" "$run/peers.addr" "$run/allow.lst" "$1"
    fi
}

# ---- peers.json v2 -----------------------------------------------------------------

# apply_units FILE: the v2 twin of apply_peers (same return codes: 0 applied, 1 invalid,
# 2 valid but failed), called by it when the file has "units". Validates everything first,
# builds the new state in $run/un.new, loads the firewall, re-addresses wg0 (one address per
# unit), replaces the WireGuard peers, and only then makes the new state the current one.
apply_units() {
    clash_skip=''
    apply_units_inner "$1"
    au_rc=$?
    clash_skip=''
    return "$au_rc"
}

apply_units_inner() {
    f=$1
    jq -e '
        def ip: type == "string" and test("^(0|[1-9][0-9]{0,2})(\\.(0|[1-9][0-9]{0,2})){3}$");
        def peers_ok: all(.[]; type == "object"
            and (.public_key | type == "string" and test("^[A-Za-z0-9+/]{43}=$"))
            and (.address | ip));
        type == "object"
        and (.version | type == "number" and . >= 0 and . == floor)
        and (.units | type == "array")
        and all(.units[]; type == "object"
            and (.id | type == "string" and test("^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$"))
            and (.subnet | type == "string" and test("^[0-9.]+/[0-9]{1,2}$"))
            and (.gateway_address | ip)
            and (.peers | type == "array" and peers_ok)
            and ((.allow // []) | type == "array" and all(.[]; type == "string"))
            and (.dc_ip == null or (.dc_ip | ip))
            and (.dc_host == null or (.dc_host | type == "string" and test("^[A-Za-z0-9._-]{1,253}$")))
            and (.dns_upstream == null or (.dns_upstream | type == "string" and test("^[A-Za-z0-9._-]+:[0-9]{1,5}$"))))
        and (([.units[].id] | unique | length) == (.units | length))
        and (([.units[].peers[].public_key] | unique | length) == ([.units[].peers[]] | length))
        and (([.units[].peers[].address] | unique | length) == ([.units[].peers[]] | length))
    ' "$f" > /dev/null 2>&1 || { reason="not valid JSON of the expected shape (units)"; return 1; }

    new_version=$(jq -r '.version' "$f")
    case $new_version in '' | *[!0-9]*) reason="version '$new_version' is not an integer"; return 1 ;; esac

    # the DC /32 routes that exist now (ours, so never a clash with a unit subnet)
    clash_skip="$(jq -r '.units[].dc_ip // empty | . + "/32"' "$f" | tr '\n' ' ') $(units_dc_routes)"
    [ "$mode" != v1 ] || [ -z "$dc_route" ] || clash_skip="$clash_skip $dc_ip/32"

    nd=$run/un.new
    rm -rf "$nd"
    mkdir -p "$nd" || { reason="cannot create $nd"; return 2; }
    : > "$nd/ids"
    : > "$nd/nets"
    : > "$nd/wg0.peers"
    : > "$nd/addrs"
    jq -r '.units[] | [.id, .subnet, .gateway_address, (.dc_ip // ""), (.dc_host // ""), (.dns_upstream // "")] | join("|")' "$f" > "$nd/list" \
        || { reason="cannot read the units"; return 1; }
    nunits=0
    npeers=0
    nallow=0
    while IFS='|' read -r u_id u_sub u_gw u_dc u_dchost u_dns; do
        net_check "$u_sub" || { reason="unit $u_id: subnet $net_err"; return 1; }
        u_net=$net_int
        u_len=$net_len
        u_mask=$net_mask
        # units never share address space
        while read -r o_net o_len o_id; do
            if [ "$o_len" -lt "$u_len" ]; then m=$(prefix_mask "$o_len"); else m=$(prefix_mask "$u_len"); fi
            [ $((o_net & m)) -ne $((u_net & m)) ] || { reason="units $o_id and $u_id have overlapping subnets"; return 1; }
        done < "$nd/nets"
        echo "$u_net $u_len $u_id" >> "$nd/nets"
        # net_check left net_int/net_len on this subnet, which net_clash reads
        clash=$(net_clash)
        [ -z "$clash" ] || { reason="unit $u_id: subnet $u_sub overlaps the network $clash of this container"; return 1; }
        u_bcast=$((u_net | (0xFFFFFFFF ^ u_mask)))
        v4 "$u_gw" || { reason="unit $u_id: gateway_address is not an IPv4 address"; return 1; }
        g_int=$(ip2int "$u_gw")
        [ $((g_int & u_mask)) -eq "$u_net" ] && [ "$g_int" -ne "$u_net" ] && [ "$g_int" -ne "$u_bcast" ] \
            || { reason="unit $u_id: gateway_address $u_gw is not a host address of $u_sub"; return 1; }
        if [ -n "$u_dc" ]; then
            v4 "$u_dc" || { reason="unit $u_id: dc_ip is not an IPv4 address"; return 1; }
            [ -n "$u_dchost" ] || u_dchost=samba-dc-$u_id
            host_check "$u_dchost" || { reason="unit $u_id: dc_host '$u_dchost': $host_err"; return 1; }
        fi
        if [ -n "$u_dns" ]; then
            u_dnsh=${u_dns%:*}
            u_dnsp=${u_dns##*:}
            host_check "$u_dnsh" || { reason="unit $u_id: dns_upstream '$u_dns': $host_err"; return 1; }
            case $u_dnsp in '' | *[!0-9]* | 0*) reason="unit $u_id: dns_upstream '$u_dns': the port is not a port number"; return 1 ;; esac
            [ "${#u_dnsp}" -le 5 ] && [ "$u_dnsp" -le 65535 ] || { reason="unit $u_id: dns_upstream '$u_dns': the port is out of range"; return 1; }
        fi

        ud=$nd/$u_id
        mkdir -p "$ud" || { reason="cannot create $ud"; return 2; }
        printf '%s|%s|%s|%s|%s\n' "$u_sub" "$u_gw" "$u_dc" "$u_dchost" "$u_dns" > "$ud/meta"
        jq -r --arg id "$u_id" '.units[] | select(.id == $id) | .peers[] | "\(.public_key) \(.address)"' "$f" > "$ud/peers.in"
        : > "$ud/peers.addr"
        while read -r pk addr; do
            v4 "$addr" || { reason="unit $u_id: peer address '$addr' is not valid"; return 1; }
            a_int=$(ip2int "$addr")
            [ $((a_int & u_mask)) -eq "$u_net" ] && [ "$a_int" -ne "$u_net" ] && [ "$a_int" -ne "$u_bcast" ] && [ "$a_int" -ne "$g_int" ] \
                || { reason="unit $u_id: peer address $addr is not a usable host address of $u_sub (or is the gateway's)"; return 1; }
            echo "$addr" >> "$ud/peers.addr"
            # PublicKey + AllowedIPs = its own /32 only: no endpoint (the PC dials in), no preshared key
            printf '[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\n\n' "$pk" "$addr" >> "$nd/wg0.peers"
            npeers=$((npeers + 1))
        done < "$ud/peers.in"
        rm -f "$ud/peers.in"
        jq -r --arg id "$u_id" '.units[] | select(.id == $id) | (.allow // [])[]' "$f" > "$ud/allow.lst"
        nallow=$((nallow + $(wc -l < "$ud/allow.lst")))
        echo "$u_gw/$u_len" >> "$nd/addrs"
        echo "$u_id" >> "$nd/ids"
        nunits=$((nunits + 1))

        # what the poll functions learned about this unit stays valid while its settings do
        od=$run/un/$u_id
        if [ -f "$od/meta" ]; then
            IFS='|' read -r _ _ o_dc o_dchost o_dns < "$od/meta"
            for x in dc.route dc.inst; do [ ! -f "$od/$x" ] || cp "$od/$x" "$ud/$x"; done
            if [ "$o_dns" = "$u_dns" ]; then
                for x in dns.cur dns.seen dns.fail; do [ ! -f "$od/$x" ] || cp "$od/$x" "$ud/$x"; done
            fi
            if [ "$o_dc" = "$u_dc" ] && [ "$o_dchost" = "$u_dchost" ]; then
                for x in dc.seen dc.fail; do [ ! -f "$od/$x" ] || cp "$od/$x" "$ud/$x"; done
            fi
        fi
    done < "$nd/list"

    # firewall first (a new peer's address is in its set before its packets can arrive);
    # the previous ruleset stays if the new one is refused
    write_spec "$nd" "$run/units.spec"
    load_spec "$run/units.spec" || { reason=${reason:-"could not build the firewall rules"}; return 2; }

    # wg0 carries one address per unit: add the missing ones, remove the ones no unit has
    have=$(ip -4 -o addr show dev "$dev" 2> /dev/null | awk '{ print $4 }' | tr '\n' ' ')
    for a in $have; do
        grep -qx "$a" "$nd/addrs" || ip addr del "$a" dev "$dev" || { reason="could not remove $a from $dev"; return 2; }
    done
    for a in $(cat "$nd/addrs"); do
        case " $have" in *" $a "*) continue ;; esac
        ip addr add "$a" dev "$dev" || { reason="could not add $a to $dev"; return 2; }
    done
    # replace the peer set (see apply_peers): the key is copied into the tmpfs only for this call
    printf '[Interface]\nListenPort = %s\nPrivateKey = %s\n\n' "$listen_port" "$(cat "$key")" > "$run/wg0.conf.new"
    cat "$nd/wg0.peers" >> "$run/wg0.conf.new"
    err=$(wg syncconf "$dev" "$run/wg0.conf.new" 2>&1)
    sync_rc=$?
    rm -f "$run/wg0.conf.new"
    [ "$sync_rc" -eq 0 ] || { reason="wg syncconf failed: $err"; return 2; }

    # commit: the new state becomes the current one; units that are gone lose their DC route
    rm -rf "$run/un.old"
    [ ! -d "$run/un" ] || mv "$run/un" "$run/un.old"
    mv "$nd" "$run/un"
    for x in $(cat "$run/un.old/ids" 2> /dev/null); do
        [ ! -d "$run/un/$x" ] || continue
        i=$(fget "$run/un.old/$x/dc.inst" '')
        if [ -n "$i" ]; then ip route del "$i/32" 2> /dev/null; say "unit $x is gone: route to $i removed"; fi
    done
    rm -rf "$run/un.old"
    if [ "$mode" = v1 ]; then
        # from the single-unit setting to units: its DC route and DNS rules are history
        # (also a blackhole: poll_dc blocks a LAN-mode DC address while its container is away)
        if [ -n "$dc_ip" ] && [ -n "$(ip -4 route show exact "$dc_ip/32" 2> /dev/null)" ]; then
            ip route del "$dc_ip/32" 2> /dev/null
            say "DC: route to $dc_ip removed (units take over)"
        fi
        dc_route=''
        dc_seen='-'
        dc_failed='-'
        dns_cur=''
        dns_seen='-'
        dns_failed='-'
        mode=v2
    fi
    applied_version=$new_version
    say "applied peers.json version $new_version: $nunits unit(s), $npeers peer(s), $nallow allow entr(ies)"
    if [ -s "$rules_err" ]; then
        while read -r l; do warn "peers.json: $l (skipped)"; done < "$rules_err"
    fi
    return 0
}

# leave_v2: a v1 peers.json was applied while in v2 mode (the server went back to one unit):
# the units' DC routes and state are removed; the single-unit poll functions take over again.
leave_v2() {
    for x in $(cat "$run/un/ids" 2> /dev/null); do
        i=$(fget "$run/un/$x/dc.inst" '')
        [ -z "$i" ] || ip route del "$i/32" 2> /dev/null
    done
    rm -rf "$run/un" "$run/units.spec"
    dc_route=''
    dc_seen='-'
    dc_failed='-'
    dns_seen='-'
    dns_failed='-'
    mode=v1
    say "back to a single unit (peers.json v1)"
}

# ---- polling -----------------------------------------------------------------------

# poll_units: poll_dns and poll_dc for every unit. Returns 0 when a DC route changed (the
# status file is rewritten then). A changed route also changes what the other units may not
# reach, so the firewall is reloaded once at the end.
poll_units() {
    [ -s "$run/un/ids" ] || return 1
    pu_changed=1
    v1_save
    for pu_id in $(cat "$run/un/ids"); do
        ctx_load "$pu_id"
        poll_dns
        pu_before=$dc_route
        if [ -n "$dc_inst" ] && [ "$dc_inst" != "$dc_ip" ]; then
            # the unit's DC address changed or went away: the old /32 goes
            ip route del "$dc_inst/32" 2> /dev/null
            say "${ulog}DC: route to $dc_inst removed"
            dc_route=''
        fi
        dc_inst=$dc_ip
        poll_dc
        [ "$dc_route" = "$pu_before" ] || pu_changed=0
        ctx_save
    done
    ctx_id=''
    ulog=''
    v1_restore
    if [ "$pu_changed" = 0 ]; then
        reason=''
        load_units_rules '' || warn "firewall: could not reload after a DC route change: ${reason:-nft-ruleset.sh failed}; the previous ruleset stays"
    fi
    return "$pu_changed"
}

# units_status: the "units" member of status.json (see write_status)
units_status() {
    printf ',"units":{'
    us_n=0
    for us_id in $(cat "$run/un/ids" 2> /dev/null); do
        IFS='|' read -r us_sub us_gw _ < "$run/un/$us_id/meta"
        us_dc=$(fget "$run/un/$us_id/dc.route" '')
        us_dns=$(fget "$run/un/$us_id/dns.cur" '')
        if [ -n "$us_dc" ]; then us_dc="\"$us_dc\""; else us_dc=null; fi
        if [ -n "$us_dns" ]; then us_dns="\"$us_dns\""; else us_dns=null; fi
        [ "$us_n" -eq 0 ] || printf ','
        printf '"%s":{"subnet":"%s","gateway_address":"%s","dc_route":%s,"dns":%s}' "$us_id" "$us_sub" "$us_gw" "$us_dc" "$us_dns"
        us_n=$((us_n + 1))
    done
    printf '}'
}
