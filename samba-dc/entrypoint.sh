#!/bin/sh
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# Entry point of the opt-in `samba-dc` service (docker compose --profile domain up -d): a
# Samba Active Directory domain controller. Full description: docs/domain-controller.md.
#
# At every start, in this order:
#  1. checks the settings from .env (a wrong one stops here with "NOT STARTED: ...");
#  2. adds SMP_DC_IP as a second address of this container, and a route to the tunnel
#     subnet (SMP_WG_SUBNET) through the `wg` gateway (re-checked every 10 seconds);
#  3. loads the firewall (nftables, default drop) as SMP_DC_LAN_ACCESS says;
#  4. first start only: provisions the domain (no sam.ldb in the volume yet). Later starts
#     never provision; if .env names another domain than the volume holds, it refuses;
#  5. (re)writes smb.conf and krb5.conf in the volume (everything SMP manages is set here,
#     so a changed SMP_DC_IP or LAN setting takes effect on the next start);
#  6. starts chrony (time for the PCs, MS-SNTP) and then Samba itself (exec, so Samba is
#     the container's main process and a Samba crash restarts the container).
#
# Everything the domain needs is in the one volume /var/lib/samba (databases, SYSVOL,
# smb.conf, krb5.conf, the TLS certificate): /etc/samba/smb.conf and /etc/krb5.conf are
# symlinks into it.
#
# The Administrator password (SMP_AD_ADMIN_PASSWORD) is used for the first provisioning
# only. It reaches samba-tool through the environment of one python process, never as a
# command-line argument, and is never printed. (It stays in the container's environment
# like every other setting, so `docker inspect` shows it: keep it out of the logs of
# whatever starts the stack, and change the password in the domain after the first start.)
#
# Tests: SMP_DC_DRY_RUN=1 makes a configuration error exit 1 instead of waiting.
set -eu

here=$(dirname "$0")
# shellcheck source=lib.sh
. "$here/lib.sh"

data=/var/lib/samba
etc=$data/etc
smbconf=$etc/smb.conf
dc_name=dc
wg_host=wg            # the gateway's service name (docker's DNS resolves it)

say() { echo "smp-dc: $*"; }
warn() { echo "smp-dc: $*" >&2; }

# A configuration error is not a crash: say what is wrong, then wait (restarting would
# only repeat the message). `docker compose ps` shows the container unhealthy meanwhile.
# Fix it, then `docker compose --profile domain up -d` recreates it.
misconfigured() {
    while :; do
        echo "smp-dc: NOT STARTED: $*" >&2
        echo "smp-dc: fix it, then run: docker compose --profile domain up -d" >&2
        [ "${SMP_DC_DRY_RUN:-0}" = 1 ] && exit 1
        sleep 3600
    done
}

# ---- settings (.env) ---------------------------------------------------------------

domain=$(printf '%s' "${SMP_AD_DOMAIN:-}" | tr '[:upper:]' '[:lower:]')
[ -n "$domain" ] || misconfigured "SMP_AD_DOMAIN is empty (the AD domain's DNS name, like ad.iskola.hu; it must differ from the SMP web hostname)"
domain_name "$domain" || misconfigured "SMP_AD_DOMAIN '$domain' is not a DNS name of at least two labels (letters, digits, hyphens; like ad.iskola.hu)"
case $domain in *.local) misconfigured "SMP_AD_DOMAIN '$domain' ends in .local, which collides with multicast DNS: use a domain the school owns (like ad.iskola.hu)" ;; esac
realm=$(printf '%s' "$domain" | tr '[:lower:]' '[:upper:]')

netbios=$(printf '%s' "${SMP_AD_NETBIOS:-}" | tr '[:lower:]' '[:upper:]')
[ -n "$netbios" ] || misconfigured "SMP_AD_NETBIOS is empty (the NetBIOS domain name: at most 15 characters, A-Z 0-9 and -)"
case $netbios in *[!A-Z0-9-]* | -* | *-) misconfigured "SMP_AD_NETBIOS '$netbios' may only contain A-Z, 0-9 and '-', and not start or end with '-'" ;; esac
[ "${#netbios}" -le 15 ] || misconfigured "SMP_AD_NETBIOS '$netbios' is longer than 15 characters"
[ "$netbios" != "$(printf '%s' "$dc_name" | tr '[:lower:]' '[:upper:]')" ] || misconfigured "SMP_AD_NETBIOS must not be '$netbios': that is the name of the domain controller itself"

dc_ip=${SMP_DC_IP:-}
[ -n "$dc_ip" ] || misconfigured "SMP_DC_IP is empty (the address the PCs use for the domain controller, default 10.77.0.2)"
v4 "$dc_ip" || misconfigured "SMP_DC_IP '$dc_ip' is not an IPv4 address"
case $dc_ip in 0.* | 127.* | 22[4-9].* | 2[3-5][0-9].*) misconfigured "SMP_DC_IP '$dc_ip' is not a usable unicast address" ;; esac

docker_subnet=${SMP_DOCKER_SUBNET:-172.31.255.0/24}
wg_subnet=${SMP_WG_SUBNET:-10.77.0.0/16}
net_check "$docker_subnet" || misconfigured "SMP_DOCKER_SUBNET $net_err"
dk_int=$net_int dk_len=$net_len dk_mask=$net_mask
net_check "$wg_subnet" || misconfigured "SMP_WG_SUBNET $net_err"
wg_int=$net_int wg_len=$net_len wg_mask=$net_mask
nets_overlap "$dk_int" "$dk_len" "$wg_int" "$wg_len" && misconfigured "SMP_WG_SUBNET $wg_subnet overlaps SMP_DOCKER_SUBNET $docker_subnet"
in_net "$dc_ip" "$dk_int" "$dk_mask" && misconfigured "SMP_DC_IP $dc_ip is inside SMP_DOCKER_SUBNET $docker_subnet: it must be an address of its own (default 10.77.0.2, inside the tunnel subnet; in LAN mode a free LAN address of this host)"
if in_net "$dc_ip" "$wg_int" "$wg_mask"; then
    [ "$(ip2int "$dc_ip")" -ne $((wg_int + 1)) ] || misconfigured "SMP_DC_IP $dc_ip is the tunnel gateway's own address: use another one in $wg_subnet (the first ones, .2 to .15, are reserved for services)"
    [ "$(ip2int "$dc_ip")" -ne "$wg_int" ] || misconfigured "SMP_DC_IP $dc_ip is the tunnel subnet's network address"
fi

lan_mode=${SMP_DC_LAN_ACCESS:-off}
case $lan_mode in off | allowlist | on) ;; *) misconfigured "SMP_DC_LAN_ACCESS '$lan_mode' is not one of: off, allowlist, on" ;; esac

# SMP_DC_LAN_ALLOW: comma separated IPv4 addresses or networks. One bad entry stops the
# start (fewer rights on error, never more). Only read in allowlist mode.
lan_allow=''
if [ "$lan_mode" = allowlist ]; then
    list=$(printf '%s' "${SMP_DC_LAN_ALLOW:-}" | tr -d ' \t' | tr ',' ' ')
    for e in $list; do
        case $e in
            */*)
                parse_cidr "$e" 8 32 || misconfigured "SMP_DC_LAN_ALLOW entry '$e' is not an IPv4 address or a network like 192.168.1.0/24 (prefix length 8 to 32)"
                [ $(($(ip2int "$cidr_ip") & $(prefix_mask "$cidr_len"))) -eq "$(ip2int "$cidr_ip")" ] \
                    || misconfigured "SMP_DC_LAN_ALLOW entry '$e' has host bits set (did you mean $(int2ip $(($(ip2int "$cidr_ip") & $(prefix_mask "$cidr_len"))))/$cidr_len?)"
                ;;
            *) v4 "$e" || misconfigured "SMP_DC_LAN_ALLOW entry '$e' is not an IPv4 address or a network like 192.168.1.0/24" ;;
        esac
        lan_allow="${lan_allow:+$lan_allow, }$e"
    done
    [ -n "$lan_allow" ] || warn "SMP_DC_LAN_ACCESS=allowlist but SMP_DC_LAN_ALLOW is empty: nothing from the LAN is let through (same as off)"
fi

# ---- the volume --------------------------------------------------------------------

[ -d "$data" ] && [ -w "$data" ] || misconfigured "$data is missing or not writable (docker-compose.yml mounts the sambadata volume there)"
mkdir -p "$etc"

# What the volume already holds. A domain cannot be renamed: a different SMP_AD_DOMAIN or
# SMP_AD_NETBIOS in .env must not start (or worse, re-provision) anything.
provisioned=0
if [ -e "$data/private/sam.ldb" ]; then
    provisioned=1
    [ -s "$smbconf" ] || misconfigured "the volume holds a domain database but $smbconf is missing: restore it from a backup (docs/domain-controller.md)"
    have_realm=$(testparm -s --parameter-name=realm "$smbconf" 2> /dev/null || true)
    have_netbios=$(testparm -s --parameter-name=workgroup "$smbconf" 2> /dev/null || true)
    [ -n "$have_realm" ] && [ -n "$have_netbios" ] || misconfigured "cannot read the realm and workgroup from $smbconf"
    if [ "$have_realm" != "$realm" ] || [ "$have_netbios" != "$netbios" ]; then
        misconfigured "the domain in the volume is $have_realm (NetBIOS $have_netbios) but .env says $realm (NetBIOS $netbios). A domain cannot be renamed: set SMP_AD_DOMAIN and SMP_AD_NETBIOS back, or, to start a NEW empty domain (every account is lost), run 'docker compose --profile domain down' and remove the sambadata volume"
    fi
fi

# ---- addresses and routes ----------------------------------------------------------

dev=$(ip -4 route show default 2> /dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit } }')
[ -n "$dev" ] || misconfigured "this container has no default route: it is not attached to the compose network"
if ! ip -4 addr show dev "$dev" | grep -q "inet $dc_ip/"; then
    ip addr add "$dc_ip/32" dev "$dev" 2> /dev/null \
        || misconfigured "cannot add $dc_ip to $dev (the service needs the NET_ADMIN capability, as docker-compose.yml gives it)"
fi
say "address $dc_ip is on $dev (this is the one address registered in DNS for dc.$domain)"

# Route to the tunnel subnet through the gateway container, so replies to the PCs go back
# through the tunnel (no NAT, by design). The gateway has the reverse route. Its address
# comes from docker's DNS and can change (the container is recreated) or the gateway may
# not run at all: then there is no route (logged once per change) and the DC runs on.
route_logged='unset'
route_sync() {
    want=$(getent ahostsv4 "$wg_host" 2> /dev/null | awk 'NR == 1 { print $1 }') || want=''
    v4 "$want" || want=''
    if [ "$want" != "$route_logged" ]; then
        if [ -n "$want" ]; then
            say "tunnel gateway '$wg_host' is $want: route to $wg_subnet through it"
        else
            say "tunnel gateway '$wg_host' does not resolve (not running?): no route to $wg_subnet; the tunnel PCs cannot reach this DC until it is up"
        fi
        route_logged=$want
    fi
    if [ -n "$want" ]; then
        cur=$(ip -4 route show "$wg_subnet" 2> /dev/null || true)
        case $cur in
            "$wg_subnet via $want dev $dev src $dc_ip"*) ;;
            *) ip route replace "$wg_subnet" via "$want" dev "$dev" src "$dc_ip" 2> /dev/null || warn "cannot set the route to $wg_subnet via $want" ;;
        esac
    else
        ip route del "$wg_subnet" 2> /dev/null || true
    fi
}
route_sync

# ---- firewall ----------------------------------------------------------------------

# Default drop for everything new. Let in: loopback; replies; this compose network (the SMP
# server); the tunnel subnet, but only when it is addressed to SMP_DC_IP (so a spoofed
# tunnel source cannot reach the published LAN ports, which are DNATed to the docker
# address); and, as SMP_DC_LAN_ACCESS says, anyone ("on") or the allow list.
nft_rules() {
    echo "table inet smp_dc {"
    if [ "$lan_mode" = allowlist ] && [ -n "$lan_allow" ]; then
        echo "  set lan_allow { type ipv4_addr; flags interval; elements = { $lan_allow } }"
    fi
    echo "  chain input {"
    echo "    type filter hook input priority 0; policy drop;"
    echo "    iif \"lo\" accept"
    echo "    ct state invalid drop"
    echo "    ct state established,related accept"
    echo "    ip saddr $docker_subnet accept"
    echo "    ip saddr $wg_subnet ip daddr $dc_ip accept"
    echo "    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept"
    case $lan_mode in
        on) echo "    accept" ;;
        allowlist) [ -n "$lan_allow" ] && echo "    ip saddr @lan_allow accept" ;;
    esac
    echo "  }"
    echo "}"
}
nft delete table inet smp_dc 2> /dev/null || true
rules=$(nft_rules)
printf '%s\n' "$rules" | nft -c -f - 2> /dev/null \
    || misconfigured "the firewall rules are not accepted by nftables (the Docker host needs the nf_tables kernel module: sudo modprobe nf_tables; the service needs NET_ADMIN)"
printf '%s\n' "$rules" | nft -f - || misconfigured "the firewall could not be loaded"
case $lan_mode in
    on) say "firewall: the LAN may reach the DC (SMP_DC_LAN_ACCESS=on)" ;;
    allowlist) say "firewall: from the LAN only ${lan_allow:-nobody} (SMP_DC_LAN_ACCESS=allowlist)" ;;
    off) say "firewall: only the docker network $docker_subnet and the tunnel subnet $wg_subnet (SMP_DC_LAN_ACCESS=off)" ;;
esac

# ---- first start: provision the domain -----------------------------------------------

# wipe_state: remove what a failed provisioning left (only ever called when there was no
# database in the volume), so that the next start provisions again.
wipe_state() {
    rm -rf "$data/private" "$data/sysvol" "$data/bind-dns" "$data/ntp_signd" "$etc" "$data"/*.tdb
    mkdir -p "$etc"
}

if [ "$provisioned" = 0 ]; then
    pw=${SMP_AD_ADMIN_PASSWORD:-}
    [ -n "$pw" ] || misconfigured "SMP_AD_ADMIN_PASSWORD is empty: it sets the Administrator's password when the domain is created (first start)"
    # Samba's default policy: at least 7 characters, and 3 of: upper case, lower case, digit,
    # anything else. (samba-tool checks too; this gives the message before the long run.)
    classes=0
    case $pw in *[A-Z]*) classes=$((classes + 1)) ;; esac
    case $pw in *[a-z]*) classes=$((classes + 1)) ;; esac
    case $pw in *[0-9]*) classes=$((classes + 1)) ;; esac
    case $pw in *[!A-Za-z0-9]*) classes=$((classes + 1)) ;; esac
    { [ "${#pw}" -ge 8 ] && [ "$classes" -ge 3 ]; } \
        || misconfigured "SMP_AD_ADMIN_PASSWORD does not meet the AD password rules: at least 8 characters, using at least 3 of upper case, lower case, digits and symbols (it is only read on the first start; the domain does not exist yet)"
    say "no domain in the volume yet: provisioning $realm (NetBIOS $netbios, domain controller $dc_name). This takes about a minute."
    rm -f "$smbconf"
    out=$(mktemp)
    # The password goes in through the environment of this one process, not argv.
    if ! SMP_PROV_PW=$pw python3 -I -c '
import os, sys
from samba.netcmd.main import samba_tool
pw = os.environ.pop("SMP_PROV_PW")
sys.exit(samba_tool("domain", "provision", "--server-role=dc", "--use-rfc2307",
                    "--dns-backend=SAMBA_INTERNAL", "--realm=" + sys.argv[1],
                    "--domain=" + sys.argv[2], "--host-name=" + sys.argv[3],
                    "--host-ip=" + sys.argv[4],
                    "--option=acl_xattr:security_acl_name=user.NTACL",
                    "--adminpass=" + pw))
' "$realm" "$netbios" "$dc_name" "$dc_ip" > "$out" 2>&1; then
        grep -v -F -e "$pw" "$out" | tail -n 25 >&2
        rm -f "$out"
        wipe_state
        misconfigured "provisioning the domain failed (see above; nothing was kept, the next start tries again). A refused password or NetBIOS name is the usual cause"
    fi
    rm -f "$out"
    say "domain $realm provisioned"
    first_start=1
else
    first_start=0
fi

# ---- smb.conf, krb5.conf, time -------------------------------------------------------

# Written at every start: this is the only place that sets them. Not in here (Samba's
# defaults are right): SMBv1 (off), NTLMv1 and LANMAN (off), DNS dynamic updates (secure
# only), the LDAPS certificate (generated into private/tls on first start).
# - interfaces + bind interfaces only = no: Samba listens on every address (the docker
#   network's too: the SMP server talks to it by name) but registers only SMP_DC_IP;
#   samba_dnsupdate ignores `interfaces`, hence --current-ip.
# - no `dns forwarder`: the DC answers its own zone only and is no open resolver.
# - the RPC port range is pinned to 49 ports (the default is 49152-65535).
# - acl_xattr:security_acl_name = user.NTACL: SYSVOL's Windows ACLs live in user.* extended
#   attributes, so the container needs no SYS_ADMIN (security.* ones would). Must stay the
#   same for the life of the volume.
smbconf_new=$etc/smb.conf.new
{
    echo "# Written by samba-dc/entrypoint.sh at every container start. Edit the script, not this file."
    echo "[global]"
    echo "	netbios name = $(printf '%s' "$dc_name" | tr '[:lower:]' '[:upper:]')"
    echo "	realm = $realm"
    echo "	workgroup = $netbios"
    echo "	server role = active directory domain controller"
    echo "	idmap_ldb:use rfc2307 = yes"
    echo "	acl_xattr:security_acl_name = user.NTACL"
    echo "	interfaces = 127.0.0.1 $dc_ip"
    echo "	bind interfaces only = no"
    echo "	dns update command = /usr/sbin/samba_dnsupdate --current-ip=$dc_ip"
    echo "	rpc server dynamic port range = 49152-49200"
    echo "	ntp signd socket directory = $data/ntp_signd"
    echo "	ntlm auth = ntlmv2-only"
    echo "	server min protocol = SMB2"
    echo "	server signing = mandatory"
    echo "	ldap server require strong auth = yes"
    echo "	log level = 1"
    echo
    echo "[sysvol]"
    echo "	path = $data/sysvol"
    echo "	read only = No"
    echo
    echo "[netlogon]"
    echo "	path = $data/sysvol/$domain/scripts"
    echo "	read only = No"
} > "$smbconf_new"
mv "$smbconf_new" "$smbconf"
testparm -s "$smbconf" > /dev/null 2>&1 || misconfigured "the generated $smbconf is not accepted by Samba (testparm); this is a bug in samba-dc/entrypoint.sh"

# This container resolves its own name to SMP_DC_IP, whatever DNS still says: after SMP_DC_IP
# changed, the zone briefly names the OLD address, and Samba's own tools (samba_dnsupdate
# first of all, which fixes the zone) would hang trying to reach the controller there.
# (/etc/hosts is docker's; a container restart keeps it, so drop our previous line first.)
if [ -w /etc/hosts ]; then
    grep -v " dc\.$domain\$" /etc/hosts > /tmp/hosts.new || true
    echo "$dc_ip dc.$domain" >> /tmp/hosts.new
    cat /tmp/hosts.new > /etc/hosts
    rm -f /tmp/hosts.new
fi

# Kerberos inside the container: the KDC is Samba, on this container's loopback. (The
# PCs find it through the SRV records in DNS.)
cat > "$etc/krb5.conf" << EOF
# Written by samba-dc/entrypoint.sh at every container start.
[libdefaults]
	default_realm = $realm
	dns_lookup_realm = false
	dns_lookup_kdc = false
	rdns = false

[realms]
	$realm = {
		kdc = 127.0.0.1
		admin_server = 127.0.0.1
		kpasswd_server = 127.0.0.1
	}
EOF

mkdir -p "$data/bind-dns" "$data/ntp_signd" "$data/private"
chmod 0750 "$data/bind-dns"

if [ "$first_start" = 1 ]; then
    # The built-in Administrator is the break-glass account; Windows would expire its
    # password after 42 days, which must not lock it out of a stack nobody logs in to.
    samba-tool user setexpiry Administrator --noexpiry > /dev/null 2>&1 || warn "could not set 'password never expires' on Administrator (harmless)"
fi

# chrony: the PCs take their time from the DC (Kerberos needs the clocks within 5
# minutes; MS-SNTP signs the replies through Samba's ntp_signd socket). -x: chrony never
# sets this container's clock (it can't, and the Docker host keeps the time); it only
# serves it, as stratum 10 with no upstream. The signd directory must be reachable for
# chrony's user.
chown root:_chrony "$data/ntp_signd"
chmod 0750 "$data/ntp_signd"
mkdir -p /run/chrony /var/lib/chrony
chown _chrony:_chrony /run/chrony /var/lib/chrony
chmod 0750 /run/chrony /var/lib/chrony
mkdir -p /etc/chrony
cat > /etc/chrony/chrony.conf << EOF
# Written by samba-dc/entrypoint.sh at every container start.
local stratum 10
allow
ntpsigndsocket $data/ntp_signd
bindcmdaddress 127.0.0.1
cmdport 0
EOF
rm -f /run/chrony/chronyd.pid /run/chrony/chronyd.sock   # left by a crashed start of this container
chronyd -x -d &
chrony_pid=$!
sleep 1
[ -d "/proc/$chrony_pid" ] || misconfigured "chronyd (the time service) did not start (see above)"

# re-check the gateway's address while Samba runs
(
    while :; do
        sleep 10
        route_sync
    done
) &

say "starting Samba (domain $realm, controller $dc_name.$domain, address $dc_ip)"
exec samba -i --debug-stdout -s "$smbconf"
