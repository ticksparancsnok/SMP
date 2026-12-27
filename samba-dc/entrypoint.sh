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
#  6. makes the LDAPS certificate (an SMP CA and a server certificate for dc.<domain>, see
#     tls-cert.py), sets the domain's password and lockout policy, makes sure SMP's directory-sync
#     account (OU=SMP, smp-sync) exists with the right limits, and publishes what the SMP
#     server needs to use it in the shared volume /dc-share (see "The service account");
#  7. makes SMP's baseline Group Policy (four SMP-managed GPOs, see gpo.py and "Group Policy
#     baseline" in docs/domain-controller.md) equal to the settings from .env, and links
#     them to the OUs the SMP server's directory sync makes; a background loop retries the
#     parts that are not possible yet (the OUs and role groups appear after the first sync);
#  8. starts chrony (time for the PCs, MS-SNTP), the provisioning-queue worker (dc-jobs.py,
#     offline domain join: see "The provisioning queue") and then Samba itself (exec, so
#     Samba is the container's main process and a Samba crash restarts the container).
#
# SMP_DC_ROLE=replica (second domain controller of the same school, on a second host: see
# "Second domain controller" in docs/domain-controller.md) runs the same image in another
# role. The steps it skips are listed there; in short it JOINS the domain instead of
# provisioning it, never writes anything SMP owns (policy, directory-sync account, share,
# group policy, provisioning queue, CA), and pulls SYSVOL from the primary every 60 seconds
# (sysvol_sync.py). The primary (the default) runs exactly the steps above.
#
# Everything the domain needs is in the one volume /var/lib/samba (databases, SYSVOL,
# smb.conf, krb5.conf, the TLS certificate): /etc/samba/smb.conf and /etc/krb5.conf are
# symlinks into it.
#
# The Administrator password is a compose secret: the file ./secrets/ad_admin_password of
# the install folder, mounted at /run/secrets/ad_admin_password (docker-compose.yml). It is
# read for the first provisioning only; a later start does not need its content. It is never
# an environment variable of the container (so `docker inspect` does not show it). It
# reaches samba-tool through the environment of one python process, never as a
# command-line argument, and is never printed.
#
# The sync account's password is a file of the shared volume (/dc-share/sync-password, read
# by the SMP server), generated here when missing. Like the Administrator's it reaches
# samba-tool through the environment of one python process, never as a command-line
# argument, and is never printed.
#
# The offline-join queue is a second shared volume, /dc-jobs (dcjobs-tmpfs): the server writes
# request files, dc-jobs.py (started below, before Samba) answers them. It never sees a
# password on a command line either: the sync account's password reaches `net` through the
# environment.
#
# Tests: SMP_DC_DRY_RUN=1 makes a configuration error exit 1 instead of waiting.
set -eu

here=$(dirname "$0")
# shellcheck source=lib.sh
. "$here/lib.sh"

data=/var/lib/samba
etc=$data/etc
smbconf=$etc/smb.conf
wg_host=wg            # the gateway's service name (docker's DNS resolves it)
pw_file=/run/secrets/ad_admin_password   # compose secret; read at the first start only
share=/dc-share       # volume dcshare: read-write here, read-only in the SMP server
sync_user=smp-sync    # SMP's directory-sync account (lives in CN=Users, controls OU=SMP only)
server_uid=10001      # the SMP server's user (server/Dockerfile): owner of sync-password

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

# ---- role (SMP_DC_ROLE) ------------------------------------------------------------

# primary (the default): this container owns the domain and everything SMP writes into it.
# replica: a second domain controller of the same domain, joined to the primary (see above).
role=${SMP_DC_ROLE:-primary}
case $role in primary | replica) ;; *) misconfigured "SMP_DC_ROLE '$role' is not one of: primary, replica" ;; esac
dc_name=$(printf '%s' "${SMP_DC_NAME:-dc}" | tr '[:upper:]' '[:lower:]')
case $dc_name in '' | *[!a-z0-9-]* | -* | *-) misconfigured "SMP_DC_NAME '$dc_name' may only contain letters, digits and '-', and not start or end with '-'" ;; esac
[ "${#dc_name}" -le 15 ] || misconfigured "SMP_DC_NAME '$dc_name' is longer than 15 characters (the NetBIOS limit)"
primary_name=dc   # the primary is always dc.<domain>: the SMP server, its certificate and the compose alias use that name
if [ "$role" = primary ]; then
    [ "$dc_name" = "$primary_name" ] || misconfigured "SMP_DC_NAME '$dc_name': the primary domain controller is always called '$primary_name' (the SMP server reaches it as $primary_name.<domain>); a second controller is SMP_DC_ROLE=replica with its own name"
else
    [ "$dc_name" != "$primary_name" ] || misconfigured "SMP_DC_ROLE=replica needs SMP_DC_NAME of its own (like dc2): '$primary_name' is the primary's name"
fi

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

# The other domain controllers of this domain (both roles): SMP_DC_PEERS lists their addresses
# (comma separated IPv4). The firewall below lets them reach every port whatever SMP_DC_LAN_ACCESS
# says, because replication needs RPC, LDAP, Kerberos and SMB between the controllers. The address
# that counts is the one the peer's packets ARRIVE from: behind Docker's NAT that is the peer
# HOST's main address, so list that too when it differs from the peer's SMP_DC_IP. A replica also
# needs the primary's address (SMP_DC_PRIMARY_IP): the join and the SYSVOL pull go there.
primary_ip=${SMP_DC_PRIMARY_IP:-}
peers=''
list=$(printf '%s' "${SMP_DC_PEERS:-}" | tr -d ' \t' | tr ',' ' ')
for e in $list; do
    v4 "$e" || misconfigured "SMP_DC_PEERS entry '$e' is not an IPv4 address (a comma separated list of the other domain controllers' addresses)"
    case $e in 0.* | 127.* | 22[4-9].* | 2[3-5][0-9].*) misconfigured "SMP_DC_PEERS entry '$e' is not a usable unicast address" ;; esac
    [ "$e" != "$dc_ip" ] || misconfigured "SMP_DC_PEERS lists this controller's own address $e: list the OTHER controllers"
    peers="${peers:+$peers, }$e"
done
if [ "$role" = replica ]; then
    [ -n "$primary_ip" ] || misconfigured "SMP_DC_PRIMARY_IP is empty (the primary domain controller's address on the school network: the replica joins through it and pulls SYSVOL from it)"
    v4 "$primary_ip" || misconfigured "SMP_DC_PRIMARY_IP '$primary_ip' is not an IPv4 address"
    case $primary_ip in 0.* | 127.* | 22[4-9].* | 2[3-5][0-9].*) misconfigured "SMP_DC_PRIMARY_IP '$primary_ip' is not a usable unicast address" ;; esac
    [ "$primary_ip" != "$dc_ip" ] || misconfigured "SMP_DC_PRIMARY_IP $primary_ip is this controller's own SMP_DC_IP"
    in_net "$primary_ip" "$dk_int" "$dk_mask" && misconfigured "SMP_DC_PRIMARY_IP $primary_ip is inside SMP_DOCKER_SUBNET $docker_subnet: it must be the primary's address on the school network"
    case ", $peers, " in *", $primary_ip, "*) ;; *) peers="$primary_ip${peers:+, $peers}" ;; esac
fi

# Account lockout: after THRESHOLD wrong passwords an account is locked for
# MINUTES (and the count restarts after MINUTES). A short lock and a high threshold, so that
# guessing cannot keep a whole class locked out. Threshold 0 = no lockout.
lockout_threshold=${SMP_AD_LOCKOUT_THRESHOLD:-20}
lockout_minutes=${SMP_AD_LOCKOUT_MINUTES:-2}
case $lockout_threshold in '' | *[!0-9]* | 0?*) misconfigured "SMP_AD_LOCKOUT_THRESHOLD '$lockout_threshold' is not a whole number (0 = no lockout, otherwise 1 to 999)" ;; esac
[ "$lockout_threshold" -le 999 ] || misconfigured "SMP_AD_LOCKOUT_THRESHOLD '$lockout_threshold' is more than 999"
case $lockout_minutes in '' | *[!0-9]* | 0*) misconfigured "SMP_AD_LOCKOUT_MINUTES '$lockout_minutes' is not a whole number of minutes, 1 or more (0 would lock accounts until an administrator unlocks them)" ;; esac
[ "${#lockout_minutes}" -le 5 ] && [ "$lockout_minutes" -le 99999 ] || misconfigured "SMP_AD_LOCKOUT_MINUTES '$lockout_minutes' is more than 99999"

# ---- the volume --------------------------------------------------------------------

[ -d "$data" ] && [ -w "$data" ] || misconfigured "$data is missing or not writable (docker-compose.yml mounts the sambadata volume there)"
# dc-restore moves the previous domain in here while it swaps the files, and out again when it is done.
[ ! -e "$data/.restore-old.sock" ] \
    || misconfigured "a restore into this volume stopped half way: the domain that was in it is (partly) in $data/.restore-old.sock. Starting now could make a new, empty domain. See \"The replaced state is kept\" in docs/domain-controller.md"
mkdir -p "$etc"

# A first provisioning or replica join writes this file before it starts and removes it when it has
# finished. A start that finds it was stopped in the middle (docker stop, a crash, a power cut): what
# that attempt left is not a domain to run, so it is removed and the attempt starts again. A volume
# without the file is done (also one made by an older version, which wrote no such file).
incomplete=$data/.smp-setup-incomplete

# wipe_state: remove what an unfinished or failed provisioning or join left, so that the next start
# provisions (or joins) again. Only ever called when there was no finished domain in the volume.
wipe_state() {
    rm -rf "$data/private" "$data/sysvol" "$data/bind-dns" "$data/ntp_signd" "$etc" "$data"/*.tdb
    mkdir -p "$etc"
    rm -f "$incomplete"
}
if [ -e "$incomplete" ]; then
    if [ "$role" = replica ]; then
        warn "the volume holds a join to the domain that did not finish (the container was stopped during it): removing what it left; joining again"
    else
        warn "the volume holds a provisioning of the domain that did not finish (the container was stopped during it): removing what it left; provisioning again"
    fi
    wipe_state
fi

# What the volume already holds. A domain cannot be renamed: a different SMP_AD_DOMAIN or
# SMP_AD_NETBIOS in .env must not start (or worse, re-provision) anything.
provisioned=0
if [ -e "$data/private/sam.ldb" ]; then
    provisioned=1
    [ -s "$smbconf" ] || misconfigured "the volume holds a domain database but $smbconf is missing: restore it from a backup (docs/domain-controller.md)"
    have_realm=$(testparm -s --parameter-name=realm "$smbconf" 2> /dev/null || true)
    have_netbios=$(testparm -s --parameter-name=workgroup "$smbconf" 2> /dev/null || true)
    have_name=$(testparm -s --parameter-name='netbios name' "$smbconf" 2> /dev/null | tr '[:upper:]' '[:lower:]' || true)
    [ -n "$have_realm" ] && [ -n "$have_netbios" ] || misconfigured "cannot read the realm and workgroup from $smbconf"
    if [ "$have_realm" != "$realm" ] || [ "$have_netbios" != "$netbios" ]; then
        misconfigured "the domain in the volume is $have_realm (NetBIOS $have_netbios) but .env says $realm (NetBIOS $netbios). A domain cannot be renamed: set SMP_AD_DOMAIN and SMP_AD_NETBIOS back, or, to start a NEW empty domain (every account is lost), run 'docker compose --profile domain down' and remove the sambadata volume"
    fi
    # A volume is one controller for life: a replica's volume never becomes the primary or the
    # other way round (that would give two controllers the same identity, or none the roles).
    if [ -n "$have_name" ] && [ "$have_name" != "$dc_name" ]; then
        misconfigured "the volume holds the domain controller '$have_name' but this container is '$dc_name' (SMP_DC_ROLE=$role). A controller keeps its name for life: start it with the settings it was made with (the primary is SMP_DC_ROLE=primary, a replica SMP_DC_ROLE=replica with its SMP_DC_NAME), or use an empty volume for a new replica"
    fi
fi

# ---- addresses and routes ----------------------------------------------------------

dev=$(ip -4 route show default 2> /dev/null | awk '{ for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit } }')
[ -n "$dev" ] || misconfigured "this container has no default route: it is not attached to the compose network"
if ! ip -4 addr show dev "$dev" | grep -q "inet $dc_ip/"; then
    ip addr add "$dc_ip/32" dev "$dev" 2> /dev/null \
        || misconfigured "cannot add $dc_ip to $dev (the service needs the NET_ADMIN capability, as docker-compose.yml gives it)"
fi
say "address $dc_ip is on $dev (this is the one address registered in DNS for $dc_name.$domain)"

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
[ "$role" != primary ] || route_sync

# ---- firewall ----------------------------------------------------------------------

# The Docker host's own address in the docker network: its gateway (the default route; normally the first
# address). It is not one of the network's containers: any program on the host, or every LAN client where
# Docker does not keep client addresses (rootless Docker), arrives from it. So it is not let in with the
# network below; it is treated like a LAN client (SMP_DC_LAN_ACCESS).
docker_gw=$(ip -4 route show default 2> /dev/null | awk '$2 == "via" { print $3; exit }')
if ! v4 "${docker_gw:-x}" || ! in_net "$docker_gw" "$dk_int" "$dk_mask"; then
    docker_gw=$(int2ip $((dk_int + 1)))
fi

# Default drop for everything new. Let in: loopback; replies; this compose network (the SMP
# server; not the Docker host's address in it, above); the tunnel subnet, but only when it is addressed to SMP_DC_IP (so a spoofed
# tunnel source cannot reach the published LAN ports, which are DNATed to the docker
# address); the other domain controllers (SMP_DC_PEERS), on every port; and, as
# SMP_DC_LAN_ACCESS says, anyone ("on") or the allow list. A replica has no tunnel (it serves
# the school LAN only), so it has no tunnel rule.
nft_rules() {
    echo "table inet smp_dc {"
    if [ "$lan_mode" = allowlist ] && [ -n "$lan_allow" ]; then
        echo "  set lan_allow { type ipv4_addr; flags interval; elements = { $lan_allow } }"
    fi
    if [ -n "$peers" ]; then
        echo "  set dc_peers { type ipv4_addr; elements = { $peers } }"
    fi
    echo "  chain input {"
    echo "    type filter hook input priority 0; policy drop;"
    echo "    iif \"lo\" accept"
    echo "    ct state invalid drop"
    echo "    ct state established,related accept"
    echo "    ip saddr != $docker_gw ip saddr $docker_subnet accept"
    [ "$role" != primary ] || echo "    ip saddr $wg_subnet ip daddr $dc_ip accept"
    if [ -n "$peers" ]; then
        echo "    ip saddr @dc_peers accept"
    fi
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
    off)
        if [ "$role" = primary ]; then
            say "firewall: only the docker network $docker_subnet (not the Docker host, $docker_gw) and the tunnel subnet $wg_subnet (SMP_DC_LAN_ACCESS=off)"
        else
            warn "firewall: SMP_DC_LAN_ACCESS=off: this replica serves nobody but the other domain controllers; set on or allowlist for the school LAN"
        fi
        ;;
esac
[ -z "$peers" ] || say "firewall: the other domain controller(s) $peers may reach every port (SMP_DC_PEERS${primary_ip:+, SMP_DC_PRIMARY_IP})"

# ---- first start: provision the domain -----------------------------------------------

# write_hosts: this container resolves its own name to SMP_DC_IP, whatever DNS still says: after
# SMP_DC_IP changed, the zone briefly names the OLD address, and Samba's own tools (samba_dnsupdate
# first of all, which fixes the zone) would hang trying to reach the controller there. A replica
# also pins the primary's name to SMP_DC_PRIMARY_IP: the join and the SYSVOL pull must work
# whatever DNS says (or when it is not up yet). (/etc/hosts is docker's; a container restart
# keeps it, so drop our previous lines first.)
write_hosts() {
    [ -w /etc/hosts ] || return 0
    grep -v -e " $dc_name\.$domain\$" -e " $primary_name\.$domain\$" /etc/hosts > /tmp/hosts.new || true
    echo "$dc_ip $dc_name.$domain" >> /tmp/hosts.new
    [ "$role" != replica ] || echo "$primary_ip $primary_name.$domain" >> /tmp/hosts.new
    cat /tmp/hosts.new > /etc/hosts
    rm -f /tmp/hosts.new
}

# join_replica: the replica's first start. Joins the existing domain through the primary
# (SMP_DC_PRIMARY_IP) with the Administrator's password from the compose secret. It never
# provisions: a replica that cannot join waits with NOT STARTED and never creates a domain of its own.
join_replica() {
    nl='
'
    pw=''
    if [ -f "$pw_file" ] && [ -r "$pw_file" ]; then
        pw=$(cat "$pw_file" 2> /dev/null && echo x) || pw=''
        pw=${pw%x}
        pw=${pw%"$nl"}
    fi
    [ -n "$pw" ] || misconfigured "the Administrator's password file $pw_file is missing, empty or unreadable. The replica joins the domain with the domain Administrator's CURRENT password (only the first start reads it). Write the password (one line) to ./secrets/ad_admin_password next to docker-compose.dc-replica.yml (owner root, mode 600)"
    write_hosts
    # Until Samba's own DNS runs here, names are asked of the primary (the AD zone lives there).
    if [ -w /etc/resolv.conf ]; then
        printf 'search %s\nnameserver 127.0.0.1\nnameserver %s\n' "$domain" "$primary_ip" > /etc/resolv.conf
    else
        warn "/etc/resolv.conf is not writable: the join relies on the container's own DNS settings"
    fi
    # The primary must be up and be the domain we are told (never join something else).
    want_dn=DC=$(printf '%s' "$domain" | sed 's/\./,DC=/g')
    tries=0
    while :; do
        got=$(timeout 10 ldapsearch -x -H "ldap://$primary_ip" -s base -b '' -o nettimeout=5 -LLL defaultNamingContext 2> /dev/null | sed -n 's/^defaultNamingContext: //p') || got=''
        [ -z "$got" ] || break
        tries=$((tries + 1))
        [ "$tries" -lt 60 ] || misconfigured "the primary domain controller at SMP_DC_PRIMARY_IP $primary_ip does not answer LDAP. Check that it runs, that its SMP_DC_PEERS lists this host's address as the primary sees it (the replica's host address behind Docker's NAT), and the network between the two hosts"
        [ "$tries" -ne 1 ] || warn "waiting for the primary domain controller at $primary_ip (LDAP)"
        sleep 5
    done
    [ "$(printf '%s' "$got" | tr '[:upper:]' '[:lower:]')" = "$(printf '%s' "$want_dn" | tr '[:upper:]' '[:lower:]')" ] \
        || misconfigured "the domain controller at SMP_DC_PRIMARY_IP $primary_ip serves the domain '$got', not $realm (SMP_AD_DOMAIN). A replica joins the domain of its primary only"
    say "no domain in the volume yet: joining $realm (NetBIOS $netbios) as the replica controller $dc_name through the primary at $primary_ip. This takes a few minutes."
    : > "$incomplete" || misconfigured "cannot write $incomplete in the volume"
    rm -f "$smbconf"
    out=$(mktemp)
    # The password goes in through the environment of this one process, not argv.
    if ! SMP_PROV_PW=$pw timeout 900 python3 -I -c '
import os, sys
from samba.netcmd.main import samba_tool
pw = os.environ.pop("SMP_PROV_PW")
sys.exit(samba_tool("domain", "join", sys.argv[1], "DC", "--server=" + sys.argv[2],
                    "--dns-backend=SAMBA_INTERNAL",
                    "--option=netbios name=" + sys.argv[3].upper(),
                    "--option=interfaces=127.0.0.1 " + sys.argv[4],
                    "--option=bind interfaces only=no",
                    "--option=acl_xattr:security_acl_name=user.NTACL",
                    "--username=Administrator", "--password=" + pw))
' "$domain" "$primary_name.$domain" "$dc_name" "$dc_ip" > "$out" 2>&1; then
        grep -v -F -e "$pw" "$out" | tail -n 25 >&2
        rm -f "$out"
        wipe_state
        misconfigured "joining the domain failed (see above; nothing was kept, the next start tries again). A wrong Administrator password, a blocked port between the hosts (the primary's SMP_DC_PEERS) or a controller name that is already in the domain are the usual causes"
    fi
    rm -f "$out"
    unset pw
    rm -f "$incomplete"
    say "joined $realm as $dc_name (replica); the domain is replicated from $primary_name.$domain"
}

if [ "$provisioned" = 0 ] && [ "$role" = replica ]; then
    join_replica
    first_start=0
elif [ "$provisioned" = 0 ]; then
    # The password comes from the compose secret file, not from the environment. One
    # trailing newline is dropped (an editor or `echo` adds it). The `x` keeps $(...) from
    # eating newlines that belong to the password.
    nl='
'
    pw=''
    if [ -f "$pw_file" ] && [ -r "$pw_file" ]; then
        pw=$(cat "$pw_file" 2> /dev/null && echo x) || pw=''
        pw=${pw%x}
        pw=${pw%"$nl"}
    fi
    [ -n "$pw" ] || misconfigured "the Administrator's password file $pw_file is missing, empty or unreadable. It sets the Administrator's password when the domain is created (first start). Write the password (one line) to ./secrets/ad_admin_password in the SMP install folder (owner root, mode 600; docker-compose.yml mounts it here)"
    # Samba's default policy: at least 7 characters, and 3 of: upper case, lower case, digit,
    # anything else. (samba-tool checks too; this gives the message before the long run.)
    classes=0
    case $pw in *[A-Z]*) classes=$((classes + 1)) ;; esac
    case $pw in *[a-z]*) classes=$((classes + 1)) ;; esac
    case $pw in *[0-9]*) classes=$((classes + 1)) ;; esac
    case $pw in *[!A-Za-z0-9]*) classes=$((classes + 1)) ;; esac
    { [ "${#pw}" -ge 8 ] && [ "$classes" -ge 3 ]; } \
        || misconfigured "the password in $pw_file does not meet the AD password rules: at least 8 characters, using at least 3 of upper case, lower case, digits and symbols (it is only read on the first start; the domain does not exist yet)"
    say "no domain in the volume yet: provisioning $realm (NetBIOS $netbios, domain controller $dc_name). This takes about a minute."
    : > "$incomplete" || misconfigured "cannot write $incomplete in the volume"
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
    unset pw
    rm -f "$incomplete"
    say "domain $realm provisioned"
    first_start=1
else
    first_start=0
fi

# ---- smb.conf, krb5.conf, time -------------------------------------------------------

# Written at every start: this is the only place that sets them. Not in here (Samba's
# defaults are right): SMBv1 (off), NTLMv1 and LANMAN (off), DNS dynamic updates (secure
# only). The LDAPS certificate is tls-cert.py's: Samba reads it from its default files in
#   private/tls (tls cafile/certfile/keyfile), so no setting is needed here.
# - interfaces + bind interfaces only = no: Samba listens on every address (the docker
#   network's too: the SMP server talks to it by name) but registers only SMP_DC_IP;
#   samba_dnsupdate ignores `interfaces`, hence --current-ip.
# - no `dns forwarder`: the DC answers its own zone only and is no open resolver.
# - the RPC port range is pinned to 49 ports (the default is 49152-65535).
# - acl_xattr:security_acl_name = user.NTACL: SYSVOL's Windows ACLs live in user.* extended
#   attributes, so the container needs no SYS_ADMIN (security.* ones would). Must stay the
#   same for the life of the volume.
# - restrict anonymous = 2: a connection without an account (a "null session") gets nothing
#   over SMB/RPC, not even the domain's SID or its list of accounts. (Anonymous LDAP is refused
#   by Samba already; the PCs and the other controllers always sign in.)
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
    echo "	restrict anonymous = 2"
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

# This container resolves its own name to SMP_DC_IP, whatever DNS still says (write_hosts above).
write_hosts

# A replica's resolver: its own DNS first, the primary's when its own is not answering yet.
if [ "$role" = replica ] && [ -w /etc/resolv.conf ]; then
    printf 'search %s\nnameserver 127.0.0.1\nnameserver %s\n' "$domain" "$primary_ip" > /etc/resolv.conf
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
# A replica asks the primary's KDC when its own is not up (every controller has the keys).
if [ "$role" = replica ]; then
    tab=$(printf '\t')
    sed -i "s/^${tab}${tab}kdc = 127.0.0.1\$/&\\n${tab}${tab}kdc = $primary_ip/" "$etc/krb5.conf"
fi

mkdir -p "$data/bind-dns" "$data/ntp_signd" "$data/private"
chmod 0750 "$data/bind-dns"

if [ "$first_start" = 1 ]; then
    # The built-in Administrator is the break-glass account; Windows would expire its
    # password after 42 days, which must not lock it out of a stack nobody logs in to.
    samba-tool user setexpiry Administrator --noexpiry > /dev/null 2>&1 || warn "could not set 'password never expires' on Administrator (harmless)"
fi

# ---- the LDAPS certificate ----------------------------------------------------------

# Samba's own certificate (made when Samba first starts) has no subjectAltName and no
# authorityKeyIdentifier, so Python, Java and Go refuse it even with a pinned CA. tls-cert.py
# puts an SMP CA and a server certificate for dc.<domain> (with the name as subjectAltName)
# into the files Samba reads by default, before Samba starts, and renews them when they have
# less than 180 days left. Offline, like everything below. A failure only warns: Samba then
# uses (or makes) its own certificate, which Windows and `ldapsearch -x` still accept.
#
# A replica makes its own: a CA of its own (common name with the controller's name) and a
# certificate for <SMP_DC_NAME>.<domain>. The CA's private key stays on the replica and signs
# only its certificate; the primary's CA key is never copied (a second copy would make every
# controller a CA). The SMP server talks to the primary only; an operator who wants to verify
# the replica's LDAPS copies its public CA file once (see docs/domain-controller.md). The
# primary's certificate is the one it always was (name "dc": same names, same CA).
tls_ok=0
if [ "$role" = replica ]; then
    tls_name=$dc_name
else
    tls_name=dc
fi
if tls_out=$(python3 -I /smp/tls-cert.py ensure "$data/private/tls" "$domain" 180 "$tls_name" 2>&1); then
    tls_ok=1
    say "LDAPS certificate for $tls_name.$domain: $tls_out"
    if [ "$role" = replica ]; then
        say "this controller's own CA certificate (public) is $data/private/tls/ca.pem; copy it with: docker compose exec samba-dc cat $data/private/tls/ca.pem"
    fi
else
    warn "could not set up the LDAPS certificate: $tls_out; Samba's own certificate stays (a client that verifies it will refuse it)"
fi

# ---- password policy, SMP's service account, the shared volume ----------------------

# Done here, offline (Samba is not running yet): samba-tool then works on the database files
# directly, with no password and no network. All of it is repeated at every start, so a
# restored backup, a changed .env or a lost /dc-share volume is put right by a restart. A
# failure is a warning, not a stop: the PCs' logons matter more than SMP's directory sync.

# The domain's password and lockout policy (history 0: SMP sets one-time passwords, and a
# history would refuse a reset to a password used before; max age 0: passwords never expire,
# schools reset them through SMP; the lockout is short and high, see the settings above;
# complexity off: SMP's own rule (password_problem) is the one users see, AD only adds the
# 8-character minimum. An option to enforce strong passwords on both is a later to-do).
domain_policy() {
    samba-tool domain passwordsettings set --complexity=off --min-pwd-length=8 \
        --min-pwd-age=0 --max-pwd-age=0 --history-length=0 \
        --account-lockout-threshold="$lockout_threshold" \
        --account-lockout-duration="$lockout_minutes" \
        --reset-account-lockout-after="$lockout_minutes" > /dev/null 2>&1
}
# (A replica never sets it: the policy is part of the domain and replicates from the primary.)
if [ "$role" = replica ]; then
    :
elif domain_policy; then
    if [ "$lockout_threshold" -eq 0 ]; then
        say "password policy: complexity off, at least 8 characters, no expiry, no history, no account lockout"
    else
        say "password policy: complexity off, at least 8 characters, no expiry, no history, lockout after $lockout_threshold wrong passwords for $lockout_minutes minute(s)"
    fi
else
    warn "could not set the domain's password policy (samba-tool domain passwordsettings failed); the previous policy stays"
fi

# share_put NAME MODE OWNER: the content comes on stdin. Atomic (a temporary file in the same
# directory, then rename), so the server never reads half a file.
share_put() {
    _t=$share/.$1.new
    rm -f "$_t"
    ( umask 077 && cat > "$_t" ) || { rm -f "$_t"; return 1; }
    if chown "$3" "$_t" && chmod "$2" "$_t" && mv -f "$_t" "$share/$1"; then
        return 0
    fi
    rm -f "$_t"
    return 1
}

# share_ca: copy the TLS CA certificate (public; made by tls-cert.py above) to the shared volume
# when it differs. Also runs every few seconds from the loop at the end, for a failed write.
share_ca() {
    _src=$data/private/tls/ca.pem
    [ -s "$_src" ] || return 1
    ! cmp -s "$_src" "$share/ca.pem" || return 0
    share_put ca.pem 644 0:0 < "$_src" || { warn "cannot write $share/ca.pem"; return 1; }
    say "TLS CA certificate published in $share/ca.pem"
}

# gen_password: 40 random letters and digits (all three classes present, so it always meets
# the domain's complexity rule); no newline.
gen_password() {
    while :; do
        _p=$(LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 40)
        case $_p in *[A-Z]*) case $_p in *[a-z]*) case $_p in *[0-9]*) break ;; esac ;; esac ;; esac
    done
    printf '%s' "$_p"
}

# sync_account PASSWORD: OU=SMP, the account smp-sync and its rights. The account lives in
# CN=Users, OUTSIDE OU=SMP on purpose: SMP's sync only ever touches OU=SMP, so it can never
# delete, disable or move its own account. Rights: full control of OU=SMP and what is below
# (that includes creating and deleting objects, writing every attribute, and the extended
# right "Reset password"; not OU=SMP itself), nothing anywhere else. Not a member of any privileged group.
sync_account() {
    _pw=$1
    _ou="OU=SMP,$base_dn"
    samba-tool ou list 2> /dev/null | grep -qx 'OU=SMP' \
        || samba-tool ou create "$_ou" > /dev/null 2>&1 || { warn "cannot create $_ou"; return 1; }
    if samba-tool user show "$sync_user" > /dev/null 2>&1; then _mode=setpassword; else _mode=create; fi
    _out=$(mktemp)
    # The password goes in through the environment of this one process, not argv.
    if ! SMP_SYNC_PW=$_pw python3 -I -c '
import os, sys
from samba.netcmd.main import samba_tool
pw = os.environ.pop("SMP_SYNC_PW")
user = sys.argv[2]
if sys.argv[1] == "create":
    rc = samba_tool("user", "create", user, pw, "--description=" + sys.argv[3])
else:
    rc = samba_tool("user", "setpassword", user, "--newpassword=" + pw)
sys.exit(rc)
' "$_mode" "$sync_user" "SMP directory sync (managed by the samba-dc container)" > "$_out" 2>&1; then
        grep -v -F -e "$_pw" "$_out" | tail -n 10 >&2
        rm -f "$_out"
        warn "cannot $_mode the account $sync_user"
        return 1
    fi
    rm -f "$_out"
    samba-tool user setexpiry "$sync_user" --noexpiry > /dev/null 2>&1 || warn "could not set 'password never expires' on $sync_user"
    samba-tool user enable "$sync_user" > /dev/null 2>&1 || true
    # No lockout for this account (a fine-grained policy), so that wrong passwords sent to
    # the LDAP port by someone else cannot lock the sync out.
    samba-tool domain passwordsettings pso show smp-sync-pso > /dev/null 2>&1 \
        || samba-tool domain passwordsettings pso create smp-sync-pso 10 --complexity=on --min-pwd-length=8 \
            --history-length=0 --min-pwd-age=0 --max-pwd-age=0 --account-lockout-threshold=0 \
            --account-lockout-duration=1 --reset-account-lockout-after=1 > /dev/null 2>&1 \
        || warn "could not create the password policy smp-sync-pso (the sync account can be locked out)"
    samba-tool domain passwordsettings pso show-user "$sync_user" 2> /dev/null | grep -q "PSO 'smp-sync-pso'" \
        || samba-tool domain passwordsettings pso apply smp-sync-pso "$sync_user" > /dev/null 2>&1 \
        || warn "could not apply smp-sync-pso to $sync_user"
    samba-tool user unlock "$sync_user" > /dev/null 2>&1 || true
    _sid=$(samba-tool user show "$sync_user" --attributes=objectSid 2> /dev/null | sed -n 's/^objectSid: //p')
    case $_sid in S-1-5-21-*[0-9]) ;; *) warn "cannot read the SID of $sync_user"; return 1 ;; esac
    # Two entries (dsacl set only ADDS entries, so only when the second one is not there yet):
    # everything below OU=SMP: full control (GA: create, delete, every attribute, Reset password;
    # CI inherits it to all child objects, leaf objects like users included; IO = not on OU=SMP
    # itself); on OU=SMP itself only: list, read, create and delete children. It can therefore not
    # delete, rename, move or re-permission OU=SMP, nor link a group policy to it.
    if ! samba-tool dsacl get --objectdn="$_ou" 2> /dev/null | grep -q -F "(A;;CCDCLCRPLO;;;$_sid)"; then
        samba-tool dsacl set --objectdn="$_ou" --sddl="(A;CIIO;GA;;;$_sid)(A;;CCDCLCRPLO;;;$_sid)" > /dev/null 2>&1 \
            || { warn "cannot give $sync_user control of $_ou"; return 1; }
    fi
}

# sync_setup: the password file, then the account that uses it, then info.json.
sync_setup() {
    [ -d "$share" ] && [ -w "$share" ] || { warn "$share is missing or not writable (docker-compose.yml mounts the dcshare volume there): SMP's directory sync has no account"; return 1; }
    base_dn=$(ldbsearch -H "$data/private/sam.ldb" -s base -b '' defaultNamingContext 2> /dev/null | sed -n 's/^defaultNamingContext: //p')
    [ -n "$base_dn" ] || { warn "cannot read the domain's base DN from sam.ldb"; return 1; }
    # The password: kept when the file is there and usable, else made. Written BEFORE it is
    # set in the domain, so the account never has a password that is stored nowhere.
    _pwf=$share/sync-password
    _pw=''
    [ ! -f "$_pwf" ] || _pw=$(cat "$_pwf" 2> /dev/null || true)
    _cl=0
    case $_pw in *[A-Z]*) _cl=$((_cl + 1)) ;; esac
    case $_pw in *[a-z]*) _cl=$((_cl + 1)) ;; esac
    case $_pw in *[0-9]*) _cl=$((_cl + 1)) ;; esac
    case $_pw in *[!A-Za-z0-9]*) _cl=$((_cl + 1)) ;; esac
    if [ "${#_pw}" -lt 16 ] || [ "$_cl" -lt 3 ] || [ "$(wc -c < "$_pwf")" -ne "${#_pw}" ]; then
        _pw=$(gen_password)
        printf '%s' "$_pw" | share_put sync-password 600 "$server_uid:$server_uid" || { warn "cannot write $_pwf"; return 1; }
        say "$sync_user: new password generated into $_pwf"
    else
        if ! { chown "$server_uid:$server_uid" "$_pwf" && chmod 600 "$_pwf"; }; then
            warn "cannot set the owner and mode of $_pwf"
            return 1
        fi
    fi
    sync_account "$_pw" || { _pw=''; return 1; }
    _pw=''
    printf '{"domain": "%s", "base_dn": "%s", "netbios": "%s", "sync_user": "%s", "smp_ou": "OU=SMP,%s", "ldap_url": "ldaps://dc.%s:636"}\n' \
        "$domain" "$base_dn" "$netbios" "$sync_user" "$base_dn" "$domain" \
        | share_put info.json 644 0:0 || { warn "cannot write $share/info.json"; return 1; }
    say "$sync_user is ready: full control of OU=SMP,$base_dn only; password and domain details in $share (read-only for the SMP server)"
}
if [ "$role" = primary ]; then
    sync_setup || warn "SMP's directory-sync account is NOT ready (see above); the domain itself runs. Fix it, then restart this container"
    share_ca || true
fi

# ---- DNS: only administrators add names ----------------------------------------------

# Samba provisions the AD zones so that every signed-in user may create records in them (the entry
# (A;;CC;;;AU) on the zone). The PCs don't need that (the baseline Group Policy switches their DNS
# self-registration off; the domain controllers register their own records as themselves), and it would
# let any student claim a name such as wpad (Windows' proxy auto-detection: the PCs' web traffic through
# their proxy) or the name of a server that does not exist yet. Removed from the domain zone and _msdcs at
# every start (offline, like the above), so older and restored domains are put right too. A wpad or
# isatap record that an account SMP manages (a user or PC below OU=SMP) made with that right is deleted;
# one an administrator made stays. (A replica gets all of this from the primary.)
dns_lockdown() {
    _base=$(ldbsearch -H "$data/private/sam.ldb" -s base -b '' defaultNamingContext 2> /dev/null | sed -n 's/^defaultNamingContext: //p')
    [ -n "$_base" ] || { warn "cannot read the domain's base DN from sam.ldb"; return 1; }
    _rc=0
    for _z in "$domain,CN=MicrosoftDNS,DC=DomainDnsZones" "_msdcs.$domain,CN=MicrosoftDNS,DC=ForestDnsZones"; do
        _zdn="DC=$_z,$_base"
        _acl=$(samba-tool dsacl get --objectdn="$_zdn" 2> /dev/null) || { warn "cannot read the permissions of the DNS zone ${_z%%,*}"; _rc=1; continue; }
        case $_acl in *'(A;;CC;;;AU)'*) ;; *) continue ;; esac
        if samba-tool dsacl delete --objectdn="$_zdn" --sddl='(A;;CC;;;AU)' > /dev/null 2>&1; then
            say "DNS: only administrators may add names to the zone ${_z%%,*} now (signed-in users could)"
        else
            warn "cannot take the right to add names to the DNS zone ${_z%%,*} from the signed-in users"
            _rc=1
        fi
    done
    for _n in wpad isatap; do
        _dn="DC=$_n,DC=$domain,CN=MicrosoftDNS,DC=DomainDnsZones,$_base"
        # the record's owner, when it is an account of the domain (well-known owners such as the
        # Administrator or Domain Admins are written as two letters, LA or DA)
        _owner=$(samba-tool dsacl get --objectdn="$_dn" 2> /dev/null | sed -n 's/^O:\(S-1-5-21-[0-9-]*\)G:.*/\1/p')
        [ -n "$_owner" ] || continue
        _who=$(ldbsearch -H "$data/private/sam.ldb" -b "OU=SMP,$_base" "(objectSid=$_owner)" dn 2> /dev/null | sed -n 's/^dn: //p')
        [ -n "$_who" ] || continue
        if ldbdel -H "$data/private/sam.ldb" "$_dn" > /dev/null 2>&1; then
            warn "DNS: removed the name $_n.$domain, which $_who had added"
        else
            warn "DNS: cannot remove the name $_n.$domain, which $_who had added: remove it with samba-tool dns delete"
            _rc=1
        fi
    done
    return "$_rc"
}
if [ "$role" = primary ]; then
    dns_lockdown || warn "the DNS zones may still let every signed-in user add names (see above); the domain itself runs"
fi

# ---- computers: only SMP adds them ---------------------------------------------------

# AD lets every signed-in user add up to ms-DS-MachineAccountQuota (10) computers to the domain, in
# CN=Computers: outside SMP's OUs and their Group Policy. SMP's domain join never needs it (dc-jobs.py
# makes the PCs' accounts as smp-sync, with its own rights on OU=SMP), so the quota is 0, set at every
# start (offline, like the above; a replica gets it from the primary). Domain administrators can still
# add computers.
machine_quota() {
    _base=$(ldbsearch -H "$data/private/sam.ldb" -s base -b '' defaultNamingContext 2> /dev/null | sed -n 's/^defaultNamingContext: //p')
    [ -n "$_base" ] || { warn "cannot read the domain's base DN from sam.ldb"; return 1; }
    _q=$(ldbsearch -H "$data/private/sam.ldb" -s base -b "$_base" ms-DS-MachineAccountQuota 2> /dev/null \
        | awk -F': ' 'tolower($1) == "ms-ds-machineaccountquota" { print $2 }')
    [ "$_q" != 0 ] || return 0
    printf 'dn: %s\nchangetype: modify\nreplace: ms-DS-MachineAccountQuota\nms-DS-MachineAccountQuota: 0\n' "$_base" \
        | ldbmodify -H "$data/private/sam.ldb" > /dev/null 2>&1 || return 1
    say "computers: signed-in users may no longer add computers to the domain (ms-DS-MachineAccountQuota ${_q:-unset} -> 0)"
}
if [ "$role" = primary ]; then
    machine_quota || warn "cannot set ms-DS-MachineAccountQuota to 0: every signed-in user may still add computers to the domain; the domain itself runs"
fi

# ---- baseline Group Policy ----------------------------------------------------------

# gpo.py works on the database and SYSVOL directly, like everything above:
# it makes the SMP-managed GPOs equal to the baseline (nothing is written when they already
# are) and links them to their OUs. The OUs and the SMP-Admins / SMP-UnitManagers groups are
# the SMP server's, made by its directory sync, which may run long after this start: exit
# code 3 = something is still missing, so a background loop (below, next to Samba) asks again.
# 2 = a wrong setting or a foreign GPO in the way (do not retry). Anything else only warns: logons matter more.
# The SMP server tells gpo.py its "Repair the agent at boot" setting in /dc-jobs/settings/gpo.json (gpo.py reads it; no file = on),
# and the SIDs of the users it deleted for good lately in purged-sids.json next to it (their leftover profiles on the PCs go).
# The folder is the server's, like requests/ (mode 700 there; this one holds nothing secret, so 755).
gpo_settings=/dc-jobs/settings/gpo.json
if [ "$role" = primary ] && [ -d /dc-jobs ]; then
    # shellcheck disable=SC2015  # warn if any of the three steps fails: intended
    mkdir -p "${gpo_settings%/*}" && chown "$server_uid:$server_uid" "${gpo_settings%/*}" && chmod 0755 "${gpo_settings%/*}" \
        || warn "cannot make ${gpo_settings%/*}: the agent repair setting of the SMP server does not reach the Group Policy (it stays on)"
fi
gpo_rc=0
[ "$role" != primary ] || python3 -I /smp/gpo.py settle "$domain" || gpo_rc=$?
case $gpo_rc in
    0 | 3) ;;
    2) warn "the baseline Group Policy was NOT (fully) applied (see above); fix what it says, then restart this container" ;;
    *) warn "the baseline Group Policy could not be set up (see above); trying again in the background" ;;
esac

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

# The provisioning queue (offline domain join): dc-jobs.py polls /dc-jobs/requests
# every 2 seconds and runs `net offlinejoin provision` as smp-sync for each valid request. It
# waits for Samba itself. Only when the dcjobs-tmpfs volume is mounted (docker-compose.yml). If it
# stops (it should not), it is started again after a minute. See "The provisioning queue" in
# docs/domain-controller.md.
jobs=/dc-jobs
if [ "$role" = replica ]; then
    :   # a replica never serves the queue: the SMP server writes to the primary only
elif [ -d "$jobs" ]; then
    (
        while :; do
            python3 -I /smp/dc-jobs.py serve "$domain" "$netbios" || true
            sleep 60
        done
    ) &
else
    warn "$jobs is missing (docker-compose.yml mounts the dcjobs-tmpfs volume there): offline domain joins are not served"
fi

# The status file for the SMP server's "Domain controllers" panel (dc-status.py): /dc-share/dc-status.json, written
# once Samba answers, then every 5 minutes. Primary only; it never stops the container. If it stops (it
# should not), it is started again after a minute. See "The status file" in docs/domain-controller.md.
if [ "$role" = primary ] && [ -d "$share" ]; then
    (
        while :; do
            python3 -I /smp/dc-status.py serve || true
            sleep 60
        done
    ) &
fi

# The baseline Group Policy, until it is complete (gpo.py settle says 0): every 30 seconds at
# first, then every 2 minutes. Only what changed is logged. A wrong setting (2) ends it. Once complete (primary
# only) it keeps looking every 30 seconds whether the SMP server changed the settings file (above) and settles
# again only then; a settle that fails after that goes back to the retry schedule.
if [ "$role" = primary ] && [ "$gpo_rc" != 2 ]; then
    gpo_watch "$domain" "$gpo_rc" &
fi

# SYSVOL between the controllers (sysvol_sync.py; "Second domain controller" in the docs):
# - primary, only when SMP_DC_PEERS says there is another controller: a stamp file in SYSVOL, rewritten
#   (after the content has been still for a moment) whenever SYSVOL's content changed; the group policy
#   tool above writes it right after a change too. Silent unless the stamp changes.
# - replica: every 60 seconds, pulls SYSVOL from the primary when the stamp says it is complete,
#   and only then. Waits for its own Samba first. If it stops it starts again after a minute.
if [ "$role" = replica ]; then
    (
        while :; do
            python3 -I /smp/sysvol_sync.py pull-loop "$domain" "$primary_name.$domain" || true
            sleep 60
        done
    ) &
elif [ -n "$peers" ]; then
    (
        while :; do
            python3 -I /smp/sysvol_sync.py stamp-loop "$domain" || true
            sleep 60
        done
    ) &
fi

# A replica's certificate (5 years) is renewed the same way as the primary's (loop below): once a
# day, a certificate with less than 30 days left restarts the container.
if [ "$role" = replica ] && [ "$tls_ok" = 1 ]; then
    (
        while :; do
            sleep 86400
            if ! python3 -I /smp/tls-cert.py check "$data/private/tls" "$domain" 30 "$tls_name" > /dev/null 2>&1; then
                warn "the LDAPS certificate needs renewing: restarting this container"
                kill -TERM 1
            fi
        done
    ) &
fi

# While Samba runs: re-check the gateway's address, and publish the TLS CA certificate again
# if it did not work before (it normally already did, above). Every 2 seconds at first, then
# every 10. (A replica has neither a tunnel gateway nor a CA to publish to /dc-share.)
(
    [ "$role" = primary ] || exit 0
    n=0
    day=0
    while :; do
        if [ "$n" -lt 20 ]; then
            n=$((n + 1))
            sleep 2
        else
            sleep 10
        fi
        route_sync
        share_ca || true
        # Once a day: a certificate with less than 30 days left (this container has run for
        # years) is renewed by a restart, which runs tls-cert.py again. Needs `restart:`.
        day=$((day + 1))
        if [ "$day" -ge 8640 ]; then
            day=0
            # (only when this start could make a certificate: else a daily restart would not help)
            if [ "$tls_ok" = 1 ] && ! python3 -I /smp/tls-cert.py check "$data/private/tls" "$domain" 30 "$tls_name" > /dev/null 2>&1; then
                warn "the LDAPS certificate needs renewing: restarting this container"
                kill -TERM 1
            fi
        fi
    done
) &

say "starting Samba (domain $realm, controller $dc_name.$domain, address $dc_ip)"
exec samba -i --debug-stdout -s "$smbconf"
