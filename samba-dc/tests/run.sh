#!/usr/bin/env bash
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# Tests for the domain controller image (samba-dc/): builds it, checks that wrong settings stop
# it, then provisions a real domain in a throwaway docker network, run as docker-compose.yml runs
# it (the same capabilities, secret, volumes and network alias), and checks it from the outside:
# LDAPS with the published CA, the smp-sync account and its limits, Kerberos, DNS, SMB, the
# password policy and the firewall, the offline-join queue, the Group Policy baseline, and a
# backup restored into the volume. Takes a few minutes (the build and the provisioning).
#
#   samba-dc/tests/run.sh     needs docker (and nf_tables on the host, like the service itself);
#                             leaves nothing behind but the image it builds
#   samba-dc/tests/run.sh PART   one part of it alone (--list names them; see "parts" in lib.sh)
#
# CI: .github/workflows/samba-dc.yml
set -euo pipefail

. "$(dirname "$0")/lib.sh"
pick_part "settings provision queue gpo external backup" "$@"

dc_ip=10.77.0.2
dc=""  # the domain controller under test
fast_mounts=()  # copies of the image's scripts with shorter waits, mounted over them (shorten)

# shorten FILE SED_PATTERN: a loop still does its work by itself, but looks more often. Only for a part run on its own: a
# whole run (CI on main and weekly) has everything as shipped.
shorten() {
    sed "$2" "$here/../$1" >"$work/$1"
    ! cmp -s "$here/../$1" "$work/$1" || { echo "run.sh: no interval to shorten in $1" >&2; exit 1; }
    chmod 755 "$work/$1"  # dc-jobs.py is also run by its name
    fast_mounts+=(-v "$work/$1:/smp/$1:ro")
}

# ------------------------------------------------------------------ containers

# The service as docker-compose.yml runs it: the same capabilities, no-new-privileges, init, the
# network alias dc.<domain>, Samba's DNS behind docker's, and the three volumes. VOLS names a set
# of volumes (made on first use); PWFILE is the Administrator password secret ("" = none).
dc_args() {  # dc_args VOLS PWFILE: prints nothing, fills the array dc_opts
    local vols=$1 pwfile=$2
    dc_opts=(--label "$label" --hostname dc "${dc_security[@]}" --network "$run" --network-alias "dc.$domain"
        -v "$(volume "$vols-samba"):/var/lib/samba" -v "$(volume "$vols-share"):/dc-share" -v "$(volume "$vols-jobs"):/dc-jobs"
        -e "SMP_AD_DOMAIN=$domain" -e "SMP_AD_NETBIOS=$netbios" -e "SMP_DC_IP=$dc_ip"
        -e "SMP_DOCKER_SUBNET=$subnet" -e SMP_WG_SUBNET=10.77.0.0/16)
    [ -z "$pwfile" ] || dc_opts+=(-v "$pwfile:/run/secrets/ad_admin_password:ro")
}

start_dc() {  # start_dc NAME VOLS [VAR=VALUE...]: start the DC and wait until its healthcheck passes
    local name=$run-$1 vols=$2
    shift 2
    dc_args "$vols" "$work/admin-password"
    envs "$@"
    docker run -d --name "$name" "${dc_opts[@]}" "${env_opts[@]}" "${fast_mounts[@]}" "$image" >/dev/null
    dc=$name
    wait_healthy "$dc" 120 || exit 1  # the first start provisions (about a minute); every check after this would fail too
}

stop_dc() {
    docker rm -f "$dc" >/dev/null
    dc=""
}

dc_exec() { docker exec -i "$dc" "$@"; }

# refused NAME NEEDLE [VAR=VALUE...]: the settings must stop the container (SMP_DC_DRY_RUN=1: exit 1)
# before it touches anything: no capabilities, no network, an empty volume.
refused() {
    local name=$1 needle=$2 out code
    shift 2
    envs SMP_DC_DRY_RUN=1 "SMP_AD_DOMAIN=$domain" "SMP_AD_NETBIOS=$netbios" "SMP_DC_IP=$dc_ip" "$@"
    out=$(timeout 60 docker run --rm --label "$label" --cap-drop ALL "${env_opts[@]}" "$image" 2>&1) && code=0 || code=$?
    if [ "$code" != 1 ]; then
        bad "$name" "expected exit code 1, got $code:"$'\n'"$out"
    else
        expect_contains "$name" "$out" "NOT STARTED" "$needle"
    fi
}

# refused_full NAME NEEDLE VOLS PWFILE [VAR=VALUE...]: as refused, but run like the service (for
# what is checked after the address and the firewall are set up)
refused_full() {
    local name=$1 needle=$2 vols=$3 pwfile=$4 out code
    shift 4
    dc_args "$vols" "$pwfile"
    envs SMP_DC_DRY_RUN=1 "$@"
    out=$(timeout 120 docker run --rm "${dc_opts[@]}" "${env_opts[@]}" "$image" 2>&1) && code=0 || code=$?
    if [ "$code" != 1 ]; then
        bad "$name" "expected exit code 1, got $code:"$'\n'"$out"
    else
        expect_contains "$name" "$out" "NOT STARTED" "$needle"
    fi
}

# ------------------------------------------------------------------ requests from another container

# A client on the docker network, as the SMP server is: it sees the shared volume read-only.
ldaps() {  # ldaps TOOL [ARGS...]: an OpenLDAP tool over LDAPS as smp-sync, trusting only /dc-share/ca.pem
    local tool=$1
    shift
    docker exec -i -e LDAPTLS_CACERT=/dc-share/ca.pem -e LDAPTLS_REQCERT=demand "$client" \
        "$tool" -x -H "ldaps://dc.$domain" -D "smp-sync@$domain" -y /dc-share/sync-password "$@"
}

# ------------------------------------------------------------------ what a part starts from

make_ous() {  # what the directory sync makes: the OUs and the role groups
for ou in "OU=Users,$smp_ou" "OU=Students,OU=Users,$smp_ou" "OU=Guests,OU=Users,$smp_ou" "OU=Staff,OU=Users,$smp_ou" \
    "OU=Computers,$smp_ou" "OU=Room 101,OU=Computers,$smp_ou" "OU=Roles,$smp_ou"; do
    printf 'dn: %s\nobjectClass: organizationalUnit\n\n' "$ou"
done | dc_exec ldbadd -H /var/lib/samba/private/sam.ldb >/dev/null
for g in SMP-Admins SMP-UnitManagers; do dc_exec samba-tool group add "$g" --groupou="OU=Roles,OU=SMP" >/dev/null; done
}

# request ID JSON [CONTAINER]: written as the server writes it (a dot file, then renamed); CONTAINER is the one whose
# /dc-jobs queue it goes to (default: the DC)
request() {
    docker exec -i "${3:-$dc}" python3 -I -c 'import os, sys
d = "/dc-jobs/requests/"
open(d + "." + sys.argv[1], "w").write(sys.argv[2])
os.rename(d + "." + sys.argv[1], d + sys.argv[1] + ".json")' "$1" "$2"
}
result() {  # result ID [CONTAINER]: waits for the answer, prints ok, dn, sid prefix, whether a savefile came, error
    docker exec -i "${2:-$dc}" python3 -I -c 'import json, os, sys, time
p = "/dc-jobs/results/" + sys.argv[1] + ".json"
end = time.monotonic() + 120
while not os.path.isfile(p):
    if time.monotonic() > end:
        sys.exit(print("no result after 120s"))
    time.sleep(0.2)
r = json.load(open(p))
print(r["ok"], r.get("dn"), r.get("sid", "")[:9], len(r.get("savefile_b64", "")) > 100, r.get("error"))' "$1"
}
pwd_set() { dc_exec samba-tool computer show "${1:-TESTPC01}" --attributes=pwdLastSet 2>/dev/null | sed -n 's/^pwdLastSet: //p'; }
field() {  # field ID KEY [CONTAINER]: one key of a result already waited for
    docker exec -i "${3:-$dc}" python3 -I -c 'import json, sys
print(json.load(open("/dc-jobs/results/" + sys.argv[1] + ".json")).get(sys.argv[2]))' "$1" "$2"
}
tag_of() { dc_exec samba-tool computer show "$1" --attributes=adminDescription 2>/dev/null | sed -n 's/^adminDescription: //p'; }

gpo_count() { [ "$(dc_exec samba-tool gpo listall 2>/dev/null | grep -c 'SMP Baseline - ')" = 4 ]; }
links="Students:OU=Students,OU=Users Guests:OU=Guests,OU=Users Staff:OU=Staff,OU=Users Computers:OU=Computers"
linked() {  # the GPOs are made first, then linked: wait for the links too
    local pair
    for pair in $links; do
        grep -qF "SMP Baseline - ${pair%%:*}" < <(dc_exec samba-tool gpo getlink "${pair#*:},$smp_ou" 2>&1) || return 1
    done
}

# need_state base|gpo: "base" is a freshly provisioned domain; "gpo" is one with the OUs, the role groups and
# the baseline GPOs as well
# Without a folder to keep states in, the part goes on with the domain made here: it is "main" at once.
need_state() {
    local seed=seed
    if [ -n "${SMP_TEST_DOMAIN_DIR:-}" ]; then
        have_state "$1" && return 0
    else
        seed=main
    fi
    start_dc "$seed" "$seed"
    if [ "$1" = gpo ]; then
        make_ous
        # everything the policy tool waits for is there: it is run now, not at its loop's next turn (30 s)
        until_ok 40 3 dc_exec python3 -I /smp/gpo.py settle "$domain" >/dev/null || true
        if ! { until_ok 100 3 gpo_count && until_ok 40 3 linked; }; then
            bad "the state has its baseline GPOs" "$(docker logs "$dc" 2>&1)"
            exit 1
        fi
        dc_exec python3 -I /smp/gpo.py settle "$domain" >/dev/null
    fi
    [ "$seed" = seed ] || return 0
    docker stop -t 30 "$dc" >/dev/null
    save_volume samba.tar.gz "$run-seed-samba"
    state_done
    stop_dc
}

start_client() {
client=$run-client
docker run -d --name "$client" --label "$label" --network "$run" -v "$run-main-share:/dc-share:ro" \
    --entrypoint sleep "$image" infinity >/dev/null
}

# from_state base|gpo: the DC "main", started from that state
from_state() {
    in_setup=1
    need_state "$1"
    if [ -n "${SMP_TEST_DOMAIN_DIR:-}" ]; then
        load_volume samba.tar.gz main-samba
        start_dc main main
    fi
    in_setup=""
}

part_settings() {
section "offline self-tests of the tools"
for tool in dc-jobs.py dc-status.py gpo.py sysvol_sync.py; do
    expect_ok "$tool selftest" docker run --rm --label "$label" --entrypoint python3 "$image" -I "/smp/$tool" selftest
done

# ------------------------------------------------------------------ settings

section "wrong settings stop the container (NOT STARTED)"
refused "SMP_AD_DOMAIN empty" "SMP_AD_DOMAIN is empty" SMP_AD_DOMAIN=
refused "SMP_AD_DOMAIN of one label" "is not a DNS name" SMP_AD_DOMAIN=school
refused "SMP_AD_DOMAIN with a bad character" "is not a DNS name" SMP_AD_DOMAIN=ad.sch_ool.hu
refused "SMP_AD_DOMAIN in .local" "ends in .local" SMP_AD_DOMAIN=ad.school.local
refused "SMP_AD_NETBIOS empty" "SMP_AD_NETBIOS is empty" SMP_AD_NETBIOS=
refused "SMP_AD_NETBIOS with a bad character" "may only contain" SMP_AD_NETBIOS=SMP_TEST
refused "SMP_AD_NETBIOS over 15 characters" "longer than 15" SMP_AD_NETBIOS=ABCDEFGHIJKLMNOP
refused "SMP_AD_NETBIOS equal to the DC's name" "name of the domain controller itself" SMP_AD_NETBIOS=dc
refused "SMP_DC_IP not an address" "is not an IPv4 address" SMP_DC_IP=010.77.0.2
refused "SMP_DC_IP loopback" "not a usable unicast address" SMP_DC_IP=127.0.0.5
refused "SMP_DC_IP the tunnel gateway's" "tunnel gateway's own address" SMP_DC_IP=10.77.0.1
refused "SMP_DC_IP the tunnel network's" "network address" SMP_DC_IP=10.77.0.0
refused "SMP_DC_IP inside the docker network" "inside SMP_DOCKER_SUBNET" SMP_DC_IP=172.31.255.9
refused "SMP_WG_SUBNET with host bits" "did you mean 10.77.0.0/16" SMP_WG_SUBNET=10.77.0.1/16
refused "SMP_WG_SUBNET overlapping docker's" "overlaps SMP_DOCKER_SUBNET" SMP_WG_SUBNET=172.31.0.0/16
refused "SMP_DOCKER_SUBNET prefix too long" "prefix length 8 to 30" SMP_DOCKER_SUBNET=172.31.255.0/31
refused "SMP_DC_LAN_ACCESS unknown" "not one of: off, allowlist, on" SMP_DC_LAN_ACCESS=yes
refused "SMP_DC_LAN_ALLOW with host bits" "did you mean 192.168.1.0/24" SMP_DC_LAN_ACCESS=allowlist \
    SMP_DC_LAN_ALLOW=192.168.1.0/24,192.168.1.1/24
refused "SMP_DC_LAN_ALLOW not an address" "is not an IPv4 address" SMP_DC_LAN_ACCESS=allowlist SMP_DC_LAN_ALLOW=192.168.1.300
refused "SMP_DC_PEERS naming this DC" "list the OTHER controllers" "SMP_DC_PEERS=192.168.1.20, $dc_ip"
refused "SMP_DC_ROLE unknown" "not one of: primary, replica" SMP_DC_ROLE=backup
refused "primary with another name" "always called 'dc'" SMP_DC_NAME=dc2
refused "replica named like the primary" "needs SMP_DC_NAME of its own" SMP_DC_ROLE=replica
refused "replica without SMP_DC_PRIMARY_IP" "SMP_DC_PRIMARY_IP is empty" SMP_DC_ROLE=replica SMP_DC_NAME=dc2
refused "replica's primary inside the docker network" "inside SMP_DOCKER_SUBNET" SMP_DC_ROLE=replica \
    SMP_DC_NAME=dc2 SMP_DC_PRIMARY_IP=172.31.255.7
refused "SMP_AD_LOCKOUT_THRESHOLD over 999" "more than 999" SMP_AD_LOCKOUT_THRESHOLD=1000
refused "SMP_AD_LOCKOUT_MINUTES 0" "1 or more" SMP_AD_LOCKOUT_MINUTES=0
refused "valid settings get as far as the address (needs NET_ADMIN)" "NET_ADMIN"

section "the Administrator password secret (first start)"
refused_full "missing" "password file /run/secrets/ad_admin_password is missing" nopw ""
refused_full "too weak" "does not meet the AD password rules" weakpw "$work/weak-password"
expect_eq "...and the volume stays empty, so the next start provisions" \
    "$(docker run --rm --label "$label" -v "$run-weakpw-samba:/v" --entrypoint sh "$image" -c 'ls /v/private 2>/dev/null | wc -l')" 0
# A provisioning that was stopped in the middle leaves a database behind, and its marker file: the next
# start removes what it left and provisions again (here it then stops at the weak password, before anything).
docker run --rm --label "$label" -v "$(volume halfway-samba):/v" --entrypoint sh "$image" \
    -c 'mkdir -p /v/private /v/etc && echo half > /v/private/sam.ldb && : > /v/.smp-setup-incomplete'
dc_args halfway "$work/weak-password"
envs SMP_DC_DRY_RUN=1
half_out=$(timeout 120 docker run --rm "${dc_opts[@]}" "${env_opts[@]}" "$image" 2>&1 || true)
expect_contains "an unfinished provisioning is removed and started again" "$half_out" \
    "provisioning of the domain that did not finish" "does not meet the AD password rules"
expect_eq "...and what it left is gone" \
    "$(docker run --rm --label "$label" -v "$run-halfway-samba:/v" --entrypoint sh "$image" -c 'ls -A /v/private /v/.smp-setup-incomplete 2>/dev/null | wc -l')" 0
}

part_provision() {
# ------------------------------------------------------------------ a provisioned domain

section "first start: provisioning"
start_dc main main SMP_AD_LOCKOUT_THRESHOLD=7 SMP_AD_LOCKOUT_MINUTES=3
log=$(docker logs "$dc" 2>&1)
expect_contains "the domain is provisioned" "$log" "domain $realm provisioned"
expect_contains "the LDAPS certificate is made" "$log" "LDAPS certificate for dc.$domain: made"
expect_contains "the directory-sync account is set up" "$log" "smp-sync is ready"
expect_lacks "no password in the log" "$log" "$admin_pw"
expect_ok "the certificate is good for 180 days more (tls-cert.py check)" \
    dc_exec python3 -I /smp/tls-cert.py check /var/lib/samba/private/tls "$domain" 180

# From here the entrypoint's background loop finishes the Group Policy baseline (checked below, after the join
# requests). Made this early, the loop is still in its every-30-seconds phase, and the checks in between run
# while it works.
if [ -z "$part" ]; then
    make_ous
    ok "OUs and role groups made, as the directory sync would"
fi

start_client

section "what the SMP server gets in /dc-share"
expect_contains "info.json names the domain" "$(dc_exec cat /dc-share/info.json)" \
    "\"domain\": \"$domain\"" "\"base_dn\": \"$base_dn\"" "\"netbios\": \"$netbios\"" \
    "\"smp_ou\": \"$smp_ou\"" "\"ldap_url\": \"ldaps://dc.$domain:636\""
expect_eq "sync-password belongs to the server's user, mode 600" "$(dc_exec stat -c '%u %a' /dc-share/sync-password)" "10001 600"
expect_eq "...and is a 40-character password" "$(dc_exec sh -c 'wc -c < /dc-share/sync-password')" 40
expect_ok "ca.pem is the CA of the LDAPS certificate" \
    dc_exec sh -c 'cmp /dc-share/ca.pem /var/lib/samba/private/tls/ca.pem'

section "the status file for the SMP server's domain controllers panel"
# dc-status.py writes it once Samba answers (retrying soon while a part fails), so wait for a good one. It needs no credentials:
# an empty "error" with all 7 FSMO roles filled in shows that samba-tool fsmo show and drs showrepl work as root here.
status_problems() {  # prints what is wrong with /dc-share/dc-status.json (nothing = it is as it should be)
    dc_exec python3 -I -c 'import json, os, sys
from datetime import datetime, timezone
p = "/dc-share/dc-status.json"
if not os.path.exists(p):
    sys.exit("missing")
bad = []
if oct(os.stat(p).st_mode & 0o777) != "0o644":
    bad.append("mode " + oct(os.stat(p).st_mode & 0o777))
try:
    d = json.load(open(p))
except ValueError:
    sys.exit("not JSON")
dcs = d.get("dcs")
if not (isinstance(dcs, list) and len(dcs) == 1 and dcs[0].get("name", "").upper() == "DC"
        and dcs[0].get("dns_name") == "dc." + sys.argv[1] and dcs[0].get("site") and dcs[0].get("ips")):
    bad.append("dcs " + repr(dcs))
if d.get("reporter", "").upper() != "DC":
    bad.append("reporter " + repr(d.get("reporter")))
fsmo = d.get("fsmo", {})
if len(fsmo) != 7 or any(str(v).upper() != "DC" for v in fsmo.values()):
    bad.append("fsmo " + repr(fsmo))
if d.get("replication") != []:
    bad.append("replication " + repr(d.get("replication")))
if d.get("error") != "":
    bad.append("error " + repr(d.get("error")))
try:
    age = (datetime.now(timezone.utc) - datetime.strptime(d["generated_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)).total_seconds()
except (KeyError, ValueError):
    age = 1e9
if d.get("version") != 1 or not -60 < age < 600:
    bad.append("version/generated_at " + repr((d.get("version"), d.get("generated_at"))))
print("; ".join(bad))' "$domain"
}
status_good() { [ -z "$(status_problems 2>&1)" ]; }
if until_ok 40 3 status_good; then
    ok "dc-status.json: mode 644, one DC with its name and DNS addresses, all 7 FSMO roles on it, no replication, no error, fresh"
else
    bad "dc-status.json is as it should be" "$(status_problems 2>&1)"$'\n'"$(dc_exec cat /dc-share/dc-status.json 2>&1)"$'\n'"$(docker logs "$dc" 2>&1 | grep 'smp-dc: status')"
fi

section "LDAP"
expect_contains "LDAPS to dc.<domain>, verified with ca.pem only, as smp-sync" "$(ldaps ldapwhoami 2>&1)" "smp-sync"
# By address: the DC's address on the docker network (the client has no route to SMP_DC_IP, so trying that one
# would only time out). The certificate names dc.<domain> alone.
dc_real_ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$run\").IPAddress}}" "$dc")
ldaps_by_ip() {  # ldaps_by_ip REQCERT: ldapwhoami as smp-sync over LDAPS to the DC's address
    docker exec -e LDAPTLS_CACERT=/dc-share/ca.pem -e LDAPTLS_REQCERT="$1" "$client" \
        ldapwhoami -d 1 -x -H "ldaps://$dc_real_ip" -o nettimeout=10 -D "smp-sync@$domain" -y /dc-share/sync-password
}
expect_contains "LDAPS answers on the DC's docker address (certificate not checked)" \
    "$(ldaps_by_ip never 2>/dev/null)" "smp-sync"
expect_fails "LDAPS by IP address fails the host name check" "does not match" ldaps_by_ip demand
expect_fails "a wrong password is refused" "Invalid credentials" \
    docker exec -e LDAPTLS_CACERT=/dc-share/ca.pem "$client" \
    ldapwhoami -x -H "ldaps://dc.$domain" -D "smp-sync@$domain" -w 'Wrong-Password-1'
expect_fails "a simple bind over plain LDAP (389) is refused" "Strong" \
    docker exec "$client" ldapwhoami -x -H "ldap://dc.$domain" -D "smp-sync@$domain" -y /dc-share/sync-password

expect_ok "smp-sync may create inside OU=SMP" ldaps ldapadd <<EOF
dn: OU=Rights test,$smp_ou
objectClass: organizationalUnit
EOF
expect_fails "smp-sync may not change Administrator" "Insufficient access" ldaps ldapmodify <<EOF
dn: CN=Administrator,CN=Users,$base_dn
changetype: modify
replace: description
description: changed by smp-sync
EOF
expect_fails "smp-sync may not add itself to Domain Admins" "Insufficient access" ldaps ldapmodify <<EOF
dn: CN=Domain Admins,CN=Users,$base_dn
changetype: modify
add: member
member: CN=smp-sync,CN=Users,$base_dn
EOF
expect_fails "smp-sync may not create outside OU=SMP" "Insufficient access" ldaps ldapadd <<EOF
dn: OU=Outside,$base_dn
objectClass: organizationalUnit
EOF

section "Kerberos, DNS, SMB, time"
expect_ok "kinit Administrator" dc_exec sh -c "printf '%s\n' '$admin_pw' | kinit Administrator@$realm >/dev/null"
expect_contains "DNS: the LDAP SRV record names dc.<domain>" \
    "$(dc_exec host -t SRV "_ldap._tcp.$domain" 127.0.0.1 2>&1)" "dc.$domain."
expect_contains "DNS: dc.<domain> is SMP_DC_IP, and only that" "$(dc_exec host -t A "dc.$domain" 127.0.0.1 2>&1)" \
    "has address $dc_ip"
expect_lacks "...not the docker address" "$(dc_exec host -t A "dc.$domain" 127.0.0.1 2>&1)" "has address 172."
printf 'username = Administrator\npassword = %s\ndomain = %s\n' "$admin_pw" "$netbios" | dc_exec sh -c 'cat > /tmp/auth'
expect_contains "SMB: the netlogon and sysvol shares are there" \
    "$(dc_exec smbclient -L //127.0.0.1 -A /tmp/auth 2>&1)" "netlogon" "sysvol"
expect_fails "SMB1 is refused" "NT_STATUS" dc_exec smbclient -L //127.0.0.1 -A /tmp/auth -m NT1 --option='client min protocol=NT1'
expect_ok "chrony serves time" dc_exec pidof chronyd

section "policy and firewall"
policy=$(dc_exec samba-tool domain passwordsettings show 2>&1)
expect_contains "password policy from the settings" "$policy" \
    "Password complexity: off" "Minimum password length: 8" "Password history length: 0" \
    "Account lockout threshold (attempts): 7" "Account lockout duration (mins): 3"
expect_contains "smp-sync can't be locked out (its own policy)" \
    "$(dc_exec samba-tool domain passwordsettings pso show-user smp-sync 2>&1)" "smp-sync-pso"
fw=$(dc_exec nft list table inet smp_dc 2>&1)
expect_contains "firewall: default drop, the docker network and the tunnel to SMP_DC_IP only" "$fw" \
    "policy drop" "ip saddr $subnet accept" "ip saddr 10.77.0.0/16 ip daddr $dc_ip accept"
expect_lacks "firewall: nothing from the LAN (SMP_DC_LAN_ACCESS=off)" "$fw" "lan_allow"
gw=$(docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' "$run")
expect_contains "firewall: the Docker host (the network's gateway, $gw) is not the docker network" "$fw" \
    "ip saddr != $gw ip saddr $subnet accept"
for zone in "DC=$domain,CN=MicrosoftDNS,DC=DomainDnsZones" "DC=_msdcs.$domain,CN=MicrosoftDNS,DC=ForestDnsZones"; do
    acl=$(dc_exec samba-tool dsacl get --objectdn="$zone,$base_dn" 2>&1)
    expect_contains "DNS: the permissions of ${zone%%,*} can be read" "$acl" "descriptor for"
    expect_lacks "DNS: signed-in users can't add names to ${zone%%,*}" "$acl" "(A;;CC;;;AU)"
done
expect_contains "...said in the log" "$(docker logs "$dc" 2>&1)" "only administrators may add names to the zone $domain"
expect_eq "computers: ms-DS-MachineAccountQuota is 0" \
    "$(dc_exec ldbsearch -H /var/lib/samba/private/sam.ldb -s base -b "$base_dn" ms-DS-MachineAccountQuota 2>/dev/null \
        | awk -F': ' 'tolower($1) == "ms-ds-machineaccountquota" { print $2 }')" 0
dc_exec samba-tool user create plain.user 'Plain-User-123' >/dev/null
expect_fails "computers: a signed-in user can't add one" "Insufficient access" \
    docker exec -i -e LDAPTLS_CACERT=/dc-share/ca.pem -e LDAPTLS_REQCERT=demand "$client" \
    ldapadd -x -H "ldaps://dc.$domain" -D "plain.user@$domain" -w 'Plain-User-123' <<EOF
dn: CN=ROGUEPC,CN=Computers,$base_dn
objectClass: computer
sAMAccountName: ROGUEPC\$
userAccountControl: 4096
EOF
expect_fails "SMB: a null session gets nothing (restrict anonymous = 2)" "NT_STATUS" \
    dc_exec rpcclient -U% -N 127.0.0.1 -c lsaquery
}

part_queue() {
# ------------------------------------------------------------------ what the SMP server's directory sync makes

section "the offline-join queue and the Group Policy baseline"
for i in $(seq 30); do dc_exec test -d /dc-jobs/requests 2>/dev/null && break; sleep 1; done
good=$(printf 'a%031d' 1)
wrong=$(printf 'b%031d' 2)
request "$good" "{\"machine_name\": \"TESTPC01\", \"ou_dn\": \"OU=Room 101,OU=Computers,$smp_ou\", \"reuse\": false}"
request "$wrong" "{\"machine_name\": \"TESTPC02\", \"ou_dn\": \"CN=Computers,$base_dn\", \"reuse\": false}"
expect_eq "a join request below OU=Computers,OU=SMP gets the offline-join file" \
    "$(result "$good")" "True CN=TESTPC01,OU=Room 101,OU=Computers,$smp_ou S-1-5-21- True None"
expect_contains "...the computer account is in the domain" "$(dc_exec samba-tool computer show TESTPC01 2>&1)" \
    "sAMAccountName: TESTPC01\$"
expect_contains "a request for another OU is refused" "$(result "$wrong")" "False None"
expect_eq "...and no account is made for it" "$(dc_exec samba-tool computer show TESTPC02 >/dev/null 2>&1 && echo made || echo none)" none
expect_eq "the requests are deleted" "$(dc_exec ls -A /dc-jobs/requests)" ""

# Reuse resets an existing account's password and hands it over: only to the PC whose account it is.
# (A PC renamed to TESTPC01 asks for reuse with its own account's SID, or none known.)
sid01=$(dc_exec samba-tool computer show TESTPC01 --attributes=objectSid 2>/dev/null | sed -n 's/^objectSid: //p')
before_pwd=$(pwd_set)
other=$(printf 'c%031d' 3)
own=$(printf 'd%031d' 4)
request "$other" "{\"machine_name\": \"TESTPC01\", \"ou_dn\": \"OU=Room 101,OU=Computers,$smp_ou\", \"reuse\": true, \"expect_sid\": \"S-1-5-21-1-2-3-99999\"}"
expect_contains "reuse of an account with another SID than expected is refused" "$(result "$other")" \
    "False None  False the computer account TESTPC01 belongs to another computer"
expect_eq "...and its password is left alone" "$(pwd_set)" "$before_pwd"
request "$own" "{\"machine_name\": \"TESTPC01\", \"ou_dn\": \"OU=Room 101,OU=Computers,$smp_ou\", \"reuse\": true, \"expect_sid\": \"$sid01\"}"
expect_eq "reuse with the account's own SID gets a new offline-join file" \
    "$(result "$own")" "True CN=TESTPC01,OU=Room 101,OU=Computers,$smp_ou S-1-5-21- True None"

# Without a SID the server knows, an existing account is only reset for the device the DC made it for
# (its id, "owner", is in the account's adminDescription): a PC renamed to the name of a leftover account
# (a retired PC's, one made by hand, or one made before the tags) gets nothing.
dev3=11111111-2222-4333-8444-555555555555
dev4=66666666-7777-4888-9999-000000000000
before_pwd=$(pwd_set)
id=$(printf 'e%031d' 5)
request "$id" "{\"machine_name\": \"TESTPC01\", \"ou_dn\": \"OU=Room 101,OU=Computers,$smp_ou\", \"reuse\": true, \"expect_sid\": null, \"owner\": \"$dev4\"}"
expect_contains "reuse of an untagged account without its SID is refused" "$(result "$id")" \
    "False None  False the computer account TESTPC01 belongs to another computer"
expect_eq "...as name_taken" "$(field "$id" code)" name_taken
id=$(printf 'e%031d' 6)
request "$id" "{\"machine_name\": \"TESTPC01\", \"ou_dn\": \"OU=Room 101,OU=Computers,$smp_ou\", \"reuse\": true}"
expect_contains "...also without any owner (an older server)" "$(result "$id")" "False None  False"
expect_eq "...and its password is left alone" "$(pwd_set)" "$before_pwd"

id=$(printf 'e%031d' 7)
request "$id" "{\"machine_name\": \"TESTPC03\", \"ou_dn\": \"OU=Room 101,OU=Computers,$smp_ou\", \"reuse\": false, \"owner\": \"$dev3\"}"
expect_eq "a new account for a device" "$(result "$id")" "True CN=TESTPC03,OU=Room 101,OU=Computers,$smp_ou S-1-5-21- True None"
expect_eq "...is tagged with the device's id" "$(tag_of TESTPC03)" "smp-device:$dev3"
before_pwd=$(pwd_set TESTPC03)
id=$(printf 'e%031d' 8)
request "$id" "{\"machine_name\": \"TESTPC03\", \"ou_dn\": \"OU=Room 101,OU=Computers,$smp_ou\", \"reuse\": true, \"owner\": \"$dev4\"}"
expect_contains "another device asking for it without its SID is refused" "$(result "$id")" "False None  False"
expect_eq "...and its password is left alone" "$(pwd_set TESTPC03)" "$before_pwd"
id=$(printf 'e%031d' 9)
request "$id" "{\"machine_name\": \"TESTPC03\", \"ou_dn\": \"OU=Room 101,OU=Computers,$smp_ou\", \"reuse\": true, \"owner\": \"$dev3\"}"
expect_eq "the same device asking again without the SID (the server missed the answer) gets it" \
    "$(result "$id")" "True CN=TESTPC03,OU=Room 101,OU=Computers,$smp_ou S-1-5-21- True None"
id=$(printf 'e%031d' 10)
request "$id" "{\"machine_name\": \"TESTPC01\", \"ou_dn\": \"OU=Room 101,OU=Computers,$smp_ou\", \"reuse\": true, \"expect_sid\": \"$sid01\", \"owner\": \"$dev4\"}"
expect_eq "reuse with the SID (an account taken over, or made before the tags)" \
    "$(result "$id")" "True CN=TESTPC01,OU=Room 101,OU=Computers,$smp_ou S-1-5-21- True None"
expect_eq "...tags it for the device that has it now" "$(tag_of TESTPC01)" "smp-device:$dev4"

# A reused account goes to the room the request names before its password is reset; when that move
# fails (here: the name is taken in that OU), the PC still gets its file and the account stays.
for ou in "OU=Room 102,OU=Computers,$smp_ou" "OU=Room 103,OU=Computers,$smp_ou"; do
    dc_exec samba-tool ou create "$ou" >/dev/null
done
dc_exec ldbadd -H /var/lib/samba/private/sam.ldb >/dev/null <<EOF
dn: CN=TESTPC03,OU=Room 102,OU=Computers,$smp_ou
objectClass: contact
EOF
before_pwd=$(pwd_set TESTPC03)
id=$(printf 'e%031d' 11)
request "$id" "{\"machine_name\": \"TESTPC03\", \"ou_dn\": \"OU=Room 102,OU=Computers,$smp_ou\", \"reuse\": true, \"owner\": \"$dev3\"}"
expect_eq "a reused account that cannot be moved still gets its file" \
    "$(result "$id")" "True CN=TESTPC03,OU=Room 101,OU=Computers,$smp_ou S-1-5-21- True None"
expect_contains "...with a warning" "$(field "$id" warning)" "could not be moved"
expect_lacks "...and a new password" "$(pwd_set TESTPC03)" "$before_pwd"
id=$(printf 'e%031d' 12)
request "$id" "{\"machine_name\": \"TESTPC03\", \"ou_dn\": \"OU=Room 103,OU=Computers,$smp_ou\", \"reuse\": true, \"owner\": \"$dev3\"}"
expect_eq "a reused account is moved to the requested room" \
    "$(result "$id")" "True CN=TESTPC03,OU=Room 103,OU=Computers,$smp_ou S-1-5-21- True None"
expect_eq "...without a warning" "$(field "$id" warning)" None
}

part_gpo() {
if [ -n "$part" ]; then
    make_ous
    ok "OUs and role groups made, as the directory sync would"
fi
gpos=""
# shellcheck disable=SC2034  # i only counts the tries
for i in $(seq 100); do  # the loop tries every 30 seconds at first
    gpos=$(dc_exec samba-tool gpo listall 2>/dev/null | grep -c 'SMP Baseline - ' || true)
    [ "$gpos" != 4 ] || break
    sleep 3
done
expect_eq "the four baseline GPOs appear once the OUs and groups exist" "$gpos" 4
until_ok 40 3 linked || true  # the checks below say which link is missing
for pair in $links; do
    expect_contains "SMP Baseline - ${pair%%:*} is linked to ${pair#*:},OU=SMP" \
        "$(dc_exec samba-tool gpo getlink "${pair#*:},$smp_ou" 2>&1)" "SMP Baseline - ${pair%%:*}"
done
sleep 5  # let the background loop's last run finish writing
# ...and catch up with what it has not got to yet (it waits 30s between runs; e.g. GptTmpl.inf once the role groups
# have SIDs): what is checked is that a settle on a converged SYSVOL changes nothing
dc_exec python3 -I /smp/gpo.py settle "$domain" >/dev/null 2>&1 || true
before=$(dc_exec sh -c 'cd /var/lib/samba/sysvol && find . -type f | sort | xargs -d "\n" sha256sum')
expect_ok "gpo.py settle has nothing left to do (exit 0)" dc_exec python3 -I /smp/gpo.py settle "$domain"
expect_eq "...and changes nothing in SYSVOL" \
    "$(dc_exec sh -c 'cd /var/lib/samba/sysvol && find . -type f | sort | xargs -d "\n" sha256sum')" "$before"
# ...and it tells the SMP server what it applied (no gpo.json: the default, on), in a file the server can read
expect_eq "settle says what it applied (settings/gpo-applied.json)" \
    "$(dc_exec sh -c 'cat /dc-jobs/settings/gpo-applied.json; stat -c " %a" /dc-jobs/settings/gpo-applied.json')" '{"repair_agent": true} 644'
# (not `ntacl sysvolcheck`: it reads security.NTACL, this DC keeps them in user.NTACL; see the docs.
# aclcheck fails with "Invalid GPO ACL" when a GPO folder's permissions are wrong.)
expect_ok "SYSVOL's permissions match the GPOs (samba-tool gpo aclcheck)" dc_exec samba-tool gpo aclcheck -A /tmp/auth
# The SMP server's settings file is read as root from a folder the server owns: a FIFO there is not waited for.
dc_exec sh -c 'rm -f /dc-jobs/settings/gpo.json && mkfifo /dc-jobs/settings/gpo.json'
expect_eq "a FIFO as the server's settings file is not read" "$(timeout 20 docker exec "$dc" python3 -I /smp/gpo.py sig 2>&1)" none
expect_ok "...and settle does not wait for it" timeout 120 docker exec "$dc" python3 -I /smp/gpo.py settle "$domain"
dc_exec rm -f /dc-jobs/settings/gpo.json
}

part_external() {
# ------------------------------------------------------------------ the external-DC helper against this DC

section "joining against an external DC (serve-external, as docker-compose.ext-join.yml runs it)"
# This DC stands in for a school's own: the helper is a second container of the same image that knows only the bind
# account smp-ext (a plain user with the rights of docs/domain-controller.md on one OU, never an admin), LDAPS with
# the published CA, and Kerberos. It binds over the network like the real one.
ext_ou="OU=SMP Ext Computers,$base_dn"
ext_pw='Ext-Bind-Pw-91x7'
dc_exec samba-tool ou create "$ext_ou" >/dev/null
dc_exec samba-tool user create smp-ext "$ext_pw" >/dev/null
dc_exec samba-tool user setexpiry smp-ext --noexpiry >/dev/null
ext_sid=$(dc_exec samba-tool user show smp-ext --attributes=objectSid 2>/dev/null | sed -n 's/^objectSid: //p')
cc=bf967a86-0de6-11d0-a285-00aa003049e2   # the computer class
# The rights of the documented snippet, in SDDL (one call with all seven ACEs; dsacl set only adds).
expect_ok "smp-ext is delegated the documented rights on the OU" dc_exec samba-tool dsacl set --objectdn="$ext_ou" --sddl="\
(OA;CI;CCDC;$cc;;$ext_sid)\
(OA;CIIO;CR;00299570-246d-11d0-a768-00aa006e0529;$cc;$ext_sid)\
(OA;CIIO;SW;72e39547-7b18-11d1-adef-00c04fd8d5cd;$cc;$ext_sid)\
(OA;CIIO;SW;f3a64788-5306-11d1-a9c5-0000f80367c1;$cc;$ext_sid)\
(OA;CIIO;WP;bf967a68-0de6-11d0-a285-00aa003049e2;$cc;$ext_sid)\
(OA;CIIO;WP;bf967950-0de6-11d0-a285-00aa003049e2;$cc;$ext_sid)\
(OA;CIIO;WP;bf967919-0de6-11d0-a285-00aa003049e2;$cc;$ext_sid)"

ext=$run-ext
mkdir "$work/ext_dc"
printf '%s' "$ext_pw" >"$work/ext_dc/bind_password"
dc_exec cat /dc-share/ca.pem >"$work/ext_dc/ca.pem"
chmod 755 "$work/ext_dc"
chmod 644 "$work/ext_dc"/*

ext_run() {  # ext_run NAME DC_IP: the helper as docker-compose.ext-join.yml runs it, against DC_IP
    docker run -d --name "$1" --label "$label" --network "$run" --init --read-only --tmpfs /run/smp:mode=0700 \
        --security-opt no-new-privileges:true --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER \
        --add-host "dc.$domain:$2" -v "$(volume "$1-jobs"):/dc-jobs" -v "$work/ext_dc:/run/ext_dc:ro" \
        -e "SMP_AD_DOMAIN=$domain" -e "SMP_DC_IP=$2" -e "SMP_EXT_DC_TLS_NAME=dc.$domain" \
        -e SMP_EXT_DC_CA_FILE=/run/ext_dc/ca.pem -e "SMP_EXT_DC_BIND_USER=smp-ext@$domain" \
        -e SMP_EXT_DC_BIND_PASSWORD_FILE=/run/ext_dc/bind_password -e "SMP_EXT_DC_COMPUTERS_OU=$ext_ou" \
        "${fast_mounts[@]}" -e SMP_DC_JOBS_DIR=/dc-jobs --entrypoint /smp/dc-jobs.py "$image" serve-external >/dev/null
}
ext_info_written() { grep -q 'ext-info.json written' <<<"$(docker logs --since "${1:-1970-01-01T00:00:00Z}" "$ext" 2>&1)"; }
ext_run "$ext" "$dc_real_ip"
if until_ok 40 3 ext_info_written; then ok "the helper reads the NetBIOS name over LDAPS and Kerberos"; else
    bad "the helper reads the NetBIOS name over LDAPS and Kerberos" "$(docker logs "$ext" 2>&1)"; fi
expect_contains "ext-info.json names the domain's NetBIOS name and the OU" "$(docker exec "$ext" cat /dc-jobs/ext-info.json)" \
    "\"netbios\": \"$netbios\"" "\"computers_ou\": \"$ext_ou\""
expect_contains "the log says the bind account is not in Protected Users" "$(docker logs "$ext" 2>&1)" \
    "the bind account is not in Protected Users"
expect_lacks "no password in the log" "$(docker logs "$ext" 2>&1)" "$ext_pw"

ext_join() {  # ext_join NAME OU REUSE OWNER [CONTAINER]: one request (its id goes to $work/last-id); prints the short result
    local id
    id=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
    printf '%s' "$id" >"$work/last-id"
    request "$id" "{\"machine_name\": \"$1\", \"ou_dn\": \"$2\", \"reuse\": $3, \"owner\": \"$4\"}" "${5:-$ext}"
    result "$id" "${5:-$ext}"
}
xdev1=aaaaaaaa-1111-4222-8333-444444444444
xdev2=bbbbbbbb-1111-4222-8333-444444444444
expect_eq "a join in the OU gets the offline-join file" "$(ext_join EXTPC01 "$ext_ou" false "$xdev1")" \
    "True CN=EXTPC01,$ext_ou S-1-5-21- True None"
expect_eq "...the account is tagged with the device's id" "$(tag_of EXTPC01)" "smp-device:$xdev1"
before_pwd=$(pwd_set EXTPC01)
expect_eq "reuse by the same device (its tag is the proof) gets the file" "$(ext_join EXTPC01 "$ext_ou" true "$xdev1")" \
    "True CN=EXTPC01,$ext_ou S-1-5-21- True None"
expect_lacks "...and a new password" "$(pwd_set EXTPC01)" "$before_pwd"
before_pwd=$(pwd_set EXTPC01)
expect_contains "the same name for another device is refused" "$(ext_join EXTPC01 "$ext_ou" true "$xdev2")" "False None  False"
expect_eq "...as name_taken" "$(field "$(cat "$work/last-id")" code "$ext")" name_taken
expect_eq "...and its password is left alone" "$(pwd_set EXTPC01)" "$before_pwd"
expect_contains "a request outside the OU is refused" "$(ext_join EXTPC02 "CN=Computers,$base_dn" false "$xdev1")" \
    "False None  False"
expect_eq "...and no account is made for it" "$(dc_exec samba-tool computer show EXTPC02 >/dev/null 2>&1 && echo made || echo none)" none
dc_exec samba-tool computer create EXTHAND >/dev/null   # made by hand, in CN=Computers
expect_contains "an account of that name outside the OU is not touched" "$(ext_join EXTHAND "$ext_ou" true "$xdev1")" \
    "already exists outside $ext_ou"

# The bind account's password file is read again for every job: a wrong one is refused, the right one works at once.
printf '%s' 'Wrong-Bind-Pw-1' >"$work/ext_dc/bind_password"
expect_contains "a wrong password in the file: the bind account was refused" "$(ext_join EXTPC02 "$ext_ou" false "$xdev1")" \
    "the bind account was refused"
printf '%s' "$ext_pw" >"$work/ext_dc/bind_password"
expect_eq "...and the right one works again without a restart (rotation)" "$(ext_join EXTPC02 "$ext_ou" false "$xdev1")" \
    "True CN=EXTPC02,$ext_ou S-1-5-21- True None"

# An address nothing answers on: the request is answered with the reason, not left waiting.
ext_run "$ext-down" 10.254.254.254
expect_contains "a domain controller that cannot be reached is said so" \
    "$(ext_join EXTPC03 "$ext_ou" false "$xdev1" "$ext-down")" "cannot be reached"

# A member of Protected Users: the warning goes away (after a restart: it is logged once per change) and joins still work.
dc_exec samba-tool group addmembers "Protected Users" smp-ext >/dev/null
since=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
docker restart "$ext" >/dev/null
if until_ok 40 3 ext_info_written "$since"; then ok "the helper starts again and reads the NetBIOS name"; else
    bad "the helper starts again and reads the NetBIOS name" "$(docker logs --since "$since" "$ext" 2>&1)"; fi
expect_lacks "as a member of Protected Users: no warning, no failed check" "$(docker logs --since "$since" "$ext" 2>&1)" \
    "Protected Users"
expect_eq "...and a reuse join still works" "$(ext_join EXTPC01 "$ext_ou" true "$xdev1")" \
    "True CN=EXTPC01,$ext_ou S-1-5-21- True None"
docker rm -f "$ext" "$ext-down" >/dev/null
}

part_backup() {
# ------------------------------------------------------------------ backup and restore

section "backup and restore"
dc_exec samba-tool user create before-backup 'Before-Backup-1' >/dev/null
private_modes() {  # COMMAND...: private/'s mode, then the directories below it that group or others may enter
    "$@" sh -c 'stat -c "private %a" "$0" && find "$0" -mindepth 1 -type d -perm /055 -printf "%P %m\n" | sort' "$p"
}
p=/var/lib/samba/private
# (Samba keeps some directories below it open, e.g. tls 755: closed off by private/ itself)
expect_eq "private/ is closed on the running DC" "$(private_modes dc_exec | head -n 1)" "private 700"
dc_exec mkdir -m 700 /tmp/dc-backup.999999.left  # as a killed backup leaves it (no such process)
if dc_exec /smp/dc-backup >"$work/dc.tar.bz2" 2>"$work/backup.log"; then
    ok "dc-backup of the running DC"
else
    bad "dc-backup of the running DC" "$(cat "$work/backup.log")"
fi
expect_eq "...removes what a killed backup left in /tmp, and its own copy" "$(dc_exec sh -c 'ls -d /tmp/dc-backup.* 2>/dev/null | wc -l')" 0
expect_contains "...stdout is the archive alone" "$(tar -tf "$work/dc.tar.bz2" 2>&1)" "backup.txt" "private/sam.ldb"
dc_exec samba-tool user create after-backup 'After-Backup-1' >/dev/null
expect_fails "dc-restore refuses while the DC runs (in its container)" "is running on this volume" \
    dc_exec /smp/dc-restore <"$work/dc.tar.bz2"
dc_args main ""
expect_fails "dc-restore refuses while the DC runs (in a container of its own)" "is running on this volume" \
    docker run --rm -i "${dc_opts[@]}" --entrypoint /smp/dc-restore "$image" <"$work/dc.tar.bz2"
stop_dc

refused_full "the volume's domain can't be renamed" "A domain cannot be renamed" main "" SMP_AD_DOMAIN=other.example.test
# shellcheck disable=SC2120  # it is also given arguments, through expect_fails
restore() {  # restore [ARGS]: dc-restore into the main volume, the backup on stdin
    dc_args main ""
    docker run --rm -i "${dc_opts[@]}" --entrypoint /smp/dc-restore "$image" "$@"
}
expect_fails "dc-restore refuses what is not a backup" "not a valid domain backup" restore <<<"not a backup"
expect_fails "dc-restore --rebuild refuses a volume that holds a domain" "needs a volume without a domain" \
    restore --rebuild <"$work/dc.tar.bz2"
if out=$(restore --check <"$work/dc.tar.bz2" 2>&1); then
    expect_contains "dc-restore --check accepts the backup" "$out" "nothing was changed"
    expect_eq "...and leaves no staging directory behind" \
        "$(docker run --rm --label "$label" -v "$run-main-samba:/v" --entrypoint "" "$image" sh -c 'ls -A /v | grep -c "^\.restore-" || true')" "0"
else
    bad "dc-restore --check accepts the backup" "$out"
fi
if out=$(restore <"$work/dc.tar.bz2" 2>&1); then
    expect_contains "dc-restore puts the backup back" "$out" "restored domain $realm"
else
    bad "dc-restore puts the backup back" "$out"
fi
in_volume() { docker run --rm --label "$label" -v "$run-main-samba:/v" --entrypoint "" "$image" "$@"; }
in_volume mkdir /v/.restore-old.sock
refused_full "a volume whose restore stopped half way doesn't start" "stopped half way" main ""
in_volume rmdir /v/.restore-old.sock
p=/v/private
expect_eq "...and private/ is as closed as before" \
    "$(private_modes docker run --rm --label "$label" -v "$run-main-samba:/v" --entrypoint "" "$image")" "private 700"

section "the restored DC starts (a later start: no provisioning)"
start_dc restored main SMP_DC_LAN_ACCESS=allowlist 'SMP_DC_LAN_ALLOW=192.168.1.0/24, 192.168.2.5'
log=$(docker logs "$dc" 2>&1)
expect_lacks "it does not provision again" "$log" "provisioning"
expect_contains "the account made before the backup is there" "$(dc_exec samba-tool user show before-backup 2>&1)" \
    "sAMAccountName: before-backup"
expect_fails "the account made after the backup is not" "Unable to find user" dc_exec samba-tool user show after-backup
expect_contains "smp-sync still works over LDAPS" "$(ldaps ldapwhoami 2>&1)" "smp-sync"
expect_eq "the baseline GPOs came back with the backup" "$(dc_exec samba-tool gpo listall 2>/dev/null | grep -c 'SMP Baseline - ' || true)" 4
expect_contains "firewall: the LAN allow list is loaded" "$(dc_exec nft list table inet smp_dc 2>&1)" \
    "set lan_allow" "192.168.1.0/24" "192.168.2.5" "ip saddr @lan_allow accept"
expect_contains "...and said in the log" "$log" "from the LAN only 192.168.1.0/24, 192.168.2.5"
stop_dc
}

# ------------------------------------------------------------------ parts

case $part in
    "") build_image ;;
    settings) build_image ;;
    *) in_setup=1; build_image; in_setup="" ;;
esac

[ "$part" = "" ] || [ "$part" = settings ] || in_setup=1
docker network create --label "$label" "$run" >/dev/null
subnet=$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$run")
ok "docker network $subnet"
in_setup=""

case $part in
    "")
        part_settings
        part_provision
        part_queue
        part_gpo
        part_external
        part_backup
        ;;
    settings) part_settings ;;
    provision) part_provision ;;
    queue)
        shorten dc-jobs.py 's/^POLL_SECONDS = 2$/POLL_SECONDS = 0.2/'
        from_state base
        in_setup=1; make_ous; in_setup=""
        part_queue
        ;;
    gpo)
        shorten lib.sh 's/gpo_sleep 30$/gpo_sleep 5/'
        from_state base
        printf 'username = Administrator\npassword = %s\ndomain = %s\n' "$admin_pw" "$netbios" | dc_exec sh -c 'cat > /tmp/auth'
        part_gpo
        ;;
    external)
        shorten dc-jobs.py 's/^POLL_SECONDS = 2$/POLL_SECONDS = 0.2/'
        from_state base
        dc_real_ip=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$run\").IPAddress}}" "$dc")
        part_external
        ;;
    backup)
        from_state gpo
        start_client
        part_backup
        ;;
esac

# ------------------------------------------------------------------ result

finish
