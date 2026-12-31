#!/usr/bin/env bash
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# Tests for the second domain controller ("Second domain controller" in docs/domain-controller.md):
# a primary and a replica (SMP_DC_ROLE=replica) of one domain, each run as its compose file runs it.
# A docker network with fixed addresses stands in for the school LAN: each DC's SMP_DC_IP is its
# own address there, as a LAN address of its host would be. Checks that a wrong join is refused
# and leaves nothing behind, the join itself, replication both ways, DNS and the firewalls, the
# SYSVOL pull (the baseline GPOs, then a later change on the primary), a LAN PC logging on through
# the replica while the primary is down, and that a two-DC backup is only restored with --rebuild.
# Takes a few minutes.
#
#   samba-dc/tests/replica.sh     needs docker (and nf_tables on the host); leaves nothing behind
#                                 but the image it builds
#   samba-dc/tests/replica.sh PART   one part of it alone (--list names them; see "parts" in lib.sh)
#
# The waits are for periodic work: Samba's KCC and pull (5 minutes each by default; SMP sets neither), the
# dc-status.json rewrite (5 minutes), and the SYSVOL stamp and pull (30 and 60 s). This run shortens those
# intervals; every loop still does its work by itself. After the first replication the primary restarts as it
# is shipped. SMP_DC_TEST_STOCK_TIMING=1 shortens nothing (CI on main; ten to twenty minutes).
#
# CI: .github/workflows/samba-dc.yml
set -euo pipefail

. "$(dirname "$0")/lib.sh"
pick_part "primary refused join sysvol notify failover return backup" "$@"

net=${SMP_DC_TEST_LAN:-10.231.77}  # another one for parts run side by side
lan=$net.0/24  # "the school LAN"
dc1_ip=$net.2  # the primary, dc
dc2_ip=$net.3  # the replica, dc2
pc_ip=$net.10  # a PC of the LAN
dc1=$run-dc
dc2=$run-dc2
pc=$run-pc

stock=${SMP_DC_TEST_STOCK_TIMING:-}
primary_opts=()  # extra docker run options of the primary
replica_mounts=()  # ...and of the replica that joins

# shorten_intervals: copies of some of the image's scripts with short intervals, mounted over them
shorten_intervals() {
    mkdir "$work/fast"
    sed '/^ *echo "\tlog level = 1"$/a\
    echo "\tkccsrv:periodic_startup_interval = 2"\
    echo "\tkccsrv:periodic_interval = 4"\
    echo "\tdreplsrv:periodic_startup_interval = 2"\
    echo "\tdreplsrv:periodic_interval = 4"
        s/^sleep 1$/sleep 0.2/' "$here/../entrypoint.sh" >"$work/fast/entrypoint.sh"
    sed 's/^INTERVAL = 300 /INTERVAL = 10 /' "$here/../dc-status.py" >"$work/fast/dc-status.py"
    sed 's/^STABLE_SECONDS = 30 /STABLE_SECONDS = 2 /; s/^PULL_SECONDS = 60$/PULL_SECONDS = 1/; s/^        time.sleep(5)$/        time.sleep(1)/' \
        "$here/../sysvol_sync.py" >"$work/fast/sysvol_sync.py"
    local f
    for f in entrypoint.sh dc-status.py sysvol_sync.py; do  # a pattern that no longer matches must not pass
        ! cmp -s "$here/../$f" "$work/fast/$f" || { echo "replica.sh: no interval to shorten in $f" >&2; exit 1; }
    done
    chmod 644 "$work"/fast/*
    for f in entrypoint.sh dc-status.py sysvol_sync.py; do primary_opts+=(-v "$work/fast/$f:/smp/$f:ro"); done
    # the replica's own files: the primary's become the shipped ones again (stock_primary_intervals)
    mkdir "$work/fast2"
    cp "$work/fast/entrypoint.sh" "$work/fast/sysvol_sync.py" "$work/fast2/"
    for f in entrypoint.sh sysvol_sync.py; do replica_mounts+=(-v "$work/fast2/$f:/smp/$f:ro"); done
}
# stock_primary_intervals: the mounted copies become the shipped files again; takes effect on a restart
stock_primary_intervals() {
    cat "$here/../entrypoint.sh" >"$work/fast/entrypoint.sh"  # written in place: the mounts stay valid
    cat "$here/../dc-status.py" >"$work/fast/dc-status.py"
    cat "$here/../sysvol_sync.py" >"$work/fast/sysvol_sync.py"
}
kcc_interval() {  # the primary's kccsrv:periodic_interval as its smb.conf has it (nothing = Samba's default)
    x1 testparm -s --parameter-name=kccsrv:periodic_interval 2>/dev/null || true
}

# The primary as docker-compose.yml (+ docker-compose.dc-lan.yml) runs it, with SMP_DC_PEERS naming
# the replica. VOLS names its set of volumes.
start_primary() {  # start_primary VOLS [VAR=VALUE...]
    local vols=$1
    shift
    envs "$@"
    docker run -d --name "$dc1" --label "$label" --hostname dc "${dc_security[@]}" \
        --network "$run" --ip "$dc1_ip" --network-alias "dc.$domain" \
        -v "$(volume "$vols-samba"):/var/lib/samba" -v "$(volume "$vols-share"):/dc-share" -v "$(volume "$vols-jobs"):/dc-jobs" \
        -v "$work/admin-password:/run/secrets/ad_admin_password:ro" \
        -e "SMP_AD_DOMAIN=$domain" -e "SMP_AD_NETBIOS=$netbios" -e "SMP_DC_IP=$dc1_ip" "${env_opts[@]}" \
        "${primary_opts[@]}" "$image" >/dev/null
}

# The replica as docker-compose.dc-replica.yml runs it: one volume, SMP_DC_LAN_ACCESS=on.
replica_args() {  # replica_args VOL PWFILE: fills the array replica_opts
    replica_opts=(--label "$label" --hostname dc2 "${dc_security[@]}" --network "$run" --ip "$dc2_ip"
        -v "$(volume "$1"):/var/lib/samba"
        -e SMP_DC_ROLE=replica -e SMP_DC_NAME=dc2 -e "SMP_DC_PRIMARY_IP=$dc1_ip"
        -e "SMP_AD_DOMAIN=$domain" -e "SMP_AD_NETBIOS=$netbios" -e "SMP_DC_IP=$dc2_ip" -e SMP_DC_LAN_ACCESS=on)
    [ -z "$2" ] || replica_opts+=(-v "$2:/run/secrets/ad_admin_password:ro")
}

# refused_replica NAME NEEDLE VOL PWFILE [VAR=VALUE...]: a replica that must stop (SMP_DC_DRY_RUN=1: exit 1)
refused_replica() {
    local name=$1 needle=$2 out code
    replica_args "$3" "$4"
    shift 4
    envs SMP_DC_DRY_RUN=1 "$@"
    out=$(timeout 600 docker run --rm "${replica_opts[@]}" "${env_opts[@]}" "$image" 2>&1) && code=0 || code=$?
    if [ "$code" != 1 ]; then
        bad "$name" "expected exit code 1, got $code:"$'\n'"$out"
    else
        expect_contains "$name" "$out" "NOT STARTED" "$needle"
    fi
}

x1() { docker exec -i "$dc1" "$@"; }
x2() { docker exec -i "$dc2" "$@"; }
on_pc() { docker exec -i -e KRB5_CONFIG=/tmp/krb5.conf "$pc" "$@"; }

user_on() {  # user_on CONTAINER USER: the account is in that DC's directory
    docker exec "$1" samba-tool user show "$2" >/dev/null 2>&1
}
expect_user() {  # expect_user NAME CONTAINER USER: the account shows up there within 3 minutes
    if until_ok 60 3 user_on "$2" "$3"; then ok "$1"; else bad "$1" "$(docker exec "$2" samba-tool user list 2>&1)"; fi
}
log_has() {  # log_has CONTAINER TEXT [SINCE]: its log (since that time) says TEXT
    grep -qF -- "$2" < <(docker logs ${3:+--since "$3"} "$1" 2>&1)
}
sysvol_digest() {  # sysvol_digest CONTAINER: the digest of its SYSVOL, as the stamp counts it
    docker exec "$1" python3 -I -c 'import sys; sys.path.insert(0, "/smp"); import sysvol_sync
print(sysvol_sync.manifest(sys.argv[1])[0])' "/var/lib/samba/sysvol/$domain"
}
stamp_of() {  # stamp_of CONTAINER: its SYSVOL stamp file
    docker exec "$1" cat "/var/lib/samba/sysvol/$domain/smp-sysvol.stamp" 2>/dev/null
}
restore() {  # restore VOL [ARGS]: dc-restore into that volume, as docker-compose.yml runs it
    local vol=$1
    shift
    docker run --rm -i --label "$label" --hostname dc "${dc_security[@]}" --network "$run" \
        -v "$(volume "$vol"):/var/lib/samba" --entrypoint /smp/dc-restore "$image" "$@"
}

# A change made right after a pull reaches the primary long before its next periodic one (every 5 minutes):
# it is the replica's change notification that brings it.
check_notify() {
    local edited
    edited=$(date +%s)
    x2 samba-tool user create erin 'Erin-Pass-1' >/dev/null
    if until_ok 40 3 user_on "$dc1" erin; then
        ok "from then on a change on the replica reaches the primary quickly ($(($(date +%s) - edited))s)"
    else
        bad "from then on a change on the replica reaches the primary quickly" "$(x1 samba-tool drs showrepl 2>&1)"
    fi
}

# ------------------------------------------------------------------ the test's own

tls_files='/var/lib/samba/private/tls'

# ------------------------------------------------------------------ what a part starts from

# What the SMP server's directory sync would make, so that the baseline GPOs are made (and SYSVOL has
# something to pull), and an account from before the join.
make_objects() {
for ou in "OU=Users,$smp_ou" "OU=Students,OU=Users,$smp_ou" "OU=Guests,OU=Users,$smp_ou" "OU=Staff,OU=Users,$smp_ou" \
    "OU=Computers,$smp_ou" "OU=Roles,$smp_ou"; do
    printf 'dn: %s\nobjectClass: organizationalUnit\n\n' "$ou"
done | x1 ldbadd -H /var/lib/samba/private/sam.ldb >/dev/null
for g in SMP-Admins SMP-UnitManagers; do x1 samba-tool group add "$g" --groupou="OU=Roles,OU=SMP" >/dev/null; done
x1 samba-tool user create alice 'Alice-Pass-1' >/dev/null
}
gpos() { [ "$(docker exec "$1" samba-tool gpo listall 2>/dev/null | grep -c 'SMP Baseline - ')" = 4 ]; }

same_stamp() { local s; s=$(stamp_of "$dc1") && [ -n "$s" ] && [ "$(stamp_of "$dc2")" = "$s" ]; }
start_replica() {
replica_args dc2 "$work/admin-password"
docker run -d --name "$dc2" "${replica_opts[@]}" "${replica_mounts[@]}" "$image" >/dev/null
wait_healthy "$dc2" 200 || exit 1
}
save_primary() {  # save_primary PREFIX: the primary's volume, stopped
    docker stop -t 30 "$dc1" >/dev/null
    save_volume "$1.tar.gz" "$run-dc1-samba"
}

# joined: a primary and a replica that replicate both ways, with alice, bob and carol, without the OUs and the
# baseline GPOs: for the parts that look at neither them nor SYSVOL
joined() {  # joined [no-wait]: without waiting for the replication (the part backup: its accounts are all made on the primary)
    start_primary dc1 SMP_DC_PEERS="$dc2_ip"
    wait_healthy "$dc1" 120 || exit 1
    x1 samba-tool user create alice 'Alice-Pass-1' >/dev/null
    start_replica
    if [ -n "${1:-}" ]; then
        x1 samba-tool user create carol 'Carol-Pass-1' >/dev/null
        return 0
    fi
    x1 samba-tool user create bob 'Bob-Pass-1' >/dev/null
    x2 samba-tool user create carol 'Carol-Pass-1' >/dev/null
    if ! { until_ok 100 3 user_on "$dc2" bob && until_ok 260 3 user_on "$dc1" carol; }; then
        bad "the controllers replicate" "$(docker logs "$dc2" 2>&1)"
        exit 1
    fi
}

# need_state primary|pair: "primary" is the provisioned primary with its OUs, baseline GPOs and alice, no
# replica yet; "pair" is both controllers joined and replicated, with bob and carol, and the same SYSVOL
# Without a folder to keep states in ($keep empty) nothing is saved: the part goes on with the controllers made here.
keep=${SMP_TEST_DOMAIN_DIR:-}
need_state() {
    [ -z "$keep" ] || ! have_state "$1" || return 0
    if [ "$1" = primary ]; then
        start_primary dc1 SMP_DC_PEERS="$dc2_ip"
        wait_healthy "$dc1" 120 || exit 1
        make_objects
        # everything the policy tool waits for is there: it is run now, not at its loop's next turn (30 s)
        until_ok 40 3 x1 python3 -I /smp/gpo.py settle "$domain" || true
        if ! { until_ok 100 3 gpos "$dc1" && until_ok 40 3 log_has "$dc1" "stamp written"; }; then
            bad "the state has its baseline GPOs" "$(docker logs "$dc1" 2>&1)"
            exit 1
        fi
        [ -n "$keep" ] || return 0
        save_primary samba
    else
        need_state primary
        from_primary
        [ -z "$keep" ] || have_state pair || true  # state_dir is the pair's again
        start_replica
        x1 samba-tool user create bob 'Bob-Pass-1' >/dev/null
        x2 samba-tool user create carol 'Carol-Pass-1' >/dev/null
        until_ok 40 3 x1 python3 -I /smp/gpo.py settle "$domain" || true
        if ! { until_ok 100 3 user_on "$dc2" bob && until_ok 260 3 user_on "$dc1" carol && until_ok 80 3 same_stamp; }; then
            bad "the state's controllers replicate" "$(docker logs "$dc2" 2>&1)"
            exit 1
        fi
        [ -n "$keep" ] || return 0
        docker stop -t 30 "$dc2" >/dev/null
        save_volume dc2.tar.gz "$run-dc2"
        save_primary dc1
    fi
    state_done
    # what made the state goes away: the part starts from the copy, as it would from a cached one
    docker rm -fv "$dc1" >/dev/null
    docker rm -fv "$dc2" >/dev/null 2>&1 || true
    docker volume rm "$run-dc1-samba" "$run-dc1-share" "$run-dc1-jobs" >/dev/null
    docker volume rm "$run-dc2" >/dev/null 2>&1 || true
}
# from_primary: the primary of the state "primary", running
from_primary() {
    [ -n "$keep" ] || return 0  # it is running
    have_state primary || { echo "replica.sh: no state 'primary'" >&2; exit 1; }
    load_volume samba.tar.gz dc1-samba
    start_primary dc1 SMP_DC_PEERS="$dc2_ip"
    wait_healthy "$dc1" 120 || exit 1
}
# from_pair [replica]: both controllers' volumes of the state "pair" and the primary running, with "replica"
# the replica as well. The primary runs as shipped, as after its restart in a whole run.
from_pair() {
    if [ -z "$keep" ]; then  # both are running
        [ "${1:-}" = replica ] || docker rm -f "$dc2" >/dev/null
        [ -n "$stock" ] || stock_primary_intervals  # from its next start on (the part return stops and starts it)
        return 0
    fi
    have_state pair || { echo "replica.sh: no state 'pair'" >&2; exit 1; }
    [ -n "$stock" ] || stock_primary_intervals
    load_volume dc1.tar.gz dc1-samba
    load_volume dc2.tar.gz dc2
    start_primary dc1 SMP_DC_PEERS="$dc2_ip"
    wait_healthy "$dc1" 120 || exit 1
    [ "${1:-}" != replica ] || start_replica
}
tls_of() {  # tls_of CONTAINER: the digests of its certificates and keys
    docker exec "$1" sh -c "cd $tls_files && sha256sum ca.pem cert.pem key.pem smp-ca.key"
}

part_primary() {
# ------------------------------------------------------------------ the primary

section "the primary, with SMP_DC_PEERS naming the replica"
start_primary dc1 SMP_DC_PEERS="$dc2_ip"
wait_healthy "$dc1" 120 || exit 1
[ -n "$stock" ] || [ "$(kcc_interval)" = 4 ] || { bad "the test's short intervals are in the primary's smb.conf" "got: $(kcc_interval)"; exit 1; }
dc1_tls_before=$(x1 sh -c "cd $tls_files && sha256sum ca.pem cert.pem key.pem smp-ca.key")
fw=$(x1 nft list table inet smp_dc 2>&1)
expect_contains "firewall: the replica may reach every port" "$fw" "set dc_peers" "$dc2_ip" "ip saddr @dc_peers accept"
expect_contains "...and the log says so" "$(docker logs "$dc1" 2>&1)" "the other domain controller(s) $dc2_ip may reach every port"
expect_fails "...but a PC of the LAN may not (SMP_DC_LAN_ACCESS=off)" "" \
    docker exec "$pc" timeout 10 ldapsearch -x -H "ldap://$dc1_ip" -o nettimeout=4 -s base -b '' -LLL defaultNamingContext

# What the SMP server's directory sync would make, so that the baseline GPOs are made (and SYSVOL
# has something to pull), and an account from before the join.
make_objects
if until_ok 100 3 gpos "$dc1"; then ok "the primary makes the baseline GPOs"; else bad "the primary makes the baseline GPOs" "$(docker logs "$dc1" 2>&1)"; fi
if until_ok 40 3 log_has "$dc1" "stamp written"; then
    ok "the primary stamps SYSVOL (SMP_DC_PEERS is set)"
else
    bad "the primary stamps SYSVOL (SMP_DC_PEERS is set)" "$(docker logs "$dc1" 2>&1)"
fi
}

part_refused() {
# ------------------------------------------------------------------ joins that must fail

section "a replica that must not join"
refused_replica "no Administrator password" "password file /run/secrets/ad_admin_password is missing" nopw ""
refused_replica "another domain than the primary's" "serves the domain" otherdomain "$work/admin-password" \
    SMP_AD_DOMAIN=other.example.test SMP_AD_NETBIOS=OTHER
printf 'Wrong-Admin-Pass-9\n' >"$work/wrong-password"
chmod 644 "$work/wrong-password"
refused_replica "a wrong Administrator password" "joining the domain failed" wrongpw "$work/wrong-password"
expect_eq "...nothing is kept in its volume (the next start tries again)" \
    "$(docker run --rm --label "$label" -v "$run-wrongpw:/v" --entrypoint sh "$image" -c 'ls /v/private 2>/dev/null | wc -l')" 0
expect_fails "...and the primary has no dc2" "" x1 samba-tool computer show dc2
}

part_join() {
# ------------------------------------------------------------------ the join

section "the replica joins"
start_replica
log=$(docker logs "$dc2" 2>&1)
expect_contains "it joins (no domain of its own)" "$log" "joined $realm as dc2 (replica)"
expect_lacks "...it does not provision, nor make what SMP owns" "$log" "provisioning" "smp-sync is ready" "password policy:"
expect_contains "...it makes its own LDAPS certificate (its own CA, for dc2.<domain>)" "$log" "LDAPS certificate for dc2.$domain: made"
expect_contains "...and says where its public CA file is" "$log" "docker compose exec samba-dc cat $tls_files/ca.pem"
expect_lacks "no password in the log" "$log" "$admin_pw"
expect_user "the account made before the join is on the replica" "$dc2" alice
fsmo=$(x2 samba-tool fsmo show 2>&1)
expect_eq "every FSMO role stays with the primary" "$(grep -c 'CN=NTDS Settings,CN=DC,CN=Servers' <<<"$fsmo")" 7
expect_ok "kinit on the replica (its own KDC)" x2 sh -c "printf '%s\n' 'Alice-Pass-1' | kinit alice@$realm >/dev/null"

section "the replica's LDAPS certificate"
tls2_before=$(x2 sh -c "cd $tls_files && sha256sum ca.pem cert.pem key.pem smp-ca.key")
expect_ok "cert.pem is for dc2.<domain>, signed by the replica's own ca.pem, 180 days or more left (tls-cert.py check)" \
    x2 python3 -I /smp/tls-cert.py check "$tls_files" "$domain" 180 dc2
expect_contains "...subjectAltName dc2.<domain> and the CA's name says dc2" "$(x2 python3 -I -c '
import sys
from cryptography import x509
d = sys.argv[1]
c = x509.load_pem_x509_certificate(open(d + "/cert.pem", "rb").read())
a = x509.load_pem_x509_certificate(open(d + "/ca.pem", "rb").read())
print(c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName))
print(a.subject.rfc4514_string())' "$tls_files" 2>&1)" "['dc2.$domain']" "SMP domain controller CA dc2 ($domain)"
ldaps2() {  # ldaps2 CAFILE: anonymous LDAPS to dc2.<domain> on the replica, trusting only that file
    x2 env LDAPTLS_CACERT="$1" LDAPTLS_REQCERT=demand \
        ldapsearch -x -H "ldaps://dc2.$domain" -s base -b '' -LLL defaultNamingContext
}
expect_contains "Samba serves it: LDAPS verified against the replica's own ca.pem" "$(ldaps2 "$tls_files/ca.pem" 2>&1)" \
    "defaultNamingContext: $base_dn"
x1 cat "$tls_files/ca.pem" | x2 sh -c 'cat > /tmp/dc1-ca.pem'
expect_fails "...but not against the primary's ca.pem" "Can't contact LDAP server" ldaps2 /tmp/dc1-ca.pem
expect_eq "the primary's CA, certificate and keys are unchanged by the join" \
    "$(x1 sh -c "cd $tls_files && sha256sum ca.pem cert.pem key.pem smp-ca.key")" "$dc1_tls_before"
key_of() { grep -F smp-ca.key <<<"$1" | cut -d' ' -f1; }
expect_ok "...and the replica's CA key is its own, not a copy of the primary's" \
    test -n "$(key_of "$tls2_before")" -a "$(key_of "$tls2_before")" != "$(key_of "$dc1_tls_before")"

section "replication"
x1 samba-tool user create bob 'Bob-Pass-1' >/dev/null
expect_user "an account made on the primary reaches the replica" "$dc2" bob
# The other way only starts with the primary's first pull from the new controller: Samba's
# periodic replication, at its defaults 5 to 10 minutes after the join (checked after SYSVOL, below). Until then
# showrepl on the primary already says "was successful" (at NTTIME(0)), so the data is what counts.
joined=$(date +%s)
x2 samba-tool user create carol 'Carol-Pass-1' >/dev/null

section "DNS and the firewalls"
expect_contains "DNS on dc2: the LDAP SRV records name both DCs" \
    "$(x2 host -t SRV "_ldap._tcp.$domain" 127.0.0.1 2>&1)" "dc.$domain." "dc2.$domain."
expect_contains "DNS: dc2.<domain> is the replica's SMP_DC_IP" "$(x1 host -t A "dc2.$domain" 127.0.0.1 2>&1)" "has address $dc2_ip"
fw=$(x2 nft list table inet smp_dc 2>&1)
expect_contains "firewall on the replica: the primary (SMP_DC_PRIMARY_IP) may reach every port" "$fw" \
    "set dc_peers" "$dc1_ip" "ip saddr @dc_peers accept"
expect_lacks "...no tunnel rule (a replica has no tunnel)" "$fw" "10.77.0.0/16"
expect_contains "...the LAN may reach it (SMP_DC_LAN_ACCESS=on)" "$(sed -n '/@dc_peers accept/,$p' <<<"$fw")" "accept"
}

part_sysvol() {
# ------------------------------------------------------------------ SYSVOL

section "SYSVOL"
if until_ok 80 3 log_has "$dc2" "SYSVOL updated from the primary"; then
    ok "the replica pulls SYSVOL from the primary"
else
    bad "the replica pulls SYSVOL from the primary" "$(docker logs "$dc2" 2>&1 | grep -i sysvol)"
fi
# The primary stamps again when its SYSVOL changes (its GPOs are still being made and linked), and the
# replica pulls every 60 s: wait until it has caught up with the latest stamp.
# The group policy tool stamps after its own changes: finish those first, so that nothing but the primary's
# stamp loop can bring the logon script written below to the replica.
until_ok 40 3 x1 python3 -I /smp/gpo.py settle "$domain" || true
until_ok 60 3 same_stamp || true
expect_eq "...it applied the primary's stamp" "$(stamp_of "$dc2")" "$(stamp_of "$dc1")"
expect_eq "...and its SYSVOL is the primary's" "$(sysvol_digest "$dc2")" "$(sysvol_digest "$dc1")"
printf 'username = Administrator\npassword = %s\ndomain = %s\n' "$admin_pw" "$netbios" | x2 sh -c 'cat > /tmp/auth'
expect_ok "...with the GPOs' permissions (samba-tool gpo aclcheck on the replica)" x2 samba-tool gpo aclcheck -A /tmp/auth

x1 sh -c "printf 'echo smp test\r\n' > /var/lib/samba/sysvol/$domain/scripts/smp-test.cmd"
script_arrived() { [ "$(x2 cat "/var/lib/samba/sysvol/$domain/scripts/smp-test.cmd" 2>/dev/null)" = $'echo smp test\r' ]; }
if until_ok 100 3 script_arrived; then
    ok "a logon script added on the primary reaches the replica"
else
    bad "a logon script added on the primary reaches the replica" "$(docker logs "$dc2" 2>&1 | grep -i sysvol)"
fi
}

part_back() {
section "replication from the replica to the primary"
first_tries=60  # 3 minutes with the short intervals: the KCC and the pull run every 4 s
[ -z "$stock" ] || first_tries=260  # 13 minutes: measured 5 to 10
if until_ok "$first_tries" 3 user_on "$dc1" carol; then
    ok "an account made on the replica reaches the primary ($(($(date +%s) - joined))s after the join)"
else
    bad "an account made on the replica reaches the primary" "$(x1 samba-tool drs showrepl 2>&1)"
fi
expect_contains "DNS on dc: the LDAP SRV records name both DCs (the replica's records replicated)" \
    "$(x1 host -t SRV "_ldap._tcp.$domain" 127.0.0.1 2>&1)" "dc.$domain." "dc2.$domain."
repl=$(x1 samba-tool drs showrepl 2>&1)
expect_contains "drs showrepl on dc: inbound replication from dc2" "$repl" "DC2 via RPC" "was successful"
expect_eq "...no failures" "$(grep -E '[1-9][0-9]* consecutive failure' <<<"$repl" || true)" ""
repl=$(x2 samba-tool drs showrepl 2>&1)
expect_contains "drs showrepl on dc2: inbound replication from dc" "$repl" "DC via RPC" "was successful"
expect_eq "...no failures" "$(grep -E '[1-9][0-9]* consecutive failure' <<<"$repl" || true)" ""
[ -z "$stock" ] || check_notify  # the primary has just pulled
# ------------------------------------------------------------------ the status file

section "the primary's status file (the SMP server's domain controllers panel)"
# dc-status.py rewrites it every 5 minutes (10 s with the short intervals), so wait for the first write after the replication above.
repl_problems() {  # prints what is wrong with the primary's /dc-share/dc-status.json (nothing = good)
    x1 python3 -I -c 'import json, sys
d = json.load(open("/dc-share/dc-status.json"))
bad = []
names = sorted(x.get("name", "").upper() for x in d.get("dcs", []))
if names != ["DC", "DC2"]:
    bad.append("dcs " + repr(names))
mine = [r for r in d.get("replication", []) if r.get("partner", "").upper() == "DC2"]
if not any(r.get("direction") == "in" for r in mine):
    bad.append("no inbound replication from DC2")
if any(r.get("consecutive_failures") != 0 for r in mine):
    bad.append("failures " + repr(mine))
if d.get("error") != "":
    bad.append("error " + repr(d.get("error")))
print("; ".join(bad))'
}
repl_good() { [ -z "$(repl_problems 2>&1)" ]; }
if until_ok 120 5 repl_good; then
    ok "dc-status.json lists both DCs, and replication with dc2 has no failures"
else
    bad "dc-status.json lists both DCs, and replication with dc2 has no failures" \
        "$(repl_problems 2>&1)"$'\n'"$(x1 cat /dc-share/dc-status.json 2>&1)"
fi
}

pulled_since() {  # pulled_since TIME: the primary has pulled every part of the directory from the replica since then
    x1 samba-tool drs showrepl --json | python3 -c '
import datetime, json, sys
times = [r["last attempt time"].removesuffix(" UTC") for r in json.load(sys.stdin)["repsFrom"]]
at = [datetime.datetime.strptime(t, "%a %b %d %H:%M:%S %Y").replace(tzinfo=datetime.UTC).timestamp() for t in times]
sys.exit(not at or min(at) < float(sys.argv[1]))' "$1"
}
part_notify() {
# ------------------------------------------------------------------ the primary as shipped

section "after the first replication"
if [ -z "$stock" ]; then
    stock_primary_intervals
    # ...but its first pull comes 2 s after its start instead of 15: only the next one, 5 minutes later, matters here
    sed -i '/^ *echo "\tlog level = 1"$/a\
    echo "\tdreplsrv:periodic_startup_interval = 2"' "$work/fast/entrypoint.sh"
    docker stop -t 30 "$dc1" >/dev/null
    restarted=$(($(date +%s) + 1))  # (whole seconds: a pull before the stop must not count)
    sleep 1
    docker start "$dc1" >/dev/null
    wait_healthy "$dc1" 60 || exit 1
    expect_eq "the primary runs with the shipped intervals again" "$(kcc_interval)" ""
fi
if [ -z "$stock" ]; then
    # the restarted primary pulls 2 s after it starts, then every 5 minutes: change something after that pull
    if ! until_ok 40 3 pulled_since "$restarted"; then
        bad "the restarted primary pulls once" "$(x1 samba-tool drs showrepl 2>&1)"
    fi
    check_notify
fi
}

part_failover() {
# ------------------------------------------------------------------ failover

section "the primary is down: a LAN PC logs on through the replica"
down_since=$(date +%s)
docker stop -t 30 "$dc1" >/dev/null
expect_contains "LDAP" "$(on_pc ldapsearch -x -H "ldap://$dc2_ip" -s base -b '' -LLL defaultNamingContext 2>&1)" \
    "defaultNamingContext: $base_dn"
expect_contains "DNS: the SRV records" "$(on_pc host -t SRV "_ldap._tcp.$domain" "$dc2_ip" 2>&1)" "dc2.$domain."
expect_ok "Kerberos: kinit alice" on_pc sh -c "printf '%s\n' 'Alice-Pass-1' | kinit alice@$realm >/dev/null"
expect_contains "SMB: the GPOs in sysvol, with Kerberos" \
    "$(on_pc smbclient "//dc2.$domain/sysvol" --use-kerberos=required -I "$dc2_ip" -c "ls $domain/Policies/*" 2>&1)" "{"
if until_ok 60 3 log_has "$dc2" "SYSVOL stays as it is" "$down_since"; then
    ok "the replica keeps its SYSVOL while the primary is gone"
else
    bad "the replica keeps its SYSVOL while the primary is gone" "$(docker logs "$dc2" 2>&1 | grep -i sysvol)"
fi
expect_eq "...unchanged" "$(stamp_of "$dc2")" "$(docker run --rm --label "$label" -v "$run-dc1-samba:/v:ro" --entrypoint cat "$image" "/v/sysvol/$domain/smp-sysvol.stamp")"
}

part_return() {  # (the primary is stopped)
section "the primary returns"
x2 samba-tool user create dave 'Dave-Pass-1' >/dev/null
docker start "$dc1" >/dev/null
wait_healthy "$dc1" 60 || true
expect_user "the account made on the replica meanwhile reaches the primary" "$dc1" dave
}

part_restart() {
section "the replica restarts"
restarted=$(date +%s)
docker restart -t 30 "$dc2" >/dev/null
wait_healthy "$dc2" 120 || true
expect_contains "it keeps its LDAPS certificate (a second start does not reissue it)" \
    "$(docker logs --since "$restarted" "$dc2" 2>&1)" "LDAPS certificate for dc2.$domain: unchanged"
expect_eq "...and the files are the same" \
    "$(x2 sh -c "cd $tls_files && sha256sum ca.pem cert.pem key.pem smp-ca.key")" "$tls2_before"
}

part_backup() {
# ------------------------------------------------------------------ backup and restore

section "backup and restore with two controllers"
if x1 /smp/dc-backup >"$work/dc.tar.bz2" 2>"$work/backup.log"; then ok "dc-backup on the primary"; else bad "dc-backup on the primary" "$(cat "$work/backup.log")"; fi
docker rm -f "$dc1" "$dc2" >/dev/null
volume rebuilt-samba >/dev/null  # made here: the restore below runs beside the checks that follow, on a volume of its own
restore rebuilt-samba --rebuild <"$work/dc.tar.bz2" >"$work/rebuild.log" 2>&1 &
rebuild=$!
expect_fails "the replica's volume can't be started as the primary" "holds the domain controller 'dc2'" \
    docker run --rm --label "$label" --cap-drop ALL -v "$run-dc2:/var/lib/samba" \
    -e SMP_DC_DRY_RUN=1 -e "SMP_AD_DOMAIN=$domain" -e "SMP_AD_NETBIOS=$netbios" -e "SMP_DC_IP=$dc1_ip" "$image"
expect_fails "dc-restore refuses a volume whose domain has two DCs" "the domain in the volume knows 2 domain controllers" \
    restore dc1-samba <"$work/dc.tar.bz2"
expect_fails "dc-restore refuses a backup that knows two DCs (USN rollback)" "the backup's domain knows 2 domain controllers" \
    restore empty <"$work/dc.tar.bz2"
expect_fails "dc-restore --check says so too, before anything is stopped" "the domain in the volume knows 2 domain controllers" \
    restore dc1-samba --check <"$work/dc.tar.bz2"
expect_fails "...for the backup's domain as well" "the backup's domain knows 2 domain controllers" \
    restore empty --check <"$work/dc.tar.bz2"
if wait "$rebuild"; then
    ok "dc-restore --rebuild into an empty volume (every controller lost)"
else
    bad "dc-restore --rebuild into an empty volume (every controller lost)" "$(cat "$work/rebuild.log")"
fi
start_primary rebuilt
if wait_healthy "$dc1" 120; then
    expect_lacks "it does not provision" "$(docker logs "$dc1" 2>&1)" "provisioning"
    expect_eq "the rebuilt domain has one DC" \
        "$(x1 sh -c "ldbsearch -H /var/lib/samba/private/sam.ldb -b CN=Configuration,$base_dn '(objectClass=nTDSDSA)' dn | grep -c '^dn: '")" 1
    expect_eq "...which holds every FSMO role" "$(x1 samba-tool fsmo show 2>&1 | grep -c 'CN=NTDS Settings,CN=DC,CN=Servers')" 7
    for u in alice carol dave; do
        expect_ok "...and the account $u from the backup" user_on "$dc1" "$u"
    done
fi
docker rm -f "$dc1" >/dev/null
}

# ------------------------------------------------------------------ parts

case $part in
    "") build_image ;;
    primary) build_image ;;
    *) in_setup=1; build_image; in_setup="" ;;
esac
[ "$part" = "" ] || [ "$part" = primary ] || in_setup=1
docker network create --label "$label" --subnet "$lan" "$run" >/dev/null
ok "docker network $lan (the school LAN)"
docker run -d --name "$pc" --label "$label" --network "$run" --ip "$pc_ip" --cap-drop ALL \
    --entrypoint sleep "$image" infinity >/dev/null
printf '[libdefaults]\n\tdefault_realm = %s\n\tdns_lookup_kdc = false\n[realms]\n\t%s = {\n\t\tkdc = %s\n\t}\n' \
    "$realm" "$realm" "$dc2_ip" | on_pc sh -c 'cat > /tmp/krb5.conf'
[ -n "$stock" ] || shorten_intervals
# "primary" runs on to the end without one
case $part in
    refused | join | sysvol) need_state primary ;;
    failover) need_state pair ;;
    notify | return) if [ -n "$keep" ]; then need_state pair; else joined; fi ;;
    backup) if [ -n "$keep" ]; then need_state pair; else joined no-wait; fi ;;
esac
in_setup=""

case $part in
    "")
        part_primary
        part_refused
        part_join
        part_sysvol
        part_back
        part_notify
        part_failover
        part_return
        part_restart
        part_backup
        ;;
    primary) part_primary ;;
    refused)
        in_setup=1; from_primary; in_setup=""
        part_refused
        ;;
    join)
        in_setup=1; from_primary; dc1_tls_before=$(tls_of "$dc1"); in_setup=""
        part_join
        part_back
        part_restart
        ;;
    sysvol)
        in_setup=1; from_primary; start_replica; in_setup=""
        part_sysvol
        ;;
    notify)
        in_setup=1; from_pair replica; in_setup=""
        part_notify
        ;;
    failover)
        in_setup=1; from_pair replica; in_setup=""
        part_failover
        ;;
    return)
        in_setup=1; from_pair replica; docker stop -t 30 "$dc1" >/dev/null; in_setup=""
        part_return
        ;;
    backup)
        in_setup=1; from_pair; x1 samba-tool user create dave 'Dave-Pass-1' >/dev/null; in_setup=""
        part_backup
        ;;
esac

finish
