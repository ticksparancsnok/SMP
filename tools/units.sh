#!/bin/sh
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# Several schools (units) on one stack: makes each extra unit's DNS sinkhole and domain controller
# containers. Run it on the host, from anywhere (it works in the install folder, the parent of tools/),
# after `docker compose exec server smp unit add ...` (docs/hosting.md, "Several schools on one stack").
#
#   tools/units.sh [--no-up]
#
#   1. asks the running `server` container what to make (`smp unit compose --list`); with fewer than two
#      units there is nothing to do;
#   2. creates what is missing in secrets/units/<slug>/: the DC's ad_admin_password (24 random letters and
#      digits meeting AD complexity; units with a domain controller only) and the sinkhole's dns-sync-token.
#      Existing files are never changed. Folders mode 700, files 600 (the token is owned by the server's
#      uid when this runs as root, and mode 644 inside the 700 folder otherwise: the server must read it);
#   3. writes docker-compose.units.yml (`smp unit compose`), after `docker compose config -q` accepted it;
#   4. adds docker-compose.units.yml to COMPOSE_FILE in .env (the other entries stay);
#   5. docker compose up -d (skipped by --no-up).
#
# Run it again after every `smp unit add`. It refuses while SMP_WG_DNS_UPSTREAM is set in .env and a unit
# has a tunnel: one gateway serves every unit, each with its own sinkhole (docs/tunnel-gateway.md).
# .env: SMP_UNIT_NETWORK_BASE (default 172.30.0.0/16) is the range the units' docker networks (/28 each)
# are taken from; it must not clash with SMP_DOCKER_SUBNET, the tunnel subnets or the host's networks.
set -eu

die() { echo "units.sh: $*" >&2; exit 1; }
say() { echo "units.sh: $*"; }

cd "$(dirname "$0")/.."
[ -f docker-compose.yml ] && [ -f .env ] || die "run it from an SMP install folder (no docker-compose.yml / .env here)"
up=yes
case ${1:-} in
    '') ;;
    --no-up) up=no ;;
    -h | --help) sed -n '5,25p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
esac

env_get() { sed -n "s/^$1=//p" .env | tail -n 1; }  # never `source` .env

units_file=docker-compose.units.yml
# COMPOSE_FILE as .env has it (":" separated), without our file: what the stack is made of apart from the units
files=$(env_get COMPOSE_FILE | tr ':' '\n' | grep -v "^$units_file\$" | grep -v '^$' | paste -sd: -) || files=''
[ -n "$files" ] || files=docker-compose.yml
base=$(env_get SMP_UNIT_NETWORK_BASE)

smp_unit_compose() {  # smp_unit_compose [--list]: asks the running server; stdout is the answer
    COMPOSE_FILE=$files docker compose exec -T server smp unit compose ${base:+--network-base "$base"} "$@"
}

list=$(smp_unit_compose --list) || die "could not ask the server (is it running with the newest code? docker compose up -d --build server)"
if [ -z "$list" ]; then
    say "fewer than two units: nothing to generate (add one with: docker compose exec server smp unit add ...)"
    exit 0
fi

# the slugs come from the database and become paths: only what the server's generator allows
slugs=$(printf '%s\n' "$list" | cut -f1)
for slug in $slugs; do
    case $slug in
        '' | *[!a-z0-9-]* | -* | *-) die "unit '$slug': not a valid slug (lower-case letters, digits and '-')" ;;
    esac
done

if [ -n "$(env_get SMP_WG_DNS_UPSTREAM)" ] && printf '%s\n' "$list" | cut -f3 | grep -q '^yes$'; then
    die "SMP_WG_DNS_UPSTREAM is set in .env ($(env_get SMP_WG_DNS_UPSTREAM)) but units have a tunnel: with several units each has its own sinkhole. Set it empty (SMP_WG_DNS_UPSTREAM=) or remove the line, then run this again."
fi

# ---- secrets
gen_ad_password() {  # 24 random letters and digits with an upper case letter, a lower case letter and a digit
    while :; do
        p=$(head -c 512 /dev/urandom | tr -dc 'A-Za-z0-9' | cut -c1-24)
        [ "${#p}" -eq 24 ] || continue
        case $p in *[A-Z]*) ;; *) continue ;; esac
        case $p in *[a-z]*) ;; *) continue ;; esac
        case $p in *[0-9]*) ;; *) continue ;; esac
        printf '%s' "$p"
        return 0
    done
}
gen_token() { head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'; }  # 43 url-safe characters

umask 077
mkdir -p secrets/units
chmod 700 secrets/units
printf '%s\n' "$list" | while IFS="$(printf '\t')" read -r slug dc _tunnel; do
    mkdir -p "secrets/units/$slug"
    chmod 700 "secrets/units/$slug"
    if [ "$dc" = yes ] && [ ! -s "secrets/units/$slug/ad_admin_password" ]; then
        gen_ad_password > "secrets/units/$slug/ad_admin_password"
        say "created secrets/units/$slug/ad_admin_password (the domain Administrator's first password: keep a copy away from this server)"
    fi
    [ "$dc" != yes ] || chmod 600 "secrets/units/$slug/ad_admin_password"
    if [ ! -s "secrets/units/$slug/dns-sync-token" ]; then
        gen_token > "secrets/units/$slug/dns-sync-token"
        say "created secrets/units/$slug/dns-sync-token"
    fi
    # the server (uid 10001, server/Dockerfile) reads the token; the sinkhole gets it as a compose secret (runs as root)
    if [ "$(id -u)" -eq 0 ]; then
        chown 10001:10001 "secrets/units/$slug/dns-sync-token"
        chmod 600 "secrets/units/$slug/dns-sync-token"
    else
        chmod 644 "secrets/units/$slug/dns-sync-token"  # inside the 700 folder
    fi
done

# ---- the compose file
new=$units_file.new
trap 'rm -f "$new"' EXIT
smp_unit_compose > "$new" || die "the server could not generate $units_file (see above)"
[ -s "$new" ] || die "the server generated an empty $units_file"
COMPOSE_FILE="$files:$new" docker compose config -q || die "docker compose does not accept the generated file"
mv "$new" "$units_file"
trap - EXIT
say "wrote $units_file for: $(printf '%s' "$slugs" | paste -sd' ' -)"

# ---- .env
if grep -q '^COMPOSE_FILE=' .env; then
    if ! env_get COMPOSE_FILE | tr ':' '\n' | grep -q "^$units_file\$"; then
        sed -i "s|^COMPOSE_FILE=.*|COMPOSE_FILE=$files:$units_file|" .env
        say "added $units_file to COMPOSE_FILE in .env"
    fi
else
    printf 'COMPOSE_FILE=%s:%s\n' "$files" "$units_file" >> .env
    say "added COMPOSE_FILE=$files:$units_file to .env"
fi

if [ "$up" = yes ]; then
    docker compose up -d
else
    say "not started (--no-up): docker compose up -d"
fi
