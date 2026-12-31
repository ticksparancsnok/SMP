# shellcheck shell=bash disable=SC2034  # the variables set here are read by run.sh and replica.sh, which source it
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# What run.sh and replica.sh share: the test domain, the per-run names (everything this run makes
# carries $label and is removed on exit), the checks and their report, and the image build.
# Sourced, not run.

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
image=smp-samba-dc-test
run=smp-samba-dc-test-$$  # names of this run's containers, volumes and network
label=smp-samba-dc-test=$$
work=$(mktemp -d)

domain=ad.example.test
realm=AD.EXAMPLE.TEST
netbios=SMPTEST
base_dn=DC=ad,DC=example,DC=test
smp_ou=OU=SMP,$base_dn
admin_pw='Smp-Test-Admin-7'

passed=0
failed=0

cleanup() {
    docker ps -aq --filter "label=$label" | xargs -r docker rm -fv >/dev/null
    docker volume ls -q --filter "label=$label" | xargs -r docker volume rm >/dev/null
    docker network rm "$run" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

# ------------------------------------------------------------------ reporting

section() { printf '\n== %s\n' "$1"; }
ok() {
    passed=$((passed + 1))
    printf '  ok    %s\n' "$1"
}
bad() {  # bad NAME [DETAILS]
    failed=$((failed + 1))
    printf '  FAIL  %s\n' "$1"
    [ -z "${2:-}" ] || printf '%s\n' "$2" | tail -n 40 | sed 's/^/        | /'
    [ -z "${GITHUB_ACTIONS:-}" ] || printf '::error title=samba-dc test::%s\n' "$1"
}
expect_contains() {  # expect_contains NAME TEXT NEEDLE... (case-insensitive)
    local name=$1 text=$2 needle
    shift 2
    for needle in "$@"; do
        if ! grep -qiF -- "$needle" <<<"$text"; then
            bad "$name" "expected to find: $needle"$'\n'"in:"$'\n'"$text"
            return
        fi
    done
    ok "$name"
}
expect_lacks() {  # expect_lacks NAME TEXT NEEDLE... (case-insensitive)
    local name=$1 text=$2 needle
    shift 2
    for needle in "$@"; do
        if grep -qiF -- "$needle" <<<"$text"; then
            bad "$name" "did not expect: $needle"$'\n'"in:"$'\n'"$text"
            return
        fi
    done
    ok "$name"
}
expect_eq() {  # expect_eq NAME ACTUAL EXPECTED
    if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected: $3"$'\n'"got:      $2"; fi
}
expect_ok() {  # expect_ok NAME COMMAND...: the command succeeds
    local name=$1 out
    shift
    if out=$("$@" 2>&1); then ok "$name"; else bad "$name" "$out"; fi
}
expect_fails() {  # expect_fails NAME NEEDLE COMMAND...: the command fails, saying NEEDLE
    local name=$1 needle=$2 out
    shift 2
    if out=$("$@" 2>&1); then
        bad "$name" "expected it to fail, it succeeded:"$'\n'"$out"
    else
        expect_contains "$name" "$out" "$needle"
    fi
}
finish() {  # the summary line; the exit status says whether everything passed
    printf '\n%d passed, %d failed\n' "$passed" "$failed"
    [ "$failed" = 0 ]
}

# ------------------------------------------------------------------ containers

build_image() {
    section "build"
    docker build -q -t "$image" "$here/.." >/dev/null
    ok "image built"
    printf '%s\n' "$admin_pw" >"$work/admin-password"
    printf 'short\n' >"$work/weak-password"
    chmod 644 "$work"/*-password  # the container's root reads it without DAC_OVERRIDE issues under any host setup
}

# The capabilities and options every DC container gets, as the compose files give them.
dc_security=(--init --dns 127.0.0.1 --security-opt no-new-privileges:true --cap-drop ALL
    --cap-add NET_ADMIN --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER
    --cap-add SETUID --cap-add SETGID --cap-add NET_BIND_SERVICE)

volume() {  # volume NAME: this run's volume NAME (made on first use), printed as its full name
    docker volume inspect "$run-$1" >/dev/null 2>&1 || docker volume create --label "$label" "$run-$1" >/dev/null
    printf '%s' "$run-$1"
}

envs() {  # envs VAR=VALUE...: fills the array env_opts
    env_opts=()
    local e
    for e in "$@"; do env_opts+=(-e "$e"); done
}

# wait_healthy CONTAINER TRIES: looks every second, 3 times TRIES times, until the container's healthcheck
# passes. Gives up early when it stopped or said NOT STARTED. The log is shown when it fails.
wait_healthy() {
    local c=$1 polls=$(($2 * 3)) start=$SECONDS _
    for _ in $(seq "$polls"); do
        if docker exec "$c" /smp/healthcheck >/dev/null 2>&1; then
            ok "$c starts and its healthcheck passes ($((SECONDS - start + 1))s or less)"
            return 0
        fi
        if [ "$(docker inspect -f '{{.State.Running}}' "$c")" != true ] || docker logs "$c" 2>&1 | grep -q 'NOT STARTED'; then
            break
        fi
        sleep 1
    done
    bad "$c starts and its healthcheck passes" "$(docker logs "$c" 2>&1)"
    return 1
}

# until_ok TRIES SECONDS COMMAND...: runs the command until it succeeds, sleeping 1 s between runs; fails
# after TRIES times SECONDS runs (a count, so a slow command does not shorten the wait)
until_ok() {
    local polls=$(($1 * $2)) i
    shift 2
    for i in $(seq "$polls"); do
        "$@" >/dev/null 2>&1 && return 0
        [ "$i" = "$polls" ] || sleep 1
    done
    return 1
}
