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
in_setup=""  # set while a part prepares what it starts from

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
    [ -z "$in_setup" ] || return 0  # a part's preparation is no check of its own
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

build_image() {  # SMP_TEST_IMAGE naming an image that is there: it is used instead of building one
    section "build"
    if [ -n "${SMP_TEST_IMAGE:-}" ] && docker image inspect "$SMP_TEST_IMAGE" >/dev/null 2>&1; then
        image=$SMP_TEST_IMAGE
    else
        docker build -q -t "$image" "$here/.." >/dev/null
    fi
    ok "image built"
    printf '%s\n' "$admin_pw" >"$work/admin-password"
    printf 'short\n' >"$work/weak-password"
    chmod 644 "$work"/*-password  # the container's root reads it without DAC_OVERRIDE issues under any host setup
    [ -z "$part" ] || quick_samba_tool
}

# quick_samba_tool: the containers' samba-tool loads its modules once, not in each of the hundred calls (tests/samba-tool).
# Only for a part run on its own: a whole run (CI on main and weekly) uses the real one.
quick_samba_tool() {
    docker run --rm --entrypoint cat "$image" /usr/bin/samba-tool >"$work/samba-tool.real"
    cp "$here/samba-tool" "$work/samba-tool"
    chmod 755 "$work"/samba-tool*
    dc_security+=(-v "$work/samba-tool:/usr/bin/samba-tool:ro" -v "$work/samba-tool.real:/usr/bin/samba-tool.real:ro")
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

# wait_healthy CONTAINER TRIES: waits (TRIES times 3 s, looking every second) until the container's healthcheck passes. Gives
# up early when it stopped or said NOT STARTED. The log is shown when it fails.
wait_healthy() {
    local c=$1 start=$SECONDS end=$((SECONDS + $2 * 3))
    while [ "$SECONDS" -lt "$end" ]; do
        if docker exec "$c" /smp/healthcheck >/dev/null 2>&1; then
            ok "$c starts and its healthcheck passes ($((SECONDS - start + 1))s or less)"
            return 0
        fi
        if [ "$(docker inspect -f '{{.State.Running}}' "$c")" != true ] || docker logs "$c" 2>&1 | grep -q 'NOT STARTED'; then
            break
        fi
        sleep 0.25
    done
    bad "$c starts and its healthcheck passes" "$(docker logs "$c" 2>&1)"
    return 1
}

# until_ok TRIES SECONDS COMMAND...: runs the command every second until it succeeds; fails once it has
# run TRIES times AND TRIES times SECONDS have passed
until_ok() {
    local tries=$1 end=$((SECONDS + $1 * $2)) n=0
    shift 2
    while :; do
        "$@" >/dev/null 2>&1 && return 0
        n=$((n + 1))
        [ "$n" -lt "$tries" ] || [ "$SECONDS" -lt "$end" ] || return 1
        sleep 0.25
    done
}

# ------------------------------------------------------------------ parts
# A script run without an argument does everything, in order, on one domain. With a part's name it does that part
# alone, so that CI can run the parts side by side. A part that does not test provisioning (or the join) starts
# from a copy of volumes made earlier: a "state". SMP_TEST_DOMAIN_DIR keeps states between runs (CI caches it,
# keyed by the image); unset, a part makes what it needs itself.

# pick_part "PARTS" [ARG...]: sets part ("" = everything); --list prints the parts. Several parts are run side by
# side, each as a run of its own, and this one then ends: with 1 when any of them failed.
pick_part() {
    local all=$1 p i=0 failures=0
    shift
    part=${1:-}
    if [ "$part" = --list ]; then
        tr ' ' '\n' <<<"$all"
        exit 0
    fi
    for p in "$@"; do
        [[ " $all " = *" $p "* ]] || { echo "unknown part '$p': one of $all" >&2; exit 2; }
    done
    [ "$#" -gt 1 ] || return 0
    local pids=()
    for p in "$@"; do  # a LAN of its own for each (replica.sh)
        SMP_DC_TEST_LAN=10.231.$((77 + i)) bash "$0" "$p" >"$work/part-$p.log" 2>&1 &
        pids+=($!)
        i=$((i + 1))
    done
    i=0
    for p in "$@"; do
        wait "${pids[$i]}" || failures=$((failures + 1))
        printf '\n######## part %s\n' "$p"
        cat "$work/part-$p.log"
        i=$((i + 1))
    done
    printf '\n%d of %d parts failed\n' "$failures" "$#"
    [ "$failures" = 0 ]
    exit
}

# have_state NAME: that state is there, and made with this image
have_state() {
    state_dir=${SMP_TEST_DOMAIN_DIR:-$work/states}/$1
    [ -f "$state_dir/image" ] && [ "$(cat "$state_dir/image")" = "$(docker image inspect -f '{{.Id}}' "$image")" ]
}
state_done() {  # after its volumes are saved: the state is complete
    docker image inspect -f '{{.Id}}' "$image" >"$state_dir/image"
}
save_volume() {  # save_volume FILE VOLUME (full name): with the ACLs and extended attributes SYSVOL needs
    mkdir -p "$state_dir"
    rm -f "$state_dir/image"
    docker run --rm --label "$label" -v "$2:/v:ro" --entrypoint tar "$image" \
        --xattrs --xattrs-include='*' --acls -C /v -czf - . >"$state_dir/$1"
}
load_volume() {  # load_volume FILE VOLUME (short name, as volume() takes it)
    docker run --rm -i --label "$label" -v "$(volume "$2"):/v" --entrypoint tar "$image" \
        --xattrs --xattrs-include='*' --acls -C /v -xpzf - <"$state_dir/$1"
}
