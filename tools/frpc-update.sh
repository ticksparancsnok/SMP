#!/usr/bin/env bash
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# Keeps frpc (the public route's container, compose profile "frp") on the newest frp release, so it stays in step with
# the frps of the VPS (tools/frps-update.sh does the same there; docs/frps-vps.md, "Automatic updates").
# Run it from anywhere; it works in the install folder (the parent of tools/).
#
#   tools/frpc-update.sh [run]            updates frpc if there is a newer release that is old enough
#   tools/frpc-update.sh --check          says what a run would do and changes nothing
#   tools/frpc-update.sh --now            a run that doesn't wait for the release's age, and tries a version again that failed
#   tools/frpc-update.sh --version X.Y.Z  installs that (newer) version, also a new major one
#   tools/frpc-update.sh --install-timer  installs (or refreshes) the nightly schedule, at about 4:20; with
#                                         SMP_FRPC_UPDATE=off, or without the frp route, it removes it.
#                                         --remove-timer removes it. Needs root. ./install.sh does the first,
#                                         ./uninstall.sh the second
#   tools/frpc-update.sh --reconcile      drops SMP_FRPC_IMAGE from .env when SMP's own version of frpc
#                                         (docker-compose.yml) is as new or newer. ./install.sh does it
#
# Settings in .env (read at every run):
#   SMP_FRPC_UPDATE=on|off              default on. off works at once; after switching it back on, run
#                                       tools/frpc-update.sh --install-timer (or ./install.sh)
#   SMP_FRPC_UPDATE_MIN_AGE_DAYS=3      how many days old a release must be (0: no wait). The VPS has its own setting
#                                       (/etc/frp/update.env there): change both together
#   SMP_FRPC_IMAGE                      written by this script: the version that runs instead of docker-compose.yml's
#
# An update: the newest release on GitHub (no pre-release, never an older one; a new major version is only reported), its
# image pulled from Docker Hub and pinned by digest in SMP_FRPC_IMAGE, and only the frpc container made again. It must
# log in to frps and get the route within two minutes. Otherwise the old version comes back, the run fails
# (journalctl -u 'smp-frpc-update-*'), and that version is not tried again by itself. When the route was down before
# already, the new version is tried too (the VPS may have moved on) and kept only if it brings the route back.
#
# It holds the lock backups/.lock, like a backup and ./upgrade.sh: when one of those runs, it waits for the next night.
# Test hooks: those of tools/backup.sh for the schedule (SMP_SYSTEMD_DIR, SMP_CRON_DIR, SMP_BACKUP_NO_SYSTEMCTL,
# SMP_BACKUP_SCHEDULER) and SMP_FRP_API, SMP_FRP_WAIT, SMP_FRP_POLL of tools/frps-update.sh.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
# shellcheck source=tools/frps-update.sh
source "$here/tools/frps-update.sh"  # frp_choose, frp_newer, frp_min_age, ...
# shellcheck source=tools/backup.sh
source "$here/tools/backup.sh"  # env_get, take_lock, scheduler, ctl, remove_systemd_units, ... (and its say, warn, die)
unset SMP_FRPC_IMAGE COMPOSE_PROFILES  # .env decides, not the shell this runs in

FAILED_FILE=backups/.frpc-update-failed  # the version that was rolled back
dc() { docker compose "$@" </dev/null; }
env_put() {  # env_put KEY VALUE; an empty VALUE removes the line (values here never contain "|")
    if [ -z "$2" ]; then sed -i "/^$1=/d" .env
    elif grep -q "^$1=" .env; then sed -i "s|^$1=.*|$1=$2|" .env
    else
        [ -z "$(tail -c 1 .env)" ] || printf '\n' >>.env
        printf '%s=%s\n' "$1" "$2" >>.env
    fi
}
pinned_image() { sed -n 's|^[[:space:]]*image:.*\(fatedier/frpc:v[0-9][^}"[:space:]]*\).*|\1|p' docker-compose.yml | head -n 1; }
image_version() {  # image_version IMAGE -> X.Y.Z of one of frp's own images, or nothing (someone's own build, another tag)
    [[ $1 =~ ^(docker\.io/)?fatedier/frpc:v([0-9]+\.[0-9]+\.[0-9]+)(@sha256:[0-9a-f]{64})?$ ]] || return 0
    printf '%s' "${BASH_REMATCH[2]}"
}
updates_on() {
    local v
    v=$(env_get SMP_FRPC_UPDATE)
    case ${v,,} in "" | on | yes | true | 1) return 0 ;; off | no | false | 0) return 1 ;; *) die "SMP_FRPC_UPDATE in .env is \"$v\": use on or off" ;; esac
}
route_on() {  # is frpc one of this install's services (the profile "frp")?
    local services
    services=$(dc config --services) || die "docker compose can't read this install's configuration (see above)"
    grep -qx frpc <<<"$services"
}

# The container's health check: frpc runs and is logged in to frps. Run now: the status docker keeps is up to 30 s old,
# and "starting" for a container just made.
frpc_healthy() { dc exec -T frpc /bin/sh /smp/entrypoint.sh --health >/dev/null 2>&1; }
# frpc_works: wait until the container just made is healthy and frps has accepted its HTTPS route (its log).
frpc_works() {
    local end log
    end=$(($(date +%s) + FRP_WAIT))
    while :; do
        log=$(dc logs --no-log-prefix frpc 2>/dev/null) || log=""
        if grep -qE '\[smp-https[^]]*\] start proxy success' <<<"$log" && frpc_healthy; then return 0; fi
        ! grep -q 'smp-frpc: NOT STARTED' <<<"$log" || return 1  # (it refuses the configuration: waiting doesn't help)
        [ "$(date +%s)" -lt "$end" ] || return 1
        sleep "$FRP_POLL"
    done
}

run_update() {  # run_update CHECK NOW WANTED
    local check=$1 now=$2 wanted=$3 days failed="" before image installed out digest was_up=no reason
    [ -f .env ] || die "no .env in $here"
    if ! route_on; then say "this install doesn't use the frp route (compose profile \"frp\"): nothing to update"; return 0; fi
    if [ "$check$now$wanted" = nono ] && ! updates_on; then say "SMP_FRPC_UPDATE=off: no automatic frpc update (--now updates anyway)"; return 0; fi
    days=$(frp_min_age "$(env_get SMP_FRPC_UPDATE_MIN_AGE_DAYS)" "SMP_FRPC_UPDATE_MIN_AGE_DAYS in .env")
    if [ "$check" = no ]; then
        take_lock "frpc update" || { say "a backup or an upgrade is running ($(head -n 1 backups/.lock 2>/dev/null || true)): no frpc update this time"; return 0; }
        if [ -e backups/.upgrade-in-progress ]; then say "an upgrade of SMP did not finish: no frpc update until it has"; return 0; fi
    fi
    before=$(env_get SMP_FRPC_IMAGE)
    image=${before:-$(pinned_image)}
    installed=$(image_version "$image")
    if [ -z "$installed" ]; then say "frpc runs a version set by hand (${image:-unknown}): it is left alone"; return 0; fi
    failed=$(cat "$FAILED_FILE" 2>/dev/null) || true
    if [ "$now" = yes ]; then days=0 failed=""; fi
    frp_choose "$installed" "$days" "$failed" "$wanted"
    [ -n "$FRP_PICK" ] || return 0
    if [ "$check" = yes ]; then say "a run would update frpc: $installed -> $FRP_PICK"; return 0; fi

    image=fatedier/frpc:v$FRP_PICK
    say "pulling $image ..."
    if ! out=$(docker pull "$image" </dev/null 2>&1); then
        if grep -qiE 'not found|manifest unknown' <<<"$out"; then
            say "frp $FRP_PICK is released, but its image is not on Docker Hub yet: the next run tries again"
            return 0
        fi
        printf '%s\n' "$out" >&2
        die "pulling $image failed (see above); nothing was changed"
    fi
    digest=$(sed -n 's/^Digest: \(sha256:[0-9a-f]\{64\}\)$/\1/p' <<<"$out" | head -n 1)
    [ -n "$digest" ] || die "docker did not name the digest of $image; nothing was changed"

    if frpc_healthy; then was_up=yes; fi
    say "starting frpc $FRP_PICK (the public route is down for a few seconds)"
    env_put SMP_FRPC_IMAGE "$image@$digest"
    if dc up -d --no-deps frpc && frpc_works; then
        rm -f -- "$FAILED_FILE"
        say "frpc $installed -> $FRP_PICK: connected to frps, the route works"
        return 0
    fi
    reason=$(dc logs --no-log-prefix --tail 5 frpc 2>/dev/null) || reason=""
    warn "frpc $FRP_PICK did not get the route (it has ${FRP_WAIT} s for that): going back to $installed. Its last messages:" >&2
    printf '%s\n' "$reason" >&2
    # A route that was down before says nothing about the new version: it may be tried again.
    if [ $was_up = yes ]; then printf '%s\n' "$FRP_PICK" >"$FAILED_FILE"; fi
    env_put SMP_FRPC_IMAGE "$before"
    dc up -d --no-deps frpc || die "frpc $installed could not be started again (see above): run docker compose up -d frpc"
    [ $was_up = yes ] || die "frpc $installed is back. The public route was down before this update too: docker compose logs frpc says why"
    frpc_works || die "frpc $installed is back, but it has no route either: the VPS may be down or may have changed (docker compose logs frpc)"
    die "frpc $installed is back and works. frp $FRP_PICK is not tried again by itself (--now does)"
}

reconcile() {
    local image version pin
    [ -f .env ] || return 0
    image=$(env_get SMP_FRPC_IMAGE)
    version=$(image_version "$image")
    pin=$(image_version "$(pinned_image)")
    if [ -z "$version" ] || [ -z "$pin" ] || frp_newer "$version" "$pin"; then return 0; fi
    env_put SMP_FRPC_IMAGE ""
    say "frpc: this version of SMP brings $pin itself (SMP_FRPC_IMAGE, $version, was removed from .env)"
}

# ------------------------------------------------------------------ the schedule
unit_name() { local n; n=$(backup_unit_name "$here"); printf 'smp-frpc-update-%s' "${n#smp-backup-}"; }
remove_timer() {  # remove_timer [quiet]: quiet says nothing when there was none
    local name gone=no
    name=$(unit_name)
    if remove_systemd_units "$name"; then gone=yes; fi
    if remove_cron_file "$name"; then gone=yes; fi
    if [ $gone = yes ]; then say "automatic frpc updates removed ($name)"
    elif [ "${1:-}" != quiet ]; then say "no automatic frpc updates were installed ($name)"; fi
}
install_timer() {
    local name d h
    [ -f .env ] || die "no .env in $here"
    name=$(unit_name)
    if ! updates_on; then remove_timer; say "SMP_FRPC_UPDATE=off: frpc changes only with SMP's own upgrades"; return 0; fi
    if ! route_on; then remove_timer quiet; return 0; fi
    frp_min_age "$(env_get SMP_FRPC_UPDATE_MIN_AGE_DAYS)" "SMP_FRPC_UPDATE_MIN_AGE_DAYS in .env" >/dev/null
    # The folder goes into a unit / cron line: only plain characters, so no quoting rules to get wrong.
    case $here in *[!A-Za-z0-9_./+@:,=-]*) die "can't schedule frpc's updates for $here: its path has spaces or special characters" ;; esac
    case $(scheduler) in
        systemd)
            d=$(systemd_dir)
            mkdir -p "$d" 2>/dev/null && [ -w "$d" ] || die "can't write to $d: run this as root (sudo)"
            (
                umask 022
                # (the condition: an SMP gone back to a version without this script leaves the timer behind)
                cat >"$d/$name.service" <<EOF
# Written by tools/frpc-update.sh --install-timer; removed by --remove-timer and ./uninstall.sh.
[Unit]
Description=SMP frpc update ($here)
ConditionPathExists=$here/tools/frpc-update.sh

[Service]
Type=oneshot
WorkingDirectory=$here
ExecStart=$here/tools/frpc-update.sh run
TimeoutStartSec=30min
EOF
                cat >"$d/$name.timer" <<EOF
# Written by tools/frpc-update.sh --install-timer; removed by --remove-timer and ./uninstall.sh.
[Unit]
Description=SMP frpc update, every night ($here)

[Timer]
OnCalendar=*-*-* 04:20:00
RandomizedDelaySec=10min
Persistent=true

[Install]
WantedBy=timers.target
EOF
            ) || die "can't write the timer files in $d"
            remove_cron_file "$name" || true  # (left from a host without systemd)
            ctl daemon-reload
            ctl enable "$name.timer" >/dev/null 2>&1 || die "can't enable $name.timer"
            ctl restart "$name.timer" || die "can't start $name.timer"
            say "frpc updates itself every night at about 4:20 (systemd: $name.timer; journalctl -u $name.service)"
            ;;
        cron)
            d=$(cron_dir)
            [ -d "$d" ] && [ -w "$d" ] || die "can't write to $d: run this as root (sudo)"
            h=$(printf '%s' "$here" | sha256sum | cut -c1-8)
            (
                umask 022
                # 5:xx: the scheduled backups of a cron host run between 1 and 4, and both want backups/.lock
                cat >"$d/$name" <<EOF
# Written by tools/frpc-update.sh --install-timer; removed by --remove-timer and ./uninstall.sh.
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
$((16#$h % 60)) 5 * * * root [ ! -x $here/tools/frpc-update.sh ] || $here/tools/frpc-update.sh run 2>&1 | logger -t $name
EOF
            ) || die "can't write $d/$name"
            remove_systemd_units "$name" || true
            say "frpc updates itself every night (cron: $d/$name; the log: logger tag $name)"
            ;;
        *) die "automatic frpc updates are NOT installed: this host has neither systemd nor /etc/cron.d. Run $here/tools/frpc-update.sh every night from your own scheduler" ;;
    esac
}

usage() { sed -n '/^# Keeps frpc/,/^# Test hooks/p' "${BASH_SOURCE[0]}" | sed '$d; s/^# \{0,1\}//'; }

main() {
    local action=run check=no now=no wanted=""
    while [ $# -gt 0 ]; do
        case $1 in
            run) action=run ;;
            --check) check=yes ;;
            --now) now=yes ;;
            --version) [ $# -ge 2 ] && [ -n "$2" ] || die "--version needs a version like 0.72.1"; wanted=${2#v}; shift ;;
            --install-timer) action=install ;;
            --remove-timer) action=remove ;;
            --reconcile) action=reconcile ;;
            -h | --help) usage; exit 0 ;;
            *) die "unknown option: $1 (see --help)" ;;
        esac
        shift
    done
    cd "$here"
    [ -f docker-compose.yml ] || die "$here is not an SMP folder"
    case $action in
        run) run_update "$check" "$now" "$wanted" ;;
        install) install_timer ;;
        remove) remove_timer ;;
        reconcile) reconcile ;;
    esac
}

# Sourced (the tests do that): only the helpers above are wanted.
if [ "${BASH_SOURCE[0]}" != "$0" ]; then return 0; fi
main "$@"
