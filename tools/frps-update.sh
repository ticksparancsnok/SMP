#!/usr/bin/env bash
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# Keeps frps (frp's server, on the VPS of the public route) on the newest frp release, so it stays in step with the
# school's frpc (tools/frpc-update.sh). This one file is all the VPS needs: no SMP folder (docs/frps-vps.md,
# "Automatic updates"). It needs curl, tar, sha256sum, ss and systemd, and runs as root.
#
#   frps-update.sh [run]            updates frps if there is a newer release that is old enough. Without an frps
#                                   here yet it only installs the program (no configuration, no service)
#   frps-update.sh --check          says what a run would do and changes nothing
#   frps-update.sh --now            a run that doesn't wait for the release's age, and tries a version again that failed
#   frps-update.sh --version X.Y.Z  installs that (newer) version, also a new major one
#   frps-update.sh --install-timer  runs it every night at about 3:00: copies itself to /usr/local/sbin/smp-frps-update
#                                   and writes smp-frps-update.service and .timer (--remove-timer removes them)
#
# The setting, in /etc/frp/update.env (read at every run; --install-timer makes the file):
#   SMP_FRPS_UPDATE_MIN_AGE_DAYS=3  how many days old a release must be (0: no wait). The school has its own,
#                                   SMP_FRPC_UPDATE_MIN_AGE_DAYS in SMP's .env: change both together.
#
# An update: the newest release on GitHub (no pre-release, never an older one; a new major version is only
# reported), its archive checked against the release's checksum file, the NEW program's own check of
# /etc/frp/frps.toml, and only then the swap and a restart of the service. frps must come up, listen on bindPort and,
# if an frpc was connected before, have one of those back within two minutes. Otherwise the old program comes back,
# the run fails (journalctl -u smp-frps-update), and that version is not tried again by itself.
#
# Test hooks: SMP_FRP_API, SMP_FRP_DOWNLOAD (URLs), SMP_FRPS_BIN, SMP_FRPS_CONF, SMP_FRPS_SETTINGS, SMP_FRPS_STATE_DIR,
# SMP_FRPS_SBIN, SMP_SYSTEMD_DIR (paths), SMP_FRP_WAIT, SMP_FRP_POLL (seconds).
set -euo pipefail
# [A-Za-z0-9] in the checks below means ASCII only: in a UTF-8 locale bash's ranges also take é, ａ or ٣.
unset LC_ALL; export LC_COLLATE=C

say()  { printf '%s\n' "$*"; }
warn() { printf '%s\n' "$*" >&2; }
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }

# ------------------------------------------------------------------ which release (also used by tools/frpc-update.sh)
FRP_API=${SMP_FRP_API:-https://api.github.com/repos/fatedier/frp/releases?per_page=30}
FRP_DOWNLOAD=${SMP_FRP_DOWNLOAD:-https://github.com/fatedier/frp/releases/download}
FRP_WAIT=${SMP_FRP_WAIT:-120}  # how long a new version may take to connect
FRP_POLL=${SMP_FRP_POLL:-3}

frp_is_version() { [[ $1 =~ ^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$ ]]; }
frp_newer() { [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -n 1)" = "$1" ]; }  # frp_newer A B: A is newer than B
frp_min_age() {  # frp_min_age VALUE NAME -> the days (default 3); dies for anything but a whole number
    local v=${1:-3}
    [[ $v =~ ^[0-9]{1,3}$ ]] || die "$2 is \"$v\": use a whole number of days from 0 (no wait) to 999"
    printf '%s' "$((10#$v))"
}
# frp_releases DAYS: the versions (X.Y.Z, oldest first) released at least DAYS days ago, without drafts and pre-releases.
# JSON read with grep and awk (no jq on hosts). A quote inside a release's text is \" there, so text never matches.
frp_releases() {
    local body before all
    body=$(curl -fsSL --proto '=https,file' --connect-timeout 10 --max-time 60 --max-filesize 10000000 -A smp-frp-update \
        -H 'Accept: application/vnd.github+json' "$FRP_API") || { warn "can't read frp's releases from GitHub (see above)" >&2; return 1; }
    before=$(date -u -d "@$(($(date +%s) - $1 * 86400))" +%Y-%m-%dT%H:%M:%SZ)
    all=$(grep -oE '"(tag_name|draft|prerelease|published_at)"[[:space:]]*:[[:space:]]*("[^"]*"|true|false)' <<<"$body" \
        | sed -E 's/^"([a-z_]+)"[[:space:]]*:[[:space:]]*"?([^"]*)"?$/\1 \2/' \
        | awk 'function out() { if (tag ~ /^v[0-9]+\.[0-9]+\.[0-9]+$/ && draft == "false" && pre == "false" && at != "") print substr(tag, 2), at }
               $1 == "tag_name" { out(); tag = $2; draft = pre = at = "" }
               $1 == "draft" { draft = $2 }
               $1 == "prerelease" { pre = $2 }
               $1 == "published_at" { at = $2 }
               END { out() }') || true
    [ -n "$all" ] || { warn "GitHub's answer lists no frp release" >&2; return 1; }
    awk -v before="$before" '$2 <= before { print $1 }' <<<"$all" | sort -V
}
# frp_choose INSTALLED DAYS FAILED WANTED: sets FRP_PICK to the version to install ("": none) and says why not.
# INSTALLED "" = none yet; FAILED = a version that was rolled back; WANTED = --version.
frp_choose() {
    local installed=$1 days=$2 failed=$3 wanted=$4 major list newest other
    FRP_PICK=""
    if [ -n "$wanted" ]; then
        frp_is_version "$wanted" || die "--version needs a version like 0.72.1"
        if [ "$wanted" = "$installed" ]; then say "frp $installed is installed already"; return 0; fi
        [ -z "$installed" ] || frp_newer "$wanted" "$installed" || die "frp $wanted is older than the installed $installed"
        FRP_PICK=$wanted
        return 0
    fi
    list=$(frp_releases "$days") || exit 1
    major=${installed%%.*}
    major=${major:-0}
    newest=$(grep "^$major\." <<<"$list" | tail -n 1 || true)
    other=$(tail -n 1 <<<"$list")
    if [ -n "$other" ] && [ "${other%%.*}" -gt "$major" ]; then
        say "frp $other is out: a new major version, which may need changes here and on the other side, so it is not installed by itself (--version $other does)"
    fi
    if [ -z "$newest" ]; then
        say "no frp $major.x release is at least $days days old"
    elif [ -n "$installed" ] && ! frp_newer "$newest" "$installed"; then
        say "frp $installed is up to date (releases at least $days days old)"
    elif [ -n "$failed" ] && ! frp_newer "$newest" "$failed"; then
        say "frp $installed stays: $failed did not work here and was rolled back. The next release is tried again (or: --now)"
    else
        FRP_PICK=$newest
    fi
}

# ------------------------------------------------------------------ frps on this VPS
BIN=${SMP_FRPS_BIN:-/usr/local/bin/frps}
CONF=${SMP_FRPS_CONF:-/etc/frp/frps.toml}
SETTINGS=${SMP_FRPS_SETTINGS:-/etc/frp/update.env}
STATE_DIR=${SMP_FRPS_STATE_DIR:-/var/lib/smp-frps-update}
SBIN=${SMP_FRPS_SBIN:-/usr/local/sbin/smp-frps-update}
SERVICE=frps
UNIT=smp-frps-update

frps_setting() { [ ! -f "$SETTINGS" ] || sed -n "s/^$1=//p" "$SETTINGS" | tail -n 1 | tr -d ' \t\r'; }
frps_version() {  # frps_version PROGRAM -> its version, or nothing
    local v
    v=$("$1" --version 2>/dev/null </dev/null | head -n 1) || true
    ! frp_is_version "$v" || printf '%s' "$v"
}
frps_port() { local p; p=$(sed -n 's/^[[:space:]]*bindPort[[:space:]]*=[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$CONF" 2>/dev/null | head -n 1); printf '%s' "${p:-7000}"; }
# The connections to bindPort now, as address:port, one per line.
frps_peers() { ss -Htn state established "sport = :$1" 2>/dev/null | awk '{ print $NF }' | sort -u; }
without_port() { sed 's/:[0-9]*$//' | sort -u; }
# frps_clients PORT: the addresses of the frpcs that are logged in. frps closes a connection that doesn't log in within
# 10 seconds, so what is still there after 12 is an frpc and not a port scanner.
frps_clients() {
    local first
    first=$(frps_peers "$1")
    [ -n "$first" ] || return 0
    for _ in 1 2 3 4; do sleep "$FRP_POLL"; done
    comm -12 <(printf '%s\n' "$first") <(frps_peers "$1") | without_port
}
# frps_works PORT PEERS: wait until the service runs and listens, and one of PEERS (if any) is back and stays
# (three looks in a row: an frpc that is refused connects and goes away again).
frps_works() {
    local port=$1 peers=$2 end up=0
    end=$(($(date +%s) + FRP_WAIT))
    while :; do
        if systemctl is-active --quiet "$SERVICE" && [ -n "$(ss -Hltn "sport = :$port" 2>/dev/null)" ] \
            && { [ -z "$peers" ] || grep -qxF -f <(printf '%s\n' "$peers") <<<"$(frps_peers "$port" | without_port)"; }; then
            up=$((up + 1))
            [ $up -lt 3 ] || return 0
        else
            up=0
        fi
        [ "$(date +%s)" -lt "$end" ] || return 1
        sleep "$FRP_POLL"
    done
}

TMP_DIR="" NEW_BIN=""
cleanup() { [ -z "$TMP_DIR" ] || rm -rf -- "$TMP_DIR"; [ -z "$NEW_BIN" ] || rm -f -- "$NEW_BIN"; }

# fetch_frps VERSION: the checked program as $NEW_BIN, next to the installed one (same file system: the swap is one
# rename; and /tmp may forbid running programs).
fetch_frps() {
    local v=$1 arch name want
    case $(uname -m) in
        x86_64 | amd64) arch=amd64 ;;
        aarch64 | arm64) arch=arm64 ;;
        *) die "no automatic updates on this processor ($(uname -m)): only amd64 and arm64" ;;
    esac
    name=frp_${v}_linux_$arch
    TMP_DIR=$(mktemp -d)
    say "downloading $name.tar.gz ..."
    get() { curl -fsSL --proto '=https,file' --connect-timeout 10 --max-time 600 -A smp-frp-update -o "$TMP_DIR/$1" "$FRP_DOWNLOAD/v$v/$2"; }
    if ! get frp.tar.gz "$name.tar.gz" || ! get sums frp_sha256_checksums.txt; then
        die "downloading frp $v failed (see above); nothing was changed"
    fi
    want=$(awk -v f="$name.tar.gz" '$2 == f || $2 == "*" f { print $1; exit }' "$TMP_DIR/sums")
    [[ $want =~ ^[0-9a-f]{64}$ ]] || die "the checksum file of frp $v doesn't list $name.tar.gz; nothing was changed"
    [ "$(sha256sum <"$TMP_DIR/frp.tar.gz" | cut -d' ' -f1)" = "$want" ] || die "the download of frp $v does not match its checksum; nothing was changed"
    NEW_BIN=$(mktemp "$(dirname "$BIN")/.frps.XXXXXX")
    tar -xzOf "$TMP_DIR/frp.tar.gz" "$name/frps" >"$NEW_BIN" || die "the archive of frp $v has no frps; nothing was changed"
    chmod 0755 "$NEW_BIN"
    [ "$(frps_version "$NEW_BIN")" = "$v" ] || die "the downloaded frps doesn't run here or isn't version $v; nothing was changed"
}

run_update() {  # run_update CHECK NOW WANTED
    local check=$1 now=$2 wanted=$3 installed="" failed="" days port peers
    days=$(frp_min_age "$(frps_setting SMP_FRPS_UPDATE_MIN_AGE_DAYS)" "SMP_FRPS_UPDATE_MIN_AGE_DAYS in $SETTINGS")
    if [ -e "$BIN" ]; then
        installed=$(frps_version "$BIN")
        [ -n "$installed" ] || die "$BIN --version doesn't answer with a version"
    fi
    failed=$(cat "$STATE_DIR/failed" 2>/dev/null) || true
    if [ "$now" = yes ]; then days=0 failed=""; fi
    if [ "$check" = no ]; then
        [ -w "$(dirname "$BIN")" ] && mkdir -p "$STATE_DIR" 2>/dev/null && [ -w "$STATE_DIR" ] || die "run this as root (sudo)"
        exec 9>>"$STATE_DIR/lock"
        flock -n 9 || { say "another update is running"; return 0; }
    fi
    frp_choose "$installed" "$days" "$failed" "$wanted"
    [ -n "$FRP_PICK" ] || return 0
    if [ "$check" = yes ]; then say "a run would update frps: ${installed:-not installed} -> $FRP_PICK"; return 0; fi

    trap cleanup EXIT
    fetch_frps "$FRP_PICK"
    if [ -z "$installed" ]; then
        mv -f -- "$NEW_BIN" "$BIN"
        say "frps $FRP_PICK installed as $BIN"
        return 0
    fi
    "$NEW_BIN" verify -c "$CONF" </dev/null || die "frps $FRP_PICK does not accept $CONF (see above). frps $installed keeps running; read the release notes of frp $FRP_PICK"
    command -v ss >/dev/null 2>&1 || die "ss is missing (package iproute2): without it nobody can tell whether the new frps works; nothing was changed"
    if ! systemctl is-active --quiet "$SERVICE"; then
        cp -pf -- "$BIN" "$BIN.previous"
        mv -f -- "$NEW_BIN" "$BIN"
        say "frps $installed -> $FRP_PICK (the service $SERVICE was not running and was not started)"
        return 0
    fi
    port=$(frps_port)
    peers=$(frps_clients "$port")
    cp -pf -- "$BIN" "$BIN.previous"
    mv -f -- "$NEW_BIN" "$BIN"
    say "restarting $SERVICE with frps $FRP_PICK (the public route is down for a few seconds)"
    if systemctl restart "$SERVICE" && frps_works "$port" "$peers"; then
        rm -f -- "$STATE_DIR/failed"
        if [ -n "$peers" ]; then say "frps $installed -> $FRP_PICK: it runs, and frpc is connected again"
        else say "frps $installed -> $FRP_PICK: it runs (no frpc was connected before, so that could not be checked)"; fi
        return 0
    fi
    warn "frps $FRP_PICK did not come up with its frpc connected within ${FRP_WAIT} s: going back to $installed"
    printf '%s\n' "$FRP_PICK" >"$STATE_DIR/failed"
    cp -pf -- "$BIN.previous" "$BIN.back" && mv -f -- "$BIN.back" "$BIN"
    systemctl restart "$SERVICE" || true
    frps_works "$port" "$peers" || die "frps $installed is back, but it does not work either: look at journalctl -u $SERVICE"
    die "frps $installed is back and works. frp $FRP_PICK is not tried again by itself (--now does); journalctl -u $SERVICE says why it failed"
}

# ------------------------------------------------------------------ the schedule
systemd_dir() { printf '%s' "${SMP_SYSTEMD_DIR:-/etc/systemd/system}"; }
install_timer() {
    local d self=${BASH_SOURCE[0]}
    d=$(systemd_dir)
    command -v systemctl >/dev/null 2>&1 || die "this host has no systemd: run $self every night from your own scheduler"
    [ -w "$d" ] || die "can't write to $d: run this as root (sudo)"
    frp_min_age "$(frps_setting SMP_FRPS_UPDATE_MIN_AGE_DAYS)" "SMP_FRPS_UPDATE_MIN_AGE_DAYS in $SETTINGS" >/dev/null
    [ "$self" -ef "$SBIN" ] || install -m 0755 -- "$self" "$SBIN" || die "can't write $SBIN"
    if [ ! -e "$SETTINGS" ]; then
        mkdir -p "$(dirname "$SETTINGS")"
        (
            umask 022
            cat >"$SETTINGS" <<EOF
# Settings of $SBIN, read at every run.
# How many days old an frp release must be before it is installed (a whole number; 0: no wait). The school's side is
# SMP_FRPC_UPDATE_MIN_AGE_DAYS in SMP's .env: change both together, so frps and frpc stay on the same version.
SMP_FRPS_UPDATE_MIN_AGE_DAYS=3
EOF
        ) || die "can't write $SETTINGS"
    fi
    (
        umask 022
        cat >"$d/$UNIT.service" <<EOF
# Written by frps-update.sh --install-timer; removed by --remove-timer.
[Unit]
Description=Update frps to the newest frp release
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=$SBIN run
TimeoutStartSec=30min
EOF
        cat >"$d/$UNIT.timer" <<EOF
# Written by frps-update.sh --install-timer; removed by --remove-timer.
[Unit]
Description=Update frps to the newest frp release, every night

[Timer]
OnCalendar=*-*-* 03:00:00
RandomizedDelaySec=15min
Persistent=true

[Install]
WantedBy=timers.target
EOF
    ) || die "can't write the timer files in $d"
    systemctl daemon-reload
    systemctl enable "$UNIT.timer" >/dev/null 2>&1 || die "can't enable $UNIT.timer"
    systemctl restart "$UNIT.timer" || die "can't start $UNIT.timer"
    say "frps updates itself every night at about 3:00 (systemd: $UNIT.timer; journalctl -u $UNIT). Settings: $SETTINGS"
}
remove_timer() {
    local d f
    d=$(systemd_dir)
    if [ ! -e "$d/$UNIT.timer" ] && [ ! -e "$d/$UNIT.service" ]; then say "no automatic frps updates were installed"; return 0; fi
    systemctl disable --now "$UNIT.timer" >/dev/null 2>&1 || true
    for f in "$d/$UNIT.timer" "$d/$UNIT.service"; do rm -f -- "$f" || die "can't remove $f (run as root)"; done
    systemctl daemon-reload || true
    say "automatic frps updates removed. frps itself, $SBIN and $SETTINGS stay"
}

usage() { sed -n '/^# Keeps frps/,/^# Test hooks/p' "${BASH_SOURCE[0]}" | sed '$d; s/^# \{0,1\}//'; }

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
            -h | --help) usage; exit 0 ;;
            *) die "unknown option: $1 (see --help)" ;;
        esac
        shift
    done
    case $action in
        run) run_update "$check" "$now" "$wanted" ;;
        install) install_timer ;;
        remove) remove_timer ;;
    esac
}

# Sourced (tools/frpc-update.sh and the tests do that): only the helpers above are wanted.
if [ "${BASH_SOURCE[0]}" != "$0" ]; then return 0; fi
main "$@"
