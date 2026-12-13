#!/usr/bin/env bash
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# Scheduled backups of SMP: the database and, when it is set up, the Samba domain controller.
# Run it from anywhere; it works in the install folder (the parent of tools/).
#
#   tools/backup.sh [run]           makes backups/scheduled/<YYYYmmdd-HHMMSS>/ with
#                                   database.smpbackup (+ domain.smpbackup with the domain
#                                   controller, + domain-<slug>.smpbackup for each running
#                                   unit's domain controller when several schools share the stack,
#                                   docs/hosting.md; a stopped one is warned about and left out): the same encrypted, read-back-checked files
#                                   ./upgrade.sh makes (tools/db-backup.sh), plus the installed
#                                   version and the database revision. After a successful run it
#                                   deletes scheduled backups older than SMP_BACKUP_KEEP_DAYS,
#                                   but never the newest one, never upgrade backups
#                                   (backups/<time>-from-*), and never backups of another database
#                                   server (db-cluster: ones copied here after a rebuild keep their
#                                   old dates; delete them by hand). Exits non-zero, with the reason on
#                                   stderr (the journal), when anything failed.
#                                   With SMP_BACKUP_REMOTE set it then copies them to that rclone remote
#                                   and deletes the copies there older than SMP_BACKUP_REMOTE_KEEP_DAYS (below).
#                                   Every run (and --install-timer, for the interval) also tells the server how it went
#                                   (smp backup report): the administrators' home page card. Best effort: that never
#                                   changes the exit code.
#   tools/backup.sh --list          the scheduled backups
#   tools/backup.sh --restore DIR [--yes]
#                                   puts one scheduled backup back (the database, and the domain
#                                   controllers the backup has). Everything done since is lost;
#                                   the replaced database stays as smp_before_restore. A domain
#                                   controller dc-restore would refuse (a second one) is found before
#                                   anything is stopped: it asks whether to restore only the
#                                   database (with --yes it stops). Only for a
#                                   backup of the version that is installed now: for an older one
#                                   use ./upgrade.sh --rollback.
#   tools/backup.sh --remote-config makes/edits the rclone config (secrets/rclone/rclone.conf: the remote's name
#                                   and login) with rclone's own questions; --remote-test checks the remote works
#                                   (writable); --remote-list lists the backups on it; --remote-fetch <time> copies
#                                   one back into backups/scheduled/ for --restore.
#   tools/backup.sh --install-timer installs (or refreshes) the schedule from .env; --remove-timer
#                                   removes it. Needs root. ./install.sh does the first, ./uninstall.sh
#                                   the second.
#
# Settings in .env (./install.sh asks on a new install; without them: daily, 14 days):
#   SMP_BACKUP_INTERVAL=off|hourly|daily|weekly     SMP_BACKUP_KEEP_DAYS=<days, at least 1>
# After editing them run ./install.sh (or tools/backup.sh --install-timer) to apply the interval.
# The copy off the server (rclone, from the pinned rclone/rclone image: nothing is installed on the host):
#   SMP_BACKUP_REMOTE=<rclone remote>:<folder>   e.g. b2:my-bucket/smp; empty (default): no copy
#   SMP_BACKUP_REMOTE_KEEP_DAYS=<days, at least 1>   default: SMP_BACKUP_KEEP_DAYS
# Only the encrypted *.smpbackup files and the one-line files installed-version, db-revision and db-cluster (the SMP
# version, the database revision, the database server's identity: no secrets) leave the server, and only those are ever deleted there: use a
# folder meant for SMP backups. A failed copy never touches the local backup: it is reported on stderr, the run
# exits 1, and the next run copies what is missing (rclone copy is idempotent).
#
# One backup at a time: `run`, `--restore` and ./upgrade.sh share the lock backups/.lock (its holder writes
# what it is into the file). A scheduled run that finds it taken (another backup, or an upgrade) says so and
# exits 0: the next run catches up.
# The schedule is a systemd timer (smp-backup-<folder>-<hash>.timer, Persistent: a run missed while
# the server was off happens at the next boot), or, without systemd, a file in /etc/cron.d with the
# same name; without either it says so. Several installs on one host get separate names.
# Test hooks: SMP_RCLONE_DOCKER_ARGS (more `docker run` arguments for rclone, e.g. -v for a local remote), SMP_SYSTEMD_DIR, SMP_CRON_DIR (where the files go), SMP_BACKUP_NO_SYSTEMCTL=1 (no
# systemctl calls), SMP_BACKUP_SCHEDULER=systemd|cron|none (instead of detecting).
set -euo pipefail

if [ -t 1 ]; then B=$'\e[1m' R=$'\e[31m' Y=$'\e[33m' N=$'\e[0m'; else B="" R="" Y="" N=""; fi
say()  { printf '%s\n' "$*"; }
step() { printf '\n%s==> %s%s\n' "$B" "$*" "$N"; }
warn() { printf '%s%s%s\n' "$Y" "$*" "$N"; }
die()  { LAST_ERROR=$*; printf '%serror:%s %s\n' "$R" "$N" "$*" >&2; exit 1; }
yesno() {  # yesno "question" y|n   -> exit status 0 for yes
    local reply="" hint="y/N"
    [ "$2" = y ] && hint="Y/n"
    read -r -p "$1 [$hint]: " reply || true
    reply=${reply:-$2}
    [[ $reply =~ ^[Yy] ]]
}
env_get() { sed -n "s/^$1=//p" .env | tail -n 1; }  # never `source` .env

# What a run did goes to the server (smp backup report, a one-off server container) for the administrators' home
# page card: best effort, it never changes a run's exit code. SMP_BACKUP_NO_REPORT=1 (tests): not at all.
LAST_ERROR="" BACKUP_DONE=no REMOTE_STATE=off
report_to_server() {  # report_to_server ARGS...
    [ -z "${SMP_BACKUP_NO_REPORT:-}" ] || return 0
    docker compose run --rm --no-deps -T server smp backup report "$@" </dev/null >/dev/null ||
        warn "can't tell SMP how the backup went (the home page card): $* (see above)"
    return 0
}
report_interval() {  # the configured interval only (--install-timer): "off" is told too, a card needs to know it was chosen
    [ -f .env ] && command -v docker >/dev/null 2>&1 || return 0
    report_to_server --interval="$1" 2>/dev/null || true
}
report_outcome() {  # the EXIT trap of a run: report_outcome EXIT_STATUS
    local rc=$1 interval args
    interval=$(backup_interval 2>/dev/null) || interval=""
    args=()
    [ -z "$interval" ] || args=(--interval="$interval")
    if [ "$BACKUP_DONE" = yes ]; then  # the backup itself is made and kept; what failed after it is the copy (or the pruning)
        [ "$REMOTE_STATE" != pending ] || REMOTE_STATE=failed
        report_to_server ${args[@]+"${args[@]}"} --result=ok --remote="$REMOTE_STATE" --message="${LAST_ERROR:-}"
    elif [ "$rc" != 0 ]; then
        report_to_server ${args[@]+"${args[@]}"} --result=failed --message="${LAST_ERROR:-stopped before it finished (see the journal: journalctl -u 'smp-backup-*')}"
    fi
}

# ------------------------------------------------------------------ settings and names
backup_interval() {  # the SMP_BACKUP_INTERVAL setting (default daily); dies for an unknown value
    local v
    v=$(env_get SMP_BACKUP_INTERVAL)
    v=${v:-daily}
    case $v in off | hourly | daily | weekly) printf '%s' "$v" ;; *) die "SMP_BACKUP_INTERVAL in .env is \"$v\": use off, hourly, daily or weekly" ;; esac
}
backup_keep_days() {  # the SMP_BACKUP_KEEP_DAYS setting (default 14); dies for anything but a whole number >= 1
    local v
    v=$(env_get SMP_BACKUP_KEEP_DAYS)
    v=${v:-14}
    [[ $v =~ ^[1-9][0-9]{0,3}$ ]] || die "SMP_BACKUP_KEEP_DAYS in .env is \"$v\": use a whole number of days, 1 or more"
    printf '%s' "$v"
}
backup_remote() {  # the SMP_BACKUP_REMOTE setting, "" when off; dies unless it is <remote name>:<folder or bucket>
    local v
    v=$(env_get SMP_BACKUP_REMOTE)
    v=${v%/}
    [ -z "$v" ] || [[ $v =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*:.+$ ]] || die "SMP_BACKUP_REMOTE in .env is \"$v\": use <rclone remote>:<folder>, e.g. b2:my-bucket/smp (tools/backup.sh --remote-config makes the remote)"
    printf '%s' "$v"
}
backup_remote_keep_days() {  # SMP_BACKUP_REMOTE_KEEP_DAYS, default: the local one
    local v
    v=$(env_get SMP_BACKUP_REMOTE_KEEP_DAYS)
    [ -n "$v" ] || { backup_keep_days; return; }
    [[ $v =~ ^[1-9][0-9]{0,3}$ ]] || die "SMP_BACKUP_REMOTE_KEEP_DAYS in .env is \"$v\": use a whole number of days, 1 or more"
    printf '%s' "$v"
}
# backup_unit_name FOLDER -> smp-backup-<readable part of the path>-<8 hex of its hash>: one name per install
# folder, made from the path alone (./uninstall.sh needs it without .env), using only letters, digits and
# "-" so it is also a valid /etc/cron.d file name (run-parts ignores names with a dot).
backup_unit_name() {
    local slug
    slug=$(printf '%s' "${1#/}" | tr -c 'A-Za-z0-9' '-' | tr -s '-')
    slug=${slug:0:30}
    slug=${slug%-}
    printf 'smp-backup-%s-%s' "$slug" "$(printf '%s' "$1" | sha256sum | cut -c1-8)"
}

# ------------------------------------------------------------------ the schedule
systemd_dir() { printf '%s' "${SMP_SYSTEMD_DIR:-/etc/systemd/system}"; }
cron_dir() { printf '%s' "${SMP_CRON_DIR:-/etc/cron.d}"; }
ctl() { [ -n "${SMP_BACKUP_NO_SYSTEMCTL:-}" ] || systemctl "$@"; }
scheduler() {  # systemd, cron or none
    case ${SMP_BACKUP_SCHEDULER:-} in systemd | cron | none) printf '%s' "$SMP_BACKUP_SCHEDULER"; return ;; esac
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then printf systemd
    elif [ -d "$(cron_dir)" ]; then printf cron
    else printf none; fi
}

# Both return 0 when they removed something.
remove_systemd_units() {  # remove_systemd_units NAME
    local d f
    d=$(systemd_dir)
    [ -e "$d/$1.timer" ] || [ -e "$d/$1.service" ] || return 1
    ctl disable --now "$1.timer" >/dev/null 2>&1 || true
    for f in "$d/$1.timer" "$d/$1.service"; do
        rm -f -- "$f" || die "can't remove $f (run as root)"
    done
    ctl daemon-reload || true
}
remove_cron_file() {  # remove_cron_file NAME
    local f
    f=$(cron_dir)/$1
    [ -e "$f" ] || return 1
    rm -f -- "$f" || die "can't remove $f (run as root)"
}

remove_timer() {
    local name gone=no
    name=$(backup_unit_name "$here")
    if remove_systemd_units "$name"; then gone=yes; fi
    if remove_cron_file "$name"; then gone=yes; fi
    if [ $gone = yes ]; then say "scheduled backups removed ($name)"; else say "no scheduled backups were installed ($name)"; fi
}

install_timer() {
    local interval keep name kind d h cal delay
    [ -f .env ] || die "no .env in $here"
    interval=$(backup_interval)
    keep=$(backup_keep_days)
    name=$(backup_unit_name "$here")
    report_interval "$interval"  # (a best-effort note for the home page card)
    if [ "$interval" = off ]; then
        remove_timer
        say "SMP_BACKUP_INTERVAL=off: scheduled backups are off (tools/backup.sh run still makes one by hand)"
        return 0
    fi
    # The folder goes into a unit / cron line: only plain characters, so no quoting rules to get wrong.
    case $here in *[!A-Za-z0-9_./+@:,=-]*) die "can't schedule backups for $here: its path has spaces or special characters" ;; esac
    kind=$(scheduler)
    h=$(printf '%s' "$here" | sha256sum | cut -c1-8)  # spreads installs (and hosts) over the hour / night
    case $kind in
        systemd)
            case $interval in hourly) cal=hourly delay=5min ;; daily) cal=daily delay=30min ;; *) cal=weekly delay=30min ;; esac
            d=$(systemd_dir)
            mkdir -p "$d" 2>/dev/null && [ -w "$d" ] || die "can't write to $d: run this as root (sudo)"
            (
                umask 022
                cat >"$d/$name.service" <<EOF
# Written by tools/backup.sh --install-timer; removed by --remove-timer and ./uninstall.sh.
[Unit]
Description=SMP scheduled backup ($here)

[Service]
Type=oneshot
WorkingDirectory=$here
ExecStart=$here/tools/backup.sh run
TimeoutStartSec=infinity
Nice=10
EOF
                cat >"$d/$name.timer" <<EOF
# Written by tools/backup.sh --install-timer; removed by --remove-timer and ./uninstall.sh.
[Unit]
Description=SMP scheduled backup, $interval ($here)

[Timer]
OnCalendar=$cal
RandomizedDelaySec=$delay
Persistent=true

[Install]
WantedBy=timers.target
EOF
            ) || die "can't write the timer files in $d"
            remove_cron_file "$name" || true  # (left from a host without systemd)
            ctl daemon-reload
            ctl enable "$name.timer" >/dev/null 2>&1 || die "can't enable $name.timer"
            ctl restart "$name.timer" || die "can't start $name.timer"
            say "scheduled backups: $interval, kept $keep days (systemd: $name.timer; journalctl -u $name.service)"
            ;;
        cron)
            d=$(cron_dir)
            [ -d "$d" ] && [ -w "$d" ] || die "can't write to $d: run this as root (sudo)"
            case $interval in
                hourly) cal="$((16#${h:0:2} % 60)) * * * *" ;;
                daily) cal="$((16#${h:0:2} % 60)) $((16#${h:2:2} % 4 + 1)) * * *" ;;
                *) cal="$((16#${h:0:2} % 60)) $((16#${h:2:2} % 4 + 1)) * * $((16#${h:4:2} % 7))" ;;
            esac
            (
                umask 022
                cat >"$d/$name" <<EOF
# Written by tools/backup.sh --install-timer; removed by --remove-timer and ./uninstall.sh.
# SMP scheduled backup, $interval ($here). Output goes to the system log (tag $name).
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
$cal root $here/tools/backup.sh run 2>&1 | logger -t $name
EOF
            ) || die "can't write $d/$name"
            remove_systemd_units "$name" || true
            say "scheduled backups: $interval, kept $keep days (cron: $d/$name; the log: logger tag $name)"
            ;;
        *)
            warn "Scheduled backups are NOT installed: this host has neither systemd nor /etc/cron.d."
            warn "Run $here/tools/backup.sh run regularly from your own scheduler."
            return 1
            ;;
    esac
}

# ------------------------------------------------------------------ the copy off the server (rclone)
RCLONE_IMAGE=rclone/rclone:1.76.0
RCLONE_CONF_DIR=secrets/rclone  # a folder: rclone replaces its config file when it refreshes a token. Not in the backups: keep a copy away from this server, or run --remote-config again after a disk failure
# Only these leave the server (and only these are deleted there): the encrypted backups and two plain one-line files.
RCLONE_FILTER=(--filter '- /.*/**' --filter '+ /*/*.smpbackup' --filter '+ /*/installed-version' --filter '+ /*/db-revision' --filter '+ /*/db-cluster' --filter '- **')

rclone_run() {  # rclone_run ARGS...: rclone in its image, as the calling user; the config at /config/rclone, the backups at /data (read-only unless RCLONE_DATA_MODE=rw)
    local extra=() tty=()
    read -ra extra <<<"${SMP_RCLONE_DOCKER_ARGS:-}"
    [ ! -t 0 ] || tty=(-t)
    docker run --rm -i ${tty[@]+"${tty[@]}"} --user "$(id -u):$(id -g)" -e HOME=/tmp -e RCLONE_CONFIG=/config/rclone/rclone.conf \
        -v "$here/$RCLONE_CONF_DIR:/config/rclone" -v "$here/$SCHEDULED:/data:${RCLONE_DATA_MODE:-ro}" \
        ${extra[@]+"${extra[@]}"} "$RCLONE_IMAGE" "$@"
}

remote_ready() {  # remote_ready -> sets $remote; dies unless a remote, its config and docker are there
    [ -f .env ] || die "no .env in $here"
    remote=$(backup_remote)
    [ -n "$remote" ] || die "SMP_BACKUP_REMOTE is not set in .env (see: tools/backup.sh --help)"
    [ -f "$RCLONE_CONF_DIR/rclone.conf" ] || die "no rclone config ($RCLONE_CONF_DIR/rclone.conf): run tools/backup.sh --remote-config"
    command -v docker >/dev/null || die "docker is not installed"
    docker info </dev/null >/dev/null 2>&1 || die "can't talk to the docker daemon (is it running?)"
    mkdir -p "$SCHEDULED"
}

remote_push() {  # the copy after a scheduled backup; returns 1 when it failed (the backup is not touched)
    local remote keep
    remote=$(backup_remote)
    [ -n "$remote" ] || { REMOTE_STATE=off; return 0; }
    REMOTE_STATE=pending
    keep=$(backup_remote_keep_days)
    exec 9>&-  # an upload can take long: let an upgrade, which waits for the lock, go on
    if (remote_ready) && rclone_run copy /data "$remote" "${RCLONE_FILTER[@]}" --max-age "${keep}d" -v --stats 0 \
        && rclone_run delete "$remote" "${RCLONE_FILTER[@]}" --min-age "${keep}d" -v --stats 0 \
        && rclone_run rmdirs "$remote" --leave-root </dev/null; then
        say "copied to $remote (kept there $keep days)"
        REMOTE_STATE=ok
    else
        LAST_ERROR="the copy to $remote failed"
        printf '%serror:%s the copy to %s failed (see above). The backup is kept here; the next run tries again. Check it with: tools/backup.sh --remote-test\n' "$R" "$N" "$remote" >&2
        return 1
    fi
}

remote_test() {
    local remote keep got
    remote_ready
    keep=$(backup_remote_keep_days)
    step "Testing $remote"
    printf 'smp remote test\n' | rclone_run rcat "$remote/.smp-remote-test" || die "can't write to $remote (see above)"
    got=$(rclone_run cat "$remote/.smp-remote-test" </dev/null) || die "wrote to $remote, but can't read it back (see above)"
    [ "$got" = "smp remote test" ] || die "read back something else from $remote"
    rclone_run deletefile "$remote/.smp-remote-test" </dev/null || warn "can't delete the test file $remote/.smp-remote-test (see above): the scheduled copies would not delete old ones either"
    say "$remote works: it can be written, read and deleted from. Backups there: $(rclone_run lsf --dirs-only "$remote" </dev/null | wc -l), kept $keep days"
}

remote_list() {
    local remote
    remote_ready
    rclone_run lsf --dirs-only "$remote" </dev/null
}

remote_fetch() {  # remote_fetch TIME: <remote>/TIME -> backups/scheduled/TIME (then: tools/backup.sh --restore backups/scheduled/TIME)
    local remote name=${1%/}
    is_backup_dir_name "$name" || die "$1 is not a backup name like 20260101-030000 (see: tools/backup.sh --remote-list)"
    remote_ready
    [ ! -e "$SCHEDULED/$name" ] || die "$SCHEDULED/$name exists already"
    rm -rf -- "${SCHEDULED:?}/.$name.part"
    RCLONE_DATA_MODE=rw rclone_run copy "$remote/$name" "/data/.$name.part" </dev/null || die "the download failed (see above)"
    [ -s "$SCHEDULED/.$name.part/database.smpbackup" ] || die "$remote/$name has no database.smpbackup"
    chmod -R go-rwx -- "$SCHEDULED/.$name.part"
    mv -- "$SCHEDULED/.$name.part" "$SCHEDULED/$name"
    say "fetched $SCHEDULED/$name; restore it with: tools/backup.sh --restore $SCHEDULED/$name"
}

remote_config() {
    command -v docker >/dev/null || die "docker is not installed"
    docker info </dev/null >/dev/null 2>&1 || die "can't talk to the docker daemon (is it running?)"
    [ -t 0 ] || die "this asks questions: run it in a terminal"
    mkdir -p "$SCHEDULED" "$RCLONE_CONF_DIR"
    chmod 700 secrets "$RCLONE_CONF_DIR"
    say "rclone's own setup follows: n) New remote, give it a name, pick its type (b2, s3, sftp, drive, ...), answer, then q) Quit."
    rclone_run config || die "rclone config failed"
    chmod 600 "$RCLONE_CONF_DIR/rclone.conf" 2>/dev/null || true
    say "Next: set SMP_BACKUP_REMOTE=<remote name>:<folder> in .env, then run tools/backup.sh --remote-test"
}

# ------------------------------------------------------------------ the backups
SCHEDULED=backups/scheduled

is_backup_dir_name() { [[ $1 =~ ^[0-9]{8}-[0-9]{6}$ ]]; }

complete_backups() {  # the finished scheduled backups, oldest first (a half-made one is a hidden .part folder)
    local d
    for d in "$SCHEDULED"/[0-9]*/; do
        d=${d%/}
        if [ -d "$d" ] && is_backup_dir_name "${d##*/}" && [ -s "$d/database.smpbackup" ]; then printf '%s\n' "$d"; fi
    done
}

# The lock backups/.lock, kept on fd 9 until this script ends. upgrade.sh takes the same one. Its holder writes
# what it is into the file (upgrade.sh reads it: it waits for a backup, not for another upgrade).
take_lock() {  # take_lock WHAT; returns 1 when someone else holds it
    command -v flock >/dev/null 2>&1 || die "flock is missing (util-linux)"
    mkdir -p backups
    exec 9>>backups/.lock
    flock -n 9 || return 1
    printf '%s, pid %s, since %s\n' "$1" "$$" "$(date '+%Y-%m-%d %H:%M:%S')" >backups/.lock
}

# prune KEEP_DAYS: old scheduled backups, the newest finished one always kept. Only backups of the database server the
# newest one was made of (db-cluster): ones copied here from another server (a rebuilt one: their files keep their old
# dates) would otherwise go at the first run of the new install, before anyone restored them. Those stay until deleted
# by hand. A backup without db-cluster (made before it was recorded) goes by its age alone.
prune() {
    local keep=$1 d newest="" removed=0 cluster c other=0
    for d in "$SCHEDULED"/.*.part; do  # (we hold the lock: none of these is being made)
        [ ! -d "$d" ] || rm -rf -- "$d"
    done
    newest=$(complete_backups | tail -n 1)
    cluster=$(cat "$newest/db-cluster" 2>/dev/null || true)
    while IFS= read -r d; do
        [ -n "$d" ] && [ "$d" != "$newest" ] || continue
        c=$(cat "$d/db-cluster" 2>/dev/null || true)
        if [ -n "$c" ] && [ "$c" != "$cluster" ]; then
            other=$((other + 1))
            continue
        fi
        if [ -n "$(find "$d" -maxdepth 0 -mmin "+$((keep * 1440))")" ]; then
            rm -rf -- "$d"
            removed=$((removed + 1))
        fi
    done < <(complete_backups)
    [ $removed = 0 ] || say "$removed scheduled backup(s) older than $keep days removed"
    [ $other = 0 ] || say "$other scheduled backup(s) of another database server (copied here, e.g. to a rebuilt server) are kept: delete them by hand once they are not needed"
}

run_backup() {
    local keep ts dir installed dc_state=0 db_size dc_size="" unit_n="" start=$SECONDS  # (part is global: the EXIT trap reads it)
    trap 'rc=$?; [ -z "${part:-}" ] || rm -rf -- "$part"; report_outcome "$rc"' EXIT  # (a run that finds the lock taken exits 0 and reports nothing)
    [ -f .env ] || die "no .env in $here"
    keep=$(backup_keep_days)
    [ -n "$(env_get SMP_BACKUP_KEY)" ] || die "SMP_BACKUP_KEY is missing in .env (./install.sh --local creates one)"
    command -v docker >/dev/null || die "docker is not installed"
    docker info </dev/null >/dev/null 2>&1 || die "can't talk to the docker daemon (is it running?)"
    if ! take_lock "backup"; then
        say "another backup, or an upgrade, is running ($(head -n 1 backups/.lock 2>/dev/null || true)): no backup this time (the next scheduled run tries again)"
        return 0
    fi
    installed=$(sh tools/version.sh release) || die "can't read the installed version from Version.toml"
    mkdir -p "$SCHEDULED"
    ts=$(date +%Y%m%d-%H%M%S)
    part=$SCHEDULED/.$ts.part
    dir=$SCHEDULED/$ts
    [ ! -e "$dir" ] || die "$dir exists already"
    rm -rf -- "$part"
    mkdir "$part"
    # Whatever goes wrong, no half-made backup stays (the EXIT trap above; a killed run leaves a hidden .part folder: the next prune removes it).
    trap 'exit 1' INT TERM HUP

    # shellcheck source=tools/db-backup.sh
    source tools/db-backup.sh
    printf '%s\n' "$installed" >"$part/installed-version"
    smp_db_revision >"$part/db-revision" 2>/dev/null || rm -f "$part/db-revision"
    if ! smp_db_cluster >"$part/db-cluster" 2>/dev/null || [ ! -s "$part/db-cluster" ]; then rm -f "$part/db-cluster"; fi
    smp_db_backup "$part/database.smpbackup" || die "the database backup failed (see above); nothing was kept"
    db_size=$(du -h "$part/database.smpbackup" | cut -f1)
    smp_dc_enabled || dc_state=$?
    [ $dc_state != 2 ] || die "can't tell whether the domain controller is set up (see above); nothing was kept"
    if [ $dc_state = 0 ]; then
        smp_dc_backup "$part/domain.smpbackup" || die "the domain controller backup failed (see above); nothing was kept"
        dc_size=$(du -h "$part/domain.smpbackup" | cut -f1)
    fi
    # the units' domain controllers (several schools on one stack): one file each, named with the slug
    smp_dc_units_backup "$part" || die "a unit's domain controller backup failed (see above); nothing was kept"
    unit_n=$(find "$part" -maxdepth 1 -name 'domain-*.smpbackup' | wc -l)
    [ "$unit_n" != 0 ] || unit_n=""
    mv -- "$part" "$dir" || die "can't finish $dir"
    BACKUP_DONE=yes REMOTE_STATE=pending  # (until remote_push says otherwise)
    say "backup $dir: database $db_size${dc_size:+, domain $dc_size}${unit_n:+, $unit_n unit domain(s)}, SMP $installed, $((SECONDS - start)) s"
    prune "$keep"
    remote_push
}

unit_domain_note() {  # " + N unit domain(s)" when the backup in $1 has units' domain controllers, else nothing
    local n
    n=$(find "$1" -maxdepth 1 -name 'domain-*.smpbackup' | wc -l)
    [ "$n" = 0 ] || printf ' + %s unit domain(s)' "$n"
}

list_backups() {
    local d n any=no
    while IFS= read -r d; do
        [ -n "$d" ] || continue
        any=yes
        n=${d##*/}
        printf '%s  %s %s:%s  %6s  SMP %-8s %s\n' "$d" "${n:0:4}-${n:4:2}-${n:6:2}" "${n:9:2}" "${n:11:2}" \
            "$(du -sh "$d" | cut -f1)" "$(cat "$d/installed-version" 2>/dev/null || echo '?')" \
            "database$([ ! -f "$d/domain.smpbackup" ] || echo ' + domain')$(unit_domain_note "$d")"
    done < <(complete_backups)
    [ $any = yes ] || say "no scheduled backups in $SCHEDULED yet"
    return 0
}

restore_backup() {  # restore_backup DIR ASSUME_YES START_DIR
    local arg=$1 assume_yes=$2 start=$3 dir="" c installed current have_dc=no dc_here=no dc_state=0 unit_n units_failed=no
    for c in "$arg" "$start/$arg" "$here/$arg" "$SCHEDULED/$arg"; do
        if [ -d "$c" ]; then dir=$(cd "$c" && pwd -P); break; fi
    done
    [ -n "$dir" ] || die "no backup folder $arg (see: tools/backup.sh --list)"
    [ "$(dirname "$dir")" = "$here/$SCHEDULED" ] || die "$dir is not in $SCHEDULED (for an upgrade backup use ./upgrade.sh --rollback)"
    [ -s "$dir/database.smpbackup" ] && [ -s "$dir/installed-version" ] || die "$dir is not a complete scheduled backup"
    [ -f .env ] || die "no .env in $here"
    [ -n "$(env_get SMP_BACKUP_KEY)" ] || die "SMP_BACKUP_KEY is missing in .env: a backup only opens with the key it was made with"
    command -v docker >/dev/null || die "docker is not installed"
    docker info </dev/null >/dev/null 2>&1 || die "can't talk to the docker daemon (is it running?)"
    installed=$(cat "$dir/installed-version")
    current=$(sh tools/version.sh release) || die "can't read the installed version from Version.toml"
    [ "$installed" = "$current" ] || die "this backup is from SMP $installed, but SMP $current is installed. A restore only works within one version: for an older one, ./upgrade.sh --rollback goes back to the version before the last upgrade (files and database), and a newer one needs ./upgrade.sh first"
    take_lock "restore" || die "another backup, or an upgrade, is running ($(head -n 1 backups/.lock 2>/dev/null || true)): try again when it has finished"

    # shellcheck source=tools/db-backup.sh
    source tools/db-backup.sh
    [ ! -f "$dir/domain.smpbackup" ] || have_dc=yes
    unit_n=$(find "$dir" -maxdepth 1 -name 'domain-*.smpbackup' | wc -l)
    smp_dc_enabled || dc_state=$?
    [ $dc_state != 2 ] || die "can't read the docker compose configuration"
    [ $dc_state != 0 ] || dc_here=yes
    [ $have_dc = no ] || [ $dc_here = yes ] || die "the backup has a domain controller, but this install has none (SMP_AD_DOMAIN, COMPOSE_PROFILES in .env)"

    step "Restoring $dir"
    say "from:      $(sed -n 's/^\([0-9]\{4\}\)\([0-9]\{2\}\)\([0-9]\{2\}\)-\([0-9]\{2\}\)\([0-9]\{2\}\).*/\1-\2-\3 \4:\5/p' <<<"${dir##*/}"), SMP $installed"
    say "database:  back to the backup (the current one is kept as smp_before_restore until the next restore)"
    if [ $have_dc = yes ]; then
        say "domain:    the domain controller goes back to the backup too (what it replaces is kept inside its volume, see docs/domain-controller.md)"
    elif [ $dc_here = yes ]; then
        say "domain:    this backup has no domain controller backup: the domain controller is left as it is"
    fi
    if [ "$unit_n" != 0 ]; then
        say "units:     the domain controllers of $unit_n unit(s) go back too, each from its own file (domain-<slug>.smpbackup into samba-dc-<slug>); one that can't be restored is reported and the rest go on"
    fi
    warn "Everything done in SMP since then is lost: users, devices, settings, blocklist entries, the audit log."
    if [ "$assume_yes" = no ]; then
        yesno "Restore this backup now?" n || die "stopped; nothing was changed"
    fi

    step "Checking the backup"
    smp_db_verify "$dir/database.smpbackup" || die "nothing was changed"
    if [ $have_dc = yes ]; then smp_dc_verify "$dir/domain.smpbackup" || die "nothing was changed"; fi
    smp_dc_units_verify "$dir" || die "nothing was changed"
    say "it opens with this SMP_BACKUP_KEY"
    # What dc-restore would refuse (a second domain controller) is found now, while everything still runs.
    if [ $have_dc = yes ] && ! smp_dc_check "$dir/domain.smpbackup"; then
        warn "The domain controller can't go back to this backup (see above; with a second domain controller it never does:"
        warn "docs/domain-controller.md, \"Restore with two controllers\")."
        [ "$assume_yes" = no ] || die "stopped; nothing was changed (without --yes it asks whether to restore only the database)"
        yesno "Restore only the database, and leave the domain controller as it is?" n || die "stopped; nothing was changed"
        have_dc=no
    fi

    step "Restoring the database (SMP is offline until it is back up)"
    docker compose stop server </dev/null
    smp_db_restore "$dir/database.smpbackup" || die "restoring failed (see above); the server is stopped. Fix it and run this again"
    say "database restored"
    if [ $have_dc = yes ]; then
        step "Restoring the domain controller (it is offline until it is back up)"
        docker compose stop samba-dc </dev/null
        smp_dc_restore "$dir/domain.smpbackup" || die "restoring failed (see above); the domain controller is stopped. Fix it and run this again"
        say "domain controller restored"
    fi
    if [ "$unit_n" != 0 ]; then
        step "Restoring the units' domain controllers (each is offline until it is back up)"
        smp_dc_units_restore "$dir" || units_failed=yes  # reported above; the others went on
    fi
    step "Starting SMP"
    bash ./install.sh --local || die "SMP did not start (see above)"
    say "Restored. The database from before is kept as smp_before_restore (until the next restore)."
    [ $units_failed = no ] || { warn "Not every unit's domain controller was restored (see above): those are running as they were before this restore."; return 1; }
}

usage() {
    cat <<EOF
Usage: tools/backup.sh [run]                  make a backup now (what the schedule runs)
       tools/backup.sh --list                 the scheduled backups
       tools/backup.sh --restore DIR [--yes]  put a scheduled backup back
       tools/backup.sh --remote-config        set up the rclone remote for the copy off the server (SMP_BACKUP_REMOTE)
       tools/backup.sh --remote-test          check that the remote works (can be written to)
       tools/backup.sh --remote-list          the backups on the remote
       tools/backup.sh --remote-fetch TIME    copy one back from the remote into backups/scheduled/ (then --restore it)
       tools/backup.sh --install-timer        install / refresh the schedule from .env (needs root)
       tools/backup.sh --remove-timer         remove the schedule (needs root)

Backups go to backups/scheduled/<time>/, encrypted with SMP_BACKUP_KEY. Settings in .env:
SMP_BACKUP_INTERVAL (off, hourly, daily, weekly; default daily) and SMP_BACKUP_KEEP_DAYS
(default 14). The newest backup is always kept, and upgrade backups are never removed.
With SMP_BACKUP_REMOTE (an rclone remote like b2:my-bucket/smp) each backup is copied there too,
and SMP_BACKUP_REMOTE_KEEP_DAYS (default: the same as SMP_BACKUP_KEEP_DAYS) is how long it is kept there.
EOF
}

main() {
    local action=run restore_dir="" assume_yes=no start=$PWD
    while [ $# -gt 0 ]; do
        case $1 in
            run) action=run ;;
            --list) action=list ;;
            --remote-config) action=rconfig ;;
            --remote-test) action=rtest ;;
            --remote-list) action=rlist ;;
            --remote-fetch)
                [ $# -ge 2 ] && [ -n "$2" ] || die "--remote-fetch needs a backup name (see --remote-list)"
                action=rfetch restore_dir=$2
                shift
                ;;
            --install-timer) action=install ;;
            --remove-timer) action=remove ;;
            --restore)
                [ $# -ge 2 ] && [ -n "$2" ] || die "--restore needs a backup folder (see --list)"
                action=restore restore_dir=$2
                shift
                ;;
            --yes) assume_yes=yes ;;
            -h | --help) usage; exit 0 ;;
            *) die "unknown option: $1 (see --help)" ;;
        esac
        shift
    done
    here=$(cd "$(dirname "$0")/.." && pwd -P)
    cd "$here"
    [ -f docker-compose.yml ] || die "$here is not an SMP folder"
    umask 077  # the backups hold everything: readable by their owner only
    case $action in
        run) run_backup ;;
        list) list_backups ;;
        rconfig) remote_config ;;
        rtest) remote_test ;;
        rlist) remote_list ;;
        rfetch) remote_fetch "$restore_dir" ;;
        install) install_timer ;;
        remove) remove_timer ;;
        restore) restore_backup "$restore_dir" "$assume_yes" "$start" ;;
    esac
}

# Sourced (the tests do that): only the helpers above are wanted.
if [ -n "${BASH_SOURCE[0]:-}" ] && [ "${BASH_SOURCE[0]}" != "$0" ]; then return 0; fi
main "$@"
