#!/usr/bin/env bash
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# Scheduled backups of SMP: the database, the users' files (My files) and, when it is set up, the Samba domain controller.
# Run it from anywhere; it works in the install folder (the parent of tools/).
#
#   tools/backup.sh [run]           makes backups/scheduled/<YYYYmmdd-HHMMSS>/ with
#                                   database.smpbackup (+ domain.smpbackup with the domain
#                                   controller, + domain-<slug>.smpbackup for each running
#                                   unit's domain controller when several schools share the stack,
#                                   docs/hosting.md; a stopped one is warned about and left out): the same encrypted, read-back-checked files
#                                   ./upgrade.sh makes (tools/db-backup.sh), plus certificate.smpbackup (nginx/certs/,
#                                   encrypted the same way: the HTTPS certificate the PCs trust), a copy of
#                                   docker-compose.units.yml when there is one, the installed
#                                   version and the database revision, and files-index.smpbackup: the users'
#                                   file contents then, each stored once in backups/scheduled/files/ (encrypted,
#                                   shared by all the backups; SMP_BACKUP_FILES=no leaves them out). After a successful run it
#                                   deletes scheduled backups older than SMP_BACKUP_KEEP_DAYS,
#                                   but never the newest one, never upgrade backups
#                                   (backups/<time>-from-*), and never backups of another database
#                                   server (db-cluster: ones copied here after a rebuild keep their
#                                   old dates; delete them by hand). Exits non-zero, with the reason on
#                                   stderr (the journal), when anything failed.
#                                   With SMP_BACKUP_REMOTE set it then copies them to that rclone remote
#                                   and deletes the copies there older than SMP_BACKUP_REMOTE_KEEP_DAYS (below), but
#                                   never the newest 3 there, never ones of another database server (db-cluster), and
#                                   nothing at all at the first run of an install (one local backup) or without db-cluster.
#                                   Every run (and --install-timer, for the interval) also tells the server how it went
#                                   (smp backup report): the administrators' home page card. Best effort: that never
#                                   changes the exit code.
#   tools/backup.sh --list          the scheduled backups
#   tools/backup.sh --restore DIR [--yes]
#                                   puts one scheduled backup back (the database, the domain
#                                   controllers and nginx/certs/ as the backup has them). Everything done since is lost;
#                                   the replaced database stays as smp_before_restore, the replaced nginx/certs/ as
#                                   backups/certificate-before-restore.smpbackup. A domain
#                                   controller dc-restore would refuse (a second one), or a unit's domain this stack
#                                   has no domain controller for, is found before anything is stopped: it asks whether
#                                   to go on without it (with --yes it stops). A backup of the installed
#                                   version or an older one (SMP migrates the database forward when it starts); not one
#                                   of a newer version or with database migrations this version doesn't have.
#   tools/backup.sh --remote-config makes/edits the rclone config (secrets/rclone/rclone.conf: the remote's name
#                                   and login) with rclone's own questions; --remote-test checks the remote works
#                                   (writable); --remote-list lists the backups on it; --remote-fetch <time> copies
#                                   one back into backups/scheduled/ for --restore (holding the lock, like a run).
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
# Only the encrypted *.smpbackup files, the one-line files installed-version, db-revision and db-cluster (the SMP
# version, the database revision, the database server's identity: no secrets) and docker-compose.units.yml (the units'
# containers, no secrets) leave the server, and only those are ever deleted there: use a
# folder meant for SMP backups. A failed copy never touches the local backup: it is reported on stderr, the run
# exits 1, and the next run copies what is missing (rclone copy is idempotent).
#
# One backup at a time: `run`, `--restore`, `--remote-fetch` and ./upgrade.sh share the lock backups/.lock (its holder writes
# what it is into the file). A scheduled run that finds it taken (another backup, or an upgrade) says so and
# exits 0: the next run catches up.
# The schedule is a systemd timer (smp-backup-<folder>-<hash>.timer, Persistent: a run missed while
# the server was off happens at the next boot), or, without systemd, a file in /etc/cron.d with the
# same name; without either it says so. Several installs on one host get separate names.
# Test hooks: SMP_RCLONE_DOCKER_ARGS (more `docker run` arguments for rclone, e.g. -v for a local remote), SMP_SYSTEMD_DIR, SMP_CRON_DIR (where the files go), SMP_BACKUP_NO_SYSTEMCTL=1 (no
# systemctl calls), SMP_BACKUP_SCHEDULER=systemd|cron|none (instead of detecting).
set -euo pipefail
# [A-Za-z0-9] in the checks below means ASCII only: in a UTF-8 locale bash's ranges also take é, ａ or ٣.
unset LC_ALL; export LC_COLLATE=C

if [ -t 1 ]; then B=$'\e[1m' R=$'\e[31m' Y=$'\e[33m' N=$'\e[0m'; else B="" R="" Y="" N=""; fi
say()  { printf '%s\n' "$*"; }
step() { printf '\n%s==> %s%s\n' "$B" "$*" "$N"; }
warn() { printf '%s%s%s\n' "$Y" "$*" "$N"; }
# A die inside $(...) runs in a subshell: its LAST_ERROR is lost, so a run also leaves the reason in ERR_FILE for the EXIT trap.
die()  { LAST_ERROR=$*; [ -z "${ERR_FILE:-}" ] || printf '%s' "$*" >"$ERR_FILE"; printf '%serror:%s %s\n' "$R" "$N" "$*" >&2; exit 1; }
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
LAST_ERROR="" BACKUP_DONE=no REMOTE_STATE=off SKIPPED=""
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
    local rc=$1 interval args result
    if [ -n "${ERR_FILE:-}" ]; then  # read before backup_interval, whose own die would overwrite it
        [ -n "$LAST_ERROR" ] || LAST_ERROR=$(cat -- "$ERR_FILE" 2>/dev/null) || true
        rm -f -- "$ERR_FILE"
        ERR_FILE=""
    fi
    interval=$(backup_interval 2>/dev/null) || interval=""
    args=()
    [ -z "$interval" ] || args=(--interval="$interval")
    if [ "$BACKUP_DONE" = yes ]; then  # the backup itself is made and kept; what failed after it is the copy (or the pruning)
        [ "$REMOTE_STATE" != pending ] || REMOTE_STATE=failed
        # (a domain controller left out: the card must show it, so not "ok" although the database's backup is kept)
        if [ -n "$SKIPPED" ]; then result=failed; else result=ok; fi
        write_last_run "$result"
        report_to_server ${args[@]+"${args[@]}"} --result="$result" --remote="$REMOTE_STATE" --message="${LAST_ERROR:-}"
    elif [ "$rc" != 0 ]; then
        LAST_ERROR=${LAST_ERROR:-stopped before it finished (see the journal: journalctl -u 'smp-backup-*')}
        write_last_run failed
        report_to_server ${args[@]+"${args[@]}"} --result=failed --message="$LAST_ERROR"
    fi
}
# The outcome of the last run, also on disk (backups/scheduled/.last-run, never copied off the server): tools/monitor.sh
# reads it (a failed copy to the remote, domain controllers left out), and --restore tells the server again from it
# (the restored database holds what was reported before the backup). One KEY=VALUE per line, times in UTC.
LAST_RUN=backups/scheduled/.last-run
write_last_run() {  # write_last_run ok|failed
    local now ok_at
    [ -d backups/scheduled ] || return 0
    now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    ok_at=$(last_run_get last_ok_at)
    [ "$1" != ok ] || ok_at=$now
    {
        printf 'at=%s\nresult=%s\nremote=%s\nskipped=%s\nlast_ok_at=%s\n' "$now" "$1" "$REMOTE_STATE" "$SKIPPED" "$ok_at"
        printf 'message=%s\n' "$(printf '%s' "${LAST_ERROR:-}" | tr '\n' ' ')"
    } >"$LAST_RUN.new" 2>/dev/null && mv -f -- "$LAST_RUN.new" "$LAST_RUN" || true
}
last_run_get() { [ ! -f "$LAST_RUN" ] || sed -n "s/^$1=//p" "$LAST_RUN" | tail -n 1; }  # last_run_get KEY ("" without the file)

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
backup_files() {  # SMP_BACKUP_FILES: yes (default: the users' files are backed up too) or no
    local v
    v=$(env_get SMP_BACKUP_FILES)
    case ${v,,} in "" | yes | true | 1) printf yes ;; no | false | 0) printf no ;; *) die "SMP_BACKUP_FILES in .env is \"$v\": use yes or no" ;; esac
}
backup_remote_prune() {  # SMP_BACKUP_REMOTE_PRUNE: yes (default) or no (append-only remote: never delete there)
    local v
    v=$(env_get SMP_BACKUP_REMOTE_PRUNE)
    case ${v,,} in "" | yes | true | 1) printf yes ;; no | false | 0) printf no ;; *) die "SMP_BACKUP_REMOTE_PRUNE in .env is \"$v\": use yes or no" ;; esac
}
# keep_count DAYS: how many backups the interval makes in DAYS days (at least 2, at most 1000). Pruning never goes
# below this many, whatever their age: a clock that jumps ahead makes every backup look old, and would otherwise
# delete them all at once (here and on the remote, whose ages come from the same clock).
keep_count() {
    local n
    case $(backup_interval 2>/dev/null || true) in hourly) n=$(($1 * 24)) ;; weekly) n=$((($1 + 6) / 7)) ;; *) n=$1 ;; esac
    [ "$n" -ge 2 ] || n=2
    [ "$n" -le 1000 ] || n=1000
    printf '%s' "$n"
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
RCLONE_IMAGE=rclone/rclone:1.76.0@sha256:7cbeec24a44f206067597c0368be4de90ae19a64d5113c7d1938bd737a81e466
RCLONE_CONF_DIR=secrets/rclone  # a folder: rclone replaces its config file when it refreshes a token. Not in the backups: keep a copy away from this server, or run --remote-config again after a disk failure
# Only these leave the server (and only these are deleted there): the encrypted backups and two plain one-line files.
# (files-index.smpbackup is one of them; the users' file contents, files/<xx>/<name>.smpbackup, go by FILES_FILTER)
RCLONE_FILTER=(--filter '- /.*/**' --filter '+ /*/*.smpbackup' --filter '+ /*/installed-version' --filter '+ /*/db-revision' --filter '+ /*/db-cluster' --filter '+ /*/docker-compose.units.yml' --filter '- **')
FILES_FILTER=(--filter '+ /*/*.smpbackup' --filter '- **')  # in files/: never changed once there, so copied once
REMOTE_KEEP_NEWEST=3  # at least the newest 3 backups on the remote are never deleted there, however old they are (keep_count)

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

# EARLIER_CLUSTERS: this server's databases before the current one, one identifier per line (./install.sh writes it
# when it copies the database to a new PostgreSQL major): their backups are this server's, not another's.
EARLIER_CLUSTERS=backups/db-cluster-earlier
# own_cluster CLUSTER_OF_NEWEST CLUSTER: CLUSTER is this server's database (the newest backup's, or an earlier one)
own_cluster() { [ "$2" = "$1" ] || grep -qxF -- "$2" "$EARLIER_CLUSTERS" 2>/dev/null; }

# remote_kept REMOTE CLUSTER_FILE: sets REMOTE_KEPT to the backups on the remote that are never deleted there, one name
# per line: the newest REMOTE_KEEP_NEWEST, and those of another database server than CLUSTER_FILE names (db-cluster: a
# rebuilt server's first runs would otherwise delete the old server's backups, the ones a restore needs), and
# REMOTE_OTHER to how many of those are another server's, and REMOTE_STAMPS to all backup folders there. Returns 1 when
# the remote can't be read.
remote_kept() {
    local own names hashes other newest_n id
    own=$(md5sum <"$2" | cut -d' ' -f1)
    if [ -s "$EARLIER_CLUSTERS" ]; then
        while IFS= read -r id; do [ -z "$id" ] || own="$own,$(printf '%s\n' "$id" | md5sum | cut -d' ' -f1)"; done <"$EARLIER_CLUSTERS"
    fi
    names=$(rclone_run lsf --dirs-only "$1" </dev/null) || return 1
    # (the md5 of each db-cluster file, computed from what it holds: every remote type can do that)
    hashes=$(rclone_run md5sum --download "$1" --include '/*/db-cluster' </dev/null) || return 1
    other=$(awk -v own="$own" 'BEGIN { n = split(own, o, ","); for (i = 1; i <= n; i++) mine[o[i]] = 1 }
        !($1 in mine) { sub("/db-cluster$", "", $2); print $2 }' <<<"$hashes" | grep -E '^[0-9]{8}-[0-9]{6}$' || true)
    REMOTE_OTHER=$(grep -c . <<<"$other" || true)
    REMOTE_STAMPS=$(sed -n 's|/$||p' <<<"$names" | grep -E '^[0-9]{8}-[0-9]{6}$' || true)
    newest_n=$(keep_count "$(backup_remote_keep_days)")
    [ "$newest_n" -ge "$REMOTE_KEEP_NEWEST" ] || newest_n=$REMOTE_KEEP_NEWEST
    REMOTE_KEPT=$({ sed -n 's|/$||p' <<<"$names" | grep -E '^[0-9]{8}-[0-9]{6}$' | sort | tail -n "$newest_n"; printf '%s\n' "$other"; } | grep . | sort -u || true)
}

remote_push() {  # remote_push NEWEST_DIR FIRST(yes|no): the copy after a scheduled backup; returns 1 when it failed (the backup is not touched)
    local remote keep newest=$1 first=$2 n delete=yes filters=()
    remote=$(backup_remote)
    [ -n "$remote" ] || { REMOTE_STATE=off; return 0; }
    REMOTE_STATE=pending
    keep=$(backup_remote_keep_days)
    exec 9>&-  # an upload can take long: let an upgrade, which waits for the lock, go on
    # What may be deleted there: nothing at the first run of an install (a rebuilt server before its restore: the remote
    # holds the only good backups), nothing without this server's identity, and never what remote_kept names.
    if [ "$(backup_remote_prune)" = no ]; then
        delete=no  # SMP_BACKUP_REMOTE_PRUNE=no: an append-only remote; old copies go by its own rules
    elif [ "$first" = yes ]; then
        say "the first backup of this install: no backups are deleted on $remote this time"
        delete=no
    elif [ ! -s "$newest/db-cluster" ]; then
        warn "this backup has no db-cluster (the database server's identity): no backups are deleted on $remote this time"
        delete=no
    fi
    REMOTE_KEPT="" REMOTE_OTHER=0 REMOTE_STAMPS=""
    if (remote_ready) && rclone_run copy /data "$remote" "${RCLONE_FILTER[@]}" --max-age "${keep}d" -v --stats 0 </dev/null \
        && { [ ! -d "$FILES_STORE" ] || rclone_run copy /data/files "$remote/files" "${FILES_FILTER[@]}" --ignore-existing -v --stats 0 </dev/null; } \
        && { [ $delete = no ] || remote_kept "$remote" "$newest/db-cluster"; } \
        && { [ $delete = no ] || {
            for n in $REMOTE_KEPT; do filters+=(--filter "- /$n/**"); done
            rclone_run delete "$remote" ${filters[@]+"${filters[@]}"} "${RCLONE_FILTER[@]}" --min-age "${keep}d" -v --stats 0 </dev/null
        }; } \
        && { [ $delete = no ] || remote_files_prune "$remote"; } \
        && { [ $delete = no ] || {  # only the backup folders just emptied: rmdir refuses one that still holds files
            for n in $REMOTE_STAMPS; do
                grep -qx "$n" <<<"$REMOTE_KEPT" || rclone_run rmdir "$remote/$n" </dev/null 2>/dev/null || true
            done
        }; }; then
        if [ "$(backup_remote_prune)" = no ]; then
            say "copied to $remote (SMP_BACKUP_REMOTE_PRUNE=no: nothing is deleted there by this server)"
        else
            say "copied to $remote (kept there $keep days; at least the newest $REMOTE_KEEP_NEWEST are always kept)"
        fi
        [ "$REMOTE_OTHER" = 0 ] || say "$REMOTE_OTHER backup(s) of another database server on $remote are kept: delete them there by hand once they are not needed"
        REMOTE_STATE=ok
    else
        LAST_ERROR="${LAST_ERROR:+$LAST_ERROR; }the copy to $remote failed"
        printf '%serror:%s the copy to %s failed (see above). The backup is kept here; the next run tries again. Check it with: tools/backup.sh --remote-test\n' "$R" "$N" "$remote" >&2
        return 1
    fi
}

# remote_files_prune REMOTE: deletes from REMOTE/files the contents no backup there lists any more (after the old backups
# there are deleted). Reads every remote index; when one can't be read (another server's key, damage) nothing is deleted
# and a warning says so: that is no failure of the copy.
remote_files_prune() {
    local tmp=$SCHEDULED/.remote-index.part names store status=0
    rclone_run lsf "$1/files" --max-depth 1 </dev/null >/dev/null 2>&1 || return 0  # (no contents there yet)
    rm -rf -- "$tmp"
    mkdir -m 700 "$tmp" || return 1
    if RCLONE_DATA_MODE=rw rclone_run copy "$1" "/data/${tmp##*/}" --filter '+ /*/files-index.smpbackup' --filter '- **' </dev/null; then
        # shellcheck source=tools/db-backup.sh
        declare -F _smp_files_cmd >/dev/null || source tools/db-backup.sh
        if [ -z "$(find "$tmp" -mindepth 2 -maxdepth 2 -name files-index.smpbackup -print -quit)" ]; then
            :  # no backup there lists any: nothing is deleted (a copy that went wrong must not empty the store)
        elif ! names=$( (set -o pipefail; cd "$tmp" && find . -mindepth 2 -maxdepth 2 -name files-index.smpbackup -print0 | tar -c -f - --null -T - | _smp_files_cmd keep) ); then
            warn "an index of a backup on $1 can't be read (see above): nothing is deleted from $1/files this time"
        else
            store=$(rclone_run lsf -R --files-only "$1/files" "${FILES_FILTER[@]}" </dev/null) || status=1
            if [ $status = 0 ]; then
                grep -E '^[0-9a-f]{2}/[0-9a-f]{64}\.smpbackup$' <<<"$store" | grep -v -x -F -f <(sed -n 's|^\([0-9a-f]\{2\}\)\([0-9a-f]\{62\}\)$|\1/\1\2.smpbackup|p' <<<"$names") >"$tmp/delete" || true
                if [ -s "$tmp/delete" ]; then
                    rclone_run delete "$1/files" --files-from "/data/${tmp##*/}/delete" -v --stats 0 </dev/null || status=1
                fi
            fi
        fi
    else
        status=1
    fi
    rm -rf -- "$tmp"
    return $status
}

remote_test() {
    local remote keep got
    remote_ready
    keep=$(backup_remote_keep_days)
    step "Testing $remote"
    printf 'smp remote test\n' | rclone_run rcat "$remote/.smp-remote-test" || die "can't write to $remote (see above)"
    got=$(rclone_run cat "$remote/.smp-remote-test" </dev/null) || die "wrote to $remote, but can't read it back (see above)"
    [ "$got" = "smp remote test" ] || die "read back something else from $remote"
    if [ "$(backup_remote_prune)" = no ]; then
        say "(SMP_BACKUP_REMOTE_PRUNE=no: the test file $remote/.smp-remote-test is left there; the scheduled copies delete nothing)"
    else
        rclone_run deletefile "$remote/.smp-remote-test" </dev/null || warn "can't delete the test file $remote/.smp-remote-test (see above): the scheduled copies would not delete old ones either (an append-only remote: set SMP_BACKUP_REMOTE_PRUNE=no)"
    fi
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
    # (a scheduled run meanwhile would prune the half-downloaded folder)
    take_lock "remote fetch" || die "another backup, or an upgrade, is running ($(head -n 1 backups/.lock 2>/dev/null || true)): try again when it has finished"
    [ ! -e "$SCHEDULED/$name" ] || die "$SCHEDULED/$name exists already"
    rm -rf -- "${SCHEDULED:?}/.$name.part"
    RCLONE_DATA_MODE=rw rclone_run copy "$remote/$name" "/data/.$name.part" </dev/null || die "the download failed (see above)"
    [ -s "$SCHEDULED/.$name.part/database.smpbackup" ] || die "$remote/$name has no database.smpbackup"
    # (--restore needs it too; a copy near its deletion date on the remote can have lost it)
    [ -s "$SCHEDULED/.$name.part/installed-version" ] || die "$remote/$name has no installed-version: it is incomplete there, take another one"
    chmod -R go-rwx -- "$SCHEDULED/.$name.part"
    if [ -s "$SCHEDULED/.$name.part/files-index.smpbackup" ]; then
        # the users' file contents it lists and backups/scheduled/files lacks (the index says which; it needs the key)
        local names list=$SCHEDULED/.$name.part/.files-wanted
        # shellcheck source=tools/db-backup.sh
        source tools/db-backup.sh
        names=$( (set -o pipefail; tar -c -f - -C "$SCHEDULED/.$name.part" files-index.smpbackup | _smp_files_cmd keep) ) \
            || die "the users' files index of $remote/$name can't be read (see above): is SMP_BACKUP_KEY the one it was made with?"
        sed -n 's|^\([0-9a-f]\{2\}\)\([0-9a-f]\{62\}\)$|\1/\1\2.smpbackup|p' <<<"$names" >"$list"
        if [ -s "$list" ]; then
            mkdir -p "$FILES_STORE" && chmod 700 "$FILES_STORE"
            RCLONE_DATA_MODE=rw rclone_run copy "$remote/files" /data/files --files-from "/data/.$name.part/.files-wanted" --ignore-existing </dev/null \
                || die "the download of the users' files failed (see above)"
            chmod -R go-rwx -- "$FILES_STORE"
        fi
        rm -f -- "$list"
    fi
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
FILES_STORE=$SCHEDULED/files  # the users' files: each content once, for every backup (tools/db-backup.sh smp_files_backup)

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
    chmod 700 backups  # (mkdir -m doesn't change a folder that exists already)
    exec 9>>backups/.lock
    flock -n 9 || return 1
    printf '%s, pid %s, since %s\n' "$1" "$$" "$(date '+%Y-%m-%d %H:%M:%S')" >backups/.lock
}

# prune KEEP_DAYS: old scheduled backups, the newest finished one always kept. Only backups of the database server the
# newest one was made of (db-cluster): ones copied here from another server (a rebuilt one: their files keep their old
# dates) would otherwise go at the first run of the new install, before anyone restored them. Those stay until deleted
# by hand. A backup without db-cluster (made before it was recorded) goes by its age alone.
prune() {
    local keep=$1 d newest="" removed=0 cluster c other=0 kept
    for d in "$SCHEDULED"/.*.part; do  # (we hold the lock: none of these is being made)
        [ ! -d "$d" ] || rm -rf -- "$d"
    done
    newest=$(complete_backups | tail -n 1)
    kept=$(complete_backups | tail -n "$(keep_count "$keep")")  # never fewer than this, whatever the clock says
    cluster=$(cat "$newest/db-cluster" 2>/dev/null || true)
    while IFS= read -r d; do
        [ -n "$d" ] && [ "$d" != "$newest" ] || continue
        ! grep -qxF -- "$d" <<<"$kept" || continue
        c=$(cat "$d/db-cluster" 2>/dev/null || true)
        if [ -n "$c" ] && ! own_cluster "$cluster" "$c"; then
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
    # the users' files no remaining backup lists (a failure only leaves them for the next run)
    if [ -d "$FILES_STORE" ]; then
        # shellcheck source=tools/db-backup.sh
        declare -F smp_files_prune >/dev/null || source tools/db-backup.sh
        local gone left
        mapfile -t left < <(complete_backups)
        if gone=$(smp_files_prune "$FILES_STORE" ${left[@]+"${left[@]}"}); then
            [ "$gone" = 0 ] || say "$gone file content(s) no backup needs any more removed from $FILES_STORE"
        else
            warn "the users' files in $FILES_STORE were not cleaned up (see above); the next run tries again"
        fi
    fi
}

run_backup() {
    local keep ts dir installed dc_state=0 db_size dc_size="" unit_n="" first=no start=$SECONDS files_note=""  # (part is global: the EXIT trap reads it)
    ERR_FILE=$(mktemp)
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
    # (local time: when the clock goes back an hour in autumn, a name can come round again)
    while [ -e "$SCHEDULED/$ts" ]; do sleep 1; ts=$(date +%Y%m%d-%H%M%S); done
    part=$SCHEDULED/.$ts.part
    dir=$SCHEDULED/$ts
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
    # The users' files right after the database (the index then lists every content the dump's files use: the server
    # removes unused contents only every few hours, an hour after the last use at the earliest).
    if [ "$(backup_files)" = yes ]; then
        smp_files_backup "$part" "$FILES_STORE" || die "the backup of the users' files failed (see above); nothing was kept"
        files_note=", files ($SMP_FILES_NEW new, $SMP_FILES_NEW_SIZE)"
    fi
    smp_dc_enabled || dc_state=$?
    [ $dc_state != 2 ] || die "can't tell whether the domain controller is set up (see above); nothing was kept"
    if [ $dc_state = 0 ] && [ -z "$(docker compose ps -q --status running samba-dc </dev/null 2>/dev/null)" ]; then
        # A stopped domain controller (stopped by hand, or broken) is no reason to lose the database's backup too:
        # it is kept, the run is reported as incomplete and exits 1.
        printf '%swarning:%s the domain controller samba-dc isn'"'"'t running: its domain is NOT in this backup (docker compose logs samba-dc)\n' "$Y" "$N" >&2
        SKIPPED=samba-dc
    elif [ $dc_state = 0 ]; then
        smp_dc_backup "$part/domain.smpbackup" || die "the domain controller backup failed (see above); nothing was kept"
        dc_size=$(du -h "$part/domain.smpbackup" | cut -f1)
    fi
    # the units' domain controllers (several schools on one stack): one file each, named with the slug
    SMP_DC_SKIPPED=""
    smp_dc_units_backup "$part" || die "a unit's domain controller backup failed (see above); nothing was kept"
    SKIPPED=$(printf '%s %s' "$SKIPPED" "$SMP_DC_SKIPPED" | xargs)
    unit_n=$(find "$part" -maxdepth 1 -name 'domain-*.smpbackup' | wc -l)
    [ "$unit_n" != 0 ] || unit_n=""
    # The HTTPS certificate: the PC agents trust exactly this one, so a rebuilt server needs it back. And the units'
    # compose file (made from the database by tools/units.sh; .env names it, so docker compose fails without it).
    smp_certs_backup "$part/certificate.smpbackup" || die "the certificate backup failed (see above); nothing was kept"
    if [ -f docker-compose.units.yml ]; then cp -- docker-compose.units.yml "$part/" || die "can't copy docker-compose.units.yml; nothing was kept"; fi
    [ -n "$(complete_backups)" ] || first=yes  # (the remote copy deletes nothing at an install's first backup)
    mv -- "$part" "$dir" || die "can't finish $dir"
    BACKUP_DONE=yes REMOTE_STATE=pending  # (until remote_push says otherwise)
    say "backup $dir: database $db_size$files_note${dc_size:+, domain $dc_size}${unit_n:+, $unit_n unit domain(s)}, certificate, SMP $installed, $((SECONDS - start)) s"
    prune "$keep"
    [ -z "$SKIPPED" ] || LAST_ERROR="the database is backed up, but these domain controllers weren't running and are NOT in the backup: $SKIPPED"
    remote_push "$dir" "$first" || return 1
    if [ -n "$SKIPPED" ]; then
        printf '%serror:%s %s\n' "$R" "$N" "$LAST_ERROR" >&2
        return 1
    fi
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
            "database$([ ! -f "$d/domain.smpbackup" ] || echo ' + domain')$(unit_domain_note "$d")$([ ! -f "$d/certificate.smpbackup" ] || echo ' + certificate')"
    done < <(complete_backups)
    [ $any = yes ] || say "no scheduled backups in $SCHEDULED yet"
    return 0
}

# unknown_revisions DIR: the database revisions in DIR/db-revision (Alembic's, comma separated) that this install's
# migrations don't have, one per line: the backup is of a newer SMP, or of a development build. Nothing when the backup
# has no db-revision or the migrations aren't here to compare with.
unknown_revisions() {
    local rev v=server/smp/migrations/versions
    [ -s "$1/db-revision" ] && [ -d "$v" ] || return 0
    for rev in $(tr ',' ' ' <"$1/db-revision"); do
        if ! [[ $rev =~ ^[A-Za-z0-9_]+$ ]] || ! grep -rqsE "^revision(: *str)? *= *['\"]${rev}['\"]" "$v"; then printf '%s\n' "$rev"; fi
    done
}

restore_backup() {  # restore_backup DIR ASSUME_YES START_DIR
    local arg=$1 assume_yes=$2 start=$3 dir="" c installed current have_dc=no dc_here=no dc_state=0 unit_n units_failed=no
    local unknown missing="" have_certs=no certs_failed=no units_file=docker-compose.units.yml have_files=no files_failed=no
    for c in "$arg" "$start/$arg" "$here/$arg" "$SCHEDULED/$arg"; do
        if [ -d "$c" ]; then dir=$(cd "$c" && pwd -P); break; fi
    done
    [ -n "$dir" ] || die "no backup folder $arg (see: tools/backup.sh --list)"
    # (both resolved: backups/ or backups/scheduled may be a symlink to another disk)
    [ "$(dirname "$dir")" = "$(cd "$here/$SCHEDULED" 2>/dev/null && pwd -P)" ] || die "$dir is not in $SCHEDULED (for an upgrade backup use ./upgrade.sh --rollback)"
    [ -s "$dir/database.smpbackup" ] && [ -s "$dir/installed-version" ] || die "$dir is not a complete scheduled backup"
    [ -f .env ] || die "no .env in $here"
    [ -n "$(env_get SMP_BACKUP_KEY)" ] || die "SMP_BACKUP_KEY is missing in .env: a backup only opens with the key it was made with"
    [ ! -e backups/.upgrade-in-progress ] || die "an upgrade did not finish ($(cat backups/.upgrade-in-progress)): run ./upgrade.sh --rollback first"
    command -v docker >/dev/null || die "docker is not installed"
    docker info </dev/null >/dev/null 2>&1 || die "can't talk to the docker daemon (is it running?)"
    installed=$(cat "$dir/installed-version")
    current=$(sh tools/version.sh release) || die "can't read the installed version from Version.toml"
    # An older version's backup goes back too: SMP brings the database up to this version when it starts (as after an
    # upgrade). A newer one's can't: this version doesn't know its database's layout.
    case $(sh tools/version.sh --compare "$installed" "$current" 2>/dev/null) in
        eq | lt) ;;
        gt) die "this backup is from SMP $installed, newer than the installed SMP $current: upgrade to it first (./upgrade.sh, or ./upgrade.sh --ref <the branch or tag of SMP $installed>), then restore it" ;;
        *) die "can't compare this backup's version ($installed) with the installed SMP $current" ;;
    esac
    unknown=$(unknown_revisions "$dir")
    [ -z "$unknown" ] || die "this backup's database has migrations SMP $current doesn't have ($(paste -sd' ' - <<<"$unknown")): it is from a newer or a development build of SMP $installed. Install that build first (./upgrade.sh --ref <its branch or tag> --force), then restore it"
    take_lock "restore" || die "another backup, or an upgrade, is running ($(head -n 1 backups/.lock 2>/dev/null || true)): try again when it has finished"

    # .env names the units' compose file (several schools on one stack), but a rebuilt server doesn't have it yet: without
    # it no docker compose command works. It is made from the database, so the backup's copy is the one that fits.
    if [ ! -f "$units_file" ] && grep -qx "$units_file" < <(env_get COMPOSE_FILE | tr ':' '\n'); then
        [ -f "$dir/$units_file" ] || die "COMPOSE_FILE in .env names $units_file, which is neither here nor in this backup: take it out of COMPOSE_FILE, then run this again (the units' domains can't go back then)"
        { cp -- "$dir/$units_file" "$units_file" && chmod 644 "$units_file"; } || die "can't put $units_file back"
        say "put $units_file back from the backup (COMPOSE_FILE in .env names it)"
    fi

    # shellcheck source=tools/db-backup.sh
    source tools/db-backup.sh
    [ ! -f "$dir/domain.smpbackup" ] || have_dc=yes
    [ ! -f "$dir/certificate.smpbackup" ] || have_certs=yes
    [ ! -f "$dir/files-index.smpbackup" ] || have_files=yes
    unit_n=$(find "$dir" -maxdepth 1 -name 'domain-*.smpbackup' | wc -l)
    smp_dc_enabled || dc_state=$?
    [ $dc_state != 2 ] || die "can't read the docker compose configuration"
    [ $dc_state != 0 ] || dc_here=yes
    [ $have_dc = no ] || [ $dc_here = yes ] || die "the backup has a domain controller, but this install has none (SMP_AD_DOMAIN, COMPOSE_PROFILES in .env)"
    if [ "$unit_n" != 0 ]; then missing=$(smp_dc_units_missing "$dir") || die "can't read the docker compose configuration"; fi

    step "Restoring $dir"
    say "from:      $(sed -n 's/^\([0-9]\{4\}\)\([0-9]\{2\}\)\([0-9]\{2\}\)-\([0-9]\{2\}\)\([0-9]\{2\}\).*/\1-\2-\3 \4:\5/p' <<<"${dir##*/}"), SMP $installed"
    if [ "$installed" != "$current" ]; then
        say "           an older version: the database is brought up to SMP $current when SMP starts (as after an upgrade)"
    fi
    say "database:  back to the backup (the current one is kept as smp_before_restore until the next restore)"
    if [ $have_dc = yes ]; then
        say "domain:    the domain controller goes back to the backup too (what it replaces is kept inside its volume, see docs/domain-controller.md)"
    elif [ $dc_here = yes ]; then
        say "domain:    this backup has no domain controller backup: the domain controller is left as it is"
    fi
    if [ "$unit_n" != 0 ]; then
        say "units:     the domain controllers of $unit_n unit(s) go back too, each from its own file (domain-<slug>.smpbackup into samba-dc-<slug>); one that can't be restored is reported and the rest go on"
    fi
    if [ $have_certs = yes ]; then
        say "certificate: nginx/certs/ goes back to the backup's (the HTTPS certificate the PCs trust); the current one is kept as backups/certificate-before-restore.smpbackup"
    else
        say "certificate: this backup has none (made before certificates were backed up): nginx/certs/ is left as it is"
    fi
    if [ $have_files = yes ]; then
        say "files:     the users' files this backup lists and the server lacks are put back from $FILES_STORE; none is removed"
    else
        say "files:     none in this backup: the users' files stay as they are"
    fi
    say "           files made since then come back from the PCs that have them (Documents\\SMP)"
    if [ -n "$missing" ]; then
        warn "This stack has no domain controller for these units of the backup: $(paste -sd' ' - <<<"$missing"). Their domains would NOT go back."
        if [ -f "$dir/$units_file" ] && ! grep -qx "$units_file" < <(env_get COMPOSE_FILE | tr ':' '\n'); then
            warn "The backup has the units' compose file: copy it here (cp $dir/$units_file .), add $units_file to COMPOSE_FILE in .env, then run this again."
        fi
        [ "$assume_yes" = no ] || die "stopped; nothing was changed (without --yes it asks whether to restore without them)"
        yesno "Restore without these units' domains (they stay as they are)?" n || die "stopped; nothing was changed"
    fi
    warn "Everything done in SMP since then is lost: users, devices, settings, blocklist entries, the audit log."
    if [ "$assume_yes" = no ]; then
        yesno "Restore this backup now?" n || die "stopped; nothing was changed"
    fi

    step "Checking the backup"
    smp_db_verify "$dir/database.smpbackup" || die "nothing was changed"
    if [ $have_dc = yes ]; then smp_dc_verify "$dir/domain.smpbackup" || die "nothing was changed"; fi
    smp_dc_units_verify "$dir" || die "nothing was changed"
    if [ $have_certs = yes ]; then smp_certs_verify "$dir/certificate.smpbackup" || die "nothing was changed"; fi
    if [ $have_files = yes ]; then
        smp_files_verify "$dir/files-index.smpbackup" >/dev/null || die "nothing was changed"
        smp_files_missing "$dir" "$FILES_STORE" || die "nothing was changed"
        [ "$SMP_FILES_ABSENT" = 0 ] || warn "$SMP_FILES_ABSENT of the users' file contents this backup lists are not in $FILES_STORE (removed, or not fetched from the remote): those files stay empty until a PC gives them back"
    fi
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
    smp_software_hold || warn "can't tell SMP to keep the uploaded installers for now (see above): installers uploaded after this backup are deleted when SMP starts"
    smp_files_restored || warn "can't tell SMP about the restore (see above): the users' files made after this backup are deleted when SMP starts, and the PCs don't give theirs back"
    if [ $have_files = yes ]; then
        step "Putting the users' files back"
        smp_files_restore "$dir" "$FILES_STORE" || files_failed=yes
    fi
    if [ $have_dc = yes ]; then
        step "Restoring the domain controller (it is offline until it is back up)"
        docker compose stop samba-dc </dev/null
        smp_dc_restore "$dir/domain.smpbackup" || die "restoring failed (see above); the domain controller is stopped. Fix it and run this again"
        say "domain controller restored"
    fi
    if [ "$unit_n" != 0 ]; then
        step "Restoring the units' domain controllers (each is offline until it is back up)"
        # (the units the stack has no domain controller for were agreed to above: left out)
        # shellcheck disable=SC2086  # one service per word
        smp_dc_units_restore "$dir" $missing || units_failed=yes  # reported above; the others went on
    fi
    if [ $have_certs = yes ]; then
        # nginx reads the certificate when it starts (install.sh --local below starts it again)
        step "Restoring the HTTPS certificate (nginx/certs)"
        docker compose stop nginx </dev/null
        if smp_certs_backup backups/certificate-before-restore.smpbackup && smp_certs_restore "$dir/certificate.smpbackup"; then :; else certs_failed=yes; fi
    fi
    step "Starting SMP"
    bash ./install.sh --local || die "SMP did not start (see above)"
    report_last_run
    if [ $units_failed = yes ] || [ $certs_failed = yes ] || [ $files_failed = yes ]; then
        warn "Restored, but not all of it (see above). The database from before is kept as smp_before_restore (until the next restore)."
        [ $units_failed = no ] || warn "Not every unit's domain controller was restored: those are running as they were before this restore."
        [ $files_failed = no ] || warn "Not every one of the users' files was put back (see above): tools/backup.sh --restore again puts back what is still missing; the PCs give back what they have."
        [ $certs_failed = no ] || warn "nginx/certs was not put back: PCs that trust the backup's certificate refuse this server until it is (tools/backup.sh --restore again, or by hand from $dir/certificate.smpbackup)."
        return 1
    fi
    say "Restored. The database from before is kept as smp_before_restore (until the next restore)."
}

# report_last_run: the last run (LAST_RUN) told to the server again, with its own times: the restored database still
# holds what was reported before the backup was made (the home page card would show that).
report_last_run() {
    local result interval args=()
    result=$(last_run_get result)
    case $result in ok | failed) ;; *) return 0 ;; esac
    interval=$(backup_interval 2>/dev/null) || interval=""
    [ -z "$interval" ] || args+=(--interval="$interval")
    case $(last_run_get remote) in ok | failed | off) args+=(--remote="$(last_run_get remote)") ;; esac
    [ -z "$(last_run_get last_ok_at)" ] || args+=(--last-ok-at="$(last_run_get last_ok_at)")
    report_to_server ${args[@]+"${args[@]}"} --result="$result" --at="$(last_run_get at)" --message="$(last_run_get message)"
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
and SMP_BACKUP_REMOTE_KEEP_DAYS (default: the same as SMP_BACKUP_KEEP_DAYS) is how long it is kept there
(SMP_BACKUP_REMOTE_PRUNE=no: nothing is deleted there, for an append-only remote).
The users' files go to backups/scheduled/files/ (each content once, for all the backups);
SMP_BACKUP_FILES=no leaves them out.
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
