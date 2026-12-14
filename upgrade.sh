#!/usr/bin/env bash
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# SMP upgrader: run it in the folder where SMP is installed to download and apply the
# newest version, or to go back to the version before the last upgrade.
#
#   ./upgrade.sh                 newest version (the main branch on GitHub)
#   ./upgrade.sh --rollback      back to before the last upgrade (files and database)
#   ./upgrade.sh --force-components   also a new build of the same release: upgrades when any
#                                component's version in Version.toml differs, not only [release]
#   ./upgrade.sh --help          options: another branch/tag, your own download, ...
#
# 1. checks the installation (made by install.sh; not a git checkout: update those with git)
# 2. downloads SMP (the same way as install.sh: --ref, or --download-url for a modified
#    SMP on your own server) and compares its [release] version in Version.toml with the
#    installed one: nothing to do if it isn't newer (--force reinstalls / downgrades)
# 3. shows what changes: each component's version, and the files added, changed and
#    removed (files someone edited here are pointed out), then asks. Nothing of the download runs before
#    the answer (HTTPS, no signature): this is shown with the INSTALLED tools/version.sh and tools/release.sh.
#    Only after a yes (or with --yes) does the download's own tools/release.sh work out the changes again
#    (asking once more if it counts them differently) and its tools/preflight.sh check the network. The
#    question reviews what changes, not the new code: to read a release first, download the .tar.gz
#    yourself, read it, then upgrade with --download-url and --sha256 of that archive (any other download
#    is then refused).
# 4. backs up, into backups/<time>-from-<version>/:
#      database.smpbackup  the whole database, encrypted with SMP_BACKUP_KEY from .env
#                          (tools/db-backup.sh); checked by reading it back
#      domain.smpbackup    the Samba domain controller's state, the same way, only when the
#                          domain controller is set up (compose service samba-dc)
#      domain-<slug>.smpbackup   the same for each running unit's domain controller (compose service
#                          samba-dc-<slug>) when several schools share the stack (docs/hosting.md);
#                          one that is not running is warned about and left out
#      the files it replaces or removes, and lists of what it adds/changes/removes
# 5. replaces the files. Never touched: .env, nginx/certs/ (the PC agents trust exactly
#    that certificate), the Docker volumes (database, DNS lists), backups/
#    (plus installed-version and db-revision: what was running, and the database's
#    migration revision, before the upgrade)
# 6. rebuilds and restarts with the new version's ./install.sh --local, which keeps .env,
#    migrates the database and prints no usernames or passwords. The images are built
#    while the old SMP keeps running; only then are the containers swapped (seconds), so
#    the school's DNS and the PCs' connections are interrupted only briefly.
#    If this fails, it goes back by itself: the old files, the old version built and
#    started again, and the database imported back from the backup if the new version
#    had already changed its layout (otherwise the database is kept: nothing is lost).
#    A domain controller with a backup is imported back only if the upgrade had replaced its
#    container (the domain then goes back to the moment of the backup); one whose container
#    still runs as before (e.g. the build failed) is kept as it is, with nothing lost
#    (backups/<time>-from-<version>/dc-containers records which containers ran before).
#    If replacing the files fails, only the files are put back (nothing else had changed).
#    With several schools on one stack (docker-compose.units.yml; multi-unit is still being tested, not stable yet), tools/units.sh then runs once more
#    (the file is made by the new server, and is not part of the release); a failure there is a warning.
# 7. summarizes: versions before -> after, files changed, where the backup is, and removes
#    the older upgrade backups: only the newest one is kept
#
# Two domain controllers (docs/domain-controller.md "Upgrading"): the first one's host (SMP_DC_PEERS in .env)
# runs samba-tool dbcheck --cross-ncs at the end and says to upgrade the replica next (a failure is only
# reported: nothing is rolled back). A replica's host (SMP_DC_ROLE=replica, a folder with only the replica's
# compose file) is upgraded the same way, with a shorter job: the same download, comparison and file
# replacement (backup of the replaced files; no database, no domain backup: a replica is re-joined, never
# restored), then only `docker compose build` + `up -d` (the old replica runs while it builds), a wait until
# it is healthy, and dbcheck + drs showrepl. If that fails, the old files and the old image come back
# (install.sh --local is never run there: it would set up an SMP server). Upgrade the first DC first.
#
# --rollback [backups/<dir>] undoes an upgrade later: puts the backed-up files back, builds
# the old version, then (server stopped) imports the database from the backup, so
# everything done in SMP since that upgrade is lost. The database it replaces is kept as
# smp_before_restore until the next restore. The domain controller's state is imported back
# the same way (stopped meanwhile); what it replaces is kept inside its volume as
# .before-restore.sock until the next restore (docs/domain-controller.md). Each unit's domain controller
# goes back from its own domain-<slug>.smpbackup, into its own service only; one that refuses (a second
# domain controller: dc-restore never rolls a replicated domain back) is reported and the others go on.
#
# It holds the lock backups/.lock for its whole run, so a scheduled backup (tools/backup.sh) never
# runs during an upgrade or a rollback (it skips; a running one is waited for first). A second
# ./upgrade.sh started meanwhile stops at once instead of waiting (the lock file says who holds it).
#
# From the backup until it has finished (or gone back), backups/.upgrade-in-progress names the upgrade's backup. Ctrl-C,
# a TERM or the SSH connection dropping no longer stop it half way: the step that was running fails and the upgrade
# goes back by itself as above (after a dropped connection its output goes to <backup>/upgrade.log). If it is cut off
# anyway (a power cut, kill -9), the file stays: the next ./upgrade.sh, ./install.sh and tools/backup.sh --restore
# refuse to run, and ./upgrade.sh --rollback (which takes that backup) goes back to before it.
#
# PCs update their agent by themselves to the one the new version offers (within a few
# minutes, see agent/README.md "Updates"; Settings -> Device agents can switch it off).
set -euo pipefail
# [A-Za-z0-9] in the checks below means ASCII only: in a UTF-8 locale bash's ranges also take é, ａ or ٣.
unset LC_ALL; export LC_COLLATE=C

if [ -t 1 ]; then B=$'\e[1m' R=$'\e[31m' G=$'\e[32m' Y=$'\e[33m' N=$'\e[0m'; else B="" R="" G="" Y="" N=""; fi
say()  { printf '%s\n' "$*"; }
step() { printf '\n%s==> %s%s\n' "$B" "$*" "$N"; }
warn() { printf '%s%s%s\n' "$Y" "$*" "$N"; }
die()  { printf '%serror:%s %s\n' "$R" "$N" "$*" >&2; exit 1; }
yesno() {  # yesno "question" y|n   -> exit status 0 for yes
    local reply="" hint="y/N"
    [ "$2" = y ] && hint="Y/n"
    read -r -p "$1 [$hint]: " reply || true
    reply=${reply:-$2}
    [[ $reply =~ ^[Yy] ]]
}
env_get() { sed -n "s/^$1=//p" .env | tail -n 1; }  # never `source` .env
UPGRADE_MARKER=backups/.upgrade-in-progress  # an upgrade's backup folder while it runs (see the top)
show_list() {  # show_list FILE TITLE: up to 25 paths, then a count
    local n
    n=$(wc -l <"$1")
    [ "$n" -gt 0 ] || return 0
    say "$2 ($n):"
    head -n 25 "$1" | sed 's/^/    /'
    [ "$n" -le 25 ] || say "    ... and $((n - 25)) more"
}
show_plan() {  # show_plan PLAN_DIR NEW_VERSION: the files smp_plan (tools/release.sh) found to add, change and remove
    show_list "$1/added" "new files"
    show_list "$1/changed" "changed files"
    show_list "$1/removed" "removed files (not in $2 any more)"
    if [ -s "$1/modified" ]; then
        warn "Changed here by hand since they were installed (the backup keeps your version):"
        sed 's/^/    /' "$1/modified"
    fi
    if [ ! -s "$1/added" ] && [ ! -s "$1/changed" ] && [ ! -s "$1/removed" ]; then
        say "no files differ"
    fi
}
versions_table() {  # versions_table OLD_VERSION_TOML NEW_VERSION_TOML
    local s old new
    for s in release server WEBUI agent Site-blocker; do
        old=$(sh tools/version.sh "$s" "$1" 2>/dev/null || echo "-")
        new=$(sh tools/version.sh "$s" "$2" 2>/dev/null || echo "-")
        if [ "$old" = "$new" ]; then
            printf '  %-13s %s\n' "$s" "$old"
        else
            printf '  %-13s %s -> %s%s%s\n' "$s" "$old" "$B" "$new" "$N"
        fi
    done
}
component_changes() {  # component_changes "section<TAB>old<TAB>new<TAB>up|down" lines (tools/version.sh --diff)
    local section old new way
    while IFS="$(printf '\t')" read -r section old new way; do
        [ -n "$section" ] || continue
        printf '  %-13s %s -> %s%s%s%s\n' "$section" "$old" "$B" "$new" "$N" "$([ "$way" = down ] && echo "   (older)")"
    done <<<"$1"
}
usage() {
    cat <<EOF
Usage: ./upgrade.sh [options]
       ./upgrade.sh --rollback [backups/<dir>]

Downloads the newest SMP, shows what changes, backs up the database (encrypted) and the
files it replaces into backups/, replaces the files and rebuilds. .env, the HTTPS
certificate and all data are kept.

  --ref REF            a branch or tag on GitHub (default: main)
  --download-url URL   download this .tar.gz of SMP instead (e.g. a modified SMP)
  --sha256 HASH        refuse the download unless its SHA-256 is HASH
  --yes                don't ask before changing anything
  --force              also when the download isn't newer (reinstall, or downgrade)
  --force-components   also when [release] is the same, if any component's version
                       ([server], [WEBUI], [agent], [Site-blocker]) differs: e.g. a
                       development build (1.0.3 B -> 1.0.3 C) of the same release
  --no-network-check   skip checking that the build can reach the package registries
                       (PyPI, npm, Rust crates, Go modules) before changing anything
  --no-db-backup       skip the database backup, and the domain controller's if there is
                       one (e.g. you make your own); a rollback can then only put the
                       files back
  --rollback [DIR]     go back to before an upgrade: its files and its database backup
                       (default: the newest backup not rolled back yet). Everything done
                       in SMP since that upgrade is lost

A failed upgrade goes back to the previous version by itself. After a successful one,
only the newest backup in backups/ is kept.
  -h, --help           this help
EOF
}

# Everything runs from main(): bash has read the whole function before step 5 replaces
# this file (which is also written next to the old one and renamed, never overwritten).
main() {
    local fetch_args=() assume_yes=no force=no components=no db_backup=yes rollback=no rollback_dir="" net_check=yes
    while [ $# -gt 0 ]; do
        case $1 in
            --ref | --download-url | --sha256)
                [ $# -ge 2 ] && [ -n "$2" ] || die "$1 needs a value (see --help)"
                fetch_args+=("$1" "$2")
                shift
                ;;
            --yes) assume_yes=yes ;;
            --force) force=yes ;;
            --force-components) components=yes ;;
            --no-db-backup) db_backup=no ;;
            --no-network-check) net_check=no ;;
            --rollback)
                rollback=yes
                if [ $# -ge 2 ] && [[ $2 != -* ]]; then rollback_dir=$2; shift; fi
                ;;
            -h | --help) usage; exit 0 ;;
            *) die "unknown option: $1 (see --help)" ;;
        esac
        shift
    done
    local here replica=no
    here=$(cd "$(dirname "$0")" && pwd)
    cd "$here"

    # ---------------------------------------------------------------- 1. installation
    step "Checking the installation"
    [ ! -e .git ] || die "$here is a git checkout: update it with git (git pull), then run ./install.sh"
    [ -f Version.toml ] && [ -f docker-compose.yml ] && [ -f install.sh ] && [ -f .smp-manifest ] \
        || die "no SMP installation in $here (install it with install.sh first)"
    [ -f .env ] || die "no .env in $here: restore your .env backup first"
    # A replica's folder holds only docker-compose.dc-replica.yml's DC: install.sh --local would set up a server there,
    # so every step below that differs asks $replica (and rollback_to asks is_replica).
    if is_replica; then
        replica=yes
        [ -f docker-compose.dc-replica.yml ] || die "this is a replica domain controller (.env) but docker-compose.dc-replica.yml is missing in $here"
        db_backup=no net_check=no  # a replica has no SMP database, and nothing of SMP builds here
    fi
    command -v docker >/dev/null || die "docker is not installed"
    docker compose version </dev/null >/dev/null 2>&1 || die "the docker compose plugin is missing"
    docker info </dev/null >/dev/null 2>&1 || die "can't talk to the docker daemon (is it running? are you in the docker group?)"
    if [ $replica = no ] && { [ $db_backup = yes ] || [ $rollback = yes ]; }; then
        [ -n "$(env_get SMP_BACKUP_KEY)" ] || die "SMP_BACKUP_KEY is missing in .env (./install.sh --local creates one); or --no-db-backup"
    fi
    # One run at a time: a scheduled backup (tools/backup.sh) holds this lock while it runs, and a
    # scheduled backup that starts during the upgrade finds it taken and skips (its next run catches up).
    # Taken before anything of the installation is read: a run that waited works from what is installed
    # after the wait. Whoever holds it writes what it is into the file; another upgrade or rollback that
    # holds it is not waited for (this run would repeat its work from a stale start): this one stops.
    # .env holds the database password and the keys; one made by hand may be readable by everyone
    if [ -f .env ] && [ -n "$(find .env -maxdepth 0 -perm /077 2>/dev/null)" ]; then
        warn ".env could be read by other users of this server (it holds the database password and the keys): chmod 600 .env"
        chmod 600 .env || warn "can't change it: run chmod 600 .env yourself"
    fi
    if command -v flock >/dev/null; then
        mkdir -p -m 700 backups
        chmod 700 backups  # (mkdir -m doesn't change a folder that exists already)
        exec 9>>backups/.lock
        if ! flock -n 9; then
            local holder
            holder=$(head -n 1 backups/.lock 2>/dev/null || true)
            case $holder in
                upgrade*) die "another ./upgrade.sh is running in $here ($holder): wait for it to finish, then run this again if it is still needed" ;;
            esac
            say "a scheduled backup is running; waiting for it to finish (up to 30 minutes)"
            flock -w 1800 9 || die "a backup is still running (backups/.lock): try again when it has finished"
        fi
        printf 'upgrade, pid %s, since %s\n' "$$" "$(date '+%Y-%m-%d %H:%M:%S')" >backups/.lock
    else
        warn "flock is missing (util-linux): not checking for a running scheduled backup or another upgrade"
    fi
    local installed
    installed=$(sh tools/version.sh release) || die "can't read the installed version from Version.toml"
    say "installed: SMP $installed in $here"
    [ $replica = no ] || say "this is a replica domain controller (the second one): only its files and its samba-dc image are upgraded"
    # shellcheck source=tools/db-backup.sh
    source tools/db-backup.sh

    # An upgrade that was cut off (a power cut, kill -9) left new files with old or mixed containers: only going back
    # to before it is safe, never an upgrade on top of it.
    local unfinished=""
    [ ! -f "$UPGRADE_MARKER" ] || unfinished=$(head -n 1 "$UPGRADE_MARKER")
    if [ $rollback = yes ]; then
        rollback_to "${rollback_dir:-$unfinished}" "$installed" "$assume_yes" manual
        return
    fi
    [ -z "$unfinished" ] || die "the upgrade that backed up into $unfinished/ did not finish: run ./upgrade.sh --rollback to go back to before it (files, database and domain), then upgrade again. (If you finished it by hand and SMP works, delete $UPGRADE_MARKER.)"

    # ---------------------------------------------------------------- 2. download
    step "Downloading"
    local work new offered
    work=$(mktemp -d "${TMPDIR:-/tmp}/smp-upgrade.XXXXXX")
    # shellcheck disable=SC2064  # expand now: $work is local to main()
    trap "rm -rf '$work'" EXIT
    bash ./install.sh --fetch "$work/smp" "${fetch_args[@]}" || die "couldn't download SMP (see above)"
    new=$work/smp
    # Until the question below, only the installed scripts run: the download is just read (Version.toml, its files).
    offered=$(sh tools/version.sh release "$new/Version.toml") || die "can't read the download's version (its Version.toml)"
    case $(sh tools/version.sh --compare "$installed" "$offered") in
        lt) say "available: SMP $offered" ;;
        eq)
            # Same release; its components may still have moved on (1.0.3 B -> 1.0.3 C).
            local changed
            changed=$(sh tools/version.sh --diff Version.toml "$new/Version.toml") \
                || die "can't compare the component versions (see above)"
            if [ $force = yes ]; then
                say "available: SMP $offered, the installed version (--force: reinstalling it)"
            elif [ -z "$changed" ]; then
                say "${G}SMP $installed is up to date${N} (every component too)."
                exit 0
            elif [ $components = no ]; then
                say "${G}SMP $installed is up to date.${N} Some components differ in the download, though:"
                component_changes "$changed"
                say "./upgrade.sh --force-components installs them."
                exit 0
            else
                say "available: SMP $offered with other component versions (--force-components):"
                component_changes "$changed"
                if grep -q "$(printf '\t')down$" <<<"$changed"; then
                    warn "Some components go BACK to an older version (above): their database changes aren't undone."
                fi
            fi
            ;;
        gt)
            [ $force = yes ] || die "the download is SMP $offered, older than the installed $installed (--force installs it anyway; ./upgrade.sh --rollback goes back with the database)"
            warn "the download is SMP $offered, OLDER than the installed $installed (--force)."
            warn "The database stays at the newer version's layout; if the older server can't use it, it won't start"
            warn "(./upgrade.sh --rollback goes back to the database from before the last upgrade instead)."
            ;;
    esac

    # ---------------------------------------------------------------- 3. what changes
    step "What changes"
    # (the installed release.sh: the download's runs only after the question)
    # shellcheck source=tools/release.sh
    source tools/release.sh
    smp_plan "$new" "$here" "$work/shown" || die "can't use this download (see above)"
    versions_table Version.toml "$new/Version.toml"
    say ""
    show_plan "$work/shown" "$offered"
    local agent_old agent_new
    agent_old=$(sh tools/version.sh agent 2>/dev/null || echo "?")
    agent_new=$(sh tools/version.sh agent "$new/Version.toml" 2>/dev/null || echo "?")
    if [ "$agent_old" != "$agent_new" ]; then
        say ""
        say "The PC agent changes ($agent_old -> $agent_new): the PCs install it by themselves within a"
        say "few minutes after the upgrade (unless Settings -> Device agents switched that off)."
    fi
    [ $db_backup = yes ] || [ $replica = yes ] || warn "--no-db-backup: no database backup (and none of the domain controller, if there is one); a rollback could only put the files back."
    say ""
    if [ $replica = yes ]; then
        say "Upgrade the FIRST domain controller's host before this one, and check its dbcheck (docs/domain-controller.md, \"Upgrading\")."
        say "No domain backup is made here: a replica is never restored, a broken one is re-joined."
    fi
    if [ $assume_yes = no ]; then
        yesno "Upgrade SMP $installed to $offered now?" y || die "stopped; nothing was changed"
    fi

    # From here on the download's own scripts run. Its release.sh, the newest logic, puts the files in place:
    # it works out the changes once more, and if it counts them otherwise than shown above, that is shown and asked.
    # shellcheck source=tools/release.sh
    source "$new/tools/release.sh"
    smp_plan "$new" "$here" "$work/plan" || die "can't use this download (see above); nothing was changed"
    local l
    for l in added changed removed; do
        [ "$(cat "$work/shown/$l")" != "$(cat "$work/plan/$l")" ] || continue
        warn "SMP $offered's own tools/release.sh counts the changes differently from what was shown above:"
        show_plan "$work/plan" "$offered"
        if [ $assume_yes = no ]; then
            yesno "Upgrade with these changes?" y || die "stopped; nothing was changed"
        fi
        break
    done
    if [ $net_check = yes ] && [ -f "$new/tools/preflight.sh" ]; then  # (older downloads don't have it)
        # The rebuild downloads what changed (Python, npm, Rust, Go packages). Without
        # internet access it would fail halfway and roll back: find out now instead.
        step "Checking that the build can download what it needs"
        # shellcheck source=tools/preflight.sh
        source "$new/tools/preflight.sh"
        if ! smp_check_registries; then
            say "This server (or Docker on it) can't reach the package registries above right now:"
            say "check its DNS (/etc/resolv.conf), firewall or proxy. ./upgrade.sh --no-network-check skips this test."
            die "stopped; nothing was changed"
        fi
        say "package registries reachable"
    fi

    # ---------------------------------------------------------------- 4. backup
    local backup cert_before cert_after db_size="" dc_size="" dc_state=0 unit_n="" unit_svcs f
    backup=backups/$(date +%Y%m%d-%H%M%S)-from-${installed// /}
    mkdir -p -m 700 backups
    chmod 700 backups
    mkdir -p "$backup"
    # What runs now, to come back to if the upgrade fails (rollback_to).
    printf '%s\n' "$installed" >"$backup/installed-version"
    [ $replica = yes ] || smp_db_revision >"$backup/db-revision" 2>/dev/null || rm -f "$backup/db-revision"
    if [ $db_backup = yes ]; then
        step "Backing up the database (encrypted with SMP_BACKUP_KEY)"
        smp_db_backup "$backup/database.smpbackup" || { rm -rf -- "$backup"; die "no backup, so nothing was changed (see above; --no-db-backup skips it)"; }
        db_size=$(du -h "$backup/database.smpbackup" | cut -f1)
        say "$backup/database.smpbackup ($db_size), read back and checked"
        smp_dc_enabled || dc_state=$?
        [ $dc_state != 2 ] || { rm -rf -- "$backup"; die "no backup, so nothing was changed (see above; --no-db-backup skips it)"; }
        if [ $dc_state = 0 ]; then
            step "Backing up the domain controller (encrypted with SMP_BACKUP_KEY)"
            smp_dc_backup "$backup/domain.smpbackup" || { rm -rf -- "$backup"; die "no backup, so nothing was changed (see above; --no-db-backup skips it)"; }
            dc_size=$(du -h "$backup/domain.smpbackup" | cut -f1)
            say "$backup/domain.smpbackup ($dc_size), read back and checked"
        fi
        # several schools on one stack: each running unit's domain controller, a file each
        unit_svcs=$(smp_dc_units) || { rm -rf -- "$backup"; die "no backup, so nothing was changed (see above; --no-db-backup skips it)"; }
        if [ -n "$unit_svcs" ]; then
            step "Backing up the units' domain controllers (encrypted with SMP_BACKUP_KEY)"
            smp_dc_units_backup "$backup" || { rm -rf -- "$backup"; die "no backup, so nothing was changed (see above; --no-db-backup skips it)"; }
            for f in "$backup"/domain-*.smpbackup; do
                [ -e "$f" ] || continue
                say "$f ($(du -h "$f" | cut -f1)), read back and checked"
                unit_n=$((${unit_n:-0} + 1))
            done
        fi
    fi

    # Which domain controller containers run now: if the upgrade fails, a domain controller is imported back
    # only if the new version replaced its container (rollback_to, dc_unchanged).
    [ $replica = yes ] || dc_containers >"$backup/dc-containers" || rm -f "$backup/dc-containers"

    # Until it has finished or gone back: the marker (see the top), and signals that don't stop this script half way.
    # Ctrl-C and a dropped connection reach the running step too, which fails, so the upgrade goes back by itself below.
    printf '%s\n' "$backup" >"$UPGRADE_MARKER"
    trap ':' INT TERM
    # shellcheck disable=SC2064  # expand now: $backup is local to main()
    trap "exec >>'$here/$backup/upgrade.log' 2>&1 </dev/null" HUP  # (the terminal is gone)

    # ---------------------------------------------------------------- 5. files
    step "Replacing the files"
    cert_before=$(sha256sum nginx/certs/fullchain.pem 2>/dev/null | cut -d' ' -f1 || true)
    cp Version.toml "$work/installed-Version.toml"
    if ! smp_apply "$new" "$here" "$work/plan" "$here/$backup"; then
        # The lists (changed-files.txt, ...) are written once every old file is backed up, before any is replaced:
        # without them the backing up failed (a full disk, Ctrl-C) and no file of the installation was touched.
        if [ ! -f "$backup/changed-files.txt" ]; then
            rm -rf -- "$backup"
            rm -f "$UPGRADE_MARKER"
            die "backing up the files that change failed (see above; a full disk?): nothing was changed, SMP $installed runs as before"
        fi
        warn "Replacing the files failed (see above); putting the previous ones back."
        smp_restore_files "$here/$backup" "$here" || die "putting them back failed too: the previous files are in $backup/ (./upgrade.sh --rollback $backup)"
        date '+%Y-%m-%d %H:%M:%S' >"$backup/ROLLED-BACK"
        rm -f "$UPGRADE_MARKER"
        die "the upgrade was undone; SMP $installed is unchanged (its containers kept running)"
    fi
    say "$(cat "$work/plan/added" "$work/plan/changed" | wc -l) files written, $(wc -l <"$work/plan/removed") removed; previous copies: $backup/"

    # ---------------------------------------------------------------- 6. rebuild
    if [ $replica = yes ]; then
        step "Rebuilding the replica's samba-dc (the old one runs while it builds)"
    else
        step "Rebuilding with SMP $offered's installer"
    fi
    local started=yes dc_failed=no
    rm -f "$work/install-status"
    if [ $replica = yes ]; then
        replica_up || started=no
    elif ! SMP_UPGRADE_RUNNING=1 SMP_INSTALL_STATUS="$work/install-status" bash ./install.sh --local; then
        started=no
        # Only the domain controller didn't become healthy (in 10 minutes): SMP itself runs and serves users, so going
        # back would import the database backup and lose what they did since. The DC is left to finish (see the summary).
        [ "$(cat "$work/install-status" 2>/dev/null)" != dc-not-healthy ] || started=yes dc_failed=yes
    fi
    if [ $started = no ]; then
        printf '\n%sSMP %s did not build or start (see above): going back to %s.%s\n' "$R" "$offered" "$installed" "$N"
        if ! (rollback_to "$backup" "$offered" yes auto); then
            printf '\n%sGoing back did not finish either (see above).%s\n' "$R" "$N"
            say "The previous files and the database backup are in $backup/; once the problem is fixed:"
            say "  ./upgrade.sh --rollback $backup"
            exit 1
        fi
        die "the upgrade to SMP $offered failed; SMP $installed runs again (backup: $backup/)"
    fi

    # docker-compose.units.yml is made by the server (smp unit compose) and is not part of the release: made again
    # by the new one, now that it is up, so that a changed generator takes effect. The upgrade itself worked: only a warning.
    if [ -f docker-compose.units.yml ] && [ -f tools/units.sh ] && grep -qx docker-compose.units.yml < <(env_get COMPOSE_FILE | tr ':' '\n'); then
        step "Making the schools' compose file again (tools/units.sh)"
        warn "Multi-unit (several schools on one instance) is still being tested and is not stable yet. Use a single-unit install for production."
        sh tools/units.sh || warn "tools/units.sh failed (see above): the units run as before; run it again once the cause is fixed."
    fi
    rm -f "$UPGRADE_MARKER"
    trap - INT TERM HUP

    # ---------------------------------------------------------------- 7. summary
    cert_after=$(sha256sum nginx/certs/fullchain.pem 2>/dev/null | cut -d' ' -f1 || true)
    step "Upgraded: SMP $installed -> $offered"
    versions_table "$work/installed-Version.toml" Version.toml
    say ""
    say "files:    $(wc -l <"$work/plan/added") new, $(wc -l <"$work/plan/changed") changed, $(wc -l <"$work/plan/removed") removed"
    say "backup:   $backup/ (${db_size:+database $db_size, }${dc_size:+domain $dc_size, }${unit_n:+$unit_n unit domain(s), }the previous files; ./upgrade.sh --rollback goes back)"
    prune_backups "$backup"
    check_certificate "$cert_before" "$cert_after"
    if [ $dc_failed = yes ]; then
        warn ""
        warn "WARNING: the domain controller did not become healthy within 10 minutes (see above); the rest of SMP $offered runs."
        warn "Samba may still be converting its database: follow it with docker compose logs -f samba-dc. If it doesn't"
        warn "recover, ./upgrade.sh --rollback $backup goes back to SMP $installed (files, database and domain; work done"
        warn "in SMP since the upgrade is lost)."
        return 1
    fi
    dc_dbcheck
    [ $replica = no ] || replica_check
}

# dc_containers: "<service> <container id>" for each domain controller of this stack (samba-dc, and each unit's
# samba-dc-<slug>), the id empty when it isn't running. upgrade.sh keeps it in the backup as dc-containers.
dc_containers() {
    local svc units
    units=$(smp_dc_units 2>/dev/null) || units=""
    for svc in samba-dc $units; do
        printf '%s %s\n' "$svc" "$(docker compose ps -q --status running "$svc" </dev/null 2>/dev/null || true)"
    done
}
# dc_unchanged DIR SERVICE: SERVICE still runs in the container it ran in when DIR was made (DIR/dc-containers). Then
# the failed upgrade never started a new domain controller on its volume (`up -d` didn't run, or left it alone), and
# its domain holds nothing a rollback would have to undo: only what was done since the backup, which is kept.
dc_unchanged() {
    local was now
    was=$(sed -n "s/^$2 //p" "$1/dc-containers" 2>/dev/null | head -n 1)
    [ -n "$was" ] || return 1
    now=$(docker compose ps -q --status running "$2" </dev/null 2>/dev/null || true)
    [ "$now" = "$was" ]
}

# A replica host (the second domain controller): COMPOSE_FILE is its own compose file alone. Read from .env of the
# folder, which no upgrade replaces, so the answer is the same before, during and after one.
is_replica() { [ "$(env_get SMP_DC_ROLE)" = replica ] || [ "$(env_get COMPOSE_FILE)" = docker-compose.dc-replica.yml ]; }

# SMP_DC_IP must be an address of this host when the PCs reach the DC on the LAN (install.sh has the same check,
# dc_ip_check, and runs it for the first DC). Docker starts the DC without it (net.ipv4.ip_nonlocal_bind), but nobody
# answers ARP for the address and every domain logon fails. Only a warning: the upgrade worked.
dc_ip_check() {
    local ip addrs
    case $(env_get SMP_DC_LAN_ACCESS) in on | allowlist) ;; *) return 0 ;; esac
    ip=$(env_get SMP_DC_IP)
    command -v ip >/dev/null 2>&1 && [ -n "$ip" ] || return 0
    addrs=$(ip -o -4 addr 2>/dev/null || true)
    [ -n "$addrs" ] || return 0  # (can't tell)
    ! grep -qE "inet ${ip//./\\.}/" <<<"$addrs" || return 0
    warn ""
    warn "WARNING: the domain controller's address SMP_DC_IP=$ip is not an address of this server (ip -4 addr doesn't show it)."
    warn "The DC is running, but nothing on this network answers for $ip: the PCs on the LAN can't reach the domain controller"
    warn "and every domain logon fails (\"the domain isn't available\"). Add $ip to this server's LAN interface permanently"
    warn "(e.g. in /etc/network/interfaces or netplan), or correct SMP_DC_IP in .env; then run: docker compose up -d samba-dc"
    warn ""
}

# The replica's whole "install.sh --local": build first (the old container keeps serving the LAN), then swap, then wait
# until it is healthy (up to 10 minutes: Samba may convert its database on this start). Returns 1 with the reason shown.
replica_up() {
    local cid state="" _
    docker compose build samba-dc </dev/null || { echo "building the replica's image failed (see above); the old one still runs" >&2; return 1; }
    docker compose up -d samba-dc </dev/null || { echo "starting the replica failed (see above)" >&2; return 1; }
    for _ in $(seq 1 300); do
        cid=$(docker compose ps -q samba-dc </dev/null 2>/dev/null || true)
        state=""
        [ -z "$cid" ] || state=$(docker inspect -f '{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$cid" 2>/dev/null </dev/null || true)
        case $state in
            "running healthy" | "running none") say "the replica is up and healthy"; dc_ip_check; return 0 ;;
            exited* | dead*) break ;;
        esac
        sleep 2
    done
    echo "the replica did not become healthy (state: ${state:-not created}); docker compose logs samba-dc" >&2
    docker compose logs --no-log-prefix --tail 20 samba-dc </dev/null >&2 2>&1 || true
    return 1
}

# After a replica upgrade, like dc_dbcheck on the first DC: the result is only reported (the upgrade worked).
replica_check() {
    step "Checking the replica's domain database and replication"
    local out
    if out=$(docker compose exec -T samba-dc samba-tool dbcheck --cross-ncs </dev/null 2>&1); then
        say "$out" | tail -n 3
        say "${G}dbcheck is clean.${N}"
    else
        say "$out" | tail -n 20
        printf '%sdbcheck reported errors (or could not run), see above.%s\n' "$R" "$N"
        say "Nothing was rolled back. Read docs/domain-controller.md, \"Upgrading\" before leaving it like this."
    fi
    if out=$(docker compose exec -T samba-dc samba-tool drs showrepl </dev/null 2>&1); then
        say "$out" | tail -n 25
    else
        say "$out" | tail -n 10
        warn "drs showrepl failed (see above): check the replication by hand once the first DC is reachable."
    fi
}

# First domain controller of a two-DC domain: its .env lists the replica in SMP_DC_PEERS (a replica's
# own SMP_DC_PEERS lists the first one, hence the role test). Only a warning on failure: the upgrade worked.
dc_dbcheck() {
    [ -n "$(env_get SMP_DC_PEERS)" ] && [ "$(env_get SMP_DC_ROLE)" != replica ] || return 0
    step "Checking the domain database (a replica exists)"
    local out
    if out=$(docker compose exec -T samba-dc samba-tool dbcheck --cross-ncs </dev/null 2>&1); then
        say "$out" | tail -n 3
        say "${G}dbcheck is clean.${N} Now upgrade the replica host(s): run ./upgrade.sh in the replica's folder (docs/domain-controller.md, \"Upgrading\")."
    else
        say "$out" | tail -n 20
        printf '%sdbcheck reported errors (or could not run), see above.%s\n' "$R" "$N"
        say "Nothing was rolled back. Do NOT upgrade the replica until this is clean: docs/domain-controller.md, \"Upgrading\"."
    fi
}

# Only the newest upgrade backup is kept: a rollback can only go one upgrade back anyway
# (older backups belong to older files and database layouts). Only folders upgrade.sh made
# are removed; anything else in backups/ stays.
# Scheduled backups (tools/backup.sh) live in backups/scheduled/ with a retention of their own and
# are not matched here.
prune_backups() {  # prune_backups KEEP_DIR
    local d removed=0
    for d in backups/*-from-*/; do
        d=${d%/}
        if [ -d "$d" ] && [ "$d" != "$1" ] && [ -f "$d/changed-files.txt" ]; then
            rm -rf -- "$d"
            removed=$((removed + 1))
        fi
    done
    [ $removed = 0 ] || say "          $removed older backup(s) removed: only the newest is kept"
}

check_certificate() {  # check_certificate SHA256_BEFORE SHA256_AFTER
    if [ -n "$1" ] && [ "$1" != "$2" ]; then
        printf '\n%sThe HTTPS certificate changed.%s\n' "$R" "$N"
        say "PC agents trust exactly the certificate they first saw (unless it's a certificate the"
        say "PCs trust anyway), so they now refuse this server. Check nginx/certs/ and SMP_SERVER_NAMES"
        say "in .env; with the old certificate back (docker compose restart nginx) they reconnect."
    fi
}

# rollback_to [DIR] INSTALLED_VERSION ASSUME_YES manual|auto
#   manual (--rollback): always imports the database backup (asks first).
#   auto (a failed upgrade): imports it only if the new version had already changed the
#   database's layout (its migration revision differs from db-revision); otherwise the
#   database is still the old version's and is kept, with everything done meanwhile. The same
#   for each domain controller: imported back only if the upgrade had replaced its container.
# A domain controller backup that dc-restore would refuse (a second domain controller) is found
# before anything is stopped: manual asks whether to go back without it, auto leaves it as it is.
rollback_to() {
    local dir=$1 installed=$2 assume_yes=$3 mode=$4 target_version have_db cert_before
    if [ -z "$dir" ]; then  # the newest one not rolled back yet (names start with the time)
        local d
        for d in backups/*-from-*/; do
            # (one without changed-files.txt is incomplete: its upgrade stopped before it changed any file)
            if [ -d "$d" ] && [ -f "$d/changed-files.txt" ] && [ ! -e "$d/ROLLED-BACK" ]; then dir=$d; fi
        done
        [ -n "$dir" ] || die "no upgrade backup to go back to in backups/"
    fi
    dir=${dir%/}
    # An upgrade cut off (a power cut, kill -9) while it was still backing up the files had changed nothing yet.
    if [ ! -f "$dir/changed-files.txt" ] && [ -f "$UPGRADE_MARKER" ] && [ "$(head -n 1 "$UPGRADE_MARKER")" = "$dir" ]; then
        say "The upgrade that backed up into $dir/ was cut off before it changed any file: SMP $installed is as it was."
        rm -rf -- "$dir"
        rm -f "$UPGRADE_MARKER"
        return 0
    fi
    [ -f "$dir/changed-files.txt" ] || die "$dir is not a backup made by upgrade.sh"
    [ ! -e "$dir/ROLLED-BACK" ] || warn "$dir was rolled back to before ($(cat "$dir/ROLLED-BACK")); doing it again."
    target_version=$(cat "$dir/installed-version" 2>/dev/null || sh tools/version.sh release "$dir/Version.toml" 2>/dev/null || sh tools/version.sh release)
    have_db=no
    [ -f "$dir/database.smpbackup" ] && have_db=yes
    local have_dc=no keep_db=no unit_files=() unit_failed=no f
    [ -f "$dir/domain.smpbackup" ] && have_dc=yes
    for f in "$dir"/domain-*.smpbackup; do [ ! -e "$f" ] || unit_files+=("$f"); done
    if [ "$mode" = auto ] && [ -s "$dir/db-revision" ] && [ "$(smp_db_revision 2>/dev/null)" = "$(cat "$dir/db-revision")" ]; then
        keep_db=yes  # no migration ran: the database is still SMP $target_version's
        have_db=no
    fi
    # A domain controller whose container the failed upgrade never replaced still runs on its own data (e.g. the
    # build failed before `up -d`): kept as it is, with what was done in the domain meanwhile.
    local keep_dc=no kept_units=() restore_units=() slug
    if [ "$mode" = auto ]; then
        if [ $have_dc = yes ] && dc_unchanged "$dir" samba-dc; then have_dc=no keep_dc=yes; fi
        for f in ${unit_files[@]+"${unit_files[@]}"}; do
            slug=${f##*/domain-}
            slug=${slug%.smpbackup}
            if dc_unchanged "$dir" "samba-dc-$slug"; then kept_units+=("samba-dc-$slug"); else restore_units+=("$f"); fi
        done
        unit_files=(${restore_units[@]+"${restore_units[@]}"})
    fi

    step "Going back to SMP $target_version (from $installed), using $dir/"
    say "files:     $(wc -l <"$dir/changed-files.txt") put back, $(wc -l <"$dir/removed-files.txt") restored, $(wc -l <"$dir/added-files.txt") removed"
    if is_replica; then
        say "domain:    a replica is never restored from a backup: only its files and its image go back (its volume is kept as it is)"
        warn "If the newer Samba already converted the volume and the old image won't open it, re-join the replica (docs/domain-controller.md, \"Restore with two controllers\")."
    elif [ $keep_db = yes ]; then
        say "database:  kept as it is (the upgrade hadn't changed its layout yet: nothing is lost)"
    elif [ $have_db = yes ]; then
        say "database:  back to the backup of $(date -r "$dir/database.smpbackup" '+%Y-%m-%d %H:%M')"
        warn "Everything done in SMP since then is lost: new or changed users, devices, settings,"
        warn "blocklist entries, audit log entries. (The current database is kept as smp_before_restore.)"
    else
        warn "This backup has no database (--no-db-backup): only the files go back, the database stays as"
        warn "it is now. If the newer version changed its layout, SMP $target_version may not start."
    fi
    if [ $have_dc = yes ]; then
        say "domain:    the domain controller goes back to the backup of $(date -r "$dir/domain.smpbackup" '+%Y-%m-%d %H:%M')"
        warn "Domain changes since then are lost (accounts, passwords, joined PCs); the current state is kept as .before-restore.sock in the DC's volume until the next restore."
    elif [ $keep_dc = yes ]; then
        say "domain:    kept as it is (the upgrade hadn't replaced the domain controller's container: nothing is lost)"
    elif ! is_replica && smp_dc_enabled 2>/dev/null; then
        say "domain:    this backup has no domain controller backup: the domain controller is left as it is"
    fi
    if [ ${#unit_files[@]} -gt 0 ]; then
        say "units:     ${#unit_files[@]} unit domain controller(s) go back too, each from its own file into its own service (a unit with no file is left as it is):"
        for f in "${unit_files[@]}"; do say "              ${f##*/}"; done
        warn "A unit that dc-restore refuses (its domain has a second domain controller) is reported and left as it is; the others go on."
    fi
    [ ${#kept_units[@]} = 0 ] || say "units:     kept as they are (the upgrade hadn't replaced their containers): ${kept_units[*]}"
    if [ "$assume_yes" = no ]; then
        yesno "Go back to SMP $target_version?" n || die "stopped; nothing was changed"
    fi

    if [ $have_db = yes ]; then
        step "Checking the database backup"
        smp_db_verify "$dir/database.smpbackup" || die "nothing was changed"
        say "it opens with this SMP_BACKUP_KEY and holds a complete dump"
    fi
    if [ $have_dc = yes ]; then
        step "Checking the domain controller backup"
        smp_dc_verify "$dir/domain.smpbackup" || die "nothing was changed"
        say "it opens with this SMP_BACKUP_KEY and is a readable archive"
        # What dc-restore would refuse (a second domain controller), found before anything is stopped.
        if ! smp_dc_check "$dir/domain.smpbackup"; then
            warn "The domain controller can't go back to this backup (see above; with a second domain controller it never does:"
            warn "docs/domain-controller.md, \"Restore with two controllers\")."
            if [ "$mode" = manual ]; then
                [ "$assume_yes" = no ] || die "stopped; nothing was changed (without --yes it asks whether to go back without the domain controller)"
                yesno "Go back without the domain controller (it stays as it is now)?" n || die "stopped; nothing was changed"
            else
                warn "It is left as it is; the rest goes back."
            fi
            have_dc=no
        else
            say "dc-restore accepts it"
        fi
    fi
    if [ ${#unit_files[@]} -gt 0 ]; then
        step "Checking the units' domain controller backups"
        smp_dc_units_verify "$dir" || die "nothing was changed"
        say "they open with this SMP_BACKUP_KEY and are readable archives"
    fi

    step "Putting the files back"
    cert_before=$(sha256sum nginx/certs/fullchain.pem 2>/dev/null | cut -d' ' -f1 || true)
    # shellcheck source=tools/release.sh
    source tools/release.sh
    smp_restore_files "$dir" "$PWD" || die "putting the files back failed (see above); run ./upgrade.sh --rollback $dir again"
    say "files of SMP $target_version are back"

    step "Building SMP $target_version (the current one keeps running meanwhile)"
    { docker compose build server </dev/null && docker compose build </dev/null; } || die "building failed (see above); fix it and run ./upgrade.sh --rollback $dir again"  # one large compile at a time (install.sh)

    if [ $have_db = yes ] || [ $have_dc = yes ] || [ ${#unit_files[@]} -gt 0 ]; then
        # shellcheck source=tools/db-backup.sh
        source tools/db-backup.sh  # the old version's copy, now in place
    fi
    if [ $have_db = yes ]; then
        step "Restoring the database (SMP is offline until it's back up)"
        docker compose stop server </dev/null
        smp_db_restore "$dir/database.smpbackup" || die "restoring failed (see above); the server is stopped. Fix it and run ./upgrade.sh --rollback $dir again"
        say "database restored"
        # installers uploaded since the backup: kept a while, not deleted at the next start (an older db-backup.sh lacks it)
        ! declare -F smp_software_hold >/dev/null || smp_software_hold \
            || warn "can't tell SMP to keep the uploaded installers for now (see above): installers uploaded since the upgrade are deleted when SMP starts"
        # the users' files: the same, and the PCs give back what they made since (an older db-backup.sh lacks it)
        ! declare -F smp_files_restored >/dev/null || smp_files_restored \
            || warn "can't tell SMP about the restore (see above): the users' files made since the upgrade are deleted when SMP starts, and the PCs don't give theirs back"
    fi
    if [ $have_dc = yes ]; then
        step "Restoring the domain controller (it is offline until it's back up)"
        docker compose stop samba-dc </dev/null
        smp_dc_restore "$dir/domain.smpbackup" || die "restoring failed (see above); the domain controller is stopped. Fix it and run ./upgrade.sh --rollback $dir again"
        say "domain controller restored"
    fi
    if [ ${#unit_files[@]} -gt 0 ]; then
        step "Restoring the units' domain controllers (each is offline until it's back up)"
        smp_dc_units_restore "$dir" ${kept_units[@]+"${kept_units[@]}"} || unit_failed=yes  # reported above; the others went on, and all are started below
    fi

    step "Starting SMP $target_version"
    if is_replica; then
        replica_up || die "the replica $target_version did not start (see above)"
    else
        SMP_UPGRADE_RUNNING=1 bash ./install.sh --local || die "SMP $target_version did not start (see above)"
    fi
    date '+%Y-%m-%d %H:%M:%S' >"$dir/ROLLED-BACK"
    rm -f "$UPGRADE_MARKER"  # (back at a version as it was installed: nothing is half done any more)
    step "Back at SMP $target_version"
    check_certificate "$cert_before" "$(sha256sum nginx/certs/fullchain.pem 2>/dev/null | cut -d' ' -f1 || true)"
    [ $have_db = no ] || say "The database from before the rollback is kept as smp_before_restore (until the next restore)."
    [ $unit_failed = no ] || warn "Not every unit's domain controller went back (see above): those run as they did before the rollback, the rest of SMP is back at $target_version."
}

# Sourced (the tests do that): only the functions are wanted.
if [ -n "${BASH_SOURCE[0]:-}" ] && [ "${BASH_SOURCE[0]}" != "$0" ]; then return 0; fi
main "$@"
exit
