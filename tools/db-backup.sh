# shellcheck shell=bash
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# Encrypted backups of SMP's database and of the Samba domain controller; sourced (bash) by
# upgrade.sh, run from the install folder (docker compose finds the stack there, and reads
# COMPOSE_FILE / COMPOSE_PROFILES from its .env).
#
#   smp_db_backup FILE    pg_dump of the running database, encrypted -> FILE (chmod 600),
#                         then checked by smp_db_verify; FILE appears only if all went well
#   smp_db_verify FILE    decrypts FILE completely and checks that pg_restore can read it
#   smp_db_restore FILE   replaces the database with FILE. The server must be stopped.
#                         The replaced database is kept as smp_before_restore (until the
#                         next restore) in case the restore itself was the mistake.
#   smp_db_revision       the database's migration revision (Alembic), e.g. to tell whether
#                         a failed upgrade had already changed the database's layout
#   smp_db_cluster        the database server's identity (PostgreSQL's system identifier, made
#                         when its data directory was created): the same for every backup of
#                         this install, another one on a rebuilt server (a restore into it too)
#
#   smp_dc_enabled        is the samba-dc service part of the configured stack? (0 yes, 1 no,
#                         2 the compose configuration can't be read)
#   smp_dc_backup FILE [SERVICE]
#                         the DC's backup (/smp/dc-backup in the running container: a tar stream),
#                         encrypted -> FILE (chmod 600), then checked by smp_dc_verify. SERVICE is
#                         samba-dc (the default) or a unit's samba-dc-<slug> (several schools on one
#                         stack, tools/units.sh)
#   smp_dc_verify FILE    decrypts FILE completely and checks that it is a readable tar
#   smp_dc_restore FILE [SERVICE]
#                         replaces the DC's state (the sambadata volume) with FILE, in a one-off
#                         container (/smp/dc-restore). The DC must be stopped. The replaced state
#                         is kept inside the volume (.before-restore.sock, see docs/domain-controller.md).
#                         /smp/dc-restore refuses a database with a second domain controller.
#   smp_dc_check FILE [SERVICE]
#                         would smp_dc_restore take FILE? /smp/dc-restore --check in a one-off
#                         container: the same checks (a second domain controller included), nothing
#                         is changed, and the DC may be running. Run it before stopping anything.
#
#   Units' domain controllers (services samba-dc-<slug>, only when docker-compose.units.yml is in
#   COMPOSE_FILE). Each one's file is DIR/domain-<slug>.smpbackup, next to the main DC's domain.smpbackup:
#   smp_dc_units                 their service names, one per line (return 2: compose can't be read)
#   smp_dc_units_backup DIR      every RUNNING one -> DIR/domain-<slug>.smpbackup; one that is not running
#                                is warned about and left out; returns 1 when a running one fails
#   smp_dc_units_verify DIR      smp_dc_verify of every DIR/domain-<slug>.smpbackup
#   smp_dc_units_restore DIR [SERVICE...]
#                                each DIR/domain-<slug>.smpbackup goes into ITS OWN service samba-dc-<slug>
#                                only (the service is made from the file name; a file whose service isn't in
#                                this stack is skipped). Stops that service, restores, leaves it stopped for
#                                the caller's `up`. A refusal (a second DC, see above) or any other failure
#                                is reported and the others still go on; returns 1 if any failed. The
#                                SERVICEs named after DIR are left as they are (their files are skipped).
#
# Encryption is `smp backup` (server/smp/core/backup.py: streamed AES-256-GCM) with
# SMP_BACKUP_KEY from .env, in a one-off server container: the key reaches only that
# container (not the running server, not a command line), and the host needs nothing
# but docker. The dump itself never touches the disk unencrypted.
#
# Used by upgrade.sh (a backup before every upgrade) and by tools/backup.sh (scheduled backups,
# with their own retention and restore).
# TODO(issue #13): a copy of the backups off the server is not automated yet.

# The server image's `smp backup`; works whether or not the server is running. Compose's
# own progress lines are shown only when it fails (they'd bury the messages that matter).
_smp_backup_cmd() {
    local err status=0
    err=$(mktemp)
    docker compose run --rm --no-deps -T -e SMP_BACKUP_KEY server smp backup "$1" 2>"$err" || status=$?
    [ $status = 0 ] || grep -v -E '^ *Container .* (Creating|Created)' "$err" >&2
    rm -f "$err"
    return $status
}

_smp_db_up() {
    docker compose up -d --wait db </dev/null >/dev/null 2>&1 || { echo "the database container doesn't start" >&2; return 1; }
}

smp_db_backup() {
    local out=$1
    _smp_db_up || return 1
    (
        set -o pipefail
        umask 077
        docker compose exec -T db pg_dump -U smp -d smp --format=custom </dev/null | _smp_backup_cmd encrypt >"$out.part"
    ) || { rm -f "$out.part"; echo "the database backup failed" >&2; return 1; }
    smp_db_verify "$out.part" >/dev/null || { rm -f "$out.part"; echo "the new backup doesn't read back; not kept" >&2; return 1; }
    chmod 600 "$out.part"
    mv -f "$out.part" "$out"
}

smp_db_revision() {
    _smp_db_up || return 1
    docker compose exec -T db psql -U smp -d smp -tAq -c \
        "SELECT coalesce(string_agg(version_num, ',' ORDER BY version_num), '') FROM alembic_version" </dev/null
}

smp_db_cluster() {
    _smp_db_up || return 1
    docker compose exec -T db psql -U smp -d smp -tAq -c "SELECT system_identifier FROM pg_control_system()" </dev/null
}

smp_db_verify() {
    local file=$1
    [ -s "$file" ] || { echo "no backup at $file" >&2; return 1; }
    _smp_db_up || return 1
    # The whole file is decrypted (a damaged or cut-off one fails), and pg_restore reads
    # the dump's table of contents; `cat` takes the rest so nothing stops early.
    (
        set -o pipefail
        _smp_backup_cmd decrypt <"$file" | docker compose exec -T db sh -c 'pg_restore --list >/dev/null && cat >/dev/null'
    ) || { echo "the backup $file can't be read (wrong SMP_BACKUP_KEY in .env, or a damaged file)" >&2; return 1; }
}

smp_db_restore() {
    local file=$1 psql=(docker compose exec -T -e PGOPTIONS=--client-min-messages=warning db psql -U smp -d postgres -v ON_ERROR_STOP=1 -q)
    smp_db_verify "$file" || return 1  # never touch the database for a backup that doesn't open
    "${psql[@]}" -c 'DROP DATABASE IF EXISTS smp_restore' -c 'CREATE DATABASE smp_restore OWNER smp' </dev/null \
        || { echo "can't create a database to restore into" >&2; return 1; }
    # Into a new database first: until it has fully worked, the current one stays as it is.
    if ! (
        set -o pipefail
        _smp_backup_cmd decrypt <"$file" | docker compose exec -T db pg_restore -U smp -d smp_restore --exit-on-error --single-transaction
    ); then
        "${psql[@]}" -c 'DROP DATABASE IF EXISTS smp_restore' </dev/null || true
        echo "restoring the backup failed; the database is unchanged" >&2
        return 1
    fi
    "${psql[@]}" -c 'DROP DATABASE IF EXISTS smp_before_restore WITH (FORCE)' \
        -c 'ALTER DATABASE smp RENAME TO smp_before_restore' \
        -c 'ALTER DATABASE smp_restore RENAME TO smp' </dev/null \
        || { echo "couldn't switch to the restored database (is the server still connected?)" >&2; return 1; }
}

smp_dc_enabled() {
    local services
    services=$(docker compose config --services </dev/null 2>/dev/null) || { echo "can't read the docker compose configuration" >&2; return 2; }
    grep -qx samba-dc <<<"$services"
}

smp_dc_backup() {
    local out=$1 svc=${2:-samba-dc}
    [ -n "$(docker compose ps -q --status running "$svc" </dev/null 2>/dev/null)" ] \
        || { echo "the domain controller isn't running (docker compose logs $svc)" >&2; return 1; }
    (
        set -o pipefail
        umask 077
        docker compose exec -T "$svc" /smp/dc-backup </dev/null | _smp_backup_cmd encrypt >"$out.part"
    ) || { rm -f "$out.part"; echo "the domain controller backup failed" >&2; return 1; }
    smp_dc_verify "$out.part" >/dev/null || { rm -f "$out.part"; echo "the new domain controller backup doesn't read back; not kept" >&2; return 1; }
    chmod 600 "$out.part"
    mv -f "$out.part" "$out"
}

smp_dc_verify() {
    local file=$1 members
    [ -s "$file" ] || { echo "no backup at $file" >&2; return 1; }
    # The whole file is decrypted (a damaged or cut-off one fails) and must be a tar.bz2 with files in
    # it (samba-tool's format; -j because tar can't detect compression on a pipe); `cat` takes what
    # tar leaves unread (its end padding) so decrypting never stops early.
    (
        set -o pipefail
        _smp_backup_cmd decrypt <"$file" | { members=$(tar -tj) && [ -n "$members" ] && cat >/dev/null; }
    ) || { echo "the backup $file can't be read (wrong SMP_BACKUP_KEY in .env, or a damaged file)" >&2; return 1; }
}

smp_dc_restore() {
    local file=$1 svc=${2:-samba-dc}
    smp_dc_verify "$file" || return 1  # never touch the volume for a backup that doesn't open
    [ -z "$(docker compose ps -q --status running "$svc" </dev/null 2>/dev/null)" ] \
        || { echo "the domain controller is running: stop it first (docker compose stop $svc)" >&2; return 1; }
    (
        set -o pipefail
        _smp_backup_cmd decrypt <"$file" | docker compose run --rm --no-deps -T --entrypoint /smp/dc-restore "$svc"
    ) || { echo "restoring the domain controller failed (see above)" >&2; return 1; }
}

smp_dc_check() {
    local file=$1 svc=${2:-samba-dc} err status=0
    err=$(mktemp)
    (
        set -o pipefail
        _smp_backup_cmd decrypt <"$file" | docker compose run --rm --no-deps -T --entrypoint /smp/dc-restore "$svc" --check
    ) >/dev/null 2>"$err" || status=$?
    # An image from before --check (it answers with its usage): the restore itself still checks.
    if [ $status = 2 ] && grep -q '^usage: dc-restore' "$err"; then status=0; fi
    [ $status = 0 ] || { grep -v -E '^ *Container .* (Creating|Created)' "$err" >&2; echo "the domain controller $svc can't be restored from $file (see above)" >&2; }
    rm -f "$err"
    return $status
}

# ---- the units' domain controllers (several schools on one stack)

smp_dc_units() {
    local services
    services=$(docker compose config --services </dev/null 2>/dev/null) || { echo "can't read the docker compose configuration" >&2; return 2; }
    grep -E '^samba-dc-[a-z0-9]([a-z0-9-]*[a-z0-9])?$' <<<"$services" || true
}

smp_dc_units_backup() {
    local dir=$1 svcs svc
    svcs=$(smp_dc_units) || return 1
    for svc in $svcs; do
        if [ -z "$(docker compose ps -q --status running "$svc" </dev/null 2>/dev/null)" ]; then
            echo "warning: the domain controller $svc isn't running: its domain is NOT in this backup (docker compose logs $svc)" >&2
            continue
        fi
        smp_dc_backup "$dir/domain-${svc#samba-dc-}.smpbackup" "$svc" || { echo "the backup of $svc failed" >&2; return 1; }
    done
}

smp_dc_units_verify() {
    local f
    for f in "$1"/domain-*.smpbackup; do
        [ -e "$f" ] || continue
        smp_dc_verify "$f" || return 1
    done
}

smp_dc_units_restore() {
    local f slug svc svcs failed=0 dir=$1
    shift
    svcs=$(smp_dc_units) || return 1
    for f in "$dir"/domain-*.smpbackup; do
        [ -e "$f" ] || continue
        slug=${f##*/domain-}
        slug=${slug%.smpbackup}
        svc=samba-dc-$slug
        if [ $# -gt 0 ] && grep -qx -- "$svc" < <(printf '%s\n' "$@"); then continue; fi  # left as it is (the caller's choice)
        if ! [[ $slug =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?$ ]] || ! grep -qx "$svc" <<<"$svcs"; then
            echo "warning: ${f##*/} is skipped: this stack has no domain controller $svc" >&2
            continue
        fi
        echo "restoring $svc from ${f##*/}"
        if docker compose stop "$svc" </dev/null && smp_dc_restore "$f" "$svc"; then
            echo "$svc restored"
        else
            echo "$svc was NOT restored (see above). If /smp/dc-restore refused because the domain has a second domain controller, nothing was changed: a replica is re-joined, never restored (docs/domain-controller.md, \"Second domain controller\"). The other units go on." >&2
            failed=$((failed + 1))
        fi
    done
    [ $failed = 0 ]
}
