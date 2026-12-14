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
#   smp_certs_backup FILE nginx/certs/ (the HTTPS certificate and its key, the hidden .self-signed-names, the
#                         ACME state): a tar of it, read in a one-off nginx container (the key may belong to root),
#                         encrypted -> FILE (chmod 600), then checked by smp_certs_verify. The PC agents trust
#                         exactly this certificate: a rebuilt server needs it back
#   smp_certs_verify FILE decrypts FILE completely and checks that it is a readable tar of certs/
#   smp_certs_restore FILE
#                         puts FILE's certs/ in place of nginx/certs/'s files (a one-off nginx container); nothing
#                         is changed when FILE holds no certificate or the same one. Restart nginx afterwards
#
#   Units' domain controllers (services samba-dc-<slug>, only when docker-compose.units.yml is in
#   COMPOSE_FILE). Each one's file is DIR/domain-<slug>.smpbackup, next to the main DC's domain.smpbackup:
#   smp_dc_units                 their service names, one per line (return 2: compose can't be read)
#   smp_dc_units_missing DIR     the services of DIR's domain-<slug>.smpbackup files that this stack has no
#                                domain controller for, one per line (return 2: compose can't be read)
#   smp_dc_units_backup DIR      every RUNNING one -> DIR/domain-<slug>.smpbackup; one that is not running
#                                is warned about and left out (its service is added to SMP_DC_SKIPPED, space
#                                separated); returns 1 when a running one fails
#   smp_dc_units_verify DIR      smp_dc_verify of every DIR/domain-<slug>.smpbackup
#   smp_dc_units_restore DIR [SERVICE...]
#                                each DIR/domain-<slug>.smpbackup goes into ITS OWN service samba-dc-<slug>
#                                only (the service is made from the file name; a file whose service isn't in
#                                this stack is not restored, and counts as failed). Stops that service,
#                                restores, leaves it stopped for the caller's `up`. A refusal (a second DC, see
#                                above) or any other failure is reported and the others still go on; returns 1
#                                if any failed. The SERVICEs named after DIR are left as they are (their files
#                                are skipped).
#
# Encryption is `smp backup` (server/smp/core/backup.py: streamed AES-256-GCM) with
# SMP_BACKUP_KEY from .env, in a one-off server container: the key reaches only that
# container (not the running server, not a command line), and the host needs nothing
# but docker. The dump itself never touches the disk unencrypted.
#
#   smp_software_hold [DAYS]     after a database restore: SMP keeps uploaded installers that the restored database
#                                doesn't know for DAYS days (default 30) instead of deleting them at its next start
#                                (they belong to packages made after the backup; going back to smp_before_restore,
#                                or another restore, needs them). A file in the software volume, read by
#                                server/smp/modules/software/storage.py. Run with the server stopped or running.
#   smp_files_restored [DAYS]    the same for the users' files (the files volume), and a new random restore id there:
#                                a PC that synced after the backup's time then gives back what it has instead of
#                                deleting what the restored database lost (server/smp/modules/files/storage.py)
#
#   The users' files (My files), in scheduled backups only. Their contents go to a STORE beside the dated backups
#   (backups/scheduled/files/: each content once, encrypted, under a name that says nothing without the key), each
#   backup gets DIR/files-index.smpbackup (which contents were on the volume then). `smp files-backup` does the work in
#   a one-off server container (server/smp/modules/files/backup.py):
#   smp_files_backup PARTDIR STORE   the contents STORE lacks -> STORE, the index -> PARTDIR; sets SMP_FILES_NEW
#                                (how many) and SMP_FILES_NEW_SIZE. New contents enter STORE only once whole
#   smp_files_verify FILE        decrypts an index; prints how many contents it lists
#   smp_files_missing DIR STORE  sets SMP_FILES_NEED (contents of DIR's index the volume lacks) and SMP_FILES_ABSENT
#                                (of those, how many STORE lacks too)
#   smp_files_restore DIR STORE  puts back into the volume what DIR's index lists and the volume lacks (each one's
#                                SHA-256 is checked; nothing on the volume is changed or removed). Sets SMP_FILES_ABSENT
#                                (those STORE lacks: left out; smp_files_missing tells them beforehand)
#   smp_files_prune STORE DIR... removes from STORE what no DIR's index lists (nothing when no DIR has an index);
#                                prints how many
#
# Used by upgrade.sh (a backup before every upgrade) and by tools/backup.sh (scheduled backups,
# with their own retention, restore, and a copy off the server: SMP_BACKUP_REMOTE).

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

# ---- uploaded installers (the software volume): not in the backups

smp_software_hold() {
    local days=${1:-30} err status=0
    err=$(mktemp)
    # shellcheck disable=SC2016  # (expanded by the container's sh)
    docker compose run --rm --no-deps -T --entrypoint sh server -c \
        'd=${SMP_SOFTWARE_DIR:?}; [ -d "$d" ] || exit 0; echo $(( $(date +%s) + $0 * 86400 )) > "$d/.keep-unused-until.part" && mv -f "$d/.keep-unused-until.part" "$d/.keep-unused-until"' \
        "$days" </dev/null 2>"$err" || status=$?
    [ $status = 0 ] || grep -v -E '^ *Container .* (Creating|Created)' "$err" >&2
    rm -f "$err"
    return $status
}

# ---- the users' files (My files, the files volume)

smp_files_restored() {
    local days=${1:-30} err status=0
    err=$(mktemp)
    # (the hold as for installers; the restore id: a new random one per restore)
    # shellcheck disable=SC2016  # (expanded by the container's sh)
    docker compose run --rm --no-deps -T --entrypoint sh server -c \
        'd=${SMP_FILES_DIR:-}; [ -n "$d" ] && [ -d "$d" ] || exit 0
         echo $(( $(date +%s) + $0 * 86400 )) > "$d/.keep-unused-until.part" && mv -f "$d/.keep-unused-until.part" "$d/.keep-unused-until" &&
         id=$(od -An -N16 -tx1 /dev/urandom | tr -d " \n") && [ ${#id} = 32 ] &&
         echo "$id" > "$d/.restore-id.part" && mv -f "$d/.restore-id.part" "$d/.restore-id"' \
        "$days" </dev/null 2>"$err" || status=$?
    [ $status = 0 ] || grep -v -E '^ *Container .* (Creating|Created)' "$err" >&2
    rm -f "$err"
    return $status
}

# `smp files-backup ACTION` in a one-off server container (smp/modules/files/backup.py): stdin -> stdout, the key
# only in that container. Its own warnings are passed on; compose's progress lines only when it fails.
_smp_files_cmd() {
    local err status=0
    err=$(mktemp)
    docker compose run --rm --no-deps -T -e SMP_BACKUP_KEY server smp files-backup "$1" 2>"$err" || status=$?
    if [ $status = 0 ]; then grep -E '^warning:' "$err" >&2 || true; else grep -v -E '^ *Container .* (Creating|Created)' "$err" >&2; fi
    rm -f "$err"
    return $status
}

_smp_files_store_names() {  # the names in the store, one per line
    [ ! -d "$1" ] || find "$1" -mindepth 2 -maxdepth 2 -type f -name '*.smpbackup' -printf '%f\n' | sed 's/\.smpbackup$//'
}

smp_files_backup() {
    local part=$1 store=$2 work shard
    work=$(dirname "$store")/.files-export.part  # (the caller holds the lock; a killed run's goes at the next run)
    rm -rf -- "$work"
    { mkdir -p "$store" && chmod 700 "$store" && mkdir -m 700 "$work"; } || { echo "can't make $store" >&2; return 1; }
    (
        set -o pipefail
        umask 077
        _smp_files_store_names "$store" | _smp_files_cmd export | tar -x -f - -C "$work"
    ) || { rm -rf -- "$work"; echo "the files backup failed" >&2; return 1; }
    smp_files_verify "$work/files-index.smpbackup" >/dev/null || { rm -rf -- "$work"; echo "the files index doesn't read back; not kept" >&2; return 1; }
    # shellcheck disable=SC2034  # (read by the caller)
    SMP_FILES_NEW=0 SMP_FILES_NEW_SIZE=0
    if [ -d "$work/files" ]; then
        # shellcheck disable=SC2034
        SMP_FILES_NEW=$(find "$work/files" -type f | wc -l)
        # shellcheck disable=SC2034
        SMP_FILES_NEW_SIZE=$(du -sh "$work/files" | cut -f1)
        # Into the store only once whole (a content in the store is never sent again), one shard at a time.
        for shard in "$work"/files/*/; do
            shard=$(basename "$shard")
            [ -d "$work/files/$shard" ] || continue
            if ! { mkdir -p "$store/$shard" && chmod 700 "$store/$shard" && find "$work/files/$shard" -type f -name '*.smpbackup' -exec mv -f -t "$store/$shard" {} +; }; then
                rm -rf -- "$work"; echo "can't move the new contents into $store" >&2; return 1
            fi
        done
    fi
    if ! { chmod 600 "$work/files-index.smpbackup" && mv -f "$work/files-index.smpbackup" "$part/files-index.smpbackup"; }; then
        rm -rf -- "$work"; echo "can't keep the files index" >&2; return 1
    fi
    rm -rf -- "$work"
}

smp_files_verify() {
    local file=$1
    [ -s "$file" ] || { echo "no files index at $file" >&2; return 1; }
    local lines
    lines=$(_smp_files_cmd list <"$file") || { echo "the files index $file can't be read (wrong SMP_BACKUP_KEY in .env, or a damaged file)" >&2; return 1; }
    grep -c . <<<"$lines" || true  # how many contents it lists
}

smp_files_missing() {
    local dir=$1 store=$2 need n
    need=$(_smp_files_cmd missing <"$dir/files-index.smpbackup") || { echo "can't read $dir/files-index.smpbackup" >&2; return 1; }
    SMP_FILES_NEED=0 SMP_FILES_ABSENT=0
    for n in $need; do
        SMP_FILES_NEED=$((SMP_FILES_NEED + 1))
        [ -f "$store/${n:0:2}/$n.smpbackup" ] || SMP_FILES_ABSENT=$((SMP_FILES_ABSENT + 1))
    done
}

smp_files_restore() {
    local dir=$1 store=$2 need list n status=0
    [ -s "$dir/files-index.smpbackup" ] || { echo "files: none in this backup"; return 0; }
    need=$(_smp_files_cmd missing <"$dir/files-index.smpbackup") || { echo "can't read $dir/files-index.smpbackup" >&2; return 1; }
    list=$(mktemp)
    SMP_FILES_ABSENT=0
    for n in $need; do
        if [ -f "$store/${n:0:2}/$n.smpbackup" ]; then printf '%s/%s.smpbackup\n' "${n:0:2}" "$n" >>"$list"; else SMP_FILES_ABSENT=$((SMP_FILES_ABSENT + 1)); fi
    done
    if [ -s "$list" ]; then
        # the index first: it says whose and what each store file is
        # (-C is relative to the one before it: the store's own path)
        ( set -o pipefail; tar -c -f - -C "$dir" files-index.smpbackup -C "$(cd "$store" && pwd -P)" -T "$list" | _smp_files_cmd import ) || status=$?
    else
        echo "files: the volume has every content of this backup"
    fi
    rm -f "$list"
    [ $status = 0 ] || echo "putting the files back failed (see above)" >&2
    return $status
}

smp_files_prune() {
    local store=$1 d keep_file have removed indexes=()
    shift
    [ -d "$store" ] || { echo 0; return 0; }
    for d in "$@"; do [ ! -s "$d/files-index.smpbackup" ] || indexes+=("$d/files-index.smpbackup"); done
    # no backup with an index (SMP_BACKUP_FILES=no for a long time): nothing is removed; delete the folder by hand
    [ ${#indexes[@]} -gt 0 ] || { echo 0; return 0; }
    keep_file=$(mktemp)
    ( set -o pipefail; tar -c -f - -- "${indexes[@]}" 2>/dev/null | _smp_files_cmd keep >"$keep_file" ) \
        || { rm -f "$keep_file"; echo "can't read the files indexes: nothing is removed from $store" >&2; return 1; }
    have=$(_smp_files_store_names "$store" | grep -v -x -F -f "$keep_file" || true)
    rm -f "$keep_file"
    removed=0
    for d in $have; do rm -f -- "$store/${d:0:2}/$d.smpbackup" && removed=$((removed + 1)); done
    find "$store" -mindepth 1 -maxdepth 1 -type d -empty -delete 2>/dev/null || true
    echo "$removed"
}

# ---- the HTTPS certificate (nginx/certs/)

# A one-off nginx container with nginx/certs/ at /etc/nginx/certs, as root (the key may belong to root, and the
# host needs nothing but docker); its arguments are the command. Compose's own progress lines are shown only
# when it fails.
_smp_nginx_run() {
    local err status=0
    err=$(mktemp)
    # SMP_NGINX_IP empty: the running nginx holds its fixed address, a one-off container takes any free one
    SMP_NGINX_IP='' docker compose run --rm --no-deps -T --entrypoint "$1" nginx "${@:2}" 2>"$err" || status=$?
    [ $status = 0 ] || grep -v -E '^ *Container .* (Creating|Created)' "$err" >&2
    rm -f "$err"
    return $status
}

smp_certs_backup() {
    local out=$1
    (
        set -o pipefail
        umask 077
        _smp_nginx_run tar -c -f - -C /etc/nginx certs </dev/null | _smp_backup_cmd encrypt >"$out.part"
    ) || { rm -f "$out.part"; echo "the certificate backup (nginx/certs) failed" >&2; return 1; }
    smp_certs_verify "$out.part" >/dev/null || { rm -f "$out.part"; echo "the new certificate backup doesn't read back; not kept" >&2; return 1; }
    chmod 600 "$out.part"
    mv -f "$out.part" "$out"
}

smp_certs_verify() {
    local file=$1 members
    [ -s "$file" ] || { echo "no backup at $file" >&2; return 1; }
    (
        set -o pipefail
        _smp_backup_cmd decrypt <"$file" | { members=$(tar -t -f -) && grep -q '^certs/' <<<"$members" && cat >/dev/null; }
    ) || { echo "the backup $file can't be read (wrong SMP_BACKUP_KEY in .env, or a damaged file)" >&2; return 1; }
}

smp_certs_restore() {
    local file=$1
    smp_certs_verify "$file" || return 1  # never touch nginx/certs for a backup that doesn't open
    # Unpacked in the container first: nginx/certs is changed only once the whole backup has been read.
    # shellcheck disable=SC2016  # (expanded by the container's sh)
    (
        set -o pipefail
        _smp_backup_cmd decrypt <"$file" | _smp_nginx_run sh -c '
            set -eu
            c=/etc/nginx/certs t=$(mktemp -d)
            tar -x -f - -C "$t" && cat >/dev/null
            if [ ! -s "$t/certs/fullchain.pem" ] || [ ! -s "$t/certs/privkey.pem" ]; then
                echo "the backup holds no certificate: nginx/certs is left as it is"
            elif cmp -s "$t/certs/fullchain.pem" "$c/fullchain.pem" && cmp -s "$t/certs/privkey.pem" "$c/privkey.pem"; then
                echo "nginx/certs already holds this certificate"
            else
                find "$c" -mindepth 1 -delete
                cp -a "$t/certs/." "$c/"
                echo "nginx/certs is back"
            fi'
    ) || { echo "restoring nginx/certs failed (see above)" >&2; return 1; }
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
            SMP_DC_SKIPPED="${SMP_DC_SKIPPED:+$SMP_DC_SKIPPED }$svc"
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

smp_dc_units_missing() {
    local f slug svcs
    svcs=$(smp_dc_units) || return 2
    for f in "$1"/domain-*.smpbackup; do
        [ -e "$f" ] || continue
        slug=${f##*/domain-}
        slug=${slug%.smpbackup}
        if ! [[ $slug =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?$ ]] || ! grep -qx "samba-dc-$slug" <<<"$svcs"; then printf 'samba-dc-%s\n' "$slug"; fi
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
            echo "${f##*/} was NOT restored: this stack has no domain controller $svc (docker-compose.units.yml in COMPOSE_FILE, .env)" >&2
            failed=$((failed + 1))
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
