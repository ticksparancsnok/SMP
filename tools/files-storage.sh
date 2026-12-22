#!/usr/bin/env bash
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# The users' files (My files) on another machine: an NFS export, an SMB share, or a folder this host mounts itself
# (Kerberos, a credentials file, iSCSI, ...). The PCs and the portal still talk only to the SMP server; only where
# it keeps the contents changes (docs/operations.md, "Users' files on a file server").
#
#   tools/files-storage.sh status
#   tools/files-storage.sh nfs  HOST:/EXPORT              [--options O] [--store-id ID] [--yes]
#   tools/files-storage.sh smb  //HOST/SHARE --user USER  [--options O] [--store-id ID] [--yes]   (asks for the password)
#   tools/files-storage.sh path /MNT/FOLDER               [--store-id ID] [--yes]
#   tools/files-storage.sh local                          [--yes]   (back to the filesdata volume on this host)
#
# Switching (nfs / smb / path):
#   1. takes the backup lock (backups/.lock: no backup or upgrade runs meanwhile);
#   2. makes a Docker volume that mounts the share (<project>_files_<time>; the SMB password stays in its options,
#      never in .env), then `smp files-store prepare` writes the store's marker and runs the server's own check on
#      it as the server's user (uid 10001). If the mount, the permissions or the check fail, it stops: nothing changed;
#   3. copies the files while SMP keeps running, stops the server, copies what came in meanwhile (seconds), writes
#      SMP_FILES_VOLUME, SMP_FILES_STORE_ID, SMP_FILES_STORE_KIND and SMP_FILES_STORE_ADDR into .env and adds
#      docker-compose.files-ext.yml to COMPOSE_FILE, then starts the server and waits until the files work.
# The previous store is never changed or removed: going back is `local` (or the same command with the old share
# and its --store-id), which copies in the other direction the same way.
# --options: extra mount options (nfs: e.g. nfsvers=4.1; smb: e.g. domain=SCHOOL). The SMB password is asked for,
# or taken from the environment variable SMP_FILES_SMB_PASSWORD (scripts). --store-id: the id of a share
# this server used before (the copy then only adds what it lacks). --yes: no question before the server stops.
# Not on a replica DC host (it has no users' files).
#
# Sourced (install.sh, a new install), it only defines the functions: files_store_setup makes the volume and the
# store and writes .env, with nothing to copy.

FILES_EXT=docker-compose.files-ext.yml
FILES_NEW_MNT=/mnt/files-new
FILES_OLD_MNT=/mnt/files-old

fs_say() { printf '%s\n' "$*"; }
fs_warn() { printf 'warning: %s\n' "$*" >&2; }
fs_die() { printf 'files-storage.sh: %s\n' "$*" >&2; exit 1; }
fs_env_get() { sed -n "s/^$1=//p" .env | tail -n 1; }  # never `source` .env
fs_env_set() {  # fs_env_set KEY VALUE (values are checked before: no "|", "&", "\" or newlines)
    if grep -q "^$1=" .env; then sed -i "s|^$1=.*|$1=$2|" .env; else
        [ ! -s .env ] || [ -z "$(tail -c 1 .env)" ] || printf '\n' >>.env
        printf '%s=%s\n' "$1" "$2" >>.env
    fi
}
fs_env_del() { sed -i "/^$1=/d" .env; }
fs_dc() { docker compose "$@" </dev/null; }  # docker must never eat the answers on stdin

# COMPOSE_FILE without (or with) the override; the other entries stay as they are.
fs_compose_files_without() {
    local files
    files=$(fs_env_get COMPOSE_FILE | tr ':' '\n' | grep -v "^$FILES_EXT\$" | grep -v '^$' | paste -sd: -) || files=''
    printf '%s' "${files:-docker-compose.yml}"
}
fs_compose_files_add() { fs_env_set COMPOSE_FILE "$(fs_compose_files_without):$FILES_EXT"; }
fs_compose_files_remove() {
    local files
    files=$(fs_compose_files_without)
    if [ "$files" = docker-compose.yml ]; then fs_env_del COMPOSE_FILE; else fs_env_set COMPOSE_FILE "$files"; fi
}

fs_project() {
    local p
    p=$(fs_dc config --no-interpolate 2>/dev/null | sed -n 's/^name: //p' | head -n 1)
    printf '%s' "${p:-smp}"
}

fs_is_replica() { [ "$(fs_env_get SMP_DC_ROLE)" = replica ] || [ "$(fs_env_get COMPOSE_FILE)" = docker-compose.dc-replica.yml ]; }

fs_new_store_id() { printf 'smp-%s' "$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"; }
fs_valid_store_id() { [[ $1 =~ ^[0-9A-Za-z-]{8,64}$ ]]; }

# fs_check_args KIND ADDR USER PASSWORD OPTIONS: dies with what's wrong (before anything is changed)
fs_check_args() {
    local kind=$1 addr=$2 user=$3 pass=$4 opts=$5
    case $kind in
        nfs) [[ $addr =~ ^[A-Za-z0-9.-]+:/[A-Za-z0-9._/@+-]*$ ]] || fs_die "not an NFS export like nas.school.lan:/export/smp: $addr" ;;
        smb)
            [[ $addr =~ ^//[A-Za-z0-9.-]+/[A-Za-z0-9._/@+$-]+$ ]] || fs_die "not an SMB share like //nas.school.lan/smp: $addr"
            [[ $user =~ ^[A-Za-z0-9._@-]{1,128}$ ]] || fs_die "--user: the account on the file server, e.g. smp-files (a domain: --options domain=SCHOOL)"
            [ -n "$pass" ] || fs_die "the SMB password is empty"
            [[ $pass != *,* && $pass != *$'\n'* ]] || fs_die "the SMB password can't hold a comma (the mount options are comma separated): use the path kind with a credentials file instead"
            ;;
        path)
            [[ $addr =~ ^/[A-Za-z0-9._/@+-]*$ ]] && [ "$addr" != / ] || fs_die "not an absolute folder like /mnt/smp-files: $addr"
            [ -d "$addr" ] || fs_die "$addr is not a folder on this host (Docker would refuse it; mount the share there first)"
            ;;
        *) fs_die "unknown kind $kind (nfs, smb or path)" ;;
    esac
    [[ $opts =~ ^[A-Za-z0-9=._,/-]*$ ]] || fs_die "--options: comma separated mount options, e.g. nfsvers=4.1: $opts"
    [ "$kind" != path ] || [ -z "$opts" ] || fs_die "--options is for nfs and smb (a path is mounted by the host already)"
}

# fs_volume_create NAME KIND ADDR USER PASSWORD OPTIONS: the Docker volume that mounts the share
fs_volume_create() {
    local name=$1 kind=$2 addr=$3 user=$4 pass=$5 opts=$6 host
    case $kind in
        nfs)
            host=${addr%%:*}
            docker volume create --driver local --opt type=nfs --opt "device=:${addr#*:}" \
                --opt "o=addr=$host,nfsvers=4.2,hard${opts:+,$opts}" "$name" >/dev/null </dev/null
            ;;
        smb)
            host=${addr#//}
            host=${host%%/*}
            docker volume create --driver local --opt type=cifs --opt "device=$addr" \
                --opt "o=addr=$host,username=$user,password=$pass,vers=3.1.1,seal,uid=10001,gid=10001,file_mode=0600,dir_mode=0700${opts:+,$opts}" \
                "$name" >/dev/null </dev/null
            ;;
        path)
            docker volume create --driver local --opt type=none --opt o=bind --opt "device=$addr" "$name" >/dev/null </dev/null
            ;;
    esac
}

# fs_run [docker compose run options...] -- COMMAND...: a one-off server container (as the server's user)
fs_run() {
    local run_opts=()
    while [ "$1" != -- ]; do run_opts+=("$1"); shift; done
    shift
    docker compose run --rm --no-deps -T "${run_opts[@]}" server "$@" </dev/null
}

# fs_prepare VOLUME STORE_ID: the marker and the server's own check on the new volume
fs_prepare() { fs_run -v "$1:$FILES_NEW_MNT" -- smp files-store prepare --dir "$FILES_NEW_MNT" --store-id "$2"; }

# fs_write_env VOLUME STORE_ID KIND ADDR
fs_write_env() {
    fs_env_set SMP_FILES_VOLUME "$1"
    fs_env_set SMP_FILES_STORE_ID "$2"
    fs_env_set SMP_FILES_STORE_KIND "$3"
    fs_env_set SMP_FILES_STORE_ADDR "$4"
    fs_compose_files_add
}

# files_store_setup KIND ADDR USER PASSWORD OPTIONS: a new install's store (install.sh). Nothing to copy; on a
# failure the volume is removed again and .env is left as it was.
files_store_setup() {
    local kind=$1 addr=$2 user=$3 pass=$4 opts=$5 project vol id
    fs_check_args "$kind" "$addr" "$user" "$pass" "$opts"
    project=$(fs_project)
    vol="${project}_files_$(date +%Y%m%d%H%M%S)"
    id=$(fs_new_store_id)
    fs_volume_create "$vol" "$kind" "$addr" "$user" "$pass" "$opts" || fs_die "Docker can't make the volume for $addr (see above)"
    if ! fs_prepare "$vol" "$id"; then
        docker volume rm "$vol" >/dev/null 2>&1 </dev/null || true
        fs_die "the file server can't hold SMP's files (see above): check the address, the permissions (uid 10001 must be able to write) and the network; .env was not changed"
    fi
    fs_write_env "$vol" "$id" "$kind" "$addr"
    fs_say "the users' files are kept on $addr (Docker volume $vol, store $id)"
}

if [ -n "${BASH_SOURCE[0]:-}" ] && [ "${BASH_SOURCE[0]}" != "$0" ]; then return 0; fi

# ------------------------------------------------------------------ the command
set -euo pipefail
unset LC_ALL
export LC_COLLATE=C
usage() { sed -n '6,32p' "$0" | sed 's/^# \{0,1\}//'; }
case ${1:-} in -h | --help) usage; exit 0 ;; esac
cd "$(dirname "$0")/.."
[ -f docker-compose.yml ] && [ -f .env ] || fs_die "run it in an SMP install folder (no docker-compose.yml / .env here)"
[ -f "$FILES_EXT" ] || fs_die "$FILES_EXT is missing: this SMP version is older than the file server support"

lock() {
    command -v flock >/dev/null 2>&1 || fs_die "flock is missing (util-linux)"
    mkdir -p -m 700 backups
    exec 9>>backups/.lock
    flock -n 9 || fs_die "a backup or an upgrade is running ($(head -n 1 backups/.lock 2>/dev/null || true)): try again when it has finished"
    printf 'files-storage.sh, pid %s, since %s\n' "$$" "$(date '+%Y-%m-%d %H:%M:%S')" >backups/.lock
}

confirm() {
    [ "$yes" = no ] || return 0
    local reply="" ed=()
    [ ! -t 0 ] || ed=(-e)  # at a terminal: line editing
    read -r ${ed[@]+"${ed[@]}"} -p "$1 [y/N]: " reply || true
    [[ $reply =~ ^[Yy] ]] || fs_die "stopped; nothing was changed"
}

# wait_files: until the running server's files work (the store's check passes), at most ~2 minutes
wait_files() {
    local i
    for i in $(seq 1 60); do
        if fs_dc exec -T server smp files-store check >/dev/null 2>&1; then return 0; fi
        [ "$i" = 60 ] || sleep 2
    done
    return 1
}

status() {
    local vol kind addr
    vol=$(fs_env_get SMP_FILES_VOLUME)
    kind=$(fs_env_get SMP_FILES_STORE_KIND)
    addr=$(fs_env_get SMP_FILES_STORE_ADDR)
    if [ -z "$vol" ]; then
        fs_say "the users' files are on this host (the Docker volume $(fs_project)_filesdata)"
    else
        fs_say "the users' files are on a file server: ${kind:-?} $addr"
        fs_say "  Docker volume $vol, store $(fs_env_get SMP_FILES_STORE_ID)"
    fi
    if fs_dc exec -T server smp files-store check; then :; else fs_warn "the server can't use the users' files right now (see above)"; return 1; fi
}

switch_to() {
    local kind=$1 addr=$2 project vol id old_vol pass=""
    fs_is_replica && fs_die "this is a replica domain controller's host: it has no users' files"
    if [ "$kind" = smb ]; then
        if [ -n "${SMP_FILES_SMB_PASSWORD:-}" ]; then pass=$SMP_FILES_SMB_PASSWORD; else
            read -r -s -p "Password of $user on $addr (not shown, kept only in the Docker volume's options): " pass || true
            printf '\n' >&2
        fi
    fi
    fs_check_args "$kind" "$addr" "$user" "$pass" "$opts"
    [ -z "$store_id" ] || fs_valid_store_id "$store_id" || fs_die "--store-id: 8-64 letters, digits or '-'"
    lock
    project=$(fs_project)
    old_vol=$(fs_env_get SMP_FILES_VOLUME)
    vol="${project}_files_$(date +%Y%m%d%H%M%S)"
    id=${store_id:-$(fs_new_store_id)}

    fs_say "==> making the Docker volume $vol for $addr"
    fs_volume_create "$vol" "$kind" "$addr" "$user" "$pass" "$opts" || fs_die "Docker can't make the volume (see above); nothing was changed"
    fs_say "==> checking the file server"
    if ! fs_prepare "$vol" "$id"; then
        docker volume rm "$vol" >/dev/null 2>&1 </dev/null || true
        fs_die "the file server can't hold SMP's files (see above): check the address, the permissions (uid 10001 must be able to write) and the network; nothing was changed"
    fi
    fs_say "==> copying the files (SMP keeps running)"
    fs_run -v "$vol:$FILES_NEW_MNT" -- smp files-store copy --from /app/data/files --to "$FILES_NEW_MNT" \
        || fs_die "the copy failed (see above); SMP still uses the files where they were. Run this again with --store-id $id once it is fixed: the copy goes on where it stopped"
    confirm "Stop SMP's server for a last copy of what came in meanwhile (seconds to minutes)?"
    fs_say "==> stopping the server for the last copy"
    fs_dc stop server >/dev/null
    if ! fs_run -v "$vol:$FILES_NEW_MNT" -- smp files-store copy --from /app/data/files --to "$FILES_NEW_MNT"; then
        fs_dc start server >/dev/null || true
        fs_die "the last copy failed (see above); the server runs again with the files where they were. Run this again with --store-id $id once it is fixed"
    fi
    fs_write_env "$vol" "$id" "$kind" "$addr"
    fs_say "==> starting the server on the file server"
    fs_dc up -d server >/dev/null || fs_die "starting the server failed (see above; docker compose logs server). To go back: tools/files-storage.sh local"
    if ! wait_files; then
        fs_warn "the server doesn't reach the files on $addr yet (docker compose logs server). To go back: tools/files-storage.sh local"
        exit 1
    fi
    fs_say "done: the users' files are on $addr (Docker volume $vol, store $id)"
    [ -z "$old_vol" ] || fs_say "the previous file server's volume $old_vol is no longer used: once you're sure, docker volume rm $old_vol (the files on that share stay)"
    [ -n "$old_vol" ] || fs_say "the files on this host stay in the volume ${project}_filesdata: once you're sure, empty it by hand (tools/files-storage.sh local copies back into it)"
    fs_say "the scheduled backups keep saving the files (SMP_BACKUP_FILES); a file server with its own snapshots can set SMP_BACKUP_FILES=no in .env"
}

switch_local() {
    local project old_vol local_vol files
    old_vol=$(fs_env_get SMP_FILES_VOLUME)
    [ -n "$old_vol" ] || { fs_say "the users' files are on this host already"; return 0; }
    fs_is_replica && fs_die "this is a replica domain controller's host: it has no users' files"
    lock
    project=$(fs_project)
    local_vol="${project}_filesdata"
    files=$(fs_compose_files_without)
    # the server as on this host's volume (the image's /app/data/files gives a new volume the server's ownership)
    fs_say "==> copying the files back to $local_vol (SMP keeps running)"
    COMPOSE_FILE=$files fs_run -e SMP_FILES_STORE_ID= -v "$old_vol:$FILES_OLD_MNT:ro" -- smp files-store copy --from "$FILES_OLD_MNT" --to /app/data/files \
        || fs_die "the copy failed (see above); SMP still uses the file server. Run this again once it is fixed: the copy goes on where it stopped"
    confirm "Stop SMP's server for a last copy of what came in meanwhile (seconds to minutes)?"
    fs_dc stop server >/dev/null
    if ! COMPOSE_FILE=$files fs_run -e SMP_FILES_STORE_ID= -v "$old_vol:$FILES_OLD_MNT:ro" -- smp files-store copy --from "$FILES_OLD_MNT" --to /app/data/files; then
        fs_dc start server >/dev/null || true
        fs_die "the last copy failed (see above); the server runs again on the file server"
    fi
    fs_env_del SMP_FILES_VOLUME
    fs_env_del SMP_FILES_STORE_ID
    fs_env_del SMP_FILES_STORE_KIND
    fs_env_del SMP_FILES_STORE_ADDR
    fs_env_del SMP_FILES_SMB_USER
    fs_env_del SMP_FILES_MOUNT_OPTIONS
    fs_compose_files_remove
    fs_dc up -d server >/dev/null || fs_die "starting the server failed (see above; docker compose logs server)"
    wait_files || { fs_warn "the server doesn't use the files yet (docker compose logs server)"; exit 1; }
    fs_say "done: the users' files are on this host again ($local_vol)"
    fs_say "the file server's volume $old_vol is no longer used: once you're sure, docker volume rm $old_vol (the files on the share stay)"
}

[ $# -ge 1 ] || { usage; exit 1; }
cmd=$1
shift
addr="" user="" opts="" store_id="" yes=no
case $cmd in
    nfs | smb | path) [ $# -ge 1 ] && [[ $1 != -* ]] || fs_die "$cmd needs an address (see --help)"; addr=$1; shift ;;
    status | local) ;;
    *) fs_die "unknown command $cmd (see --help)" ;;
esac
while [ $# -gt 0 ]; do
    case $1 in
        --user) [ $# -ge 2 ] || fs_die "--user needs a value"; user=$2; shift 2 ;;
        --options) [ $# -ge 2 ] || fs_die "--options needs a value"; opts=$2; shift 2 ;;
        --store-id) [ $# -ge 2 ] || fs_die "--store-id needs a value"; store_id=$2; shift 2 ;;
        --yes | -y) yes=yes; shift ;;
        *) fs_die "unknown option $1 (see --help)" ;;
    esac
done
[ "$cmd" = smb ] || [ -z "$user" ] || fs_die "--user is for smb"
case $cmd in
    status) status ;;
    local) switch_local ;;
    *) switch_to "$cmd" "$addr" ;;
esac
