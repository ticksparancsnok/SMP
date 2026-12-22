#!/usr/bin/env bash
# shellcheck disable=SC2086  # the $ids lists below are split on purpose: one argument per docker id
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# SMP uninstaller: stops and removes every SMP container (all profiles: frp, acme, tunnel,
# domain), the images built for them, the network, and every data volume (database, DNS,
# software uploads, tunnel keys, domain controller). This DELETES ALL SMP DATA.
# It also removes this install's timers: scheduled backups and frpc updates (needs root where they were installed).
# Unrelated Docker containers are not touched. The files in this folder (.env, secrets/, backups/,
# nginx/certs, ...) are left alone.
#
#   ./uninstall.sh
set -euo pipefail
# [A-Za-z0-9] in the checks below means ASCII only: in a UTF-8 locale bash's ranges also take é, ａ or ٣.
unset LC_ALL; export LC_COLLATE=C
cd "$(dirname "$0")"

[ -f docker-compose.yml ] || { echo "error: docker-compose.yml not found" >&2; exit 1; }

# Removed by compose's project label, not `docker compose down`: that needs a complete .env, and
# this must also work when .env is gone or broken. Nothing outside this project is touched.
# Which project is this folder's? What compose says (a broken .env makes `compose config` fail, and
# with pipefail so would the line: || true), else the project of the containers compose started from
# this folder, else compose's own default: the folder name. Never a fixed name: another stack on this
# host (a test install, say) could carry it.
# Compose records the folder as the shell named it, which may be through a symlink: compare resolved paths.
here=$(pwd -P)
# "project<TAB>folder, resolved" for every compose container on this host.
compose_containers() {
    docker ps -a --filter label=com.docker.compose.project \
        --format '{{.Label "com.docker.compose.project"}}{{"\t"}}{{.Label "com.docker.compose.project.working_dir"}}' </dev/null \
    | while IFS=$'\t' read -r p d; do printf '%s\t%s\n' "$p" "$(realpath -m -- "$d" 2>/dev/null || printf '%s' "$d")"; done
}
project=$(docker compose config --no-interpolate </dev/null 2>/dev/null | sed -n 's/^name: //p' | head -n 1) || true
if [ -z "$project" ]; then
    mine=$(compose_containers | awk -F'\t' -v here="$here" '$2 == here { print $1 }' | sort -u)
    [ "$(printf '%s\n' "$mine" | grep -c .)" -le 1 ] || { echo "error: containers of several compose projects were started from $here ($(printf "%s " $mine)): stopped, nothing removed" >&2; exit 1; }
    project=$mine
fi
if [ -z "$project" ]; then
    project=$(basename "$(pwd -L)" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9_-')
    project=${project#[_-]}
fi
[ -n "$project" ] || { echo "error: no compose project name for $here: stopped, nothing removed" >&2; exit 1; }
f="label=com.docker.compose.project=$project"
# The project's containers must all have been started from this folder: else it is another install's.
elsewhere=$(compose_containers | awk -F'\t' -v p="$project" -v here="$here" '$1 == p && $2 != here { print $2 }' | sort -u)
if [ -n "$elsewhere" ]; then
    echo "error: the compose project \"$project\" belongs to another folder ($(printf "%s " $elsewhere)), not $here: stopped, nothing removed" >&2
    exit 1
fi

echo "This removes all SMP containers of the compose project \"$project\" ($here) and DELETES ALL ITS DATA"
echo "(users, settings, audit log, domain)."
ed=()
[ ! -t 0 ] || ed=(-e)  # at a terminal: line editing
read -r ${ed[@]+"${ed[@]}"} -p "Type DELETE to continue: " answer || true
[ "$answer" = DELETE ] || { echo "stopped, nothing removed"; exit 1; }

# The backup timer first: it must not start a backup of data that is being deleted. Works without .env.
if [ -f tools/backup.sh ]; then
    bash tools/backup.sh --remove-timer || echo "warning: couldn't remove the scheduled backup timer (run ./uninstall.sh as root, or tools/backup.sh --remove-timer)" >&2
fi
if [ -f tools/frpc-update.sh ]; then
    bash tools/frpc-update.sh --remove-timer || echo "warning: couldn't remove the frpc update timer (run ./uninstall.sh as root, or tools/frpc-update.sh --remove-timer)" >&2
fi

ids=$(docker ps -aq --filter "$f");             [ -z "$ids" ] || docker rm -f $ids >/dev/null
ids=$(docker volume ls -q --filter "$f");       [ -z "$ids" ] || docker volume rm $ids
ids=$(docker network ls -q --filter "$f");      [ -z "$ids" ] || docker network rm $ids >/dev/null
ids=$(docker images -q --filter "$f" | sort -u); [ -z "$ids" ] || docker rmi -f $ids >/dev/null

echo "SMP removed. To start over: ./install.sh"
files_vol=$(sed -n 's/^SMP_FILES_VOLUME=//p' .env 2>/dev/null | tail -n 1 || true)
if [ -n "$files_vol" ]; then
    echo "Left as they are: the users' files on the file server, and the Docker volume $files_vol that mounts it (docker volume rm $files_vol; the files on the share stay)."
fi
