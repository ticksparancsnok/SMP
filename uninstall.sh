#!/usr/bin/env bash
# shellcheck disable=SC2086  # the $ids lists below are split on purpose: one argument per docker id
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# SMP uninstaller: stops and removes every SMP container (all profiles: frp, acme, tunnel,
# domain), the images built for them, the network, and every data volume (database, DNS,
# software uploads, tunnel keys, domain controller; with several schools on one stack also each
# school's DNS sinkhole, domain controller and docker network). This DELETES ALL SMP DATA.
# It also removes this install's scheduled-backup timer (needs root where it was installed).
# Unrelated Docker containers are not touched. The files in this folder (.env, secrets/, backups/,
# nginx/certs, docker-compose.units.yml, ...) are left alone.
#
#   ./uninstall.sh
set -euo pipefail
cd "$(dirname "$0")"

[ -f docker-compose.yml ] || { echo "error: docker-compose.yml not found" >&2; exit 1; }

echo "This removes all SMP containers and DELETES ALL SMP DATA (users, settings, audit log, domain)."
read -r -p "Type DELETE to continue: " answer || true
[ "$answer" = DELETE ] || { echo "stopped, nothing removed"; exit 1; }

# The backup timer first: it must not start a backup of data that is being deleted. Works without .env.
if [ -f tools/backup.sh ]; then
    bash tools/backup.sh --remove-timer || echo "warning: couldn't remove the scheduled backup timer (run ./uninstall.sh as root, or tools/backup.sh --remove-timer)" >&2
fi

# By compose's project label, not `docker compose down`: that needs a complete .env, and
# this must also work when .env is gone or broken. Nothing outside this project is touched.
# A broken .env makes `compose config` fail, and with pipefail so would this line: || true
# keeps going with the default name instead of stopping after DELETE was typed.
project=$(docker compose config --no-interpolate </dev/null 2>/dev/null | sed -n 's/^name: //p' | head -n 1) || true
project=${project:-smp}
f="label=com.docker.compose.project=$project"
ids=$(docker ps -aq --filter "$f");             [ -z "$ids" ] || docker rm -f $ids >/dev/null
ids=$(docker volume ls -q --filter "$f");       [ -z "$ids" ] || docker volume rm $ids
ids=$(docker network ls -q --filter "$f");      [ -z "$ids" ] || docker network rm $ids >/dev/null
ids=$(docker images -q --filter "$f" | sort -u); [ -z "$ids" ] || docker rmi -f $ids >/dev/null

echo "SMP removed. To start over: ./install.sh"
if [ -d secrets/units ] || [ -f docker-compose.units.yml ]; then
    echo "Left in this folder, from the several-schools setup: secrets/units/ (each school's domain Administrator password and DNS token) and docker-compose.units.yml (still in COMPOSE_FILE in .env). Delete them for a clean start."
fi
