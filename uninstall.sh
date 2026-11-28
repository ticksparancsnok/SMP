#!/usr/bin/env bash
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# SMP uninstaller: stops and removes every SMP container (all profiles: frp, acme, tunnel,
# domain), the images built for them, the network, and every data volume (database, DNS,
# software uploads, tunnel keys, domain controller). This DELETES ALL SMP DATA.
# Unrelated Docker containers are not touched. The files in this folder (.env, nginx/certs, ...) are left alone.
#
#   ./uninstall.sh
set -euo pipefail
cd "$(dirname "$0")"

[ -f docker-compose.yml ] || { echo "error: docker-compose.yml not found" >&2; exit 1; }

echo "This removes all SMP containers and DELETES ALL SMP DATA (users, settings, audit log, domain)."
read -r -p "Type DELETE to continue: " answer || true
[ "$answer" = DELETE ] || { echo "stopped, nothing removed"; exit 1; }

# By compose's project label, not `docker compose down`: that needs a complete .env, and
# this must also work when .env is gone or broken. Nothing outside this project is touched.
project=$(docker compose config --no-interpolate </dev/null 2>/dev/null | sed -n 's/^name: //p' | head -n 1)
project=${project:-smp}
f="label=com.docker.compose.project=$project"
ids=$(docker ps -aq --filter "$f");             [ -z "$ids" ] || docker rm -f $ids >/dev/null
ids=$(docker volume ls -q --filter "$f");       [ -z "$ids" ] || docker volume rm $ids
ids=$(docker network ls -q --filter "$f");      [ -z "$ids" ] || docker network rm $ids >/dev/null
ids=$(docker images -q --filter "$f" | sort -u); [ -z "$ids" ] || docker rmi -f $ids >/dev/null

echo "SMP removed. To start over: ./install.sh"
