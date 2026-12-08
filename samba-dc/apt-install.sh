#!/bin/sh
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# Image BUILD step only (samba-dc/Dockerfile): installs the packages of apt-pins.txt at their pinned versions,
# plus the unpinned ones given as arguments.   apt-install.sh PINFILE PACKAGE...
# 1. from the image's own Debian mirror. 2. if that doesn't have a pinned version any more (Debian replaces the
# versions of a point release when it publishes the next one), from snapshot.debian.org at the pin file's
# "snapshot" date, with a warning. 3. if that fails too, the build stops and says how to refresh the pins.
set -eu
pinfile=$1
shift
export DEBIAN_FRONTEND=noninteractive
pins=$(grep -E '^[a-z0-9][a-z0-9+.-]*=[^[:space:]]+$' "$pinfile" || true)
snapshot=$(sed -n 's/^snapshot[[:space:]]\{1,\}\([0-9]\{8\}T[0-9]\{6\}Z\)[[:space:]]*$/\1/p' "$pinfile")
[ -n "$pins" ] || { echo "apt-install: $pinfile has no PACKAGE=VERSION line" >&2; exit 1; }

# shellcheck disable=SC2086  # word splitting of $pins is the package list
install() { apt-get install -y --no-install-recommends $pins "$@"; }

refresh() {
    echo "apt-install: the pinned Samba packages could not be installed." >&2
    echo "apt-install: refresh the pins on a machine with docker: tools/samba-pins.sh   (then rebuild; read" >&2
    echo "apt-install: \"Upgrading Samba\" in docs/domain-controller.md first: it moves the Samba version)" >&2
    exit 1
}

apt-get update || echo "apt-install: the mirror's package lists could not be fetched" >&2
if install "$@"; then :; else
    [ -n "$snapshot" ] || refresh
    echo "apt-install: WARNING: a pinned version is not on the Debian mirror any more; using snapshot.debian.org $snapshot" >&2
    # shellcheck source=/dev/null  # the image's file, not in the repository
    . /etc/os-release
    cat >/etc/apt/sources.list.d/debian.sources <<SRC
Types: deb
URIs: http://snapshot.debian.org/archive/debian/$snapshot
Suites: $VERSION_CODENAME $VERSION_CODENAME-updates
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp

Types: deb
URIs: http://snapshot.debian.org/archive/debian-security/$snapshot
Suites: $VERSION_CODENAME-security
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp
SRC
    rm -f /etc/apt/sources.list
    apt-get -o Acquire::Check-Valid-Until=false update
    install "$@" || refresh
fi

# Whatever apt did, the versions that count are the pinned ones.
for p in $pins; do
    have=$(dpkg-query -W -f='${Version}' "${p%%=*}" 2>/dev/null || true)
    [ "$have" = "${p#*=}" ] || { echo "apt-install: ${p%%=*} is $have, pinned ${p#*=}" >&2; refresh; }
done
