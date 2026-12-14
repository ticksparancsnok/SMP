#!/usr/bin/env bash
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# Refreshes samba-dc/apt-pins.txt: the Samba package versions the domain controller image is built with
# (docs/domain-controller.md, "Upgrading Samba"). For maintainers, on a machine with docker and internet:
#
#   tools/samba-pins.sh             write the newest versions Debian has (for the base image's Debian) into the file
#   tools/samba-pins.sh --check     only report: exit 0 if the file is current, 1 if Debian has newer ones
#
# It asks a throwaway container of the Dockerfile's own base image (the digest it pins), takes the newest
# snapshot.debian.org archive date, and checks that every version can be installed from that snapshot too (the
# build falls back to it when the mirror drops a version). Nothing changes on a failure. A new Samba version
# may convert the domain database on its first start: test the image (samba-dc/tests/run.sh, replica.sh) and read
# "Upgrading Samba" before releasing it.
set -euo pipefail
# [A-Za-z0-9] in the checks below means ASCII only: in a UTF-8 locale bash's ranges also take é, ａ or ٣.
unset LC_ALL; export LC_COLLATE=C

here=$(cd "$(dirname "$0")/.." && pwd -P)
pins=$here/samba-dc/apt-pins.txt
check=no
case ${1:-} in
    "") ;;
    --check) check=yes ;;
    -h | --help) sed -n '6,16p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "error: unknown option: $1 (see --help)" >&2; exit 1 ;;
esac
die() { echo "error: $*" >&2; exit 1; }
# shellcheck disable=SC2015  # die ends the script
command -v docker >/dev/null && command -v curl >/dev/null || die "needs docker and curl"
[ -f "$pins" ] || die "$pins is missing"
image=$(sed -n 's/^FROM //p' "$here/samba-dc/Dockerfile" | head -n 1)
[ -n "$image" ] || die "no FROM line in samba-dc/Dockerfile"
names=$(sed -n 's/^\([a-z0-9][a-z0-9+.-]*\)=.*/\1/p' "$pins" | tr '\n' ' ')
[ -n "$names" ] || die "$pins lists no packages"

# The newest archive date: the month's page lists them. (It lags the live archive by hours: the container
# below checks that the new versions are in it.)
month_page() { curl -fsS --max-time 30 "https://snapshot.debian.org/archive/debian/?year=$1&month=$2" | grep -o '[0-9]\{8\}T[0-9]\{6\}Z' | sort -u | tail -n 1; }
snapshot=$(month_page "$(date -u +%Y)" "$(date -u +%-m)" || true)
[ -n "$snapshot" ] || snapshot=$(month_page "$(date -u -d '1 month ago' +%Y)" "$(date -u -d '1 month ago' +%-m)" || true)
[ -n "$snapshot" ] || die "can't read the snapshot dates from snapshot.debian.org"

new=$(mktemp)
trap 'rm -f -- "$new" "$new.out"' EXIT
echo "asking Debian (image $image, snapshot $snapshot) ..." >&2
# Inside: newest versions from the mirror; then the same packages from the snapshot (a dry run), which must give the same versions.
docker run --rm -i -e "NAMES=$names" -e "SNAP=$snapshot" "$image" sh -s >"$new" <<'EOS' || die "the container failed (see above); nothing was changed"
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get -o Acquire::ForceIPv4=true update >&2
list=""
for p in $NAMES; do
    v=$(apt-cache policy "$p" | sed -n 's/^  Candidate: //p')
    [ -n "$v" ] && [ "$v" != "(none)" ] || { echo "no candidate for $p" >&2; exit 1; }
    list="$list $p=$v"
done
. /etc/os-release
cat >/etc/apt/sources.list.d/debian.sources <<SRC
Types: deb
URIs: http://snapshot.debian.org/archive/debian/$SNAP
Suites: $VERSION_CODENAME $VERSION_CODENAME-updates
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp

Types: deb
URIs: http://snapshot.debian.org/archive/debian-security/$SNAP
Suites: $VERSION_CODENAME-security
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp
SRC
rm -f /etc/apt/sources.list
apt-get -o Acquire::ForceIPv4=true -o Acquire::Check-Valid-Until=false update >&2
apt-get install -y --no-install-recommends --dry-run $list >&2 || { echo "snapshot $SNAP doesn't have these versions yet (it lags the archive by hours): try again later" >&2; exit 1; }
for x in $list; do echo "$x"; done
EOS
[ -s "$new" ] || die "no versions found; nothing was changed"

{
    sed -n '1,/^snapshot /{/^snapshot /!p}' "$pins"  # the file's comment header, unchanged
    echo "snapshot $snapshot"
    cat "$new"
} >"$new.out"
if cmp -s <(grep -v '^#' "$pins" | grep -v '^snapshot ') <(cat "$new"); then
    rm -f "$new.out"
    echo "samba-dc/apt-pins.txt is current."
    exit 0
fi
echo "Debian has other versions than samba-dc/apt-pins.txt:" >&2
diff <(grep -v '^#' "$pins" | grep -v '^snapshot ') "$new" >&2 || true
if [ $check = yes ]; then rm -f "$new.out"; exit 1; fi
mv -f "$new.out" "$pins"
echo "written: samba-dc/apt-pins.txt. Build and test the image (samba-dc/tests/run.sh, replica.sh) before releasing." >&2
