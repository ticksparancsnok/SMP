#!/bin/sh
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# Downloads the prebuilt Wintun driver DLL for the agent's device tunnel and puts it
# where the agent's build finds it (agent/smp-agent/vendor/wintun/wintun.dll, which is
# git-ignored: the DLL is not ours and is never committed; see THIRD-PARTY.md).
#
#   tools/fetch-wintun.sh [destination folder]
#
# The release is pinned and checked twice: the downloaded zip and the DLL inside it must
# match the SHA-256 values below, or nothing is written. The DLL is copied out unmodified
# (Wintun's licence forbids changing it). A DLL already in place with the right hash is
# left alone, so running this again is free.
#
# Exit status 0: the DLL is in place. Anything else: it is not (offline, hash mismatch,
# missing tools); callers that can do without the tunnel (server/Dockerfile) go on and
# the agent is built without it. Needs: curl or wget, unzip, sha256sum or shasum.
#
# To move to a newer Wintun: change VERSION, download the zip yourself, read its
# LICENSE.txt, and put the hashes of the zip and of wintun/bin/amd64/wintun.dll below.

set -eu

VERSION=0.14.1
URL="https://www.wintun.net/builds/wintun-$VERSION.zip"
ZIP_SHA256=07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51
DLL_SHA256=e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce
DLL_IN_ZIP=wintun/bin/amd64/wintun.dll   # 64-bit Windows: the only platform the agent is built for
LICENSE_IN_ZIP=wintun/LICENSE.txt

here=$(cd "$(dirname "$0")" && pwd)
dest=${1:-"$here/../agent/smp-agent/vendor/wintun"}

fail() {
    echo "fetch-wintun: $*" >&2
    exit 1
}

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | cut -d' ' -f1
    else
        fail "needs sha256sum or shasum"
    fi
}

# Already there and right: nothing to do.
if [ -f "$dest/wintun.dll" ] && [ "$(sha256 "$dest/wintun.dll")" = "$DLL_SHA256" ]; then
    echo "fetch-wintun: $dest/wintun.dll is already Wintun $VERSION"
    exit 0
fi

command -v unzip >/dev/null 2>&1 || fail "needs unzip"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT INT TERM

echo "fetch-wintun: downloading $URL"
if command -v curl >/dev/null 2>&1; then
    curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
        --connect-timeout 15 --max-time 180 --retry 2 -o "$work/wintun.zip" "$URL" \
        || fail "can't download $URL"
elif command -v wget >/dev/null 2>&1; then
    wget --quiet --timeout=30 --tries=3 -O "$work/wintun.zip" "$URL" || fail "can't download $URL"
else
    fail "needs curl or wget"
fi

[ "$(sha256 "$work/wintun.zip")" = "$ZIP_SHA256" ] \
    || fail "the downloaded zip is not the pinned Wintun $VERSION (SHA-256 differs); not using it"

unzip -q -o "$work/wintun.zip" "$DLL_IN_ZIP" "$LICENSE_IN_ZIP" -d "$work/x" || fail "can't unpack the zip"
[ "$(sha256 "$work/x/$DLL_IN_ZIP")" = "$DLL_SHA256" ] \
    || fail "wintun.dll inside the zip is not the pinned one (SHA-256 differs); not using it"

mkdir -p "$dest"
# Copy next to the destination first, then rename: the build never sees half a file.
cp "$work/x/$LICENSE_IN_ZIP" "$dest/LICENSE.txt"
cp "$work/x/$DLL_IN_ZIP" "$dest/wintun.dll.part"
mv "$dest/wintun.dll.part" "$dest/wintun.dll"
echo "fetch-wintun: Wintun $VERSION (wintun.dll, SHA-256 $DLL_SHA256) is in $dest"
