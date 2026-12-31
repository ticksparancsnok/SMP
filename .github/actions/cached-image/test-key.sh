#!/usr/bin/env bash
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE
# Tests the cache key of the cached-image action (key.py): whatever the image is built from changes
# it, nothing else does. Needs docker. Works on copies in a temporary folder.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
passed=0 failed=0

key() { python3 "$here/key.py" "$@" 2>"$tmp/err" || { cat "$tmp/err" >&2; exit 1; }; }
check() {  # NAME same|other BEFORE AFTER
    local got=other
    [ "$3" != "$4" ] || got=same
    if [ "$got" = "$2" ]; then
        passed=$((passed + 1)); echo "ok    $1"
    else
        failed=$((failed + 1)); echo "FAIL  $1: expected the $2 key"
    fi
}

# ------------------------------------------------------------ a made-up image
c=$tmp/c
mkdir -p "$c/dir" "$c/skip"
printf 'FROM scratch AS a\nCOPY one dir/ /x/\nFROM scratch\nCOPY --from=a /x /x\nARG N=1\n' >"$c/Dockerfile"
printf 'skip\n**/*.log\n' >"$c/.dockerignore"
echo 1 >"$c/one"; echo 2 >"$c/dir/two"; echo 3 >"$c/unused"
k() { key t "$c" "$@"; }
base=$(k)
check "the same input gives the same key" same "$base" "$(k)"
touch -d '2001-01-01' "$c/one" "$c/dir/two"
check "file times do not count" same "$base" "$(k)"
echo x >"$c/skip/x"; echo x >"$c/dir/a.log"; echo x >"$c/unused"
check "ignored and uncopied files do not count" same "$base" "$(k)"
echo changed >"$c/one"; check "a changed file" other "$base" "$(k)"; echo 1 >"$c/one"
check "...and back again" same "$base" "$(k)"
echo n >"$c/dir/new"; check "an added file" other "$base" "$(k)"; rm "$c/dir/new"
mv "$c/dir/two" "$c/dir/2"; check "a renamed file" other "$base" "$(k)"; mv "$c/dir/2" "$c/dir/two"
chmod 755 "$c/one"; check "changed permissions" other "$base" "$(k)"; chmod 644 "$c/one"
check "a build argument" other "$base" "$(k --build-arg N=2)"
check "the target" other "$base" "$(k --target a)"
check "the tag" other "$base" "$(key u "$c")"
target_a=$(k --target a)
echo 5 >"$c/one"; check "with a target, a file it copies" other "$target_a" "$(k --target a)"; echo 1 >"$c/one"
printf 'FROM scratch AS a\nCOPY one dir/ /x/\nFROM scratch\nCOPY unused /y\n' >"$c/Dockerfile"
check "...but not a later stage" same "$target_a" "$(k --target a)"
printf 'FROM scratch AS a\nCOPY one dir/ /x/\nFROM scratch\nCOPY --from=a /x /x\nARG N=1\n' >"$c/Dockerfile"
echo '# note' >>"$c/Dockerfile"; check "the Dockerfile" other "$base" "$(k)"
printf 'FROM scratch\nCOPY . /x/\n' >"$c/Dockerfile"; base=$(k)
echo y >"$c/unused"; check "COPY . takes every file" other "$base" "$(k)"
base=$(k); echo y >"$c/skip/x"; check "...but not an ignored one" same "$base" "$(k)"
printf 'one\n' >"$c/Dockerfile.dockerignore"; base=$(k)
echo z >"$c/one"; check "<Dockerfile>.dockerignore is the one that counts" same "$base" "$(k)"
echo z >"$c/skip/x"; check "...instead of .dockerignore" other "$base" "$(k)"
rm "$c/Dockerfile.dockerignore"
# shellcheck disable=SC2016  # a Dockerfile variable
printf 'FROM scratch\nARG F=one\nCOPY ${F} /x\n' >"$c/Dockerfile"; base=$(k)
echo w >"$c/unused"; check "a COPY with a variable hashes the whole context" other "$base" "$(k)"
printf 'FROM scratch\nRUN --mount=type=bind,target=/s true\n' >"$c/Dockerfile"; base=$(k)
echo v >"$c/unused"; check "so does a RUN with a mount" other "$base" "$(k)"

# ------------------------------------------------------------ the repository's images
mkdir "$tmp/repo"
(cd "$repo" && cp -a --parents .dockerignore Version.toml tools/version.sh tools/build-jobs.sh \
    samba-dc wg agent/Dockerfile.build agent/.dockerignore Site-blocker/school-dns-demo "$tmp/repo")
r=$tmp/repo
real() {  # NAME same|other FILE-TO-CHANGE TAG CONTEXT [ARGS...]
    local name=$1 want=$2 file=$r/$3 before
    shift 3
    before=$(key "$@")
    cp -p "$file" "$tmp/keep" 2>/dev/null || rm -f "$tmp/keep"
    echo '# changed' >>"$file"
    check "$name" "$want" "$before" "$(key "$@")"
    if [ -e "$tmp/keep" ]; then mv "$tmp/keep" "$file"; else rm "$file"; fi
}
dc=(smp-samba-dc "$r/samba-dc")
for f in Dockerfile apt-pins.txt apt-install.sh gpo.py entrypoint.sh .dockerignore; do
    real "samba-dc: $f" other "samba-dc/$f" "${dc[@]}"
done
gpo=("$r"/samba-dc/gpo/*)
real "samba-dc: a file of gpo/" other "samba-dc/gpo/${gpo[0]##*/}" "${dc[@]}"
real "samba-dc: its tests are ignored" same samba-dc/tests/run.sh "${dc[@]}"
real "wg: Dockerfile" other wg/Dockerfile smp-wg "$r/wg"
real "wg: the mounted scripts are not built in" same wg/entrypoint.sh smp-wg "$r/wg"
ab=(smp-agent-build "$r/agent" --file "$r/agent/Dockerfile.build")
real "agent build: Dockerfile.build" other agent/Dockerfile.build "${ab[@]}"
sb=(smp-site-blocker "$r" --file "$r/Site-blocker/school-dns-demo/Dockerfile")
for f in Version.toml tools/version.sh tools/build-jobs.sh Site-blocker/school-dns-demo/go.sum \
    Site-blocker/school-dns-demo/main.go Site-blocker/school-dns-demo/Corefile Site-blocker/school-dns-demo/Dockerfile; do
    real "site-blocker: ${f##*/}" other "$f" "${sb[@]}"
done
real "site-blocker: a file it does not copy" same tools/not-copied "${sb[@]}"

echo "$passed passed, $failed failed"
[ "$failed" -eq 0 ]
