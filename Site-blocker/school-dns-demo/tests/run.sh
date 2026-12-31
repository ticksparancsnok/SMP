#!/usr/bin/env bash
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# Tests for SMP's website blocker image (Site-blocker/school-dns-demo): builds it as docker compose
# does, starts it on a throwaway docker network and checks what the SMP control plane and the PCs
# get back: the sync API and its token, blocked names (A, AAAA, HTTPS, subdomains, the allowlist,
# the built-in private DNS list), forwarding to the synced upstreams (and past a dead one), the
# block page, the teacher and hosts-file endpoints, and the lists surviving a restart. A second
# copy of the image stands in for the upstream DNS server, so nothing is asked of the internet.
#
#   Site-blocker/school-dns-demo/tests/run.sh   needs docker; leaves nothing behind but the two images it builds
#
# The Go tests (plugin/schoolfilter) run apart: go test ./... in Site-blocker/school-dns-demo.
# CI: .github/workflows/site-blocker.yml
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
image=smp-site-blocker-test
client_image=smp-site-blocker-test-client
run=smp-site-blocker-test-$$  # names of this run's containers, volumes and network
label=smp-site-blocker-test=$$

subnet=10.231.79.0/24
upstream_ip=10.231.79.2  # another copy of the image: the "internet" DNS server
sink_ip=10.231.79.3      # the blocker under test
client_ip=10.231.79.10   # a PC: dig and curl
dead_ip=10.231.79.250    # nothing there: an upstream that never answers
sinkhole=10.0.0.5        # SINKHOLE_IP: where blocked names point (nginx's block page in SMP)
far=10.9.9.9             # what the upstream answers for every *.test name it is asked
token=smp-sync-test-token

passed=0
failed=0
sink=$run-sink
upstream=$run-upstream
client=$run-client

cleanup() {
    docker ps -aq --filter "label=$label" | xargs -r docker rm -f >/dev/null
    docker volume ls -q --filter "label=$label" | xargs -r docker volume rm >/dev/null
    docker network rm "$run" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# ------------------------------------------------------------------ reporting

section() { printf '\n== %s\n' "$1"; }
ok() {
    passed=$((passed + 1))
    printf '  ok    %s\n' "$1"
}
bad() {  # bad NAME [DETAILS]
    failed=$((failed + 1))
    printf '  FAIL  %s\n' "$1"
    [ -z "${2:-}" ] || printf '%s\n' "$2" | sed 's/^/        | /'
    [ -z "${GITHUB_ACTIONS:-}" ] || printf '::error title=site-blocker test::%s\n' "$1"
}
expect_contains() {  # expect_contains NAME TEXT NEEDLE... (case-insensitive)
    local name=$1 text=$2 needle
    shift 2
    for needle in "$@"; do
        if ! grep -qiF -- "$needle" <<<"$text"; then
            bad "$name" "expected to find: $needle"$'\n'"in:"$'\n'"$text"
            return
        fi
    done
    ok "$name"
}
expect_lacks() {  # expect_lacks NAME TEXT NEEDLE... (case-insensitive)
    local name=$1 text=$2 needle
    shift 2
    for needle in "$@"; do
        if grep -qiF -- "$needle" <<<"$text"; then
            bad "$name" "did not expect: $needle"$'\n'"in:"$'\n'"$text"
            return
        fi
    done
    ok "$name"
}
expect_eq() {  # expect_eq NAME ACTUAL EXPECTED
    if [ "$2" = "$3" ]; then ok "$1"; else bad "$1" "expected: $3"$'\n'"got:      $2"; fi
}

# ------------------------------------------------------------------ the PC's tools

dig_() { docker exec "$client" dig +time=5 +tries=1 -p 1053 "$@" 2>&1 || true; }
answer() {  # answer NAME [TYPE] [DIG ARGS...]: the answer section, data only ("" if none)
    local name=$1 type=${2:-A}
    shift 2 2>/dev/null || shift $#
    dig_ "@$sink_ip" +short "$@" "$name" "$type" | grep -v '^;' || true
}
status_of() {  # status_of NAME [TYPE]: the reply's rcode and answer count
    dig_ "@$sink_ip" "$1" "${2:-A}" | sed -n 's/.*status: \([A-Z]*\),.*/\1/p; s/.*ANSWER: \([0-9]*\),.*/answers=\1/p' | paste -sd' '
}
http() {  # http HOST PATH [CURL ARGS...]: "CODE" then the headers and body
    local host=$1 path=$2
    shift 2
    docker exec "$client" curl -s -i -m 10 -H "Host: $host" "$@" "http://$sink_ip:8080$path" 2>&1 || true
}
code() { head -1 <<<"$1" | awk '{print $2}'; }
api() {  # api METHOD PATH [CURL ARGS...]: with the sync token
    local method=$1 path=$2
    shift 2
    docker exec "$client" curl -s -i -m 10 -X "$method" -H "Authorization: Bearer $token" "$@" \
        "http://$sink_ip:8080$path" 2>&1 || true
}
body() { sed '1,/^\r\{0,1\}$/d' <<<"$1"; }  # the body of an http/api reply
sync() {  # sync JSON: POST /api/blocklist/sync from the PC (the control plane's job)
    api POST /api/blocklist/sync -H 'Content-Type: application/json' --data-binary "$1"
}

# ------------------------------------------------------------------ the blocker

blocker() {  # blocker NAME IP [VAR=VALUE...]: start a copy of the image (detached), the data on a volume
    local name=$run-$1 ip=$2 envs=() e
    shift 2
    for e in "$@"; do envs+=(-e "$e"); done
    docker volume create --label "$label" "$name-data" >/dev/null 2>&1 || true
    docker run -d --name "$name" --label "$label" --network "$run" --ip "$ip" \
        -v "$name-data:/app/data" -e BLOCKLIST_PATH=/app/data/blocklist.json "${envs[@]}" "$image" >/dev/null
}
serving() {  # serving IP: the block page port answers
    docker exec "$client" curl -s -o /dev/null -m 2 "http://$1:8080/" 2>/dev/null
}
wait_serving() {  # wait_serving CONTAINER IP: until it serves; fails (with its log) if it stops or takes 30 s
    local i
    for i in $(seq 60); do
        serving "$2" && return 0
        [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = true ] || break
        sleep 0.5
    done
    bad "$1 starts" "$(docker logs "$1" 2>&1 | tail -20)"
    return 1
}
refused_start() {  # refused_start NAME LOG-TEXT [VAR=VALUE...]: the blocker must exit and say why
    local name=$1 text=$2 c=$run-refused i
    shift 2
    docker rm -f "$c" >/dev/null 2>&1 || true
    docker run -d --name "$c" --label "$label" --network "$run" "$@" "$image" >/dev/null
    # shellcheck disable=SC2034  # i only counts the tries
    for i in $(seq 40); do
        [ "$(docker inspect -f '{{.State.Running}}' "$c")" = true ] || break
        sleep 0.5
    done
    if [ "$(docker inspect -f '{{.State.Running}}' "$c")" = true ]; then
        bad "$name" "still running:"$'\n'"$(docker logs "$c" 2>&1 | tail -10)"
    else
        expect_contains "$name" "$(docker logs "$c" 2>&1)" "$text"
    fi
    docker rm -f "$c" >/dev/null
}

# ------------------------------------------------------------------ setup

section "setup"
version=$(sh "$root/tools/version.sh" Site-blocker "$root/Version.toml")
pc_dockerfile='FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends curl dnsutils && rm -rf /var/lib/apt/lists/*'
pc_log=$(mktemp)
docker build -q -t "$client_image" - <<<"$pc_dockerfile" >"$pc_log" 2>&1 &  # beside the other build
pc_build=$!
# SMP_TEST_BUILD_OPTIONS: more options for the build (CI names the kept stage "modules" with it)
# shellcheck disable=SC2086  # word splitting is wanted
if out=$(docker build -q ${SMP_TEST_BUILD_OPTIONS:-} -t "$image" -f "$root/Site-blocker/school-dns-demo/Dockerfile" "$root" 2>&1); then
    ok "the image builds (from the repository root, as docker compose does)"
else
    bad "the image builds" "$out"
    exit 1
fi
if ! wait "$pc_build"; then
    bad "the PC's image (curl, dig) builds" "$(cat "$pc_log")"
    exit 1
fi
rm -f "$pc_log"
docker network create --label "$label" --subnet "$subnet" "$run" >/dev/null
docker run -d --name "$client" --label "$label" --network "$run" --ip "$client_ip" \
    --entrypoint sleep "$client_image" infinity >/dev/null

# The stand-in upstream: blocks every *.test name to $far, so a name the blocker forwards comes
# back as $far, and one it answers itself as $sinkhole.
blocker upstream "$upstream_ip" DNS_SYNC_TOKEN="$token" SINKHOLE_IP="$far"
wait_serving "$upstream" "$upstream_ip" || exit 1
docker exec "$client" curl -sf -m 10 -X POST -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
    --data-binary '{"entries":[{"domain":"test","includeSubdomains":true,"addedBy":"setup","addedAt":"2026-01-01T00:00:00Z"}]}' \
    "http://$upstream_ip:8080/api/blocklist/sync" >/dev/null
ok "network $subnet, a stand-in upstream DNS at $upstream_ip, a PC at $client_ip"

# ------------------------------------------------------------------ start

section "a first start (empty data volume)"
blocker sink "$sink_ip" DNS_SYNC_TOKEN="$token" SINKHOLE_IP="$sinkhole"
wait_serving "$sink" "$sink_ip" || exit 1
ok "it starts with no blocklist.json yet and serves"
log=$(docker logs "$sink" 2>&1)
expect_contains "the log names the version ($version, from Version.toml)" "$log" "SMP website blocker $version"
expect_lacks "...and no token warning (DNS_SYNC_TOKEN is set)" "$log" "DNS_SYNC_TOKEN is not set"
r=$(api GET /api/blocklist/status)
expect_eq "status: 200" "$(code "$r")" 200
expect_contains "...version, empty lists, Hungarian block page, no upstreams" "$(body "$r")" \
    "\"version\":\"$version\"" '"entries":0' '"allowlist":0' '"blockPageLanguage":"hu"' '"upstreams":null'
expect_eq "dns.google is blocked from the start (built-in private DNS list)" "$(answer dns.google)" "$sinkhole"
expect_eq "...and so is a subdomain of cloudflare-dns.com" "$(answer chrome.cloudflare-dns.com)" "$sinkhole"

# ------------------------------------------------------------------ API

section "the sync API wants the token"
r=$(http x /api/blocklist/status)
expect_eq "no token: 401" "$(code "$r")" 401
expect_contains "...with WWW-Authenticate: Bearer" "$r" "WWW-Authenticate: Bearer"
r=$(http x /api/blocklist/status -H "Authorization: Bearer wrong-$token")
expect_eq "a wrong token: 401" "$(code "$r")" 401
r=$(http x /api/blocklist/status -H "Authorization: $token")
expect_eq "the token without 'Bearer ': 401" "$(code "$r")" 401
for p in import entries sync; do
    r=$(http x "/api/blocklist/$p" -X POST -d '{}')
    expect_eq "POST /api/blocklist/$p without the token: 401 (nothing changes)" "$(code "$r")" 401
done
expect_eq "GET /api/blocklist/sync: 405" "$(code "$(api GET /api/blocklist/sync)")" 405
expect_eq "POST /api/blocklist/status: 405" "$(code "$(api POST /api/blocklist/status)")" 405

blocker notoken 10.231.79.4 SINKHOLE_IP="$sinkhole"
if wait_serving "$run-notoken" 10.231.79.4; then
    expect_contains "no DNS_SYNC_TOKEN: the log warns" "$(docker logs "$run-notoken" 2>&1)" "DNS_SYNC_TOKEN is not set"
    r=$(docker exec "$client" curl -s -i -m 10 -H "Authorization: Bearer " http://10.231.79.4:8080/api/blocklist/status)
    expect_eq "...the API is off (503), even for an empty token" "$(code "$r")" 503
    expect_eq "...DNS filtering still works" "$(dig_ @10.231.79.4 +short dns.google | grep -v '^;')" "$sinkhole"
fi
docker rm -f "$run-notoken" >/dev/null

# ------------------------------------------------------------------ sync

section "a sync from the control plane"
lists=$(cat <<EOF
{"entries": [
  {"domain": "example-blocked.test", "includeSubdomains": true, "reason": "<b>off topic</b>", "addedBy": "admin", "addedAt": "2026-11-21T20:00:00Z"},
  {"domain": "exact-only.test", "includeSubdomains": false, "addedBy": "ai", "confidence": 0.94, "addedAt": "2026-11-21T20:05:00Z"}
 ],
 "allowlist": [
  {"domain": "ok.example-blocked.test", "includeSubdomains": true, "addedBy": "admin", "addedAt": "2026-11-21T20:10:00Z"}
 ],
 "blockPageLanguage": "en",
 "upstreams": ["$upstream_ip:1053"]}
EOF
)
r=$(sync "$lists")
expect_eq "POST /api/blocklist/sync: 200" "$(code "$r")" 200
expect_eq "...it counts what it took" "$(body "$r")" '{"allowlist":1,"entries":2}'

bad_sync() {  # bad_sync NAME JSON ERROR-TEXT: refused with 400, and the lists stay as they are
    local r
    r=$(sync "$2")
    if [ "$(code "$r")" = 400 ] && grep -qF -- "$3" <<<"$r"; then ok "$1"; else bad "$1" "$r"; fi
}
bad_sync "a sync with another block page language is refused" '{"entries":[],"blockPageLanguage":"de"}' 'must be "hu" or "en"'
bad_sync "...three upstreams" '{"entries":[],"upstreams":["1.1.1.1:53","8.8.8.8:53","9.9.9.9:53"]}' "at most 2"
bad_sync "...an upstream by name" '{"entries":[],"upstreams":["dns.example:53"]}' "is not ip:port"
bad_sync "...an upstream on port 0" '{"entries":[],"upstreams":["1.1.1.1:0"]}' "bad port"
bad_sync "...an entry with a space in it" '{"entries":[{"domain":"bad name.test","addedBy":"x","addedAt":"2026-01-01T00:00:00Z"}]}' "invalid domain"
bad_sync "...JSON that isn't" '{"entries":' "invalid blocklist JSON"
expect_contains "...and the lists are still the synced ones" "$(body "$(api GET /api/blocklist/status)")" \
    '"entries":2' '"allowlist":1' '"blockPageLanguage":"en"' "\"upstreams\":[\"$upstream_ip:1053\"]"

# ------------------------------------------------------------------ DNS

section "DNS: blocked names"
expect_eq "a blocked domain points at SINKHOLE_IP" "$(answer example-blocked.test)" "$sinkhole"
expect_eq "...its subdomains too (includeSubdomains)" "$(answer a.b.example-blocked.test)" "$sinkhole"
expect_eq "...in any case, with a trailing dot" "$(answer EXAMPLE-Blocked.TEST.)" "$sinkhole"
expect_eq "...over TCP too" "$(answer example-blocked.test A +tcp)" "$sinkhole"
ttl=$(dig_ "@$sink_ip" +noall +answer example-blocked.test A | awk '{print $2}')
expect_eq "...for 10 seconds (TTL), so an unblock takes effect quickly" "$ttl" 10
expect_eq "AAAA of a blocked name: :: (no IPv6 address, so the client uses IPv4 and the block page)" "$(answer example-blocked.test AAAA)" "::"
expect_eq "HTTPS of a blocked name: no answer (no encrypted-hello or address hints around the block)" \
    "$(status_of example-blocked.test HTTPS)" "NOERROR answers=0"
expect_eq "SVCB of a blocked name: no answer" "$(status_of example-blocked.test SVCB)" "NOERROR answers=0"
expect_eq "a domain without includeSubdomains is blocked" "$(answer exact-only.test)" "$sinkhole"

section "DNS: names that go to the upstreams"
expect_eq "a subdomain of a domain without includeSubdomains is asked upstream" "$(answer www.exact-only.test)" "$far"
expect_eq "an allowlisted subdomain of a blocked domain is asked upstream" "$(answer ok.example-blocked.test)" "$far"
expect_eq "...and so are its own subdomains" "$(answer x.ok.example-blocked.test)" "$far"
expect_eq "an unlisted name is asked upstream" "$(answer elsewhere.test)" "$far"
expect_eq "...over TCP too" "$(answer elsewhere.test A +tcp)" "$far"
# shellcheck disable=SC2001  # a sed substitution of a quoted JSON fragment reads clearer than ${var//}
r=$(sync "$(sed "s/\"$upstream_ip:1053\"/\"$dead_ip:1053\", \"$upstream_ip:1053\"/" <<<"$lists")")
expect_eq "a sync with a dead first upstream" "$(code "$r")" 200
start=$(date +%s)
expect_eq "...a name is still answered, by the second" "$(answer past-the-dead-one.test)" "$far"
expect_eq "...and the next" "$(answer second-past.test)" "$far"
expect_eq "...and the next (three missed replies in a row)" "$(answer third-past.test)" "$far"
expect_eq "...then the next at once (the dead one is asked last for a while)" "$(answer next.test A +time=1)" "$far"
# shellcheck disable=SC2015  # ok always returns 0
[ $(($(date +%s) - start)) -le 12 ] && ok "...all within 12 s" || bad "...all within 12 s" "$(($(date +%s) - start)) s"
r=$(sync "$lists")
expect_lacks "lookups are not logged (no per-PC browsing history in the container's log)" "$(docker logs "$sink" 2>&1)" \
    "example-blocked.test" "elsewhere.test" "$client_ip"

# ------------------------------------------------------------------ block page

section "the block page"
r=$(http example-blocked.test /)
expect_eq "a blocked name: 200" "$(code "$r")" 200
expect_contains "...in English (the synced blockPageLanguage)" "$r" "Content-Language: en" 'lang="en"' "Requested domain"
expect_contains "...naming the domain and why" "$r" "example-blocked.test" "off topic"
expect_lacks "...but not who blocked it" "$r" "admin"
expect_contains "...the reason escaped, not markup" "$r" "&lt;b&gt;off topic&lt;/b&gt;"
expect_lacks "...(no raw tag)" "$r" "<b>off topic</b>"
expect_contains "...not cached (it depends on the lists and ?lang=)" "$r" "Cache-Control: no-store"
r=$(http www.example-blocked.test:8080 /some/page)
expect_contains "a subdomain, any path, a port in Host: the page for that name" "$r" "HTTP/1.1 200" "www.example-blocked.test"
r=$(http example-blocked.test '/?lang=hu')
expect_contains "?lang=hu: Hungarian" "$r" "Content-Language: hu" 'lang="hu"'
r=$(http example-blocked.test '/?lang=de')
expect_contains "?lang=de: the school's language" "$r" "Content-Language: en"
expect_contains "a built-in private DNS name: the page, with its reason" "$(http dns.google /)" "HTTP/1.1 200" \
    "Private DNS endpoint blocked by default"
expect_eq "an allowlisted name: 404" "$(code "$(http ok.example-blocked.test /)")" 404
expect_eq "an unlisted name: 404" "$(code "$(http elsewhere.test /)")" 404
expect_eq "the blocker's own address: 404" "$(code "$(http "$sink_ip" /)")" 404

# ------------------------------------------------------------------ teacher and import

section "adding names: the teacher endpoint and a hosts file"
r=$(api POST /api/blocklist/entries -H 'Content-Type: application/json' \
    --data-binary '{"username":"teacher1","domain":"Added.Test","reason":"during the test"}')
expect_eq "POST /api/blocklist/entries: 201" "$(code "$r")" 201
expect_eq "...the name is blocked at once" "$(answer added.test)" "$sinkhole"
expect_eq "...with its subdomains (the default)" "$(answer www.added.test)" "$sinkhole"
r=$(http added.test /)
expect_contains "...and the block page gives the reason" "$r" "during the test"
expect_lacks "...but not the teacher" "$r" "teacher1"
r=$(api POST /api/blocklist/entries -H 'Content-Type: application/json' --data-binary '{"domain":"nobody.test"}')
expect_eq "...no username: 400" "$(code "$r")" 400
r=$(api POST /api/blocklist/entries -H 'Content-Type: application/json' -H 'X-Username: teacher2' \
    --data-binary '{"domain":"byheader.test","includeSubdomains":false}')
expect_eq "...the username in X-Username: 201" "$(code "$r")" 201
expect_eq "...includeSubdomains false is kept" "$(answer www.byheader.test)" "$far"

hosts=$'# a hosts file\n0.0.0.0 imported.test # tracker\n127.0.0.1 localhost\n||adblock.test^\nexample.test##.banner\nplain.test\n'
docker exec -i "$client" sh -c 'cat > /tmp/hosts.txt' <<<"$hosts"
r=$(api POST /api/blocklist/import -F username=teacher1 -F hosts=@/tmp/hosts.txt)
expect_eq "POST /api/blocklist/import (a hosts file): 201" "$(code "$r")" 201
expect_eq "...hosts lines, Adblock rules and plain names count; comments, localhost and cosmetic rules don't" \
    "$(body "$r")" '{"imported":3}'
expect_eq "...an imported name is blocked" "$(answer imported.test)" "$sinkhole"
expect_eq "...an Adblock rule's domain too, with subdomains" "$(answer x.adblock.test)" "$sinkhole"
expect_eq "...a cosmetic rule's site isn't" "$(answer example.test)" "$far"
expect_lacks "...the block page does not say who imported it" "$(http plain.test /)" "teacher1"
expect_eq "...no hosts part: 400" "$(code "$(api POST /api/blocklist/import -F username=teacher1)")" 400
expect_eq "...no username: 400" "$(code "$(api POST /api/blocklist/import -F hosts=@/tmp/hosts.txt)")" 400

# ------------------------------------------------------------------ restart

section "the lists survive a restart (BLOCKLIST_PATH on the data volume)"
before=$(body "$(api GET /api/blocklist/status)")
saved=$(docker exec "$sink" cat /app/data/blocklist.json)
expect_contains "blocklist.json is on the volume, with what was added" "$saved" '"added.test"' '"imported.test"' \
    '"blockPageLanguage": "en"' "\"$upstream_ip:1053\""
docker restart "$sink" >/dev/null
if wait_serving "$sink" "$sink_ip"; then
    expect_eq "after a restart the status is the same" "$(body "$(api GET /api/blocklist/status)")" "$before"
    expect_eq "...added names are still blocked" "$(answer added.test)" "$sinkhole"
    expect_eq "...and the synced upstreams still used" "$(answer elsewhere.test)" "$far"
    expect_contains "...and the block page still in English" "$(http example-blocked.test /)" "Content-Language: en"
fi
docker rm -f "$sink" >/dev/null
docker run --rm --label "$label" -v "$sink-data:/d" --entrypoint sh "$image" -c 'echo "{not json" > /d/blocklist.json'
section "a broken blocklist.json keeps DNS up (no DNS at all would be worse) and says so"
blocker sink "$sink_ip" DNS_SYNC_TOKEN="$token" SINKHOLE_IP="$sinkhole"
if wait_serving "$sink" "$sink_ip"; then
    expect_contains "the log says filtering is off and why" "$(docker logs "$sink" 2>&1)" \
        "could not be loaded" "parse blocklist" "DNS FILTERING IS OFF"
    r=$(api GET /api/blocklist/status)
    expect_contains "status: empty lists and the load error" "$(body "$r")" '"entries":0' '"loadError":"parse blocklist'
    expect_eq "the built-in private DNS blocks still apply" "$(answer dns.google)" "$sinkhole"
    r=$(sync '{"entries":[{"domain":"repaired.test","includeSubdomains":true,"addedBy":"admin","addedAt":"2026-11-21T20:00:00Z"}]}')
    expect_eq "a sync repairs it: 200" "$(code "$r")" 200
    expect_lacks "...the load error is gone" "$(body "$(api GET /api/blocklist/status)")" loadError
    expect_eq "...and the synced list applies" "$(answer repaired.test)" "$sinkhole"
    expect_contains "...and is saved whole" "$(docker exec "$sink" cat /app/data/blocklist.json)" '"repaired.test"'
fi
docker rm -f "$sink" >/dev/null

section "a sync the next start would refuse is refused"
blocker sink "$sink_ip" DNS_SYNC_TOKEN="$token" SINKHOLE_IP="$sinkhole"
if wait_serving "$sink" "$sink_ip"; then
    r=$(sync '{"entries":[{"domain":"no-date.test","includeSubdomains":true,"addedBy":"admin"}]}')
    expect_eq "an entry without addedAt: 400" "$(code "$r")" 400
    expect_contains "...and the saved lists are unchanged" "$(docker exec "$sink" cat /app/data/blocklist.json)" '"repaired.test"'
fi
docker rm -f "$sink" >/dev/null

section "bad settings stop it"
refused_start "SINKHOLE_IP that isn't an address" 'invalid IPv4 sinkhole address "not-an-ip"' -e SINKHOLE_IP=not-an-ip
refused_start "SINKHOLE_IP that is IPv6" 'invalid IPv4 sinkhole address "::1"' -e SINKHOLE_IP=::1

# ------------------------------------------------------------------ result

printf '\n%d passed, %d failed\n' "$passed" "$failed"
[ "$failed" = 0 ]
