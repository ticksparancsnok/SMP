#!/usr/bin/env bash
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# Tests for SMP's nginx image (nginx/): builds it, starts it on a throwaway docker network next
# to stand-ins for the server and the DNS sinkhole (stub.conf), and checks what a client gets
# back: routing (portal vs. block page), redirects, headers (CSP, HSTS), limits, TLS settings, the
# self-signed, the real and the block page's nameless certificate, the certificate reload, and the
# PROXY-protocol listener of hybrid/online.
#
#   nginx/tests/run.sh        needs docker; leaves nothing behind but the two images it builds
#
# CI: .github/workflows/nginx.yml
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
image=smp-nginx-test
client_image=smp-nginx-test-client
run=smp-nginx-test-$$  # names of this run's containers, volumes and network
label=smp-nginx-test=$$

passed=0
failed=0
section_failed=0
nginx=""     # the SMP nginx container under test
nginx_ip=""

cleanup() {
    docker ps -aq --filter "label=$label" | xargs -r docker rm -f >/dev/null
    docker volume ls -q --filter "label=$label" | xargs -r docker volume rm >/dev/null
    docker network rm "$run" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# ------------------------------------------------------------------ reporting

section() {
    printf '\n== %s\n' "$1"
    section_failed=0
}
ok() {
    passed=$((passed + 1))
    printf '  ok    %s\n' "$1"
}
bad() {  # bad NAME [DETAILS]
    failed=$((failed + 1))
    section_failed=1
    printf '  FAIL  %s\n' "$1"
    [ -z "${2:-}" ] || printf '%s\n' "$2" | sed 's/^/        | /'
    [ -z "${GITHUB_ACTIONS:-}" ] || printf '::error title=nginx test::%s\n' "$1"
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

# ------------------------------------------------------------------ containers

ip_of() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"; }

volume() {  # volume NAME: a fresh docker volume for nginx/certs
    docker volume create --label "$label" "$run-$1" >/dev/null
}

run_nginx() {  # run_nginx NAME VOLUME [VAR=VALUE...]: start an SMP nginx container, detached
    local name=$run-$1 vol=$run-$2 envs=() e
    shift 2
    for e in "$@"; do envs+=(-e "$e"); done
    docker run -d --name "$name" --label "$label" --network "$run" \
        -v "$vol":/etc/nginx/certs "${envs[@]}" "$image" >/dev/null
}

start() {  # start NAME VOLUME [VAR=VALUE...]: start an SMP nginx and wait until it serves
    run_nginx "$@"
    nginx=$run-$1
    local i
    # shellcheck disable=SC2034  # i only counts the tries
    for i in $(seq 60); do
        if docker exec "$nginx" test -s /run/nginx.pid 2>/dev/null; then
            nginx_ip=$(ip_of "$nginx")
            return 0
        fi
        if [ "$(docker inspect -f '{{.State.Running}}' "$nginx")" != true ]; then break; fi
        sleep 0.5
    done
    bad "nginx ($1) starts" "$(docker logs "$nginx" 2>&1)"
    exit 1  # every check after this would fail too
}

stop() {  # stop: remove the nginx under test, showing its log if a check of this section failed
    if [ "$section_failed" = 1 ]; then
        printf '  -- log of %s:\n' "$nginx"
        docker logs "$nginx" 2>&1 | sed 's/^/        | /'
    fi
    docker rm -f "$nginx" >/dev/null
    nginx=""
}

expect_refused() {  # expect_refused NAME LOG_NEEDLE VOLUME [VAR=VALUE...]: nginx must exit with an error
    local name=$1 needle=$2 code log
    shift 2
    run_nginx refused "$@"
    code=$(timeout 30 docker wait "$run-refused" || echo timeout)
    log=$(docker logs "$run-refused" 2>&1)
    docker rm -f "$run-refused" >/dev/null
    if [ "$code" = 0 ] || [ "$code" = timeout ]; then
        bad "$name" "expected nginx to exit with an error, got: $code"$'\n'"$log"
    else
        expect_contains "$name" "$log" "$needle"
    fi
}

# ------------------------------------------------------------------ requests (from the client container)

# The URL's own name goes into SNI and Host; --connect-to sends every connection to the nginx under test.
get() {  # get URL [CURL OPTIONS...]: status line, headers and body (or curl's error)
    docker exec "$client" curl -sS -k -i --max-time 10 --connect-to "::$nginx_ip:" "$@" 2>&1 || true
}
code() {  # code URL [CURL OPTIONS...]: the HTTP status only (000: no answer)
    docker exec "$client" curl -s -k -o /dev/null -w '%{http_code}' --max-time 10 \
        --connect-to "::$nginx_ip:" "$@" || true
}
file_fingerprint() {
    docker exec "$nginx" openssl x509 -in /etc/nginx/certs/fullchain.pem -noout -fingerprint -sha256
}
served_fingerprint() {  # served_fingerprint [S_CLIENT OPTIONS]: the certificate nginx hands out on 443 (default: for smp.test)
    [ $# -gt 0 ] || set -- -servername smp.test
    docker exec "$nginx" sh -c 'openssl s_client -connect 127.0.0.1:443 "$@" </dev/null 2>/dev/null |
        openssl x509 -noout -fingerprint -sha256' sh "$@"
}
tls() {  # tls S_CLIENT OPTIONS...: a TLS handshake with nginx's 443 from the client container (openssl's output)
    docker exec "$client" sh -c 'openssl s_client -connect "$0:443" "$@" </dev/null 2>&1' "$nginx_ip" "$@" || true
}
served_cert() {  # served_cert S_CLIENT OPTIONS...: subject and names of the certificate nginx shows
    docker exec "$client" sh -c 'openssl s_client -connect "$0:443" "$@" </dev/null 2>/dev/null |
        openssl x509 -noout -subject -ext subjectAltName 2>&1' "$nginx_ip" "$@" || true
}
issue_cert() {  # issue_cert CN: a certificate signed by a test CA (issuer != subject) into the nginx's certs, key kept
    docker exec "$nginx" sh -ec '
        cd /etc/nginx/certs
        [ -s ca.pem ] || openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=SMP test CA" \
            -keyout ca.key -out ca.pem 2>/dev/null
        [ -s privkey.pem ] || openssl genrsa -out privkey.pem 2048 2>/dev/null
        openssl req -new -key privkey.pem -subj "/CN=$1" 2>/dev/null |
            openssl x509 -req -CA ca.pem -CAkey ca.key -days 2 -out fullchain.new 2>/dev/null
        mv fullchain.new fullchain.pem' sh "$1"
}

# ------------------------------------------------------------------ setup

section "build"
docker build -q -t "$image" "$here/.." >/dev/null
# curl (with PROXY protocol support) on the same Alpine as the image
docker build -q -t "$client_image" - >/dev/null <<EOF
FROM $image
RUN apk add --no-cache curl
EOF
ok "images built"

docker network create --label "$label" "$run" >/dev/null
subnet=$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$run")
docker run -d --name "$run-stub" --label "$label" --network "$run" \
    --network-alias server --network-alias dns-sinkhole \
    -v "$here/stub.conf":/etc/nginx/stub.conf:ro --entrypoint nginx \
    "$image" -c /etc/nginx/stub.conf -g 'daemon off;' >/dev/null
client=$run-client
docker run -d --name "$client" --label "$label" --network "$run" --entrypoint sleep "$client_image" infinity >/dev/null
client_ip=$(ip_of "$client")
ok "network $subnet, stand-ins for server and dns-sinkhole, client at $client_ip"

# ------------------------------------------------------------------ local mode

section "local mode: routing and headers"
volume certs
start local certs 'SMP_SERVER_NAMES=smp.test, 10.0.0.5,*.units.test'

expect_contains "configuration is valid (nginx -t)" "$(docker exec "$nginx" nginx -t 2>&1)" "test is successful"
expect_eq "no PROXY-protocol listener in local mode" \
    "$(docker exec "$nginx" sh -c 'test -e /etc/nginx/conf.d/smp-proxy.conf && echo present || echo absent')" absent

r=$(get 'http://smp.test/some/page?x=1')
expect_contains "HTTP to an SMP name redirects to HTTPS" "$r" "301 Moved" "Location: https://smp.test/some/page?x=1"
r=$(get 'http://10.0.0.5/')
expect_contains "HTTP to an SMP address redirects to HTTPS" "$r" "301 Moved" "Location: https://10.0.0.5/"

r=$(get 'http://blocked.test/page')
expect_contains "HTTP to any other name gets the block page" "$r" "200 OK" "blockpage host=blocked.test uri=/page"
r=$(get 'https://blocked.test/page')
expect_contains "HTTPS to any other name gets the block page" "$r" "blockpage host=blocked.test uri=/page"
expect_eq "the sinkhole's sync API is not reachable over HTTP" "$(code 'http://blocked.test/api/blocklist/sync')" 404
expect_eq "the sinkhole's sync API is not reachable over HTTPS" "$(code 'https://blocked.test/api/blocklist/sync')" 404
r=$(get 'http://unknown.test/')
expect_contains "a name the sinkhole doesn't know gets SMP's unknown-address page" "$r" "404 Not Found" "<title>Unknown address"
expect_lacks "...not the sinkhole's own 404" "$r" "stub: not blocked"

r=$(get 'https://smp.test/api/v1/devices?x=1' -H 'X-Forwarded-For: 198.51.100.9')
expect_contains "HTTPS to an SMP name reaches the server, over HTTP/2" "$r" \
    "HTTP/2 200" "server host=smp.test xff=$client_ip proto=https" "uri=/api/v1/devices?x=1"
expect_lacks "a client can't fake X-Forwarded-For" "$r" "198.51.100.9"
expect_contains "security headers" "$r" \
    "x-content-type-options: nosniff" "x-frame-options: DENY" "referrer-policy: same-origin" \
    "content-security-policy: default-src 'self'; script-src 'self'; style-src 'self';" \
    "object-src 'none'; base-uri 'none'" "frame-ancestors 'none'"
expect_lacks "...no inline or foreign scripts for the web UI" "$(grep -i '^content-security-policy' <<<"$r")" \
    "unsafe-inline' http" "script-src 'self' 'unsafe" "jsdelivr"
expect_lacks "...and no HSTS with the self-signed certificate" "$r" "strict-transport-security"
r=$(get 'https://smp.test/api/docs')
expect_contains "/api/docs (Swagger UI from jsDelivr) has its own policy" "$r" "server host=smp.test" "uri=/api/docs" \
    "content-security-policy: default-src 'self'; script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net/npm/swagger-ui-dist@5.36.0/;" \
    "frame-ancestors 'none'"
expect_contains "...and the other headers" "$r" "x-content-type-options: nosniff" "x-frame-options: DENY" "referrer-policy: same-origin"
r=$(get 'https://blocked.test/')
expect_lacks "the block page gets none of the portal's headers" "$r" "content-security-policy" "strict-transport-security"
expect_lacks "nginx doesn't tell its version" "$r" "server: nginx/"
expect_contains "a wildcard name reaches the portal" "$(get 'https://a.units.test/')" "server host=a.units.test"
log=$(docker logs "$nginx" 2>&1)
expect_lacks "requests for blocked sites are not in the access log" "$log" "GET /page HTTP" "GET /api/blocklist/sync HTTP"
expect_contains "...requests to SMP are" "$log" "GET /api/v1/devices?x=1 HTTP"
code 'https://smp.test/api/v1/agent/heartbeat' -X POST -d '{}' >/dev/null
code 'https://smp.test/api/v1/agentdns/agent/query' -X POST -d 'q' >/dev/null
log=$(docker logs "$nginx" 2>&1)
expect_lacks "successful agent polls are not in the access log" "$log" "POST /api/v1/agent/heartbeat HTTP" \
    "POST /api/v1/agentdns/agent/query HTTP"

r=$(get 'https://smp.test/api/v1/classroom/devices/0f8e12ab-cd34/remote' --http1.1 \
    -H 'Upgrade: websocket' -H 'Connection: Upgrade')
expect_contains "remote control passes the WebSocket upgrade on" "$r" "upgrade=websocket connection=upgrade"
r=$(get 'https://smp.test/api/v1/other' --http1.1 -H 'Upgrade: websocket' -H 'Connection: Upgrade')
expect_contains "...and only remote control (upstream keepalive elsewhere)" "$r" "connection= "

big=$(head -c 5000 /dev/zero | tr '\0' a)
expect_eq "agent DNS: a small query passes" "$(code 'https://smp.test/api/v1/agentdns/agent/query' --data-binary aaaa)" 200
expect_eq "agent DNS: a body over 4k is refused" "$(code 'https://smp.test/api/v1/agentdns/agent/query' --data-binary "$big")" 413
expect_eq "other uploads may be larger" "$(code 'https://smp.test/api/v1/users/import' --data-binary "$big")" 200
docker exec "$client" sh -c 'head -c 2000000 /dev/zero > /tmp/2m; head -c 3000000 /dev/zero > /tmp/3m; head -c 7000000 /dev/zero > /tmp/7m'
expect_eq "a body over 1 MB is refused before it reaches the server" \
    "$(code 'https://smp.test/api/v1/buildings' --data-binary @/tmp/2m -H 'Content-Type: application/json')" 413
expect_eq "...a classroom picture of 3 MB passes" "$(code 'https://smp.test/api/v1/classroom/frames' -X PUT --data-binary @/tmp/3m)" 200
expect_eq "...so does a remote-control picture" "$(code 'https://smp.test/api/v1/classroom/agent/remote/frame' -X PUT --data-binary @/tmp/3m)" 200
expect_eq "...but not one of 7 MB" "$(code 'https://smp.test/api/v1/classroom/frames' -X PUT --data-binary @/tmp/7m)" 413
expect_eq "...a user import of 3 MB passes" "$(code 'https://smp.test/api/v1/users/import' --data-binary @/tmp/3m)" 200
expect_eq "...a DNS list import of 7 MB too" "$(code 'https://smp.test/api/v1/dns/blocklist/imports' --data-binary @/tmp/7m)" 200
expect_eq "...and a software upload" "$(code 'https://smp.test/api/v1/software/uploads' --data-binary @/tmp/7m)" 200
expect_eq "...and a user's own file, from the portal" "$(code 'https://smp.test/api/v1/files/content?path=a.bin&base=new' -X PUT --data-binary @/tmp/7m)" 200
expect_eq "...or from a PC" "$(code 'https://smp.test/api/v1/files/agent/content?path=a.bin&base=new' -X PUT --data-binary @/tmp/7m)" 200

# (the DNS list import, up to 64 MB of public hosts files, may go to a temporary file: a tmpfs in docker-compose.yml)
spilled=$(docker logs "$nginx" 2>&1 | grep "buffered to a temporary file" | grep -E "classroom|users/import" || true)
if [ -n "$spilled" ]; then
    bad "pictures and user imports are not written to nginx's temporary files" "$spilled"
else
    ok "pictures and user imports are not written to nginx's temporary files"
fi
# a classroom view of 120 PCs asks for every picture at once: none of them may be refused
codes=$(docker exec "$client" curl -s -k -Z --parallel-max 120 --connect-to "::$nginx_ip:" -o '/tmp/frame-#1' \
    -w '%{http_code}\n' 'https://smp.test/api/v1/classroom/devices/0f8e12ab-cd34/frame?kind=thumb&t=[1-120]' | sort | uniq -c | xargs || true)
expect_eq "120 classroom pictures at once all pass" "$codes" "120 200"

codes=""
for _ in $(seq 10); do codes="$codes $(code 'https://smp.test/api/v1/auth/login' -X POST)"; done
case $codes in
    " 200"*429*) ok "login is rate limited (10/min, burst 5):$codes" ;;
    *) bad "login is rate limited (10/min, burst 5)" "statuses:$codes" ;;
esac

san=$(docker exec "$nginx" openssl x509 -in /etc/nginx/certs/fullchain.pem -noout -subject -ext subjectAltName)
expect_contains "a self-signed certificate for SMP_SERVER_NAMES is created" "$san" \
    "CN=smp.test" "O=SMP self-signed" "DNS:smp.test" "IP Address:10.0.0.5" "DNS:*.units.test"
first_cert=$(file_fingerprint)

section "local mode: TLS"
r=$(served_cert -servername random.example)
expect_contains "another name gets a certificate that names nothing of SMP's" "$r" "CN=invalid"
expect_lacks "...no SMP name or address in it" "$r" "smp.test" "10.0.0.5" "units.test" "SMP self-signed"
expect_contains "...and still the block page (the browser warns first)" "$(get 'https://random.example/x')" "blockpage host=random.example uri=/x"
expect_eq "no name asked for (https://<address>, agents): SMP's own certificate" \
    "$(served_fingerprint -noservername)" "$first_cert"
expect_contains "...which serves the portal by its address" "$(get 'https://10.0.0.5/x')" "server host=10.0.0.5"
expect_eq "SMP's names: SMP's certificate" "$(served_fingerprint -servername smp.test)" "$first_cert"
expect_contains "the certificate for other names is kept inside the container" \
    "$(docker exec "$nginx" sh -c 'ls -ln /run/smp-tls/nameless; ls /etc/nginx/certs')" "privkey.pem"
expect_lacks "...not in nginx/certs" "$(docker exec "$nginx" ls -a /etc/nginx/certs)" "nameless" "invalid"
expect_lacks "...and its key is never in the log" "$(docker logs "$nginx" 2>&1)" "PRIVATE KEY"
expect_contains "TLS 1.2 with a forward-secret AEAD suite works" \
    "$(tls -servername smp.test -tls1_2 -cipher ECDHE-RSA-AES128-GCM-SHA256)" "Cipher is ECDHE-RSA-AES128-GCM-SHA256"
# "(NONE)": the handshake was tried and refused (not a suite the client itself wouldn't offer)
for c in AES128-GCM-SHA256 AES256-SHA256 ECDHE-RSA-AES128-SHA ECDHE-RSA-AES256-SHA384; do
    expect_contains "TLS 1.2 refuses $c (no forward secrecy or CBC)" \
        "$(tls -servername smp.test -tls1_2 -cipher "$c:@SECLEVEL=0")" "Cipher is (NONE)"
done
expect_contains "TLS 1.1 is refused" "$(tls -servername smp.test -tls1_1 -cipher 'DEFAULT:@SECLEVEL=0')" "Cipher is (NONE)"
expect_contains "TLS 1.3 works" "$(tls -servername smp.test -tls1_3)" "TLSv1.3"
expect_lacks "no TLS 1.2 session tickets" "$(tls -servername smp.test -tls1_2)" "session ticket lifetime hint"
expect_lacks "...on the default server either" "$(tls -servername random.example -tls1_2)" "session ticket lifetime hint"
stop

# ------------------------------------------------------------------ certificates

section "self-signed certificate: kept for the PC agents, replaced only when deleted"
start same certs 'SMP_SERVER_NAMES=smp.test,10.0.0.5,*.units.test'
expect_contains "same names: the certificate is kept" "$(docker logs "$nginx" 2>&1)" "self-signed certificate is up to date"
expect_eq "...unchanged" "$(file_fingerprint)" "$first_cert"
stop

start changed certs 'SMP_SERVER_NAMES=smp.test,10.0.0.5,*.units.test,new.test'
expect_contains "new names: the certificate is still kept (the PC agents pinned it)" "$(docker logs "$nginx" 2>&1)" \
    "SMP_SERVER_NAMES changed, but the self-signed certificate is kept" "delete fullchain.pem and privkey.pem"
expect_eq "...unchanged" "$(file_fingerprint)" "$first_cert"
expect_eq "...and served" "$(served_fingerprint -servername new.test)" "$first_cert"
docker exec "$nginx" mv /etc/nginx/certs/privkey.pem /etc/nginx/certs/kept.pem
stop

# A certificate whose key isn't there (yet, or misnamed): a new pair would overwrite it.
expect_refused "a certificate without its key: nginx refuses to start" "has fullchain.pem but no privkey.pem" certs \
    'SMP_SERVER_NAMES=smp.test,10.0.0.5,*.units.test'
docker run --rm -v "$run-certs":/c --entrypoint mv "$image" /c/kept.pem /c/privkey.pem
start restored certs 'SMP_SERVER_NAMES=smp.test,10.0.0.5,*.units.test'
expect_eq "...and the certificate is left as it was" "$(file_fingerprint)" "$first_cert"
docker exec "$nginx" rm /etc/nginx/certs/fullchain.pem /etc/nginx/certs/privkey.pem
stop

start renamed certs SMP_HTTPS_PORT=4443  # the default names: localhost,127.0.0.1
expect_contains "deleted: a new certificate is created" "$(docker logs "$nginx" 2>&1)" "created a self-signed certificate"
san=$(docker exec "$nginx" openssl x509 -in /etc/nginx/certs/fullchain.pem -noout -ext subjectAltName)
expect_contains "...for the new names" "$san" "DNS:localhost" "IP Address:127.0.0.1"
expect_lacks "...and not the old ones" "$san" "smp.test"
r=$(get 'http://localhost/x')
expect_contains "the redirect names SMP_HTTPS_PORT when it isn't 443" "$r" "Location: https://localhost:4443/x"
# the healthcheck of the nginx service in docker-compose.yml
if docker exec "$nginx" wget -q -O /dev/null --no-check-certificate --header "Host: localhost" https://127.0.0.1/healthz; then
    ok "docker-compose.yml's healthcheck passes"
else
    bad "docker-compose.yml's healthcheck passes"
fi
stop

section "a name that looks like an address but isn't one is left out"
volume typo
start typo typo 'SMP_SERVER_NAMES=smp.test,192.168.1.300,10.1.1,10.0.0.5'
log=$(docker logs "$nginx" 2>&1)
expect_contains "nginx starts and says which names were left out" "$log" "'192.168.1.300' in SMP_SERVER_NAMES" "'10.1.1' in SMP_SERVER_NAMES"
san=$(docker exec "$nginx" openssl x509 -in /etc/nginx/certs/fullchain.pem -noout -ext subjectAltName)
expect_contains "...the valid names are in the certificate" "$san" "DNS:smp.test" "IP Address:10.0.0.5"
expect_lacks "...the others are not" "$san" "192.168.1.300" "IP Address:10.1.1"
stop

section "a certificate put in nginx/certs is used, and reloaded when it changes"
volume real
start issuer real SMP_SERVER_NAMES=smp.test  # only to have openssl write into the volume
issue_cert smp.test
real_cert=$(file_fingerprint)
stop
start real real SMP_SERVER_NAMES=smp.test SMP_CERT_RELOAD=1 SMP_CERT_RELOAD_INTERVAL=1
log=$(docker logs "$nginx" 2>&1)
expect_contains "it is recognised as not self-signed" "$log" "using the certificate in nginx/certs" "watching nginx/certs/fullchain.pem"
expect_eq "...left as it is" "$(file_fingerprint)" "$real_cert"
expect_eq "...and served" "$(served_fingerprint)" "$real_cert"
issue_cert renewed.smp.test
renewed=$(file_fingerprint)
served=""
for _ in $(seq 20); do
    served=$(served_fingerprint)
    [ "$served" != "$renewed" ] || break
    sleep 0.5
done
expect_eq "a renewed certificate is served without a restart (SMP_CERT_RELOAD=1)" "$served" "$renewed"
expect_contains "...after a reload" "$(docker logs "$nginx" 2>&1)" "certificate changed, nginx reloaded"
expect_eq "...also to clients that ask for no name" "$(served_fingerprint -noservername)" "$renewed"
stop

section "HSTS only with a publicly trusted certificate"
start untrusted real SMP_SERVER_NAMES=smp.test SMP_CERT_RELOAD=1 SMP_CERT_RELOAD_INTERVAL=1
expect_contains "a certificate from a CA browsers don't know: no HSTS" "$(docker logs "$nginx" 2>&1)" "no HSTS"
expect_lacks "...in the portal's headers" "$(get 'https://smp.test/')" "strict-transport-security"
# Make the test CA "public" inside this container, then renew: the reload decides again.
docker exec "$nginx" sh -c 'cat /etc/nginx/certs/ca.pem >> /etc/ssl/certs/ca-certificates.crt'
issue_cert smp.test
r=""
for _ in $(seq 20); do
    r=$(get 'https://smp.test/')
    ! grep -qi strict-transport-security <<<"$r" || break
    sleep 0.5
done
expect_contains "a trusted certificate: HSTS on the portal (after the reload)" "$r" "strict-transport-security: max-age=604800"
expect_lacks "...without includeSubDomains" "$r" "includeSubDomains"
expect_contains "...on /api/docs too" "$(get 'https://smp.test/api/docs')" "strict-transport-security: max-age=604800"
expect_lacks "...never on the block page" "$(get 'https://blocked.test/')" "strict-transport-security"
expect_contains "...and logged" "$(docker logs "$nginx" 2>&1)" "HSTS on for 604800 seconds"
stop

trust_and_renew() {  # trust_and_renew: the test CA becomes "public" in this container, then a renewal is reloaded
    docker exec "$nginx" sh -c 'cat /etc/nginx/certs/ca.pem >> /etc/ssl/certs/ca-certificates.crt'
    issue_cert smp.test
    local i
    # shellcheck disable=SC2034  # i only counts the tries
    for i in $(seq 20); do
        ! grep -q "certificate changed, nginx reloaded" <<<"$(docker logs "$nginx" 2>&1)" || break
        sleep 0.5
    done
}

section "HSTS: SMP_HSTS_MAX_AGE"
start hsts-year real SMP_SERVER_NAMES=smp.test SMP_CERT_RELOAD=1 SMP_CERT_RELOAD_INTERVAL=1 SMP_HSTS_MAX_AGE=31536000
trust_and_renew
expect_contains "a year when asked for" "$(get 'https://smp.test/')" "strict-transport-security: max-age=31536000"
stop
start hsts-off real SMP_SERVER_NAMES=smp.test SMP_CERT_RELOAD=1 SMP_CERT_RELOAD_INTERVAL=1 SMP_HSTS_MAX_AGE=0
trust_and_renew
expect_contains "0: switched off..." "$(docker logs "$nginx" 2>&1)" "no HSTS (SMP_HSTS_MAX_AGE=0)"
expect_lacks "...even with a trusted certificate" "$(get 'https://smp.test/')" "strict-transport-security"
stop
start hsts-bad real SMP_SERVER_NAMES=smp.test SMP_HSTS_MAX_AGE=1y
expect_contains "a value that isn't seconds: warned about, a week used" "$(docker logs "$nginx" 2>&1)" "SMP_HSTS_MAX_AGE='1y' is not a number of seconds"
stop

# ------------------------------------------------------------------ public access

section "hybrid/online over frp: the PROXY-protocol listener"
start hybrid certs SMP_SERVER_NAMES=smp.test SMP_ACCESS_MODE=hybrid "SMP_DOCKER_SUBNET=$subnet" "SMP_FRPC_IP=$client_ip"
expect_contains "configuration is valid (nginx -t)" "$(docker exec "$nginx" nginx -t 2>&1)" "test is successful"
r=$(get 'https://smp.test:8443/x' --haproxy-protocol --haproxy-clientip 203.0.113.7)
expect_contains "the client address in the PROXY header reaches the server" "$r" \
    "server host=smp.test:8443 xff=203.0.113.7 proto=https"
expect_contains "...with the portal's headers" "$r" "x-frame-options: DENY"
expect_eq "without a PROXY header there's no answer" "$(code 'https://smp.test:8443/')" 000
expect_eq "an unknown name gets no answer (no certificate offered)" \
    "$(code 'https://other.test:8443/' --haproxy-protocol --haproxy-clientip 203.0.113.7)" 000
r=$(get 'https://smp.test/' -H 'X-Forwarded-For: 203.0.113.7')
expect_contains "443 is unchanged: the address is the connection's" "$r" "xff=$client_ip "
codes=""
for i in $(seq 10); do
    codes="$codes $(code 'https://smp.test:8443/api/v1/auth/login' -X POST --haproxy-protocol --haproxy-clientip "2001:db8:5:6::$i")"
done
case $codes in
    *429*) ok "the login limit counts an IPv6 /64 as one client:$codes" ;;
    *) bad "the login limit counts an IPv6 /64 as one client" "statuses:$codes" ;;
esac
codes=""
for i in $(seq 10); do
    codes="$codes $(code 'https://smp.test:8443/api/v1/auth/login' -X POST --haproxy-protocol --haproxy-clientip "2001:db8:7:$i::1")"
done
expect_lacks "...and different /64s as different clients" "$codes" 429
stop

start notfrpc certs SMP_SERVER_NAMES=smp.test SMP_ACCESS_MODE=hybrid "SMP_DOCKER_SUBNET=$subnet" SMP_FRPC_IP=192.0.2.1
expect_contains "a PROXY header from anyone but frpc (SMP_FRPC_IP) is not believed" \
    "$(get 'https://smp.test:8443/x' --haproxy-protocol --haproxy-clientip 203.0.113.7)" "xff=$client_ip "
stop

start online certs SMP_SERVER_NAMES=smp.test SMP_ACCESS_MODE=online "SMP_DOCKER_SUBNET=$subnet" SMP_PROXY_PORT=9443
expect_contains "online: the listener is on SMP_PROXY_PORT" \
    "$(get 'https://smp.test:9443/' --haproxy-protocol --haproxy-clientip 203.0.113.8)" "xff=203.0.113.8"
stop

start direct certs SMP_SERVER_NAMES=smp.test SMP_ACCESS_MODE=online SMP_PUBLIC_ROUTE=direct
expect_eq "online with a direct public route: no PROXY-protocol listener" \
    "$(docker exec "$nginx" sh -c 'test -e /etc/nginx/conf.d/smp-proxy.conf && echo present || echo absent')" absent
stop

start oddmode certs SMP_SERVER_NAMES=smp.test SMP_ACCESS_MODE=sometimes
expect_contains "an unknown SMP_ACCESS_MODE is treated as local" "$(docker logs "$nginx" 2>&1)" "treating it as 'local'"
stop

section "bad public-access settings stop nginx"
expect_refused "hybrid without SMP_FRPC_IP or SMP_DOCKER_SUBNET" "needs SMP_FRPC_IP or SMP_DOCKER_SUBNET" certs SMP_ACCESS_MODE=hybrid
expect_refused "SMP_FRPC_IP that isn't an address" "SMP_FRPC_IP must be an IPv4 address" certs SMP_ACCESS_MODE=hybrid \
    'SMP_FRPC_IP=10.0.0.1; evil'
expect_refused "SMP_DOCKER_SUBNET that isn't a CIDR" "needs SMP_FRPC_IP or SMP_DOCKER_SUBNET" certs SMP_ACCESS_MODE=hybrid \
    'SMP_DOCKER_SUBNET=10.0.0.0/8; evil'
expect_refused "SMP_PROXY_PORT that isn't a number" "must be a number" certs SMP_ACCESS_MODE=online \
    "SMP_DOCKER_SUBNET=$subnet" SMP_PROXY_PORT=84x3
expect_refused "SMP_PROXY_PORT 443" "is not usable" certs SMP_ACCESS_MODE=online "SMP_DOCKER_SUBNET=$subnet" SMP_PROXY_PORT=443

# ------------------------------------------------------------------ result

printf '\n%d passed, %d failed\n' "$passed" "$failed"
[ "$failed" = 0 ]
