#!/bin/sh
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# Entry point of the opt-in `frpc` service (docker compose --profile frp up -d).
# Renders frpc's TOML config from the environment into a tmpfs (so the token is in
# memory only: never in the image, never in a committed file), then runs frpc.
#
# frpc carries the public HTTPS port of the VPS to nginx: it only forwards the encrypted
# bytes, selected by the TLS SNI name (proxy type "https"), and prefixes each connection
# with a PROXY protocol v2 header so nginx still sees the real client address.
# No admin/dashboard port is configured (frpc's webServer stays off).
#
# Several units on one stack (hosted, `*.smp.tools`): SMP_FRP_DOMAINS lists every name this
# route carries (comma or space separated), a wildcard `*.base.tld` included; frps routes a
# wildcard to this client and an exact name another school registered still wins over it.
# Empty (the default): just SMP_PUBLIC_HOSTNAME, as before. The UDP proxy stays one.
#
# The token: the file SMP_FRP_TOKEN_FILE names (the compose secret frp_token, written from .env by install.sh), or
# SMP_FRP_TOKEN itself (an older compose file).
#
# `entrypoint.sh --health` is the container's healthcheck: frpc runs and holds a TCP connection to frps's port, which it
# only keeps while it is logged in (it has no admin API here to ask). It says nothing about whether frps accepted the
# route (install.sh reads that from the log).
#
# By default frpc encrypts the link to frps (TLS) but does not check frps's certificate.
# SMP_FRP_TLS_VERIFY=true makes it check it: against the CA in SMP_FRP_CA_B64 (a private CA),
# or against the system's CA list when no CA is given (frps has a publicly trusted
# certificate). A certificate that does not verify makes the connection FAIL (frpc keeps
# retrying and logs the reason); it never falls back to an unchecked link.
set -eu
set -f  # domain names may hold `*`: never let the shell expand it as a file pattern

conf=${SMP_FRPC_CONF:-/run/frpc/frpc.toml}

if [ "${1:-}" = --health ]; then
    pidof frpc >/dev/null || exit 1
    # an ESTABLISHED (state 01) connection whose remote port is frps's (hex in /proc/net/tcp*)
    hex=$(printf ':%04X' "${SMP_FRP_SERVER_PORT:-7000}" 2>/dev/null) || exit 1
    proc=${SMP_FRPC_PROC_NET:-/proc/net}
    cat "$proc/tcp" "$proc/tcp6" 2>/dev/null | awk -v p="$hex" 'substr($3, length($3) - 4) == p && $4 == "01" { f = 1 } END { exit !f }'
    exit
fi

# A configuration error is not a crash: say what is wrong, then wait (restarting would
# only repeat the message). `docker compose ps` shows the container unhealthy meanwhile.
# Fix .env, then `./install.sh --local` writes the token's file again and restarts it.
misconfigured() {
    while :; do
        echo "smp-frpc: NOT STARTED: $*" >&2
        echo "smp-frpc: fix .env, then run: ./install.sh --local" >&2
        [ "${SMP_FRPC_DRY_RUN:-0}" = 1 ] && exit 1
        sleep 3600
    done
}

addr=${SMP_FRP_SERVER_ADDR:-}
port=${SMP_FRP_SERVER_PORT:-7000}
token=${SMP_FRP_TOKEN:-}
if [ -z "$token" ] && [ -n "${SMP_FRP_TOKEN_FILE:-}" ] && [ -f "$SMP_FRP_TOKEN_FILE" ]; then
    token=$(cat "$SMP_FRP_TOKEN_FILE") || misconfigured "SMP_FRP_TOKEN_FILE ($SMP_FRP_TOKEN_FILE) can't be read"
fi
tls=${SMP_FRP_TLS:-true}
host=${SMP_PUBLIC_HOSTNAME:-}
domains=$(printf '%s' "${SMP_FRP_DOMAINS:-}" | tr ',' ' ' | tr -s ' \t' ' ' | sed 's/^ //; s/ $//')
local_port=${SMP_PROXY_PORT:-8443}
[ -n "$port" ] || port=7000
[ -n "$tls" ] || tls=true
[ -n "$local_port" ] || local_port=8443
# Optional: also carry the device tunnel (the `wg` service, profile "tunnel") on this UDP
# port of the VPS. Empty = HTTPS only.
udp_port=${SMP_WG_PUBLIC_UDP_PORT:-}
# Optional: check frps's certificate (see the top of this file).
tls_verify=${SMP_FRP_TLS_VERIFY:-false}
ca_b64=$(printf '%s' "${SMP_FRP_CA_B64:-}" | tr -d ' \t\r\n')
tls_name=${SMP_FRP_TLS_SERVER_NAME:-}
[ -n "$tls_verify" ] || tls_verify=false

[ -n "$addr" ] || misconfigured "SMP_FRP_SERVER_ADDR (the VPS running frps) is not set"
[ -n "$token" ] || misconfigured "SMP_FRP_TOKEN (the shared secret of frps) is not set"
[ -n "$host$domains" ] || misconfigured "SMP_PUBLIC_HOSTNAME (the public name PCs connect to) is not set"
case $addr in *[!A-Za-z0-9.:_-]*) misconfigured "SMP_FRP_SERVER_ADDR may only be a host name or an IP address" ;; esac
# The names this route carries: SMP_FRP_DOMAINS, else the one SMP_PUBLIC_HOSTNAME.
if [ -z "$domains" ]; then
    case $host in
        *[!A-Za-z0-9.-]* | .* | *.) misconfigured "SMP_PUBLIC_HOSTNAME must be one plain host name (no wildcard, no spaces; for a wildcard use SMP_FRP_DOMAINS)" ;;
    esac
    domains=$host
fi
custom_domains=""
for d in $domains; do
    plain=${d#\*.}  # a wildcard is `*.` + a plain name, nothing else
    case $plain in
        *[!A-Za-z0-9.-]* | .* | *. | *..* | -*) misconfigured "SMP_FRP_DOMAINS: '$d' is not a host name or a wildcard like *.example.org" ;;
    esac
    custom_domains="$custom_domains, \"$d\""
done
custom_domains=${custom_domains#, }
# The proxies' names: unique on frps, which refuses a second proxy of the same name ("proxy
# [...] already exists") whoever registers it. Several schools share one frps, so the name
# carries this route's first name (a wildcard written as `wildcard.`).
route_id=${domains%% *}
case $route_id in '*.'*) route_id=wildcard.${route_id#\*.} ;; esac
for p in "$port" "$local_port"; do
    case $p in '' | *[!0-9]*) misconfigured "port '$p' is not a number" ;; esac
    [ "$p" -ge 1 ] && [ "$p" -le 65535 ] || misconfigured "port '$p' is out of range"
done
if [ -n "$udp_port" ]; then
    case $udp_port in *[!0-9]* | 0*) misconfigured "SMP_WG_PUBLIC_UDP_PORT '$udp_port' is not a port number" ;; esac
    [ "${#udp_port}" -le 5 ] && [ "$udp_port" -le 65535 ] || misconfigured "SMP_WG_PUBLIC_UDP_PORT '$udp_port' is out of range (1-65535)"
fi
case $tls in
    true | false) ;;
    *) misconfigured "SMP_FRP_TLS must be true or false (got '$tls')" ;;
esac
case $tls_verify in
    true | false) ;;
    *) misconfigured "SMP_FRP_TLS_VERIFY must be true or false (got '$tls_verify')" ;;
esac
case $tls_name in *[!A-Za-z0-9.-]*) misconfigured "SMP_FRP_TLS_SERVER_NAME may only be a host name" ;; esac
case $ca_b64 in *[!A-Za-z0-9+/=]*) misconfigured "SMP_FRP_CA_B64 is not base64 (one line: base64 -w0 ca.crt)" ;; esac
if [ "$tls_verify" = true ] && [ "$tls" != true ]; then
    misconfigured "SMP_FRP_TLS_VERIFY=true needs SMP_FRP_TLS=true"
fi
# The value goes into a TOML string: escape backslash and quote; refuse line breaks.
[ "$(printf '%s' "$token" | wc -l)" -eq 0 ] || misconfigured "SMP_FRP_TOKEN must be a single line"
token_toml=$(printf '%s' "$token" | sed 's/\\/\\\\/g; s/"/\\"/g')

mkdir -p "$(dirname "$conf")"
umask 077

# What frpc is told about frps's certificate. frp's rule: with no trustedCaFile and no
# useSystemCa it does not check the certificate at all, so each verify=true branch sets
# exactly one of them; the other options are never combined.
tls_extra=""
ca_file="$(dirname "$conf")/frps-ca.crt"
rm -f "$ca_file"
if [ "$tls_verify" = true ]; then
    if [ -n "$ca_b64" ]; then
        printf '%s' "$ca_b64" | base64 -d > "$ca_file" 2>/dev/null \
            || misconfigured "SMP_FRP_CA_B64 is not valid base64 (one line: base64 -w0 ca.crt)"
        grep -q -e '-----BEGIN CERTIFICATE-----' "$ca_file" \
            || misconfigured "SMP_FRP_CA_B64 does not hold a PEM certificate (the CA that signed frps's certificate)"
        tls_extra="transport.tls.trustedCaFile = \"$ca_file\""
    else
        tls_extra="transport.tls.useSystemCa = true"
    fi
    # Without a name frpc checks the certificate against the server address.
    [ -z "$tls_name" ] || tls_extra="$tls_extra
transport.tls.serverName = \"$tls_name\""
else
    [ -z "$ca_b64" ] || echo "smp-frpc: note: SMP_FRP_CA_B64 is ignored: SMP_FRP_TLS_VERIFY is not true, frps's certificate is NOT checked" >&2
fi

cat > "$conf" <<TOML
# Generated by smp frpc/entrypoint.sh at start. Do not edit; change .env instead.
serverAddr = "$addr"
serverPort = $port
# keep retrying while the VPS or the network is down, instead of exiting on a failed login
loginFailExit = false

auth.method = "token"
auth.token = "$token_toml"

transport.tls.enable = $tls
${tls_extra:+$tls_extra
}
log.to = "console"
log.level = "info"

[[proxies]]
name = "smp-https-$route_id"
type = "https"
# the SNI name PCs and browsers ask for; frps routes by it, nginx terminates TLS
customDomains = [$custom_domains]
# nginx's PROXY-protocol HTTPS listener: inside the docker network only, never published
localIP = "nginx"
localPort = $local_port
transport.proxyProtocolVersion = "v2"
TOML

if [ -n "$udp_port" ]; then
    # The device tunnel: the VPS's UDP port $udp_port (frps allowPorts must list it) goes to
    # the `wg` service, which listens on 51820/udp inside the docker network. WireGuard's own
    # encryption is end to end; frp only carries the datagrams (no PROXY protocol for UDP).
    cat >> "$conf" <<TOML

[[proxies]]
name = "smp-wireguard-$route_id"
type = "udp"
localIP = "wg"
localPort = 51820
remotePort = $udp_port
TOML
fi

# Validate with frpc itself (strict: an unknown option is an error).
frpc verify -c "$conf" || misconfigured "frpc rejected the generated configuration"

if [ "${SMP_FRPC_DRY_RUN:-0}" = 1 ]; then
    # for tests: show the configuration without the token
    sed 's/^auth.token = .*/auth.token = "<hidden>"/' "$conf"
    exit 0
fi

if [ "$tls_verify" != true ]; then
    verify_note="frps certificate NOT checked"
elif [ -n "$ca_b64" ]; then
    verify_note="frps certificate checked against the given CA, name ${tls_name:-$addr}"
else
    verify_note="frps certificate checked against the system CAs, name ${tls_name:-$addr}"
fi
echo "smp-frpc: forwarding https for $domains via $addr:$port to nginx:$local_port (PROXY protocol v2, tls=$tls; $verify_note)"
[ -z "$udp_port" ] || echo "smp-frpc: forwarding udp $udp_port on $addr to wg:51820 (the device tunnel)"
exec frpc -c "$conf"
