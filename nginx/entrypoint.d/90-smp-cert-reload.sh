#!/bin/sh
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE

# Opt-in (SMP_CERT_RELOAD=1): reload nginx when nginx/certs/fullchain.pem changes, so a
# renewed Let's Encrypt certificate is served without a restart. nginx loads certificates
# only at start/reload. Entry point scripts run before nginx starts, so this starts a
# detached poller that waits for nginx and then checks the certificate every
# SMP_CERT_RELOAD_INTERVAL seconds (default 60). Nothing changes -> nothing happens.
set -eu
[ "${SMP_CERT_RELOAD:-0}" = 1 ] || exit 0

crt=/etc/nginx/certs/fullchain.pem
pidfile=/run/nginx.pid
interval=${SMP_CERT_RELOAD_INTERVAL:-60}
case $interval in '' | *[!0-9]* | 0) interval=60 ;; esac

fingerprint() { sha256sum "$crt" 2>/dev/null | cut -d' ' -f1; }

(
    last=$(fingerprint)  # taken before nginx loads it: at worst one extra, harmless reload
    # wait until nginx is up (and stop if it never comes)
    n=0
    while [ ! -s "$pidfile" ] || ! kill -0 "$(cat "$pidfile")" 2>/dev/null; do
        n=$((n + 1))
        [ "$n" -le 120 ] || exit 0
        sleep 1
    done
    while kill -0 "$(cat "$pidfile" 2>/dev/null || echo 0)" 2>/dev/null; do
        sleep "$interval"
        now=$(fingerprint)
        # an empty value means the file is missing/being replaced: look again next time
        [ -n "$now" ] && [ "$now" != "$last" ] || continue
        # nginx -t also checks that the new certificate and key belong together; then the
        # copies in /run/smp-tls and the HSTS decision follow the new certificate.
        if nginx -t >/dev/null 2>&1 && /docker-entrypoint.d/17-smp-tls-files.sh && nginx -s reload; then
            echo "smp: certificate changed, nginx reloaded"
            last=$now
        else
            echo "smp: certificate changed but nginx was not reloaded (nginx -t failed); will retry" >&2
        fi
    done
) </dev/null &
echo "smp: watching nginx/certs/fullchain.pem for changes (every ${interval}s)"
