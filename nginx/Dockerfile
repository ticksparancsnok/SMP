# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE
# SMP's front door: TLS, routing (portal vs. block page), rate limits, security headers.
FROM nginx:1.31.0-alpine@sha256:2f07d83bf561b506400dc183b1b2003803e39efbd22451f848adaba14d28c7c7
# openssl: the container creates a self-signed certificate on first start
# (entrypoint.d/15-smp-certificate.sh) unless nginx/certs/ holds a real one.
RUN apk add --no-cache openssl && rm -f /etc/nginx/conf.d/default.conf
COPY entrypoint.d/ /docker-entrypoint.d/
COPY templates/ /etc/nginx/templates/
COPY snippets/ /etc/nginx/snippets/
COPY html/ /usr/share/nginx/smp/
