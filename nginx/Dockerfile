# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE
# SMP's front door: TLS, routing (portal vs. block page), rate limits, security headers.
FROM nginx:1.30.7-alpine@sha256:caf4e1e032a20f9c3c5e28fc7f25ffd768ad8677b4975c54193075997b3a97e3
# openssl: the container creates a self-signed certificate on first start
# (entrypoint.d/15-smp-certificate.sh) unless nginx/certs/ holds a real one.
RUN apk add --no-cache openssl && rm -f /etc/nginx/conf.d/default.conf
COPY entrypoint.d/ /docker-entrypoint.d/
COPY templates/ /etc/nginx/templates/
COPY snippets/ /etc/nginx/snippets/
COPY html/ /usr/share/nginx/smp/
