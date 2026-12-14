# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE
# The device-tunnel gateway (compose profile "tunnel"): stock Alpine plus the tools the
# entrypoint needs, installed here at BUILD time, never at container start. The scripts
# are not baked in: docker-compose.yml mounts this folder read-only at /smp.
FROM alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
# wireguard-tools: wg; iproute2: ip; nftables: the firewall; jq: reads peers.json
RUN apk add --no-cache wireguard-tools iproute2 nftables jq
