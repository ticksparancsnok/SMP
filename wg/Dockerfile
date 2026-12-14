# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE
# The device-tunnel gateway (compose profile "tunnel"): stock Alpine plus the tools the
# entrypoint needs, installed here at BUILD time, never at container start. The scripts
# are not baked in: docker-compose.yml mounts this folder read-only at /smp.
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
# wireguard-tools: wg; iproute2: ip; nftables: the firewall; jq: reads peers.json
RUN apk add --no-cache wireguard-tools iproute2 nftables jq
