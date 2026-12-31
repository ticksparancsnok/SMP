# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE
# Build context is the repository root (see docker-compose.yml), for Version.toml:
#   docker build -f Site-blocker/school-dns-demo/Dockerfile .
FROM golang:1.27.4@sha256:6c84d962396dfb090cedb41e7ec9e9f979888641bb159a317a2bcb11c4f99bd5 AS modules
WORKDIR /src
COPY Site-blocker/school-dns-demo/go.mod Site-blocker/school-dns-demo/go.sum ./
RUN go mod download
# Compile jobs sized to the free memory (tools/build-jobs.sh), at low CPU priority (nice).
COPY tools/build-jobs.sh /smp/
ARG SMP_BUILD_JOBS=
# CoreDNS and the plugins main.go imports, compiled before SMP's own files are copied: a change of those doesn't compile
# them again, and CI keeps this stage (.github/workflows/site-blocker.yml). One missing here is compiled below.
RUN nice -n 10 go build -p "$(sh /smp/build-jobs.sh 512)" github.com/coredns/coredns/core/dnsserver \
        github.com/coredns/coredns/coremain github.com/coredns/coredns/plugin/acl github.com/coredns/coredns/plugin/errors \
        github.com/coredns/coredns/plugin/forward github.com/coredns/coredns/plugin/log

FROM modules AS build
COPY Site-blocker/school-dns-demo/ ./
# The version is [Site-blocker] of Version.toml (the only place SMP's versions are kept).
COPY Version.toml tools/version.sh /smp/
ARG SMP_BUILD_JOBS=
RUN version=$(sh /smp/version.sh Site-blocker /smp/Version.toml) \
 && nice -n 10 go build -p "$(sh /smp/build-jobs.sh 512)" -ldflags "-X 'school-dns-demo/plugin/schoolfilter.Version=$version'" -o school-dns-demo .

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
WORKDIR /app
COPY --from=build /src/school-dns-demo /app/school-dns-demo
COPY Site-blocker/school-dns-demo/Corefile Site-blocker/school-dns-demo/blocklist.json /app/
EXPOSE 1053/udp 1053/tcp 8080/tcp
CMD ["./school-dns-demo"]
