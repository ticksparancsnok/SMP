# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE
# Build context is the repository root (see docker-compose.yml), for Version.toml:
#   docker build -f Site-blocker/school-dns-demo/Dockerfile .
FROM golang:1.27.5@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb AS build
WORKDIR /src
COPY Site-blocker/school-dns-demo/go.mod Site-blocker/school-dns-demo/go.sum ./
RUN go mod download
COPY Site-blocker/school-dns-demo/ ./
# The version is [Site-blocker] of Version.toml (the only place SMP's versions are kept).
COPY Version.toml tools/version.sh tools/build-jobs.sh /smp/
# Compile jobs sized to the free memory (tools/build-jobs.sh), at low CPU priority (nice).
ARG SMP_BUILD_JOBS=
RUN version=$(sh /smp/version.sh Site-blocker /smp/Version.toml) \
 && nice -n 10 go build -p "$(sh /smp/build-jobs.sh 512)" -ldflags "-X 'school-dns-demo/plugin/schoolfilter.Version=$version'" -o school-dns-demo .

FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
WORKDIR /app
COPY --from=build /src/school-dns-demo /app/school-dns-demo
COPY Site-blocker/school-dns-demo/Corefile Site-blocker/school-dns-demo/blocklist.json /app/
EXPOSE 1053/udp 1053/tcp 8080/tcp
CMD ["./school-dns-demo"]
