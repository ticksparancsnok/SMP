#!/bin/sh
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE
#
# build-jobs.sh MB_PER_JOB: how many compile jobs this machine can run at once, for the image
# builds (server/Dockerfile: cargo -j, Site-blocker's Dockerfile: go build -p). Prints a number:
# the CPUs, but no more than the free memory allows at MB_PER_JOB each, and at least 1.
# Without it the Rust and Go compilers start one job per CPU, whatever the memory: on a small
# VM the builds then use more memory than there is and the machine stalls or kills them.
# Free memory: MemAvailable, or the build container's memory limit (cgroup) when lower.
# SMP_BUILD_JOBS (a build arg, see docker-compose.yml) overrides it.
set -eu
per_job=${1:?usage: build-jobs.sh MB_PER_JOB}
if [ -n "${SMP_BUILD_JOBS:-}" ]; then
    echo "$SMP_BUILD_JOBS"
    exit 0
fi
cpus=$(nproc 2>/dev/null || echo 1)
avail_kb=$(awk '/^MemAvailable:/ { print $2 }' /proc/meminfo 2>/dev/null || true)
avail_mb=$(( ${avail_kb:-0} / 1024 ))
# cgroup v2, then v1: a limit set on the builder (unlimited reads "max" or a huge number)
for f in /sys/fs/cgroup/memory.max /sys/fs/cgroup/memory/memory.limit_in_bytes; do
    [ -r "$f" ] || continue
    limit=$(cat "$f")
    case $limit in ''|max|*[!0-9]*) continue ;; esac
    limit_mb=$(( limit / 1024 / 1024 ))
    if [ "$avail_mb" -eq 0 ] || [ "$limit_mb" -lt "$avail_mb" ]; then
        avail_mb=$limit_mb
    fi
done
jobs=$cpus
if [ "$avail_mb" -gt 0 ]; then
    by_mem=$(( avail_mb / per_job ))
    [ "$by_mem" -lt "$jobs" ] && jobs=$by_mem
fi
[ "$jobs" -lt 1 ] && jobs=1
echo "build-jobs.sh: $jobs jobs (CPUs: $cpus, free memory: ${avail_mb} MB, ${per_job} MB per job)" >&2
echo "$jobs"
