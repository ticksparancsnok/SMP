#!/usr/bin/env bash
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE
# One of CI's parts of the test suite (.github/workflows/server.yml), from server/:
#   tests/run_part.sh 3 12     the third of twelve
# Four pytest processes side by side, each with a quarter of the part and a database of its own. `pytest -n 4` would do
# the same, but its main process loads the whole server first and only then starts the four, which load it again; and it
# deals out whole files, so that one process often still works when the others are done. Coverage goes to
# coverage.PART.PROCESS. Fails when any of the four fails.
set -euo pipefail

part=${1:?part} parts=${2:?parts} processes=4
url=${SMP_TEST_DATABASE_URL:-postgresql+asyncpg://smp:smp@127.0.0.1:5432/smp_test}
logs=$(mktemp -d)
trap 'rm -rf "$logs"' EXIT

pids=()
for i in $(seq "$processes"); do
    SMP_TEST_SHARD=$(((part - 1) * processes + i))/$((parts * processes)) SMP_TEST_DATABASE_URL=${url}_$i \
        COVERAGE_FILE=coverage.$part.$i pytest -n 0 --cov --cov-report= --durations=5 >"$logs/$i" 2>&1 &
    pids+=($!)
done
failed=0
for i in $(seq "$processes"); do
    wait "${pids[i - 1]}" || failed=1
    cat "$logs/$i"
done
exit "$failed"
