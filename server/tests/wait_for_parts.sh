#!/usr/bin/env bash
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE
# For CI's job "pytest" (.github/workflows/server.yml): waits for the parts of the test suite that run beside it.
#   wait_for_parts.sh 12     0 when all twelve jobs "pytest (N of 12)" of this run passed; 1 when one of them did not, or
#                            when they are not all there and done within 25 minutes
# It asks GitHub for the jobs themselves (of the newest attempt, after a re-run), not for the files they leave.
# Needs GH_TOKEN (actions: read), GITHUB_REPOSITORY and GITHUB_RUN_ID.
set -euo pipefail

parts=${1:?parts}
end=$((SECONDS + ${SMP_WAIT_SECONDS:-1500}))
while [ "$SECONDS" -lt "$end" ]; do
    # one line per part: "queued", "in_progress", "success", "failure", ... An answer that fails is asked for again.
    if states=$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/jobs?filter=latest&per_page=100" \
        --jq ".jobs[] | select(.name | test(\"^pytest \\\\([0-9]+ of $parts\\\\)$\")) | if .status == \"completed\" then .conclusion // \"unknown\" else .status end"); then
        if [ -n "$(grep -vxE 'success|queued|in_progress|waiting|pending|requested' <<<"$states")" ]; then
            printf 'a part did not pass:\n%s\n' "$(sort <<<"$states" | uniq -c)" >&2
            exit 1
        fi
        [ "$(grep -cx success <<<"$states" || true)" != "$parts" ] || exit 0
    fi
    sleep 2
done
printf 'the %s parts were not done in time:\n%s\n' "$parts" "$(sort <<<"${states:-}" | uniq -c)" >&2
exit 1
