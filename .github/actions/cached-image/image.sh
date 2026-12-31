#!/usr/bin/env bash
# Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
# License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
# Attribution required in modified versions: see NOTICE
# The steps of the cached-image action (action.yml), runnable by hand:
#   image.sh key            prints the cache key
#   image.sh load ARCHIVE   loads a saved image
#   image.sh build          builds the image without any layer cache
#   image.sh save ARCHIVE   saves it
# The image comes from the environment: IMAGE_TAG, IMAGE_CONTEXT, and optionally IMAGE_FILE
# (default <context>/Dockerfile), IMAGE_TARGET, IMAGE_BUILD_ARGS (NAME=VALUE lines).
set -euo pipefail
: "${IMAGE_TAG:?}"
here=$(dirname "${BASH_SOURCE[0]}")

file=${IMAGE_FILE:-${IMAGE_CONTEXT:-}/Dockerfile}
options=()
[ -z "${IMAGE_TARGET:-}" ] || options+=(--target "$IMAGE_TARGET")
while IFS= read -r arg; do
    [ -z "$arg" ] || options+=(--build-arg "$arg")
done <<<"${IMAGE_BUILD_ARGS:-}"

case ${1:?} in
    key)
        python3 "$here/key.py" "$IMAGE_TAG" "${IMAGE_CONTEXT:?}" --file "$file" "${options[@]}"
        ;;
    load)
        zstd -dcq "${2:?}" | docker load
        docker image inspect "$IMAGE_TAG" >/dev/null
        ;;
    build)
        # Not compressed: the image stays on this runner and `save` compresses all of it once.
        DOCKER_BUILDKIT=1 docker build --no-cache --provenance=false \
            --output type=image,compression=uncompressed \
            -t "$IMAGE_TAG" -f "$file" "${options[@]}" "${IMAGE_CONTEXT:?}"
        ;;
    save)
        mkdir -p "$(dirname "${2:?}")"
        docker save "$IMAGE_TAG" | zstd -q -T0 -3 -f -o "$2"
        ;;
    *)
        echo "image.sh: unknown step '$1'" >&2
        exit 2
        ;;
esac
