#!/usr/bin/env bash
# Build the six standalone images from one committed source tree.
set -Eeuo pipefail

[[ "$(uname -s)" == Linux ]] || { printf 'A Linux build host is required.\n' >&2; exit 2; }
[[ $# == 1 && "$1" =~ ^[0-9a-f]{40}$ ]] || {
    printf 'Usage: %s FULL_GIT_COMMIT\n' "$0" >&2
    exit 2
}
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
revision="$(git rev-parse --verify "$1^{commit}")"
[[ "$revision" == "$1" ]]
tree="$(git rev-parse --verify "$revision^{tree}")"
source="$(mktemp -d "${TMPDIR:-/tmp}/repocheck-build.XXXXXXXX")"
trap 'rm -rf -- "$source"' EXIT
git archive "$revision" | tar -xf - -C "$source"

build_image() {
    local service="$1" recipe="$2" context="$3" tag output
    shift 3
    tag="repocheck-standalone/$service:$revision"
    docker buildx build --platform linux/amd64 --load "$@" --tag "$tag" \
        --label "org.opencontainers.image.revision=$revision" \
        --label "dev.vulnweave.source-tree=$tree" \
        --file "$source/$recipe" "$source/$context" >&2 || return 1
    output=$(docker image inspect --format '{{.Os}}/{{.Architecture}} {{.Id}}' "$tag") || return 1
    [[ "$output" =~ ^linux/amd64\ (sha256:[0-9a-f]{64})$ ]] || return 1
    printf 'REPOCHECK_IMAGE_%s=%s' "${service^^}" "${BASH_REMATCH[1]}"
}

postgres=$(build_image postgres deploy/postgres/Dockerfile deploy/postgres)
minio=$(build_image minio deploy/minio/Dockerfile deploy/minio)
redis=$(build_image redis deploy/redis/Dockerfile deploy/redis)
# These recipes run an unpinned "apk upgrade". A cached layer would silently
# ship the packages of an earlier build.
api=$(build_image api apps/api/Dockerfile apps/api --no-cache)
worker=$(build_image worker services/worker/Dockerfile . --no-cache)
web=$(build_image web apps/web/Dockerfile .)
printf '# Repocheck commit %s, tree %s\n' "$revision" "$tree"
printf 'REPOCHECK_RELEASE_REVISION=%s\nREPOCHECK_RELEASE_TREE=%s\n' "$revision" "$tree"
printf '%s\n' "$postgres" "$minio" "$redis" "$api" "$worker" "$web"
