#!/bin/bash
# Versioned fingerprint for a single-drive MinIO snapshot. Reads only.
set -Eeuo pipefail
export LC_ALL=C

domain=vulnweave-minio-snapshot-v1
scope=(-name xl.meta)
if [[ "${1:-}" == --all-files ]]; then
  domain=vulnweave-minio-snapshot-v2
  scope=()
  shift
fi
[[ "$#" == 1 && -d "$1" && ! -L "$1" ]] || exit 2
cd -- "$1"

unexpected="$(find . -mindepth 1 ! -type d ! -type f -printf x -quit)"
[[ -z "$unexpected" ]] || exit 1

inventory="$(find . -mindepth 1 \( -type d -printf 'd\t%p\0' -o -type f -printf 'f\t%s\t%p\0' \) \
  | sort -z | sha256sum)"
content="$(find . -type f "${scope[@]}" -print0 | sort -z | xargs -0r sha256sum -z -- | sha256sum)"
printf '%s\n%s\n%s\n' "$domain" "${inventory%% *}" "${content%% *}" \
  | sha256sum | cut -d' ' -f1
