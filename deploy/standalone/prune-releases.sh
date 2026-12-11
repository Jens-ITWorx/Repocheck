#!/bin/bash
# Release-directory retention for the standalone stack.
#
# Every staged release keeps a source checkout, image tarball and a Trivy scan
# cache (about 2 GiB each), so the releases directory grows without bound.
# This keeps:
#   - the live release (REPOCHECK_RELEASE_REVISION in the stack environment);
#   - its rollback release (the revision in the live release's previous.env);
#   - the newest KEEP releases by modification time (default 3).
# Every other release directory is removed. The scan cache is a re-creatable
# download cache, so it is removed from every kept release except the live one.
#
# Dry run by default; pass --apply to delete. Holds the release lock so it
# never races a rollout.
#
# Usage: prune-releases.sh --stack-dir DIR [--keep N] [--apply]
set -Eeuo pipefail
umask 077

log() { printf '%s repocheck-prune-releases %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }
fail() { log "FAILED: $*"; exit 1; }
usage() { printf 'Usage: %s --stack-dir DIR [--keep N] [--apply]\n' "${0##*/}" >&2; exit 2; }

stack_dir="" keep=3 apply=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --stack-dir) [[ $# -ge 2 ]] || usage; stack_dir=$2; shift 2 ;;
    --keep) [[ $# -ge 2 ]] || usage; keep=$2; shift 2 ;;
    --apply) apply=1; shift ;;
    *) usage ;;
  esac
done
[[ -n "$stack_dir" ]] || usage
[[ "$keep" =~ ^[1-9][0-9]?$ ]] || fail "--keep must be 1-99"
releases="$stack_dir/releases"
env_file="$stack_dir/stack.env"
[[ -d "$releases" && ! -L "$releases" ]] || fail "releases directory not found"
[[ -f "$env_file" ]] || fail "stack.env not found"

revision_of() {
  local value
  value=$(sed -n 's/^REPOCHECK_RELEASE_REVISION=//p' "$1" | tail -n 1)
  [[ "$value" =~ ^[0-9a-f]{40}$ ]] && printf '%s\n' "$value"
  return 0
}

exec 9> "$stack_dir/.release.lock"
flock -w 60 9 || fail "a rollout holds the release lock"

live=$(revision_of "$env_file")
[[ -n "$live" ]] || fail "stack.env has no release revision"
[[ -d "$releases/$live" ]] || fail "the live release directory $live is missing; refusing to prune"
rollback=""
[[ -f "$releases/$live/previous.env" ]] && rollback=$(revision_of "$releases/$live/previous.env")

declare -A kept=([$live]=live)
[[ -n "$rollback" ]] && kept[$rollback]=rollback
while IFS= read -r name; do
  [[ -n "${kept[$name]:-}" ]] || kept[$name]=recent
done < <(find "$releases" -mindepth 1 -maxdepth 1 -type d -regextype posix-extended \
  -regex '.*/[0-9a-f]{40}' -printf '%T@ %f\n' | LC_ALL=C sort -rn | head -n "$keep" | cut -d' ' -f2)

mode=$([[ $apply -eq 1 ]] && echo removed || echo "would remove")
freed=0
while IFS= read -r name; do
  path="$releases/$name"
  if [[ -n "${kept[$name]:-}" ]]; then
    if [[ "$name" != "$live" && -d "$path/scan-cache" ]]; then
      size=$(du -sk "$path/scan-cache" | cut -f1)
      freed=$((freed + size))
      [[ $apply -eq 1 ]] && rm -rf -- "$path/scan-cache"
      log "keep $name (${kept[$name]}); $mode its scan cache"
    else
      log "keep $name (${kept[$name]})"
    fi
    continue
  fi
  size=$(du -sk "$path" | cut -f1)
  freed=$((freed + size))
  [[ $apply -eq 1 ]] && rm -rf -- "$path"
  log "$mode $name"
done < <(find "$releases" -mindepth 1 -maxdepth 1 -type d -regextype posix-extended \
  -regex '.*/[0-9a-f]{40}' -printf '%f\n' | LC_ALL=C sort)

log "$mode $((freed / 1024)) MiB in total"
