#!/bin/bash -p
# Use the same lock as the producer. Only the pinned scanner may fetch the
# official DB, from a clean environment with no repository or API credentials.
set -Eeuo pipefail
umask 077
[[ $# == 1 && $EUID == 0 ]]
root=$1
[[ "$root" == /* && "$(realpath -e -- "$root")" == "$root" ]]
[[ "$(stat -c '%u %a' -- "$root")" == "0 700" ]]
[[ ! -e "$root/PAUSED" ]] || exit 0
exec 9>>"$root/lock"
flock -xn 9 || exit 0
[[ ! -e "$root/PAUSED" ]] || exit 0

check_db() {
    /usr/bin/python3 -IB - "$1" "$2" <<'PY'
import json
import os
import stat
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

root = Path(sys.argv[1])
now = datetime.now(timezone.utc)
assert root.is_dir() and not root.is_symlink()
for file in ("metadata.json", "trivy.db"):
    info = (root / file).lstat()
    assert stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
    assert 0 < info.st_size <= (16384 if file == "metadata.json" else 2**31)
meta = json.loads((root / "metadata.json").read_bytes())
def stamp(key):
    return datetime.fromisoformat(meta[key].replace("Z", "+00:00"))
assert meta["Version"] == 2
assert now - timedelta(hours=24) <= stamp("UpdatedAt") <= stamp("DownloadedAt") <= now
assert now + timedelta(hours=int(sys.argv[2])) < stamp("NextUpdate")
PY
}

if check_db "$root/db" 4 2>/dev/null; then
    exit 0
fi
[[ "$(stat -c '%u %a' -- "$root/trivy")" == "0 500" ]]
sha=93f9da8e4ba5e0c1c76d8234ed2494cf9afb0a96fd21953e424bb795f3299b8e
printf '%s  %s\n' "$sha" "$root/trivy" | sha256sum --strict -c --status -
free=$(df -B1 --output=avail "$root" | tail -n 1)
[[ "$free" =~ ^[[:space:]]*[0-9]+$ ]]
(( free >= 5368709120 ))
work=$(mktemp -d "$root/db-stage.XXXXXXXX")
cleanup() {
    # Files in this fresh cache belong solely to this invocation.
    rm -rf -- "$work"
}
trap cleanup EXIT
download=(
    timeout --kill-after=5 240 prlimit --fsize=2147483648 nice -n 10
    "$root/trivy" --cache-dir "$work" image --download-db-only --no-progress
    --db-repository ghcr.io/aquasecurity/trivy-db:2
)
env -i HOME="$work" PATH=/usr/bin:/bin "${download[@]}"
check_db "$work/db" 1
# Both paths live on the same filesystem under the protected producer lock.
if [[ -d "$root/db" ]]; then
    [[ ! -L "$root/db" ]]
    mv -T -- "$root/db" "$work/prior"
fi
if ! mv -T -- "$work/db" "$root/db"; then
    if [[ -d "$work/prior" && ! -e "$root/db" ]]; then
        mv -T -- "$work/prior" "$root/db" || trap - EXIT
    fi
    exit 1
fi
