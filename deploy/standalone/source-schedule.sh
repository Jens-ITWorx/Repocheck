#!/bin/bash -p
#arrayStarted=true
set -Eeuo pipefail
umask 077
root=/mnt/itworx-managed-appdata/repocheck-standalone/source-poller
[[ "$(realpath -e -- "$root")" == "$root" ]]
[[ "$(stat -c '%u %a' -- "$root")" == "0 700" ]]
[[ ! -e "$root/PAUSED" ]] || exit 0
awk '/^MemAvailable:/ {ok = ($2 >= 8388608)} END {exit !ok}' /proc/meminfo || exit 0
if [[ $(date -u +%M) == *2 ]]; then
    /bin/bash -p "$root/source-db-refresh.sh" "$root" ||
        logger -p user.warning -t repocheck-source 'Official scanner database refresh failed'
fi
if ! /usr/bin/python3 -IB "$root/standalone_source_poll.py" "$root"; then
    logger -p user.warning -t repocheck-source 'Source poll did not complete successfully. See status.json.'
    exit 1
fi
