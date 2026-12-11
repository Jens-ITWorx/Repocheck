#!/bin/sh
# Fixed owned credential locations only; never accept caller-selected files.
set -eu
PATH=/usr/local/bin:/usr/bin:/bin
LC_ALL=C
export PATH LC_ALL

credential=/run/secrets/redis-health-credential
configuration=/run/itworx/redis.conf
password=
authenticate=no

if [ -e "$credential" ] || [ -L "$credential" ]; then
    [ -f "$credential" ] && [ ! -L "$credential" ] || exit 1
    size=$(/bin/busybox stat -c '%s' "$credential" 2>/dev/null) || exit 1
    [ "$size" -ge 1 ] && [ "$size" -le 257 ] || exit 1
    password=$(/bin/busybox cat "$credential" 2>/dev/null) || exit 1
    # Production secrets are one bounded printable, non-whitespace token.
    printf '%s\n' "$password" | /bin/busybox awk '
        NR == 1 && length($0) >= 1 && length($0) <= 256 && $0 !~ /[^!-~]/ { valid = 1; next }
        { valid = 0 }
        END { exit !(NR == 1 && valid == 1) }
    ' >/dev/null 2>&1 || exit 1
    authenticate=yes
elif [ -e "$configuration" ] || [ -L "$configuration" ]; then
    [ -f "$configuration" ] && [ ! -L "$configuration" ] || exit 1
    size=$(/bin/busybox stat -c '%s' "$configuration" 2>/dev/null) || exit 1
    [ "$size" -ge 1 ] && [ "$size" -le 16384 ] || exit 1
    password=$(/bin/busybox awk '
        tolower($1) == "requirepass" {
            found++
            if (NF != 2 || length($2) < 48 || length($2) > 128 || $2 ~ /[^0-9a-f]/) invalid = 1
            value = $2
        }
        END { if (found == 1 && !invalid) print value; else exit 1 }
    ' "$configuration" 2>/dev/null) || exit 1
    authenticate=yes
fi

if [ "$authenticate" = yes ]; then
    # Feed the credential over stdin: env/sh argv contain only fixed literals.
    # Capture diagnostics privately too: an AUTH error followed by PONG is not healthy.
    response=$(printf '%s\n' "$password" | /usr/bin/env -i \
        PATH=/usr/local/bin:/usr/bin:/bin HOME=/nonexistent LC_ALL=C \
        /bin/sh -c 'IFS= read -r REDISCLI_AUTH || exit 1
            export REDISCLI_AUTH
            exec /usr/local/bin/redis-cli --no-auth-warning --raw -h 127.0.0.1 -p 6379 ping' \
        2>&1) || exit 1
else
    response=$(/usr/bin/env -i PATH=/usr/local/bin:/usr/bin:/bin HOME=/nonexistent LC_ALL=C \
        /usr/local/bin/redis-cli --no-auth-warning --raw -h 127.0.0.1 -p 6379 ping 2>&1) || exit 1
fi
[ "$response" = PONG ] || exit 1
