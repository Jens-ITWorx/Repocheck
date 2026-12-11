#!/usr/bin/env bash
# Send an operator alert to an ntfy topic when a check changes state.
#
#   alert.sh CHECK ok|fail [MESSAGE]   record a result; notify on change
#   alert.sh --test [MESSAGE]          send one test notification
#
# A failing check notifies once, then again every REPOCHECK_ALERT_REPEAT_SECONDS
# while it keeps failing. The first success after a failure sends a recovery
# notice. A failed delivery leaves the recorded state unchanged so the next
# run retries. Configuration comes from a private key=value file, by default
# /etc/repocheck/alert.env (see alert.env.example).
set -Eeuo pipefail
umask 077

die() {
  printf 'repocheck-alert: %s\n' "$1" >&2
  exit "${2:-2}"
}

env_file=${REPOCHECK_ALERT_ENV:-/etc/repocheck/alert.env}
[[ -f "$env_file" && ! -L "$env_file" ]] || die "configuration file is missing"
[[ "$(stat -c '%a' "$env_file")" =~ ^[46]00$ ]] || die "configuration file must be private (0600)"

url="" user="" password_file="" ca_file=""
state_dir=/var/lib/repocheck-alerts
repeat_seconds=21600
while IFS='=' read -r key value; do
  [[ -z "$key" || "$key" == \#* ]] && continue
  case "$key" in
    REPOCHECK_ALERT_URL) url=$value ;;
    REPOCHECK_ALERT_USER) user=$value ;;
    REPOCHECK_ALERT_PASSWORD_FILE) password_file=$value ;;
    REPOCHECK_ALERT_CA_FILE) ca_file=$value ;;
    REPOCHECK_ALERT_STATE_DIR) state_dir=$value ;;
    REPOCHECK_ALERT_REPEAT_SECONDS) repeat_seconds=$value ;;
    *) die "unknown configuration key: $key" ;;
  esac
done < "$env_file"

[[ "$url" =~ ^https://[A-Za-z0-9.:-]+/[A-Za-z0-9_-]{1,64}$ ]] || die "REPOCHECK_ALERT_URL must be https://host[:port]/topic"
[[ "$user" =~ ^[A-Za-z0-9._-]{1,64}$ ]] || die "REPOCHECK_ALERT_USER is invalid"
[[ -f "$password_file" && ! -L "$password_file" ]] || die "password file is missing"
[[ "$(stat -c '%a' "$password_file")" =~ ^[46]00$ ]] || die "password file must be private (0600)"
[[ -z "$ca_file" || -f "$ca_file" ]] || die "CA file is missing"
[[ "$repeat_seconds" =~ ^[0-9]{2,6}$ ]] || die "REPOCHECK_ALERT_REPEAT_SECONDS is invalid"

send() {
  local title=$1 priority=$2 tags=$3 message=$4 password
  password=$(<"$password_file")
  [[ -n "$password" && "$password" != *[$'\n\r"\\']* ]] || die "password file content is invalid"
  local args=(--silent --show-error --fail --max-time 15 --config -
    -H "Title: $title" -H "Priority: $priority" -H "Tags: $tags"
    --data-binary "$message")
  [[ -n "$ca_file" ]] && args+=(--cacert "$ca_file")
  # The credential travels on stdin so it never appears in the process list.
  printf 'user = "%s:%s"\n' "$user" "$password" |
    curl "${args[@]}" "$url" > /dev/null
}

host=$(hostname -s 2>/dev/null || echo host)
if [[ "${1:-}" == --test ]]; then
  send "Repocheck test alert" default "white_check_mark" \
    "${2:-Test notification from $host. Alert delivery works.}" || die "delivery failed" 3
  exit 0
fi

(( $# >= 2 && $# <= 3 )) || die "usage: alert.sh CHECK ok|fail [MESSAGE] | alert.sh --test [MESSAGE]"
check=$1 state=$2 message=${3:-}
[[ "$check" =~ ^[a-z0-9][a-z0-9-]{0,39}$ ]] || die "check name is invalid"
[[ "$state" == ok || "$state" == fail ]] || die "state must be ok or fail"
(( ${#message} <= 2000 )) || message=${message:0:2000}

mkdir -p "$state_dir"
state_file="$state_dir/$check.state"
previous=ok last_sent=0
if [[ -f "$state_file" ]]; then
  read -r previous last_sent < "$state_file" || true
  [[ "$previous" == ok || "$previous" == fail ]] || previous=ok
  [[ "$last_sent" =~ ^[0-9]+$ ]] || last_sent=0
fi
now=$(date +%s)

if [[ "$state" == fail ]]; then
  if [[ "$previous" == ok ]] || (( now - last_sent >= repeat_seconds )); then
    send "Repocheck: $check failed" high "rotating_light" \
      "${message:-The $check check failed on $host.}" || die "delivery failed" 3
    last_sent=$now
  fi
elif [[ "$previous" == fail ]]; then
  send "Repocheck: $check recovered" default "white_check_mark" \
    "${message:-The $check check passes again on $host.}" || die "delivery failed" 3
  last_sent=$now
fi

printf '%s %s\n' "$state" "$last_sent" > "$state_file.next"
mv -f "$state_file.next" "$state_file"
