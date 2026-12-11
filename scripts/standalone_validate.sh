#!/usr/bin/env bash
# Repository-level checks using a disposable local Docker Compose project.
set -Eeuo pipefail

mode="${1:-}"
if (( $# > 1 )) || [[ $# -eq 1 && "$mode" != --browser && "$mode" != --worker && "$mode" != --demo && "$mode" != --release ]]; then
    printf 'Usage: %s [--browser|--worker|--demo|--release]\n' "${0##*/}" >&2
    exit 2
fi

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
if [[ ( "$mode" == --demo || "$mode" == --release ) && ( ! -d .git || -L .git ) ]]; then
    printf 'Standalone demo evidence requires a regular Git clone.\n' >&2
    exit 2
fi
python="${PYTHON:-python3}"
context="$(docker context show)"
endpoint="$(docker context inspect "$context" --format '{{.Endpoints.docker.Host}}')"
if [[ -z "${DOCKER_CONTEXT:-}" && -n "${DOCKER_HOST:-}" ]]; then
    endpoint="$DOCKER_HOST"
fi
[[ "$endpoint" == unix:///* && -S "${endpoint#unix://}" ]] || {
    printf 'Standalone validation requires a local Linux Docker socket.\n' >&2
    exit 2
}
project="vulnweave-qa-$("$python" -c 'import secrets; print(secrets.token_hex(12))')"
compose=(docker --host "$endpoint" compose --env-file /dev/null --file compose.yaml --file deploy/validation/compose.override.yaml --project-name "$project")

password="$("$python" -c 'import secrets; print(secrets.token_hex(24))')"
export POSTGRES_DB=vulnweave_standalone_test POSTGRES_USER=vulnweave_test
export POSTGRES_PASSWORD="$password" POSTGRES_PORT=0 REDIS_PORT=0
export MINIO_ROOT_USER=vulnweave_test MINIO_ROOT_PASSWORD="$password"
export MINIO_API_PORT=0 MINIO_CONSOLE_PORT=0
if [[ -v REPOCHECK_QUALIFICATION_PROVIDER || "${GITEA_ACTIONS:-}" == true ]]; then
    printf 'Standalone validation requires its own local execution context.\n' >&2
    exit 2
fi

cleanup() {
    local result=$?
    if ! "${compose[@]}" down --volumes; then
        printf 'Cleanup failed for isolated Compose project %s\n' "$project" >&2
        exit 1
    fi
    exit "$result"
}
trap cleanup EXIT

"${compose[@]}" up --detach --wait --wait-timeout 180 postgres minio redis

published_port() {
    local binding
    binding=$("${compose[@]}" port "$1" "$2")
    [[ "$binding" =~ ^127\.0\.0\.1:([1-9][0-9]{0,4})$ ]] || return 1
    printf '%s' "${BASH_REMATCH[1]}"
}

pg_port=$(published_port postgres 5432)
s3_port=$(published_port minio 9000)
redis_port=$(published_port redis 6379)
ids=()
for service in postgres minio redis; do
    id=$("${compose[@]}" ps --quiet "$service")
    [[ "$id" =~ ^[0-9a-f]{64}$ ]]
    ids+=("$id")
done
export REPOCHECK_STANDALONE_DEMO_PROJECT="$project"
export REPOCHECK_STANDALONE_DEMO_CONTAINERS="${ids[*]}"
export REPOCHECK_STANDALONE_DEMO_SOCKET="$endpoint"
export REPOCHECK_TEST_SERVICES=1
export REPOCHECK_TEST_DATABASE_URL="postgresql+psycopg://$POSTGRES_USER:$password@127.0.0.1:$pg_port/$POSTGRES_DB"
export REPOCHECK_TEST_S3_ENDPOINT="http://127.0.0.1:$s3_port"
export REPOCHECK_TEST_S3_BUCKET=vulnweave-evidence-test
export REPOCHECK_TEST_S3_ACCESS_KEY="$MINIO_ROOT_USER"
export REPOCHECK_TEST_S3_SECRET_KEY="$password"
export REPOCHECK_TEST_S3_REGION=us-east-1
export REPOCHECK_TEST_REDIS_URL="redis://127.0.0.1:$redis_port/0"

"$python" scripts/validate.py full
if [[ "$mode" == --browser || "$mode" == --release ]]; then
    "$python" scripts/browser_acceptance.py
    "$python" scripts/oidc_browser_acceptance.py
fi
if [[ "$mode" == --worker || "$mode" == --release ]]; then
    "$python" scripts/worker_runtime_acceptance.py
fi
if [[ "$mode" == --demo || "$mode" == --release ]]; then
    "$python" scripts/demo_browser_acceptance.py
fi
