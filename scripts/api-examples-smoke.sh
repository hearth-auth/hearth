#!/usr/bin/env bash
# scripts/api-examples-smoke.sh: starts each API example against a live
# `hearth serve --dev` and checks which tokens its routes accept.
#
# Needs: go, node, uv, jq, and a build of sdks/typescript (npm ci && npm run build).
# Usage: HEARTH_BIN=/path/to/hearth bash scripts/api-examples-smoke.sh [example ...]

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
HEARTH_BIN="${HEARTH_BIN:-$ROOT/target/debug/hearth}"
WORK="$(mktemp -d)"
HEARTH_PID=""
APP_PID=""

# `setsid` gives each program its own group: `uv run` and `runserver` have children.
stop() { [ -z "$1" ] || kill -- "-$1" 2>/dev/null || true; }
trap 'stop "$APP_PID"; stop "$HEARTH_PID"; rm -rf "$WORK"' EXIT

free_port() {
    python3 -c "import socket; s=socket.socket(); s.bind(('127.0.0.1',0)); print(s.getsockname()[1])"
}

# wait_for <url> <log>
wait_for() {
    for _ in $(seq 1 120); do
        curl -sf "$1" >/dev/null 2>&1 && return
        sleep 0.5
    done
    cat "$2"
    echo "FAIL: no answer from $1"
    exit 1
}

# expect <status> <path> [token]
expect() {
    local got
    got=$(curl -s -o "$WORK/body" -w '%{http_code}' ${3:+-H "Authorization: Bearer $3"} "http://127.0.0.1:$PORT$2")
    if [ "$got" != "$1" ]; then
        cat "$WORK/body" "$WORK/app.log"
        echo "FAIL: $example $2: expected $1, got $got"
        exit 1
    fi
}

HEARTH_PORT=$(free_port)
export HEARTH_URL="http://127.0.0.1:$HEARTH_PORT" HEARTH_REALM=dev-realm
# From an empty directory: `serve --dev` reads a hearth.yaml that it finds.
(cd "$WORK" && exec setsid "$HEARTH_BIN" serve --dev --port "$HEARTH_PORT") >"$WORK/hearth.log" 2>&1 &
HEARTH_PID=$!
wait_for "$HEARTH_URL/health" "$WORK/hearth.log"

BOOT=$(curl -sS --fail-with-body -X POST "$HEARTH_URL/admin/bootstrap")
ADMIN=$(jq -er .access_token <<<"$BOOT")
# A valid token of this realm without the hearth.admin permission.
CLIENT=$(curl -sS --fail-with-body -X POST "$HEARTH_URL/admin/applications" \
    -H "Authorization: Bearer $ADMIN" -H "X-Realm-ID: $(jq -r .realm_id <<<"$BOOT")" \
    -H "Content-Type: application/json" \
    -d '{"client_name":"smoke","redirect_uris":["https://smoke.example.com/cb"],"grant_types":["client_credentials"],
         "trust_level":"CLIENT_TRUST_LEVEL_FIRST_PARTY","token_endpoint_auth_method":"client_secret_basic"}')
PLAIN=$(curl -sS --fail-with-body -X POST "$HEARTH_URL/realms/$HEARTH_REALM/token" -d grant_type=client_credentials \
    -u "$(jq -r '"\(.client_id):\(.client_secret)"' <<<"$CLIENT")" | jq -er .access_token)
# A valid token of another realm.
FOREIGN=$(jq -er .system_access_token <<<"$BOOT")

[ $# -gt 0 ] || set -- go-echo typescript-express typescript-fastify python-fastapi python-django
for example in "$@"; do
    cd "$ROOT/examples/$example"
    export PORT
    PORT=$(free_port)
    # `--no-cache`: uv would run its first build of the SDK again, without later changes.
    case "$example" in
        go-*)
            go vet ./...
            go build -o "$WORK/app" .
            run=("$WORK/app")
            ;;
        typescript-*)
            npm ci --no-audit --no-fund
            npm run typecheck
            run=(npm start)
            ;;
        python-fastapi)
            run=(uv run --no-cache --no-project --with-requirements requirements.txt uvicorn main:app --port "$PORT")
            ;;
        python-django)
            run=(uv run --no-cache --no-project --with-requirements requirements.txt python manage.py runserver --noreload "$PORT")
            ;;
    esac
    setsid "${run[@]}" >"$WORK/app.log" 2>&1 &
    APP_PID=$!
    wait_for "http://127.0.0.1:$PORT/health" "$WORK/app.log"

    expect 200 /
    expect 401 /api/me
    expect 401 /api/me "$FOREIGN"
    expect 200 /api/me "$ADMIN"
    jq -e '.sub | length > 0' "$WORK/body" >/dev/null || { echo "FAIL: $example /api/me names no user"; exit 1; }
    expect 200 /api/me "$PLAIN"
    expect 401 /api/admin-only
    expect 403 /api/admin-only "$PLAIN"
    expect 200 /api/admin-only "$ADMIN"
    stop "$APP_PID"
    APP_PID=""
    echo "OK: $example"
done
