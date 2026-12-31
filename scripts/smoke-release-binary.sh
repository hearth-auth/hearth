#!/usr/bin/env bash
# Starts a built release binary on the system it is for: the version must be the
# released one, and the server must become ready and answer.
# usage: scripts/smoke-release-binary.sh <binary> <version>
# Runs in bash on Linux, macOS and Windows (Git Bash).
set -euo pipefail

bin="$(cd "$(dirname "${1:?usage: smoke-release-binary.sh <binary> <version>}")" && pwd)/$(basename "$1")"
version="${2:?usage: smoke-release-binary.sh <binary> <version>}"
port="${SMOKE_PORT:-18420}"

chmod +x "$bin"
got="$("$bin" --version | tr -d '\r')"
if [[ "$got" != "hearth ${version}" ]]; then
    echo "FAIL: --version says '${got}', not 'hearth ${version}'" >&2
    exit 1
fi
echo "ok: ${got}"

# An empty directory: the server reads a hearth.yaml that it finds in the current one.
work="$(mktemp -d)"
(cd "$work" && exec "$bin" serve --dev --bind 127.0.0.1 --port "$port") > "$work/server.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; rm -rf "$work" || true' EXIT

for _ in $(seq 60); do
    if ! kill -0 "$pid" 2>/dev/null; then
        echo "FAIL: the server ended before it was ready" >&2
        cat "$work/server.log" >&2
        exit 1
    fi
    if curl -fsS --max-time 5 "http://127.0.0.1:${port}/readyz" > "$work/ready.txt" 2>/dev/null; then
        echo "ok: ready: $(cat "$work/ready.txt")"
        curl -fsS --max-time 5 "http://127.0.0.1:${port}/health" > "$work/health.txt"
        echo "ok: health: $(cat "$work/health.txt")"
        exit 0
    fi
    sleep 1
done
echo "FAIL: the server was not ready after 60 seconds" >&2
cat "$work/server.log" >&2
exit 1
