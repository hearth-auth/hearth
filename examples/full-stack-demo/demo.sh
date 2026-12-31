#!/usr/bin/env bash
# demo.sh — One command to start the Hearth full-stack demo.
#
# What it does:
#   1. Builds the Hearth binary (release) if needed.
#   2. Starts Hearth on :8420 in --dev mode (in-memory storage).
#   3. Bootstraps the system realm and obtains an admin token.
#   4. Resolves the "demo" realm ID configured in hearth.yaml.
#   5. Writes .env files for frontend and backend.
#   6. Installs the packages of the frontend and of the TypeScript SDK if absent.
#   7. Starts the Go API backend on :8421.
#   8. Starts the Vite dev server on :5173.
#   9. Opens http://localhost:5173 — log in and explore.
#
# Demo users (viewer, editor, admin) are seeded by Hearth at startup via
# the seed_users block in hearth.yaml — no shell-side user creation needed.
#
# Safe to run again after it stopped: the env files get fresh values. It does
# not start while another program uses one of its ports.
#
# Prerequisites: cargo, go, node, npm, curl, jq
#
# Usage:
#   cd examples/full-stack-demo && ./demo.sh
#   # or from repo root:
#   bash examples/full-stack-demo/demo.sh

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../.." && pwd)"
# Respect CARGO_TARGET_DIR if set (common for shared build caches).
_cargo_target="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"
# Set HEARTH_BIN to use a binary that is already built.
_prebuilt="${HEARTH_BIN:-}"
HEARTH_BIN="${_prebuilt:-$_cargo_target/release/hearth}"
CONFIG="$HERE/hearth.yaml"

HEARTH_PORT="${HEARTH_PORT:-8420}"
BACKEND_PORT="${BACKEND_PORT:-8421}"
FRONTEND_PORT="${FRONTEND_PORT:-5173}"
export HEARTH_PORT BACKEND_PORT FRONTEND_PORT
BASE="http://127.0.0.1:${HEARTH_PORT}"

_tmp_dir=""

# ── Cleanup ───────────────────────────────────────────────────────────────────

cleanup() {
  echo
  echo "▸ shutting down…"
  # Only children that still run: the id of a stopped one can belong to another program by now.
  local pid
  for pid in $(jobs -pr); do
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  [[ -n "$_tmp_dir" ]] && rm -rf "$_tmp_dir"
  echo "  ✓ stopped"
}
trap cleanup EXIT

# ── Prerequisites ─────────────────────────────────────────────────────────────

for bin in cargo go node npm curl jq; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "✗ missing required tool: $bin" >&2
    exit 1
  fi
done

# ── Ports ─────────────────────────────────────────────────────────────────────
# Stop here when a port of the demo is in use. The program on it may belong to
# somebody else, so this script never kills it.

port_in_use() {
  (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null || (exec 3<>"/dev/tcp/localhost/$1") 2>/dev/null
}

# require_free_port <name of the port variable>
require_free_port() {
  local port="${!1}"
  if port_in_use "$port"; then
    echo "✗ port $port is already in use" >&2
    echo "  Stop the program on it (maybe an earlier demo), or choose another port:" >&2
    echo "    $1=$((port + 100)) ./demo.sh" >&2
    exit 1
  fi
}

# wait_until_up <name> <pid> <url> <log file> [text that the log has once it listens] — for at most 30 s
wait_until_up() {
  echo -n "  waiting for $1"
  for _ in {1..150}; do
    # Another program can take the port meanwhile; its answer does not count.
    kill -0 "$2" 2>/dev/null || break
    if grep -q "${5:-.}" "$HERE/$4" && curl -sf "$3" >/dev/null 2>&1; then
      echo
      echo "  ✓ $1 is up"
      return
    fi
    echo -n "."
    sleep 0.2
  done
  echo
  echo "✗ $1 did not start — check $4" >&2
  exit 1
}

for _port_var in HEARTH_PORT BACKEND_PORT FRONTEND_PORT; do
  require_free_port "$_port_var"
done

# ── Port-specific config ──────────────────────────────────────────────────────
# hearth.yaml hard-codes localhost:5173 as the registered redirect_uri/origin,
# and localhost:8420 as the issuer, where the browser goes to sign in.
# Generate a temp copy with the ports that are used.
_tmp_dir="$(mktemp -d /tmp/hearth-demo-XXXXXX)"
sed -e "s|http://localhost:5173|http://localhost:@FRONTEND@|g" \
    -e "s|http://localhost:8420|http://localhost:${HEARTH_PORT}|g" \
    -e "s|@FRONTEND@|${FRONTEND_PORT}|g" \
    "$CONFIG" > "$_tmp_dir/hearth.yaml"
CONFIG="$_tmp_dir/hearth.yaml"

# ── Build ─────────────────────────────────────────────────────────────────────

if [[ -z "$_prebuilt" ]]; then
  echo "▸ building hearth (release)…"
  (cd "$REPO_ROOT" && cargo build --release --features dev-endpoints --bin hearth --quiet)
fi
if [[ ! -f "$HEARTH_BIN" ]]; then
  echo "✗ binary not found at $HEARTH_BIN" >&2
  echo "  CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-<unset, expected $REPO_ROOT/target>}" >&2
  echo "  Run 'cargo build --release --features dev-endpoints --bin hearth' in $REPO_ROOT" >&2
  exit 1
fi
echo "  ✓ build complete"

# ── Start Hearth ──────────────────────────────────────────────────────────────

echo "▸ starting hearth on $BASE"
require_free_port HEARTH_PORT # the build can take minutes
# Without RUST_LOG, which can hide the line that wait_until_up looks for.
env -u RUST_LOG "$HEARTH_BIN" serve \
  --dev \
  --config "$CONFIG" \
  --bind 127.0.0.1 \
  --port "$HEARTH_PORT" \
  >"$HERE/.hearth.log" 2>&1 &
wait_until_up hearth $! "$BASE/health" .hearth.log "HTTP server listening"

# ── Bootstrap ─────────────────────────────────────────────────────────────────

echo "▸ bootstrapping…"
BOOTSTRAP=$(curl -sf -X POST "$BASE/admin/bootstrap")
ADMIN_TOKEN=$(echo "$BOOTSTRAP" | jq -r '.access_token')
# NOTE: .realm_id is the DEV realm's UUID, not the reserved system realm. A
# dev-realm token sees only its own realm: GET /admin/realms with it lists
# dev-realm alone, and it CANNOT manage other realms cross-realm (HEA-2087).
SYS_REALM_ID=$(echo "$BOOTSTRAP" | jq -r '.realm_id')

# HEA-2087: cross-realm admin credential. bootstrap also seeds a system-realm
# admin (admin@hearth.test, nil-UUID realm) and now returns a token for it. Only
# a nil-realm (system) token passes the scoped_realm BOLA guard for cross-realm
# operations such as rotating the demo realm's signing key (integration flow 5).
SYSTEM_ADMIN_TOKEN=$(echo "$BOOTSTRAP" | jq -r '.system_access_token // empty')
SYSTEM_REALM_ID=$(echo "$BOOTSTRAP" | jq -r '.system_realm_id // empty')

if [[ -z "$ADMIN_TOKEN" || "$ADMIN_TOKEN" == "null" ]]; then
  echo "✗ could not obtain admin token" >&2
  echo "Response: $BOOTSTRAP" >&2
  exit 1
fi
echo "  ✓ admin token acquired"

# Write the bootstrap credentials to a gitignored env file so the integration
# test suite can consume them without re-bootstrapping (which would 401 because
# the realm already exists after this call). The suite's control-plane helpers
# need the SYSTEM token so cross-realm ops (signing-key rotation) succeed; fall
# back to the dev-realm token for older binaries that lack system_access_token.
cat > "$HERE/.hearth-run-env" <<RUNENV
HEARTH_ADMIN_TOKEN=${SYSTEM_ADMIN_TOKEN:-$ADMIN_TOKEN}
HEARTH_SYSTEM_REALM_ID=${SYSTEM_REALM_ID:-$SYS_REALM_ID}
RUNENV

# ── Resolve demo realm ────────────────────────────────────────────────────────

echo "▸ resolving demo realm…"

# GET /admin/realms lists every realm only for a system-realm token (a
# dev-realm token sees dev-realm alone), so use the system credential when the
# binary returns one. The response uses the "items" field, not "realms".
REALM_ID=""
for _ in {1..20}; do
  REALM_ID=$(
    curl -sf \
      -H "Authorization: Bearer ${SYSTEM_ADMIN_TOKEN:-$ADMIN_TOKEN}" \
      -H "X-Realm-ID: ${SYSTEM_REALM_ID:-$SYS_REALM_ID}" \
      "$BASE/admin/realms" \
    | jq -r '.items[] | select(.name == "demo") | .id // empty' \
    2>/dev/null || true
  )
  [[ -n "$REALM_ID" && "$REALM_ID" != "null" ]] && break
  sleep 0.5
done

if [[ -z "$REALM_ID" || "$REALM_ID" == "null" ]]; then
  echo "✗ could not find 'demo' realm — is hearth.yaml in $HERE?" >&2
  echo "  Raw realm list:" >&2
  curl -sf -H "Authorization: Bearer ${SYSTEM_ADMIN_TOKEN:-$ADMIN_TOKEN}" \
    -H "X-Realm-ID: ${SYSTEM_REALM_ID:-$SYS_REALM_ID}" \
    "$BASE/admin/realms" | jq . >&2 || true
  exit 1
fi
echo "  ✓ realm id: $REALM_ID"

# The realm's issuer is the `iss` of its tokens. The SPA reaches Hearth through
# the Vite proxy and the backend through HEARTH_URL, but a token names the
# issuer Hearth is configured with (oidc.issuer), so both read it from
# discovery instead of deriving it from the URL they use.
ISSUER=$(curl -sf "$BASE/realms/demo/.well-known/openid-configuration" | jq -r '.issuer // empty')
if [[ -z "$ISSUER" ]]; then
  echo "✗ could not read the demo realm's issuer from discovery" >&2
  exit 1
fi
echo "  ✓ issuer: $ISSUER"

# ── Write env files ───────────────────────────────────────────────────────────

echo "▸ writing env files…"

cat > "$HERE/frontend/.env" <<EOF
VITE_HEARTH_URL=http://localhost:${FRONTEND_PORT}
VITE_REALM_SLUG=demo
VITE_HEARTH_ISSUER=${ISSUER}
VITE_REALM_ID=${REALM_ID}
VITE_CLIENT_ID=f7057d27-61fd-555e-b2af-ba8edd112237
VITE_API_URL=http://localhost:${BACKEND_PORT}
EOF
echo "  ✓ frontend/.env"

cat > "$HERE/backend/.env" <<EOF
HEARTH_URL=http://localhost:${HEARTH_PORT}
HEARTH_ISSUER=${ISSUER}
REALM_ID=${REALM_ID}
REALM_SLUG=demo
PORT=${BACKEND_PORT}
FRONTEND_ORIGIN=http://localhost:${FRONTEND_PORT}
# The backend's confidential "notes-api" client (hearth.yaml) — introspection
# is confidential-clients-only. Hearth reads the same DEMO_API_CLIENT_SECRET
# (with the same demo fallback) when it loads hearth.yaml.
INTROSPECT_CLIENT_ID=de58b2b9-5aad-5534-bfc6-fb57884e7c5b
INTROSPECT_CLIENT_SECRET=${DEMO_API_CLIENT_SECRET:-hearth-demo-api-secret-not-for-production}
EOF
echo "  ✓ backend/.env"

# ── Frontend dependencies ─────────────────────────────────────────────────────

# The frontend reads the SDK from its sources, so the SDK's packages must be there too.
for _dir in "$HERE/frontend" "$REPO_ROOT/sdks/typescript"; do
  if [[ ! -d "$_dir/node_modules" ]]; then
    echo "▸ installing the packages of ${_dir#"$REPO_ROOT/"}…"
    (cd "$_dir" && npm ci --silent)
    echo "  ✓ installed"
  fi
done

# ── Start Go backend ──────────────────────────────────────────────────────────

echo "▸ building the Go backend…"
(cd "$HERE/backend" && go build -o "$_tmp_dir/backend" .)
echo "  ✓ build complete"
echo "▸ starting Go backend on :${BACKEND_PORT}…"
require_free_port BACKEND_PORT
# shellcheck disable=SC1091  # .env sourced at runtime, not present at lint time
(cd "$HERE/backend" && set -a && source .env && set +a && exec "$_tmp_dir/backend" >"$HERE/.backend.log" 2>&1) &
wait_until_up backend $! "http://127.0.0.1:${BACKEND_PORT}/health" .backend.log

# ── Start Vite dev server ─────────────────────────────────────────────────────

echo "▸ starting frontend on :${FRONTEND_PORT}…"
require_free_port FRONTEND_PORT
# Vite itself, not `npm run dev`: npm does not pass a stop signal on to it.
(cd "$HERE/frontend" && exec node_modules/.bin/vite --port "${FRONTEND_PORT}" --strictPort --host 127.0.0.1 >"$HERE/.frontend.log" 2>&1) &
wait_until_up frontend $! "http://127.0.0.1:${FRONTEND_PORT}" .frontend.log

# ── Ready ─────────────────────────────────────────────────────────────────────

echo
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Hearth Hub is ready →  http://localhost:${FRONTEND_PORT}"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo
echo "  Demo users (password: HearthTest123!)"
echo "  viewer@hearth.test  — read-only"
echo "  editor@hearth.test  — can create notes"
echo "  admin@hearth.test   — full access + users tab"
echo
echo "  Hearth admin:  http://localhost:${HEARTH_PORT}/ui/admin/login"
echo "  Mail catcher:  http://localhost:${HEARTH_PORT}/dev/mail"
echo "  Logs:          .hearth.log  .backend.log  .frontend.log"
echo
echo "  Press Ctrl-C to stop everything."
echo

# Wait for any child to exit (Ctrl-C triggers cleanup via trap).
wait
