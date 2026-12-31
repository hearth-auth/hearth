# Hearth Full-Stack Demo

A runnable end-to-end example showing Hearth as the identity layer for a
full-stack application: Vite/React SPA (frontend) + Go + Gin API server (backend).

## Architecture

```
┌──────────────────┐   PKCE / OIDC    ┌────────────────────┐
│  Frontend (Vite) │ ─────────────── ▶ │  Hearth  :8420     │
│  :5173           │ ◀─ access token ─ │  (identity server) │
└──────────────────┘                   └────────────────────┘
        │                                        │
        │  Bearer token                          │ JWKS
        ▼                                        ▼
┌──────────────────┐   verify JWT      ┌────────────────────┐
│  Backend  :8421  │ ◀──────────────── │  /realms/demo/     │
│  (API server)    │                   │  .well-known/      │
└──────────────────┘                   └────────────────────┘
```

**Realm:** `demo`  
**OAuth application:** `hearth-hub` — public client, PKCE, redirect `http://localhost:5173/callback`  
**Backend client:** `notes-api` — confidential, `access_token_authorization: introspection`, used only by the Go backend to authenticate token introspection  
**Sign-in:** password only — the demo realm sets `mfa_required: false`  
**Roles:** `viewer` · `editor` · `admin` (mapped to `content.*` permissions)

## Prerequisites

| Dependency | Version | Required for |
|------------|---------|-------------|
| [Rust + Cargo](https://rustup.rs) | stable | Building Hearth from source |
| Go | 1.26.3+ | Building and running the backend |
| Node.js | 22+ | Running the Vite/React frontend |
| `curl` | any | `demo.sh` bootstrap + health checks |
| `jq` | any | `demo.sh` JSON parsing |

## Quick start

```bash
cd examples/full-stack-demo
./demo.sh
```

The script:
1. Builds Hearth from source (`cargo build --release --features dev-endpoints` — the bootstrap in step 3 is opt-in). Set `HEARTH_BIN` to use a binary that you already built this way.
2. Starts Hearth on **http://localhost:8420** with the `demo` realm pre-wired.
3. Bootstraps the system and obtains an admin token.
4. Seeds three demo users with their roles.
5. Leaves Hearth running — press **Ctrl-C** to stop.

You can run it again after it stopped. It does not start while another program uses one of its ports (8420, 8421, 5173), and it never stops a program that it did not start. To use other ports, set `HEARTH_PORT`, `BACKEND_PORT` or `FRONTEND_PORT`.

## Demo users

| Email                    | Password        | Role   | Permissions                             |
|--------------------------|-----------------|--------|-----------------------------------------|
| `viewer@hearth.test`     | `HearthTest123!` | viewer | `content.read`                          |
| `editor@hearth.test`     | `HearthTest123!` | editor | `content.read`, `content.write`         |
| `admin@hearth.test`      | `HearthTest123!` | admin  | `content.read`, `content.write`, `content.admin` |

## Useful URLs (while demo.sh is running)

| URL | Purpose |
|-----|---------|
| `http://localhost:8420/health` | Server health check |
| `http://localhost:8420/ui/admin/login` | Admin UI login |
| `http://localhost:8420/dev/mail` | In-process mail catcher (--dev mode) |
| `http://localhost:8420/realms/demo/.well-known/openid-configuration` | OIDC Discovery |
| `http://localhost:8420/realms/demo/.well-known/jwks.json` | JWKS (for backend JWT verification) |

Admin UI credentials: `admin@hearth.test` / `HearthTest123!`

## Phase 2 — Frontend (Vite/React)

Built. Source lives in `frontend/`.

**Setup:**

```bash
cd frontend
cp .env.example .env
# .env.example already sets VITE_REALM_SLUG=demo; the SDK addresses the realm
# by that name, so there is no realm UUID to paste.
npm install
npm install --prefix ../../../sdks/typescript   # the app uses the SDK's sources
npm run dev     # http://localhost:5173
```

**What the app demonstrates:**

| Feature | Where |
|---------|-------|
| PKCE authorization-code flow | `createHearthAuth` in `src/main.tsx`, `src/pages/Callback.tsx` |
| Access token in memory, refresh token in `sessionStorage` | the SDK's default |
| Silent refresh (fires before expiry) | the SDK's `createHearthAuth` |
| Session kept over a page reload | `src/App.tsx` |
| RP-initiated OIDC logout with `id_token_hint` | `hearthAuth.logout()` |
| `HearthProvider` + `createHearth` | `src/main.tsx` |
| `useHasRole` / `useHasPermission` hooks | `Dashboard.tsx`, `Notes.tsx`, `Admin.tsx` |
| `useInGroup` / `useInOrg` hooks | `Dashboard.tsx` (ClaimProbe component) |
| `<RoleGate>` component | `Notes.tsx` — hides "New Note" from viewers |
| Admin-only route | `Admin.tsx` redirects non-admins silently |

**Token storage note:** access tokens live in JS memory (cleared on page close).
Refresh tokens use `sessionStorage`, one session for each tab. For production, replace with an HttpOnly-cookie
BFF so refresh tokens are never accessible to JavaScript.

## Phase 3 — Backend (Go + Gin)

`backend/` contains a Go + Gin API server that verifies Hearth JWTs via JWKS
and enforces `content.*` permissions using the `hearth-go` SDK.

```bash
cd backend
cp .env.example .env   # fill in HEARTH_URL and REALM_SLUG
go run .               # http://localhost:8421
```

**What the backend demonstrates:**

| Feature | Where |
|---------|-------|
| Token check with the Go SDK (cached keys, key rotation) | `middleware/auth.go` |
| Revocation-aware validation via RFC 7662 introspection + short-TTL cache | `middleware/revocation.go` |
| `RequirePermission` middleware (`content.write`) | `middleware/rbac.go` |
| `RequireRole` middleware (`admin`) | `middleware/rbac.go` |
| Notes CRUD with per-route RBAC enforcement | `handlers/notes.go` |
| Admin user list via `client.Admin(token).ListUsers()` | `handlers/admin.go` |
| Thread-safe in-memory store (`sync.RWMutex`) | `store/notes.go` |
| CORS explicit origin allowlist (not wildcard) | `main.go` `corsMiddleware` |
| Table-driven handler tests with mock JWKS | `handlers/*_test.go` |

**Routes:**

| Method | Path | Required | Description |
|--------|------|----------|-------------|
| `GET` | `/health` | — | Liveness probe |
| `GET` | `/api/notes` | any auth | List all notes |
| `POST` | `/api/notes` | `content.write` | Create a note |
| `PATCH` | `/api/notes/:id` | `content.write` | Update a note |
| `DELETE` | `/api/notes/:id` | `admin` role | Delete a note |
| `GET` | `/admin/users` | `admin` role | List users via Hearth Admin API |

### Signature validation is not enough — check revocation

Verifying a JWT's Ed25519 signature and `exp` proves Hearth minted the token and
it has not expired. It says **nothing** about whether the session behind the
token was revoked *after* issuance — a logout, an admin killing a session, or a
leaked-token revocation are all invisible to signature-only validation until the
token expires on its own. A resource server that stops at the signature will
keep honoring a revoked-but-unexpired access token.

To close that gap, `middleware/revocation.go` asks Hearth's realm-scoped
introspection endpoint (`POST /realms/{realm}/introspect`, RFC 7662) whether the
token is still `active`, *after* the signature check passes. Introspection is
confidential-clients-only — a caller that presents only a `client_id` gets
`401 invalid_client` — so the backend authenticates with its **own** confidential
client, `notes-api` in `hearth.yaml`, via `client_secret_basic`
(`INTROSPECT_CLIENT_ID` / `INTROSPECT_CLIENT_SECRET`; the defaults match the
demo's `hearth.yaml`, and `DEMO_API_CLIENT_SECRET` overrides the secret on both
sides). The SPA's `hearth-hub` client is public and cannot introspect.
Hearth answers a client's introspection only for a token bound to that client,
and the SPA's access tokens name no API audience. So `hearth.yaml` declares
`notes-api` a resource server, with `access_token_authorization: introspection`:
Hearth then answers it for every user token of the realm, with the user's live
roles and permissions. Because a
network round-trip on every request would put Hearth on
the request hot path, each verdict is cached for a short TTL
(`INTROSPECT_CACHE_TTL`, default `3s`).

**The tradeoff is latency vs. consistency:** the TTL bounds how long a revoked
token can still be accepted here (up to one TTL after the last cached
introspection). Shorten it to propagate revocation faster at the cost of more
calls to Hearth; lengthen it to cut calls at the cost of a wider staleness
window; set it to `0` to introspect on every request. Introspection failures
fail **closed** — the request is rejected (`503`) rather than falling back to
signature-only acceptance.

## Feature walkthrough

Once all three phases are complete:

1. Open `http://localhost:5173` and click **Sign in**.
2. You are redirected to Hearth's hosted login page for the `demo` realm.
3. Log in as `viewer@hearth.test` — the app shows read-only content; **New Note** is hidden.
4. Log out, sign in as `editor@hearth.test` — the **New Note** button appears.
5. Sign in as `admin@hearth.test` — the **Users** tab and note **Delete** buttons are visible.
6. All three flows use the same PKCE authorization code grant; the backend
   verifies the JWT signature against Hearth's JWKS, introspects the token for
   revocation (see below), and checks RBAC claims via the `hearth-go` SDK.

### Verifying role enforcement via curl

Once you have an access token from the frontend (copy it from the browser's
Network tab on any authenticated request), you can verify the backend enforces
permissions at the API layer too:

```bash
VIEWER_TOKEN="<paste viewer access token here>"
EDITOR_TOKEN="<paste editor access token here>"

# Viewer can read notes
curl -sf -H "Authorization: Bearer $VIEWER_TOKEN" http://localhost:8421/api/notes | jq .

# Viewer cannot create a note (403 Forbidden — lacks content.write)
curl -s -o /dev/null -w "%{http_code}" \
  -X POST -H "Authorization: Bearer $VIEWER_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"title":"Test","body":"Hello"}' \
  http://localhost:8421/api/notes
# → 403

# Editor can create a note
curl -sf -X POST \
  -H "Authorization: Bearer $EDITOR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"title":"My note","body":"Content here"}' \
  http://localhost:8421/api/notes | jq .

# Non-admin cannot list users (403 Forbidden — lacks admin role)
curl -s -o /dev/null -w "%{http_code}" \
  -H "Authorization: Bearer $EDITOR_TOKEN" \
  http://localhost:8421/admin/users
# → 403

# Unauthenticated requests are rejected (401)
curl -s -o /dev/null -w "%{http_code}" http://localhost:8421/api/notes
# → 401
```

### Verifying token refresh

Shorten the access token TTL in `hearth.yaml` (`token.access_token_ttl: 30s`)
and watch the browser's Network tab. The SDK refreshes before the
expiry: it exchanges the refresh token for a new access token, and resumes the
session without interruption.

## Production deployment notes

This demo uses a simplified token-handling approach suitable for local
development. Before deploying to production, review these differences:

| Area | This demo | Production recommendation |
|------|-----------|--------------------------|
| **Refresh token storage** | `sessionStorage` (readable by JS) | HttpOnly `__Secure-` cookie via a BFF (Backend-for-Frontend) |
| **Access token storage** | JS memory (lost on page close) | JS memory is correct — keep this |
| **BFF pattern** | Not used | A thin server-side component (e.g. Next.js API routes) handles the token exchange and sets `HttpOnly` cookies so refresh tokens are never accessible to JavaScript or XSS payloads |
| **TLS** | Disabled (`hearth.yaml`) | Enable TLS termination at Hearth or a reverse proxy; all cookies must be `Secure` |
| **CORS** | Explicit origin allowlist | Keep the explicit allowlist — never use `*` for authenticated APIs |
| **OIDC issuer** | `http://localhost:8420` | Use a stable HTTPS issuer URL that matches your DNS |
| **Storage** | In-memory (ephemeral) | Use the WAL-backed disk storage engine for durability |

See [Hearth's configuration reference](../../docs/guides/configuration-reference.md) for
the full `hearth.yaml` schema.

## Configuration

`hearth.yaml` in this directory is the demo config. Key settings:

| Key | Value | Why |
|-----|-------|-----|
| `oidc.issuer` | `http://localhost:8420` | Dev-only localhost issuer |
| `realms.demo.applications.hearth-hub.confidential` | `false` | Public client — no secret, PKCE required |
| `realms.demo.applications.notes-api.confidential` | `true` | Backend's own client; introspection requires client authentication |
| `storage.fsync` | `false` | In-memory dev mode — no durability needed |
| `email.transport` | `mailcatcher` | Captures mail in-process; no SMTP required |
