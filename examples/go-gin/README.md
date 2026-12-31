# Hearth + Go / Gin Example

A minimal [Gin](https://github.com/gin-gonic/gin) HTTP server demonstrating:

- JWT verification with `hearthgin.HearthMiddleware` from the Hearth Go SDK
- Permission checks with `hearthgin.RequirePermission`
- Protected and public route separation

## Prerequisites

- Go 1.26.3+
- A running Hearth instance (`make dev` from the repo root, or `docker compose up`)
- A valid Hearth access token (see step 1 below)

## Quick start

### 1. Start Hearth and get a token

```bash
# from the hearth repo root
make dev
```

Bootstrap returns a realm, admin user, and tokens:

```bash
curl -X POST http://127.0.0.1:8420/admin/bootstrap
# → { "realm_id": "…", "access_token": "…", "refresh_token": "…" }
```

Save `access_token`. The main client addresses the realm by its **name** (the
one the realm was created with, e.g. `dev-realm`), not the `realm_id` UUID.

### 2. Configure the app

```bash
cd examples/go-gin
cp .env.example .env
```

Edit `.env`:

```
HEARTH_URL=http://127.0.0.1:8420
HEARTH_REALM=dev-realm
PORT=8080
```

### 3. Run the server

```bash
set -a; source .env; set +a
go run .
```

### 4. Test the endpoints

```bash
export TOKEN=<access_token from bootstrap>

# Public endpoint
curl http://localhost:8080/

# Protected — returns the claims of the verified token
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/me

# Admin-gated — requires hearth.admin permission
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/admin-only
```

## How authentication works

```
Client → GET /api/me
           Bearer <token>
             ↓
         hearthgin.HearthMiddleware
             ↓ fetch the realm's signing keys on first use (cached)
             ↓ check signature, issuer, audience and expiry
             ↓ store the claims in the gin context
           handler
             ↓ hearthgin.GetClaims(c)
           response
```

The keys always come from the realm at `HEARTH_URL`, never from an address that a token
names. When a token names a new key (key rotation), the SDK fetches the keys
again. A bad token gets `401`; `503` means that the keys cannot be fetched.

## Permission checks

`hearthgin.RequirePermission(perm)` chains after `HearthMiddleware`. It reads the
verified claims and makes no network call:

```go
protected.GET("/billing",
    hearthgin.RequirePermission("invoices.read"),
    handleBilling,
)
```

## Project structure

```
├── main.go         # server, routes, handlers
├── main_test.go    # which tokens the routes accept
├── go.mod
├── .env.example
└── README.md
```

Everything lives in `main.go` for readability. In a production app, split into
`middleware/`, `handlers/`, and a proper config package.
