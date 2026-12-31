# Hearth + FastAPI example

A minimal [FastAPI](https://fastapi.tiangolo.com/) server that accepts Hearth access tokens with
`HearthFastAPIDep` and `require_permission` from the Hearth Python SDK.

## Prerequisites

- Python 3.11+
- A running Hearth server (`make dev` from the repo root)

## Quick start

### 1. Start Hearth and get a token

```bash
# from the hearth repo root
make dev
```

In a second terminal:

```bash
export TOKEN=$(curl -s http://127.0.0.1:8420/dev/credentials | jq -r .access_token)
```

This is a token of the development admin, who has the `hearth.admin` permission in the realm
`dev-realm`. The address exists only on a `--dev` server.

### 2. Run the server

```bash
cd examples/python-fastapi
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
set -a; source .env; set +a
uvicorn main:app --port "$PORT"
```

`HEARTH_REALM` is the **name** of the realm, not its UUID.

### 3. Call it

```bash
# Public
curl http://localhost:8080/

# Protected: the claims of the verified token. Without a token: 401
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/me

# Needs the hearth.admin permission. With a token that lacks it: 403
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/admin-only
```

## How it works

`Depends(auth)` gives a route the verified claims as `VerifiedClaims`. `Admin` is an annotated type:
a route with an argument of this type also needs the permission.

The signing keys always come from the realm at `HEARTH_URL`, never from an address that a
token names. The SDK checks signature, issuer, audience and expiry
locally and caches the keys. A bad token gets `401`. `503` means that
the keys cannot be fetched, so the token was not checked.

## Files

```
├── main.py             # client, routes
├── requirements.txt
├── .env.example
└── README.md
```

More: [FastAPI guide](../../docs/guides/sdks/python-fastapi.md).

`scripts/api-examples-smoke.sh` runs this example against a live server in CI.
