# Hearth + Fastify example

A minimal [Fastify](https://fastify.dev/) server that accepts Hearth access tokens with `hearthFastifyHook` from
`@hearth-auth/sdk`.

## Prerequisites

- Node.js 22.18+ (it runs `server.ts` without a build step)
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
cd examples/typescript-fastify
(cd ../../sdks/typescript && npm ci && npm run build)   # the SDK is a file: dependency
npm ci
cp .env.example .env
set -a; source .env; set +a
npm start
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

`hearthFastifyHook({ client })` is an `onRequest` hook. It verifies the token and sets
`request.hearthClaims`. With `requiredPermission` it also checks the permission, from the same
token.

The signing keys always come from the realm at `HEARTH_URL`, never from an address that a
token names. The SDK checks signature, issuer, audience and expiry
locally and caches the keys. A bad token gets `401`. `503` means that
the keys cannot be fetched, so the token was not checked.

## Files

```
├── server.ts           # client, routes
├── package.json
├── tsconfig.json
├── .env.example
└── README.md
```

More: [server middleware](../../sdks/typescript/README.md#server-middleware-express-and-fastify).

`scripts/api-examples-smoke.sh` runs this example against a live server in CI.
