# Hearth + Next.js Example

A minimal Next.js (App Router) application demonstrating:

- Standard OIDC authorization code flow with PKCE via Hearth
- HTTP-only cookie session storage (tokens never exposed to JavaScript)
- Route protection in `middleware.ts` with the SDK's `verifyToken`
- Role and permission checks in a server component
- Logout that ends the Hearth session, not only the app's cookies

## Prerequisites

- Node.js 20.9+
- A running Hearth instance (`make dev` from the repo root, or `docker compose up`)
- An OAuth client registered in your Hearth realm

## Quick start

### 1. Start Hearth in dev mode

```bash
# from the hearth repo root
make dev
```

Dev mode binds to `http://127.0.0.1:8420` with in-memory storage. The first
request to `/admin/bootstrap` creates a realm, admin user, and returns tokens.

```bash
curl -X POST http://127.0.0.1:8420/admin/bootstrap
# → { "realm_id": "…", "access_token": "…", … }
```

Save `realm_id` and `access_token` from the response.

### 2. Register an OAuth client

```bash
export ACCESS_TOKEN=<access_token from bootstrap>
export REALM_ID=<realm_id from bootstrap>

curl -X POST http://127.0.0.1:8420/admin/applications \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H "X-Realm-ID: $REALM_ID" \
  -H "Content-Type: application/json" \
  -d '{
    "client_name": "nextjs-example",
    "redirect_uris": ["http://localhost:3000/api/auth/callback"]
  }'
# → { "client_id": "…", … }
```

Save `client_id`, and register where Hearth may send the browser after logout:

```bash
curl -X PATCH http://127.0.0.1:8420/admin/applications/<client_id> \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H "X-Realm-ID: $REALM_ID" \
  -H "Content-Type: application/json" \
  -d '{ "post_logout_redirect_uris": ["http://localhost:3000/"] }'
```

### 3. Configure the app

```bash
cd examples/typescript-nextjs
cp .env.example .env.local
```

Edit `.env.local`:

```
HEARTH_ISSUER=http://127.0.0.1:8420/realms/dev-realm
HEARTH_CLIENT_ID=<client_id>
HEARTH_REDIRECT_URI=http://localhost:3000/api/auth/callback
```

### 4. Install and run

```bash
npm install
npm run dev
```

Open [http://localhost:3000](http://localhost:3000). Click **Sign in with Hearth** —
you'll be redirected to Hearth's login page. After authenticating you land on the
protected `/dashboard` page.

## How it works

```
Browser → GET /api/auth/login
            ↓ generates PKCE verifier + challenge, stores in httpOnly cookies
          redirect → Hearth /authorize?code_challenge=…
            ↓ user authenticates at Hearth's login UI
          redirect → /api/auth/callback?code=…
            ↓ server exchanges code for tokens (codeVerifier from cookie)
          redirect → /dashboard (tokens in httpOnly cookies)
```

`middleware.ts` verifies the `access_token` cookie on every `/dashboard/*`
request: signature, issuer, audience and expiry. The SDK fetches the realm's
signing keys and caches them.

The logout route deletes the cookies and sends the browser to the realm's
`end_session` endpoint. Hearth ends the session, so its tokens stop working, and
sends the browser back to a registered `post_logout_redirect_uris` entry.

## Roles and permissions

The dashboard is a server component. It reads the HttpOnly cookie and checks the
claims of the verified token:

```tsx
const claims = await hearth().verifyToken(token);
claims.hasPermission("docs.publish");
claims.hasRole("admin");
```

The claims are those of the moment the token was issued. An app that keeps its
tokens in the browser can use the hooks of `@hearth-auth/sdk/react` instead.

## Project structure

```
├── app/
│   ├── api/auth/
│   │   ├── login/route.ts      # initiates PKCE OAuth redirect
│   │   ├── callback/route.ts   # exchanges code, sets cookies
│   │   └── logout/route.ts     # clears cookies, ends the Hearth session
│   ├── dashboard/page.tsx      # protected page with role and permission checks
│   ├── layout.tsx
│   └── page.tsx                # home / login prompt
├── lib/
│   └── hearth.ts               # HearthClient and cookie settings
├── middleware.ts                # token check for /dashboard/*
└── .env.example
```
