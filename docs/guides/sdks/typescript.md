---
title: TypeScript SDK quickstart
sidebar_label: TypeScript
description: Add Hearth authentication and RBAC to a TypeScript app in under 5 minutes. Covers browser PKCE, React hooks, token verification, server-side OAuth flows, and Express and Fastify middleware.
---

# TypeScript SDK quickstart

Get your first protected route in under 5 minutes using `@hearth-auth/sdk`.

## Install

```bash
npm install @hearth-auth/sdk
# or: yarn add @hearth-auth/sdk  |  pnpm add @hearth-auth/sdk
```

**Peer dependencies:** both optional. React 17–19 is needed only for
`@hearth-auth/sdk/react`. Next.js (14.2.25 or later in the 14 line, or 15.2.3 and
later) is needed only for `@hearth-auth/sdk/nextjs` and `@hearth-auth/sdk/nextjs/edge`. The `HearthClient`
and `createHearth` factory work in any TypeScript environment.

One package covers the browser and the server:

| Import path | What it gives you |
|---|---|
| `@hearth-auth/sdk` | `HearthClient`, token verification, OAuth flows, Express and Fastify middleware, admin client, browser auth |
| `@hearth-auth/sdk/react` | `HearthProvider`, `useHasPermission` and the other React hooks |
| `@hearth-auth/sdk/nextjs` | `withHearthAuth` (Pages Router) and `getHearthClaims` (App Router Route Handlers) |
| `@hearth-auth/sdk/nextjs/edge` | `hearthEdgeMiddleware` for `middleware.ts` on the Edge Runtime |

For Next.js, see the [Next.js guide](./typescript-nextjs.md).

## Start Hearth locally

```bash
# from the hearth repo root
make dev
# → binds http://127.0.0.1:8420

curl -X POST http://127.0.0.1:8420/admin/bootstrap
# → { "realm_id": "…", "access_token": "…" }
```

`make dev` builds Hearth and keeps its data in `./data/dev`; captured email is at
`http://127.0.0.1:8420/dev/mail`. Without the repository and a Rust toolchain, start the published
program as in [Getting Started](../getting-started.mdx#1-run-hearth): its `hearth.yaml` also registers the
client, and you can skip the next section.

## Register an OAuth client

```bash
export REALM_ID=<realm_id>
export TOKEN=<access_token>

curl -X POST "http://127.0.0.1:8420/clients" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Realm-ID: $REALM_ID" \
  -H "Content-Type: application/json" \
  -d '{
    "client_name": "my-app",
    "redirect_uris": ["http://localhost:3000/callback"],
    "trust_level": "first_party"
  }'
# → { "client_id": "…" }
```

`first_party` is for your own apps: there is no consent page, and the tokens carry the user's roles and permissions.
A token of a third-party client, the default, does not carry them, so the RBAC checks below would all say no.

**A browser app also needs `cors_origins`**, the origins of its pages. Without them the browser blocks the token
request after the login, with `TypeError: Failed to fetch`. `POST /clients` does not take the field, and
neither do the types of the SDK's `AdminClient`:

```bash
curl -X PATCH "http://127.0.0.1:8420/admin/applications/<client_id>" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Realm-ID: $REALM_ID" \
  -H "Content-Type: application/json" \
  -d '{"cors_origins": ["http://localhost:3000"]}'
```

In production, declare the client in `hearth.yaml` (see
[Browser SPA Token Handling](../browser-spa-tokens.md#allow-the-origin-of-your-app)), or use the same calls with a
[token for the realm](../api-reference.md#get-an-admin-token-for-a-realm).

## Initialize the client

`HearthClient` takes the realm's address, which ends in the realm's **name** (e.g. `demo`, not its UUID), and OAuth client credentials:

```typescript
import { HearthClient } from "@hearth-auth/sdk";

const client = new HearthClient({
  issuerUrl: "http://127.0.0.1:8420/realms/<realm-name>", // the realm's address
  clientId: "<client_id>",             // optional — required for flows needing a client identity
  clientSecret: "<client_secret>",     // optional — for confidential clients, on a server only
});
```

You can also give the server root as `issuerUrl` and the realm's name as `realmId`; the client then uses `{issuerUrl}/realms/{realmId}`. Always name the realm in one of the two ways. With the server root alone, `verifyToken()` refuses every token of a realm, and the server answers `clientCredentials()` and `startDeviceFlow()` with a 400.

All endpoint URLs are auto-discovered from the realm's `/.well-known/openid-configuration` on first use.

## Authenticate with PKCE

PKCE is mandatory for all public clients (browser apps, mobile apps) and
recommended for confidential clients.

### Step 1 — Start the login redirect

```typescript
import { HearthApiClient, startLogin } from "@hearth-auth/sdk";

const client = new HearthApiClient({
  baseUrl: "http://127.0.0.1:8420",
  realmId: "<realm-name>",
});

// startLogin discovers the authorization endpoint, generates the PKCE verifier
// and S256 challenge, and builds the redirect URL — no manual crypto needed.
const { url, state, codeVerifier } = await startLogin(client, {
  clientId: "<client_id>",
  redirectUri: "http://localhost:3000/callback",
  scope: "openid profile email",
});

// Persist for the callback
sessionStorage.setItem("pkce_verifier", codeVerifier);
sessionStorage.setItem("oauth_state", state);

window.location.href = url;
```

`startLogin` also takes `organization` (ID or slug, to sign in to that organization),
`prompt` (`"login"` asks for the credentials again) and `resource` (the protected resource
that the access token is for). So do `HearthClient.beginLogin`, as its third argument, and
`auth.startLogin` of [`createHearthAuth`](#browser-token-storage).

### Step 2 — Exchange the code

After the user authenticates, Hearth redirects to your `redirect_uri` with
`?code=…&state=…`. When the user presses Deny, or the sign-in is refused, it is
`?error=access_denied&state=…`, without a code. Verify state, look for an error, and
exchange the code:

```typescript
import { HearthApiClient } from "@hearth-auth/sdk";

const client = new HearthApiClient({
  baseUrl: "http://127.0.0.1:8420",
  realmId: "<realm-name>",
});

// Verify state before exchanging the code
const query = new URLSearchParams(window.location.search);
const state = sessionStorage.getItem("oauth_state");
if (!state || query.get("state") !== state) {
  throw new Error("state mismatch");
}
if (query.get("error")) {
  throw new Error(`sign-in failed: ${query.get("error")}`); // show your sign-in page again
}

const tokens = await client.handleCallback({
  callbackUrl: window.location.href,
  clientId: "<client_id>",
  redirectUri: "http://localhost:3000/callback",
  codeVerifier: sessionStorage.getItem("pkce_verifier")!,
});

// tokens.access_token   — short-lived JWT
// tokens.id_token       — OIDC identity claims
// tokens.refresh_token  — rotate with refreshTokens()
// tokens.expires_in     — seconds until access token expires
```

### Step 3 — Refresh before expiry

```typescript
const refreshed = await client.refreshTokens("<client_id>", tokens.refresh_token!);
```

## RBAC checks

### React hooks

Mount `HearthProvider` once at the root of your React tree and use hooks
anywhere in the component tree. Each check **verifies the token** before it
reads a claim: the EdDSA signature against the realm JWKS (fetched once, then
cached), plus `exp`, `nbf`, `iat`, `iss` and `aud`. A token that does not verify
holds nothing. The hooks return `boolean`: `false` until the check resolves.
They re-check after every render, and when `onTokenChange` tells of a new token.

```tsx
import { useEffect } from "react";
import {
  createHearth,
  createHearthAuth,
  HearthApiClient,
} from "@hearth-auth/sdk";
import {
  HearthProvider,
  useHasPermission,
  useHasRole,
  useInGroup,
} from "@hearth-auth/sdk/react";

// Initialize once at app startup — handles PKCE, token storage, and silent refresh.
// The access token stays in memory; see /docs/guides/browser-spa-tokens
const apiClient = new HearthApiClient({ baseUrl: "http://127.0.0.1:8420", realmId: "<realm-name>" });
const auth = createHearthAuth(apiClient, {
  clientId:    "<client_id>",
  redirectUri: "http://localhost:3000/callback",
  hearthUrl:   "http://127.0.0.1:8420",
  realmSlug:   "<realm-slug>",
});

const hearth = createHearth({
  baseUrl:   "http://127.0.0.1:8420",
  realmId:   "<realm-name>",
  issuerUrl: "http://127.0.0.1:8420/realms/<realm-slug>", // the realm issuer (`iss`)
  getToken:  () => auth.getAccessToken(),                  // in-memory access token
  onTokenChange: auth.onTokenChange,                       // re-check after login, refresh, logout
});

function App() {
  // After a reload: get a new access token with the stored refresh token
  useEffect(() => {
    auth.restoreSession().catch(() => {
      // Hearth cannot be reached. The session is kept: try again later.
    });
  }, []);

  return (
    <HearthProvider client={hearth}>
      <NavBar />
    </HearthProvider>
  );
}

function NavBar() {
  const canPublish = useHasPermission("docs.publish");
  const isAdmin    = useHasRole("admin");
  const inEng      = useInGroup("engineering");

  return (
    <nav>
      {canPublish && <a href="/publish">Publish</a>}
      {isAdmin    && <a href="/admin">Admin</a>}
      {inEng      && <a href="/internal">Internal tools</a>}
    </nav>
  );
}
```

### Non-React facade

```typescript
import { createHearth, createHearthAuth, HearthApiClient } from "@hearth-auth/sdk";

const apiClient = new HearthApiClient({ baseUrl: "http://127.0.0.1:8420", realmId: "<realm-name>" });
const auth = createHearthAuth(apiClient, {
  clientId:    "<client_id>",
  redirectUri: "http://localhost:3000/callback",
  hearthUrl:   "http://127.0.0.1:8420",
  realmSlug:   "<realm-slug>",
});

const hearth = createHearth({
  baseUrl:   "http://127.0.0.1:8420",
  realmId:   "<realm-name>",
  issuerUrl: "http://127.0.0.1:8420/realms/<realm-slug>",
  getToken:  () => auth.getAccessToken(),
});

if (await hearth.hasPermission("invoices.write")) {
  renderInvoiceForm();
}
```

`hasPermission`, `hasRole`, `inGroup` and `inOrg` return `Promise<boolean>`.
They resolve `false` when `getToken()` returns nothing or the token does not
verify. `getToken` may return the token or a `Promise` of it. `audience`
(default `"hearth"`) sets the `aud` the token must carry; see
[Audience](#audience).

### Browser token storage

`createHearthAuth` keeps the access token in memory. The refresh token, the ID
token and the in-flight PKCE verifier and `state` go to `sessionStorage` by
default, which is scoped to one tab and cleared when it closes. Read them from
the object `createHearthAuth` returns: `auth.getAccessToken()`,
`auth.getRefreshToken()`, `auth.getIdToken()`, `auth.isAuthenticated()` and
`auth.clearTokens()`.

| `AuthConfig` option | Meaning |
|---|---|
| `storage` | `"sessionStorage"` (default), `"localStorage"` (survives the tab closing), `"memory"` (lost on reload; does not survive the login redirect), or your own `{ getItem, setItem, removeItem }` object |
| `storageKeyPrefix` | Prefix of every key the SDK writes. Default `"hearth_"`. Two apps on one origin need different prefixes. |
| `scope` | Scopes that `startLogin()` asks for. Default `"openid profile email"`. |

At creation, `createHearthAuth` removes the `hearth_refresh_token` and
`hearth_id_token` that earlier releases left in `localStorage`; it keeps those of a
live session. See [Browser SPA Token Handling](../browser-spa-tokens.md) for the
trade-offs.

A reload loses the access token, because it is only in memory. Call
`auth.restoreSession()` when your app starts:

```typescript
const signedIn = await auth.restoreSession();
```

It gets a new access token with the stored refresh token and resolves `true`. It
resolves `false` when the user must sign in: no session is stored, Hearth refused it,
or another tab continued it. It rejects when Hearth cannot be reached; the session is
kept, so call it again. Two calls at once, as React's `StrictMode` makes them, send one
request.

`auth.onTokenChange(listener)` calls `listener` after a login, a refresh, a logout and
`clearTokens()`, also when another tab did it. It returns a function that stops it. Give
it to `createHearth`, as above, and the React hooks update by themselves.

If a tab reloads again before an in-flight refresh has finished, two loads can
present the same refresh token; Hearth rotates refresh tokens and rejects the
reused one with `invalid_grant`, so the SDK signs the user out. An ordinary
reload is safe — only reloads quicker than one refresh round-trip collide.

### Live permission check (post-issuance)

The facade checks reflect only claims baked in at token issuance. For
post-issuance accuracy — e.g., after an admin grants a new role — call:

```typescript
const { roles, groups, permissions } = await hearth.client.permissions();
```

This hits `GET /v1/me/permissions` and returns the freshly-resolved RBAC set. The page needs its
origin in the `cors_origins` of the client, like for `/token` and `/userinfo`.

## Verify tokens

Use `HearthClient.verifyToken()` to perform full Ed25519/EdDSA local signature
verification without a network call beyond the initial JWKS fetch:

```typescript
import { HearthClient, TokenExpiredError, TokenInvalidError } from "@hearth-auth/sdk";

const client = new HearthClient({
  issuerUrl: "http://127.0.0.1:8420/realms/<realm-name>",
  // audience: "https://api.example.com", // default "hearth" — see Audience below
});

try {
  const claims = await client.verifyToken(accessToken);
  // claims.subject()        — JWT `sub`, stable user UUID
  // claims.hasRole("admin") — reads `roles` claim (local, no network)
  // claims.hasPermission("docs.write") — reads `permissions` claim
  // claims.inGroup("engineering")      — reads `groups` claim
} catch (err) {
  if (err instanceof TokenExpiredError) {
    // 401 — ask client to refresh
  } else if (err instanceof TokenInvalidError) {
    // 401 — reject the request
  }
}
```

`verifyToken()` caches JWKS keys by `kid` and re-fetches once on a key miss
(transparent key rotation). It never falls back to introspection.

**How verification works.** The SDK has no signature code of its own. It calls
`jose`'s `jwtVerify` over a local JWKS set with `algorithms: ["EdDSA"]`, so `jose`
checks the signature, the algorithm, the `kid` match, `exp`, `nbf`, `iss` and
`aud`. `jose` does not refuse a token whose `iat` is in the future, so the SDK
checks that itself and throws `TokenNotYetValidError`. The clock-skew allowance is
5 s on every time claim (`clockSkewSeconds` widens it). A `kid` still unknown
after the re-fetch throws `TokenInvalidError`; `JWKSFetchError` means the JWKS
endpoint itself failed.

### ID tokens

The SDK does not verify ID tokens. `verifyToken` accepts only access tokens: the header `typ` must be
`at+jwt` (RFC 9068), so it refuses an ID token and a refresh token.
To read who signed in, call the userinfo endpoint with the access token. If you need the
claims of the ID token itself, verify it with an OpenID Connect library: signature, `iss`,
`aud` (your client ID), `exp` and `nonce`.

### Audience

Every access-token verification checks `aud` (RFC 9068 §4); the check cannot
be turned off. The expected audience is the `audience` option, default
`"hearth"` (exported as `DEFAULT_AUDIENCE`): the audience Hearth mints when a
client names no resource. If your API is registered as a protected resource,
set its resource URI:

```typescript
const client = new HearthClient({
  issuerUrl: "https://hearth.example.com/realms/<realm-name>",
  audience: "https://api.example.com",
});
```

The client ID is not the audience: only ID tokens are checked against a client
ID (OIDC Core). An empty `audience` throws `ConfigurationError`. A token whose
`aud` does not contain the expected audience throws `TokenAudienceError`.
`JwksClient` takes the same `audience` option, and `VerifyOptions.audience`
overrides it for one `verify()` call.

:::note[`iss` validation and `issuerUrl`]
`verifyToken()` checks that the token's `iss` claim exactly matches the realm's address. System tokens (admin bootstrap) carry `iss = <baseUrl>`. User/client tokens issued by a realm carry `iss = <baseUrl>/realms/<realm-slug>`. Configure `issuerUrl` to match the issuer your tokens actually contain, or set `expectedMode: "introspection"` to skip local `iss` validation.
:::

## Machine-to-machine (client credentials)

For service-to-service calls where your server acts as its own principal:

```typescript
const client = new HearthClient({
  issuerUrl: "http://127.0.0.1:8420/realms/<realm-name>",
  clientId: "<service-client-id>",
  clientSecret: "<service-client-secret>",
});

const tokens = await client.clientCredentials("read:users");
// tokens.access_token — short-lived M2M JWT
// tokens.expires_in   — seconds until expiry
```

Credentials are sent as `application/x-www-form-urlencoded` body fields. The
token endpoint is discovered from the OIDC discovery document.

## Device authorization flow

For CLI tools or headless servers that need interactive user approval:

```typescript
const resp = await client.startDeviceFlow("openid");
// resp.user_code          — display this to the user (e.g. "WDJB-MJHT")
// resp.verification_uri   — URL the user visits to approve
// resp.verification_uri_complete — the same page with the code filled in, for a QR code
console.log(`Visit ${resp.verification_uri} and enter code: ${resp.user_code}`);

// Poll until the user approves (or the device code expires)
let tokens;
while (true) {
  try {
    tokens = await client.pollDeviceToken(resp.device_code, resp.interval);
    break; // approved
  } catch (err) {
    if (err instanceof TokenExpiredError) {
      throw new Error("device code expired before the user approved");
    }
    throw err;
  }
  await new Promise((r) => setTimeout(r, resp.interval * 1000));
}
```

`pollDeviceToken` handles `authorization_pending` and `slow_down` transparently
and throws `TokenExpiredError` when the device code expires.

## Magic-link (passwordless) initiation

Send a single-use login link to a user's email address:

```typescript
await client.requestMagicLink("user@example.com");
// Always resolves — Hearth returns 202 whether or not the email is registered
// (enumeration resistance). The user clicks the link to complete authentication.

// The sign-in ends in your application instead of on the account page:
const authorizationUrl =
  "https://hearth.example.com/realms/<realm-name>/authorize?client_id=<client-id>&response_type=code";
await client.requestMagicLink("user@example.com", { returnTo: authorizationUrl });
```

HTTP 429 is surfaced as `OAuthFlowError`.

## Server-side (Node.js)

On a Node.js server, `HearthClient` handles the OAuth callback, verifies incoming bearer
tokens, and protects Express and Fastify routes. Create one `HearthClient` per process so the
discovery document and JWKS cache are shared. Requires Node.js 22 or later.

### Login with PKCE on the server

`beginLogin` builds the authorization URL with a fresh PKCE verifier and `state`. Keep both in
your server-side session. On the callback, check `state`, then call `completeLogin`.

```typescript
import express from "express";
import { HearthClient } from "@hearth-auth/sdk";

const app = express();
const client = new HearthClient({
  issuerUrl: "https://hearth.example.com/realms/<realm-name>",
  clientId: process.env.HEARTH_CLIENT_ID,
  clientSecret: process.env.HEARTH_CLIENT_SECRET, // confidential clients only
});

app.get("/login", async (req, res) => {
  const { authorizationUrl, state, codeVerifier } = await client.beginLogin(
    "https://myapp.example.com/callback",
    "openid profile email", // default: "openid"
  );
  req.session.oauth = { state, codeVerifier };
  res.redirect(authorizationUrl);
});

app.get("/callback", async (req, res) => {
  if (!req.session.oauth || req.query.state !== req.session.oauth.state) {
    return res.status(400).send("state mismatch");
  }
  // The user pressed Deny, or the sign-in was refused: there is no code
  if (req.query.error) {
    return res.redirect("/?login=failed");
  }
  const tokens = await client.completeLogin(
    req.query.code as string,
    req.session.oauth.codeVerifier,
    "https://myapp.example.com/callback",
  );
  // tokens.access_token, tokens.expires_in, tokens.refresh_token?, tokens.id_token?
  res.json({ access_token: tokens.access_token });
});
```

`completeLogin(code, verifier, redirectUri)` is the same as
`exchangeCode(code, redirectUri, { codeVerifier })`. Call `exchangeCode` directly when you
built the authorization URL yourself. Both send `client_id` in the form body, plus
`client_secret` when one is configured. A public client leaves `clientSecret` unset and
relies on PKCE.

Refresh tokens with `refreshTokens`. Hearth rotates refresh tokens, so store the new one:

```typescript
const refreshed = await client.refreshTokens(tokens.refresh_token!);
// Pass a second argument to request a narrower scope.
```

:::tip[Where should the access token live?]
If your frontend is a browser SPA, consider the **Backend for Frontend (BFF)** pattern: your
server completes the OAuth callback, keeps the access and refresh tokens server-side, and gives
the browser an `HttpOnly; Secure; SameSite=Strict` session cookie. The browser never sees a
token. See [Browser SPA Token Handling](../browser-spa-tokens.md) for the trade-offs.
:::

### Express and Fastify middleware

`hearthMiddleware` (Express) and `hearthFastifyHook` (Fastify) verify the bearer token on each
request, apply optional scope, role and permission guards, and attach the verified `Claims`
as `hearthClaims`. In `introspection` mode their roles, permissions and groups are the live
ones from the server, not those of the token.

```typescript
import express from "express";
import { HearthClient, hearthMiddleware } from "@hearth-auth/sdk";

const client = new HearthClient({
  issuerUrl: "https://hearth.example.com/realms/<realm-name>",
  audience: "https://api.example.com", // the `aud` this API accepts; default "hearth"
});
const app = express();

// Verify every request in embedded mode (JWKS only, no extra network call)
app.use(hearthMiddleware({ client, mode: "embedded" }));

app.get("/me", (req, res) => {
  res.json({ sub: req.hearthClaims!.subject() });
});

// Require a permission on one route
app.post("/docs", hearthMiddleware({ client, requiredPermission: "docs.write" }), docsHandler);
```

```typescript
import Fastify from "fastify";
import { HearthClient, hearthFastifyHook } from "@hearth-auth/sdk";

const client = new HearthClient({ issuerUrl: "https://hearth.example.com/realms/<realm-name>" });
const app = Fastify();

app.addHook("onRequest", hearthFastifyHook({ client, requiredRole: "editor" }));

app.get("/docs", async (request) => {
  return { sub: request.hearthClaims!.subject() };
});
```

Both take the same options:

| Option | Meaning |
|---|---|
| `client` | The `HearthClient` to verify with. |
| `mode` | `"embedded"`, `"introspection"` or `"decision"`. Default: `client.expectedMode`, then `"embedded"`. |
| `required` | Default `true`. When `false`, a request with no token goes through without claims. A token that is sent must still be valid. Cannot be combined with a guard. |
| `requiredScope` | Checked against the verified JWT in every mode. |
| `requiredRole` | Embedded mode: checked against the verified JWT. Introspection mode: against the live roles. Not available in decision mode. |
| `requiredPermission` | Checked per `mode` (see below). Decision mode needs it. |
| `organizationId`, `resource` | Sent with the decision-mode `POST /oauth/authorize` call. |

Responses:

| Situation | Status |
|---|---|
| No bearer token (with `required`), or the token does not verify (also when `required` is `false`) | 401 |
| `token_type` is `required_action` (even when `required` is `false`) | 401 |
| Introspection mode: the token is no longer active | 401 |
| Missing scope, role or permission; decision mode denied; introspection failed or echoed no mode or another one | 403 |
| The issuer's keys cannot be fetched, so the token was not checked | 503 |

Every 401 carries `WWW-Authenticate: Bearer realm="hearth"`. Bodies are JSON:
`{ "error": "unauthorized" | "forbidden" | "temporarily_unavailable", "error_description": "..." }`. The route handler is
not called on a 401, 403 or 503.

For another framework, call `authenticateRequest(authorizationHeader, options)`. It returns
`{ ok: true, claims }` or `{ ok: false, status, headers, body }` for you to send.

### Permission delivery modes

Hearth delivers permissions in one of three modes, set by `access_token_authorization` on the
registered OAuth client. The SDK never picks the mode from whether the JWT has a
`permissions` claim: set `mode` explicitly.

| Mode | How `requiredPermission` is checked | When to use |
|------|-------------|-------------|
| `embedded` (default) | From the `permissions` claim of the verified JWT. No network call. | Most services |
| `introspection` | From the live `permissions` returned by `POST /introspect`. Needs `clientId` and `clientSecret`. | You want live permissions without a per-permission decision call |
| `decision` | `POST /oauth/authorize` decides; the JWT claim is ignored. Needs a client that names a realm, and `requiredPermission`. Any failure is a denial. | Role changes must take effect at once |

A client that cannot serve the chosen mode makes the middleware factory throw
`ConfigurationError` at startup, not on the first request.

To introspect a token yourself:

```typescript
const client = new HearthClient({
  issuerUrl: "https://hearth.example.com/realms/<realm-name>",
  clientId: "<resource-server-client-id>",
  clientSecret: "<secret>",
  expectedMode: "introspection", // throws AuthorizationModeMismatchError on another echoed mode
});

const result = await client.introspect(rawToken);
if (!result.active) {
  // reject
}
// result.permissions, result.roles, result.groups
```

### UserInfo and live permissions

```typescript
// OIDC claims released by the granted scopes (sub is always present)
const info = await client.userinfo(accessToken);

// Roles, groups and permissions as they are now on the server
const { roles, groups, permissions } = await client.mePermissions(accessToken);
```

Call `client.invalidateCache()` to drop the cached discovery document, JWKS and introspection
client.

### Admin API

`AdminClient` wraps the `/admin/*` endpoints. Use a bearer token that carries the
`hearth.admin` permission, see [Get an admin token for a realm](../api-reference.md#get-an-admin-token-for-a-realm).

```typescript
import { AdminClient } from "@hearth-auth/sdk";

const admin = new AdminClient("https://hearth.example.com", "<realm-id>", adminToken);

const user = await admin.createUser({ email: "alice@example.com", displayName: "Alice" });
const page = await admin.listUsers({ limit: 50 });
// page.items: User[], page.next_cursor: string | null
await admin.deleteUser(user.id);
```

Give a user a role, for the whole realm or (with `org_id`) in one organization:

```typescript
const assignment = await admin.assignUserRole(userId, { role_id: roleId });
const assignments = await admin.listUserRoles(userId); // direct ones, not through a group
await admin.unassignRole(assignment.id);
```

Only a role that was made with `scope_kind: "organization"` or `"any"` (in `createRole`) can be given in one organization. The default
is `realm`; the server answers `400` when the two do not fit.

Organizations and a member's extra organization roles:

```typescript
const org = await admin.createOrganization({ slug: "acme", display_name: "Acme" });
await admin.updateOrganization(org.id, { status: "suspended" });
await admin.addMemberRole(org.id, userId, "billing-admin");
const roles = await admin.listMemberRoles(org.id, userId); // ["billing-admin"]
await admin.removeMemberRole(org.id, userId, "billing-admin");
```

`listOrganizations`, `getOrganization` and `deleteOrganization` complete the set.

Members and invitations of an organization:

```typescript
await admin.addMember(orgId, { user_id: userId, role: "member" }); // at once, without an email
await admin.updateMember(orgId, userId, { role: "admin" }); // owner, admin or member
const members = await admin.listMembers(orgId, { limit: 50 }); // members.items
await admin.removeMember(orgId, userId); // 409 for the last owner

// Hearth sends the link by email and never returns it
const invitation = await admin.createInvitation(orgId, { email: "bob@example.com", role: "member" });
const invitations = await admin.listInvitations(orgId);
await admin.revokeInvitation(orgId, invitation.id);
```

A non-2xx response throws `HearthError` with `status` and `body`.

`AdminClient` is a thin layer over an `openapi-fetch` client typed by
`src/generated/admin/schema.ts`. That file is generated from
`docs/api/openapi.json` (`make sdk-admin-gen`) and committed; CI fails when it is
stale.

## Error handling

Errors raised by the SDK itself extend `HearthSdkError`:

| Error | When |
|---|---|
| `ConfigurationError` | A required setting is missing (`clientId`, `realmId`, a discovery endpoint) or `audience` is empty |
| `DiscoveryError` | The discovery document cannot be fetched or is invalid |
| `JWKSFetchError` | The JWKS cannot be fetched |
| `TokenVerificationError` | Base class of every token failure below |
| `TokenExpiredError`, `TokenNotYetValidError` | `exp` / `nbf` or `iat` outside the clock-skew window |
| `TokenInvalidError` | Bad signature, wrong algorithm, malformed JWT |
| `TokenIssuerError`, `TokenAudienceError` | `iss` mismatch / `aud` does not contain the configured `audience` |
| `IntrospectionError` | The introspection request failed or returned non-JSON |
| `OAuthFlowError` | A token, userinfo, or permissions request failed, or its answer cannot be used (`statusCode`, `errorCode`) |
| `RequiredActionError` | Hearth issues no tokens until the user completes the actions in `requiredActions`, for example `["VERIFY_EMAIL"]`. A magic-link exchange can throw it. A new login leads the user through them. |
| `AuthorizationModeMismatchError` | Introspection echoed a mode other than `expectedMode` |

`AdminClient` and `HearthApiClient` throw `HearthError` on a non-2xx response, with `status`
and `body`. When the server cannot be reached they throw the `TypeError` of `fetch`, with
the reason in its message. The other errors keep the original error in `cause`. Any
JWT-shaped string in an error message is replaced with `[redacted]`.

```typescript
import {
  HearthClient,
  OAuthFlowError,
  TokenExpiredError,
  TokenVerificationError,
} from "@hearth-auth/sdk";

try {
  const claims = await client.verifyToken(accessToken);
  if (claims.tokenType() === "required_action") {
    // Defensive: Hearth issues no required-action token, but refuse one if presented.
    // claims.requiredActions() lists the pending actions.
  }
} catch (err) {
  if (err instanceof TokenExpiredError) {
    // 401 — ask the client to refresh
  } else if (err instanceof TokenVerificationError) {
    // 401 — any other token failure (signature, issuer, audience, ...)
  } else {
    throw err; // JWKSFetchError, DiscoveryError: not the caller's fault
  }
}

try {
  await client.clientCredentials();
} catch (err) {
  if (err instanceof OAuthFlowError) {
    console.error(`OAuth error HTTP ${err.statusCode}: ${err.errorCode}`);
  }
}
```

The middleware in [Server-side (Node.js)](#server-side-nodejs) answers 401 to a
`required_action` token for you.

## Conformance

`sdks/typescript/conformance/run.sh` runs the shared SDK scenarios
(`sdks/conformance/scenarios.yaml`) through this SDK's public API. `make
sdk-conformance` runs it against live servers, next to the other SDKs'
runners, and fails when an SDK gives a different answer.

## Runnable example

A complete Next.js 14 (App Router) example lives at
[`examples/typescript-nextjs/`](https://github.com/hearth-auth/hearth/tree/main/examples/typescript-nextjs).
It covers the full PKCE flow, Edge middleware route protection, and React RBAC
hooks — all runnable with `npm run dev`.

## Next steps

- [Next.js guide](./typescript-nextjs.md) — Edge Runtime middleware, App Router and Pages Router
- [RBAC guide](/docs/rbac) — roles, groups, permissions, and JWT claim structure
- [Admin API guide](/docs/admin-api) — managing users and clients programmatically
- [TypeScript type reference](https://github.com/hearth-auth/hearth/blob/main/sdks/typescript/README.md) — full interface list
