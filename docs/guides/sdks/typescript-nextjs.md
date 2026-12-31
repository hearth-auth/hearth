---
title: Authenticate a Next.js app with Hearth
sidebar_label: Next.js
description: >
  Protect Next.js routes with Hearth tokens using the TypeScript SDK's Next.js helpers.
  Covers Edge Runtime middleware, App Router Route Handlers, Pages Router API routes, and the server-side login flow.
---

# Authenticate a Next.js app with Hearth

This guide is for **Next.js developers** who want to protect routes and API handlers with
Hearth tokens. The `@hearth-auth/sdk` package has two Next.js entry points: one for the Edge
Runtime and one for the Node.js runtime. There is no separate package to install.

:::note[Server side and browser side]
This page covers the server side of a Next.js app. For **client components** —
`HearthProvider` and `useHasPermission` from `@hearth-auth/sdk/react`, and browser PKCE — see the
[TypeScript SDK guide](./typescript.md).
:::

## Install

```bash
npm install @hearth-auth/sdk
# or: yarn add @hearth-auth/sdk  |  pnpm add @hearth-auth/sdk
```

Next.js (14.2.25 or later in the 14 line, or 15.2.3 and later) is an optional peer dependency, needed only for these entry points.

## Which entry point to use

| Context | Import path | Export |
|---------|-------------|------------|
| `middleware.ts` (Edge Runtime) | `@hearth-auth/sdk/nextjs/edge` | `hearthEdgeMiddleware()` |
| App Router Route Handlers | `@hearth-auth/sdk/nextjs` | `getHearthClaims()` |
| Pages Router API routes | `@hearth-auth/sdk/nextjs` | `withHearthAuth()` |

All three verify tokens with a `HearthClient` from `@hearth-auth/sdk`. Create it once at
module scope so the discovery document and JWKS stay cached:

```typescript
// lib/hearth.ts
import { HearthClient } from "@hearth-auth/sdk";

export const hearth = new HearthClient({
  issuerUrl: process.env.HEARTH_ISSUER_URL!,
  audience: process.env.HEARTH_AUDIENCE, // the `aud` this API accepts; default "hearth"
});
```

`HearthClient` reads every endpoint URL, including the JWKS URI, from
`{issuerUrl}/.well-known/openid-configuration`. You do not configure the JWKS URI
or clock skew separately.

Every verification checks the token's `aud`. Leave `audience` unset to accept
`"hearth"`, the audience Hearth mints when a client names no resource. If your
API is registered as a protected resource, set its resource URI (for example
`https://api.example.com`). The client ID is not the audience.

---

## Edge Runtime middleware (`middleware.ts`)

Next.js `middleware.ts` runs on the Edge Runtime. `hearthEdgeMiddleware` uses only `fetch`
and Web Crypto, so it runs there.

```typescript
// middleware.ts
import { NextResponse, type NextRequest } from "next/server";
import { HearthClient } from "@hearth-auth/sdk";
import { hearthEdgeMiddleware } from "@hearth-auth/sdk/nextjs/edge";

const guard = hearthEdgeMiddleware({
  client: new HearthClient({ issuerUrl: process.env.HEARTH_ISSUER_URL! }),
  requiredScope: "api",
});

export async function middleware(request: NextRequest) {
  return (await guard(request)) ?? NextResponse.next();
}

export const config = { matcher: ["/api/:path*"] };
```

The guard resolves to:

- `undefined` — the request may proceed; return `NextResponse.next()`.
- a 401, 403 or 503 JSON `Response` — return it as is.

Create the guard at module scope so the client's caches live as long as the isolate.

### Options

`hearthEdgeMiddleware`, `withHearthAuth` and the Express `hearthMiddleware` take the same
options:

| Option | Meaning |
|---|---|
| `client` | **Required.** The `HearthClient` to verify with. |
| `mode` | `"embedded"`, `"introspection"` or `"decision"`. Default: `client.expectedMode`, then `"embedded"`. |
| `required` | Default `true`. When `false`, a request with no token goes through. A token that is sent must still be valid. |
| `requiredScope` | Answer 403 unless the token's `scope` contains this value. |
| `requiredRole` | Answer 403 unless the token holder has this role: from the `roles` claim in embedded mode, from the live answer in introspection mode. Not available in decision mode. |
| `requiredPermission` | Answer 403 unless the token holder has this permission (checked per `mode`). Decision mode needs it. |
| `organizationId`, `resource` | Sent with the decision-mode `POST /oauth/authorize` call. |

A client that cannot serve the mode makes the factory throw `ConfigurationError` at startup.
See [Permission delivery modes](./typescript.md#permission-delivery-modes) for how each mode
checks `requiredPermission`.

To require a permission on admin routes:

```typescript
// middleware.ts
import { NextResponse, type NextRequest } from "next/server";
import { HearthClient } from "@hearth-auth/sdk";
import { hearthEdgeMiddleware } from "@hearth-auth/sdk/nextjs/edge";

const guard = hearthEdgeMiddleware({
  client: new HearthClient({
    issuerUrl: process.env.HEARTH_ISSUER_URL!,
    audience: process.env.HEARTH_AUDIENCE,
  }),
  requiredPermission: "admin.write",
});

export async function middleware(request: NextRequest) {
  return (await guard(request)) ?? NextResponse.next();
}

export const config = { matcher: ["/admin/:path*"] };
```

---

## App Router Route Handlers

`getHearthClaims(request, client)` runs the same check as the other helpers, in the client's
`expectedMode`, and returns the verified `Claims`. It returns `null` when there is no bearer
token, or the token is not valid or no longer active. When the issuer's keys cannot be fetched
it throws, because the token may be good: do not answer 401 then. In introspection mode the
claims hold the live roles, permissions and groups from the server, not those of the token.

```typescript
// app/api/profile/route.ts
import { NextResponse } from "next/server";
import { getHearthClaims } from "@hearth-auth/sdk/nextjs";
import { hearth } from "@/lib/hearth";

export async function GET(request: Request) {
  const claims = await getHearthClaims(request, hearth);
  if (!claims) {
    return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  }
  return NextResponse.json({ sub: claims.subject(), scopes: claims.scopes() });
}
```

### Checking permissions in a Route Handler

```typescript
// app/api/documents/route.ts
import { NextResponse } from "next/server";
import { getHearthClaims } from "@hearth-auth/sdk/nextjs";
import { hearth } from "@/lib/hearth";

export async function POST(request: Request) {
  const claims = await getHearthClaims(request, hearth);
  if (!claims) {
    return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  }
  if (!claims.hasPermission("docs.write")) {
    return NextResponse.json({ error: "forbidden" }, { status: 403 });
  }
  // handle the request ...
  return NextResponse.json({ created: true });
}
```

`claims.hasPermission` reads the `permissions` claim of the verified JWT in embedded mode, and
the live permissions in introspection mode. In decision mode, pass the permission as a guard
instead. The result is `null` when the server says no:

```typescript
const claims = await getHearthClaims(request, hearth, { requiredPermission: "docs.write" });
```

---

## Pages Router API routes

`withHearthAuth` wraps a Pages Router handler (`pages/api/*.ts`). It verifies the bearer
token, applies the guards in its options, sets `req.hearthClaims`, and calls the handler.

```typescript
// pages/api/documents.ts
import { withHearthAuth } from "@hearth-auth/sdk/nextjs";
import { hearth } from "../../lib/hearth";

export default withHearthAuth(
  (req, res) => {
    // req.hearthClaims is set: the handler runs only after the token verified
    res.json({ sub: req.hearthClaims!.subject() });
  },
  { client: hearth, requiredPermission: "docs.write" },
);
```

`withHearthAuth` answers:

- `401 Unauthorized` (`WWW-Authenticate: Bearer realm="hearth"`) — the token is missing, does
  not verify, or is a `required_action` token.
- `403 Forbidden` — the token verified but `requiredScope`, `requiredRole` or
  `requiredPermission` is not met.
- `503 Service Unavailable` — the issuer's keys cannot be fetched, so the token was not checked.

The handler is not called on any of them.

---

## OAuth login flow (PKCE)

The SDK has no built-in login page. Use `HearthClient.beginLogin` and `completeLogin` in two
Route Handlers. Keep `state` and the PKCE verifier in `HttpOnly` cookies.

:::warning[Store tokens in `HttpOnly` cookies, not `localStorage`]
`localStorage` and `sessionStorage` are readable by any JavaScript on the page. An XSS bug
exposes any token stored there. Use `HttpOnly` cookies or server-side sessions.
:::

```typescript
// lib/hearth-login.ts — a confidential client, used only on the server
import { HearthClient } from "@hearth-auth/sdk";

export const loginClient = new HearthClient({
  issuerUrl: process.env.HEARTH_ISSUER_URL!,
  clientId: process.env.HEARTH_CLIENT_ID!,
  clientSecret: process.env.HEARTH_CLIENT_SECRET!,
});

export const redirectUri = `${process.env.NEXT_PUBLIC_BASE_URL}/api/auth/callback`;
```

```typescript
// app/api/auth/login/route.ts
import { NextResponse } from "next/server";
import { loginClient, redirectUri } from "@/lib/hearth-login";

const cookie = { httpOnly: true, secure: true, sameSite: "lax", path: "/" } as const;

export async function GET() {
  const { authorizationUrl, state, codeVerifier } = await loginClient.beginLogin(
    redirectUri,
    "openid profile email",
  );
  const response = NextResponse.redirect(authorizationUrl);
  response.cookies.set("oauth_state", state, cookie);
  response.cookies.set("code_verifier", codeVerifier, cookie);
  return response;
}
```

```typescript
// app/api/auth/callback/route.ts
import { NextResponse, type NextRequest } from "next/server";
import { loginClient, redirectUri } from "@/lib/hearth-login";

export async function GET(request: NextRequest) {
  const { searchParams } = new URL(request.url);
  const state = request.cookies.get("oauth_state")?.value;
  const verifier = request.cookies.get("code_verifier")?.value;
  if (!state || !verifier || searchParams.get("state") !== state) {
    return NextResponse.json({ error: "state mismatch" }, { status: 400 });
  }
  // The user pressed Deny, or the sign-in was refused: there is no code
  if (searchParams.get("error")) {
    return NextResponse.redirect(new URL("/?login=failed", request.url));
  }
  const tokens = await loginClient.completeLogin(
    searchParams.get("code")!,
    verifier,
    redirectUri,
  );
  const response = NextResponse.redirect(new URL("/dashboard", request.url));
  response.cookies.set("access_token", tokens.access_token, {
    httpOnly: true,
    secure: true,
    sameSite: "lax",
    path: "/",
    maxAge: tokens.expires_in,
  });
  response.cookies.delete("oauth_state");
  response.cookies.delete("code_verifier");
  return response;
}
```

Every cookie here has to be `sameSite: "lax"`, also the one with the access token. The callback is the end of a
chain of redirects that started on Hearth's site. When your app is on another site, the browser does not send a
`strict` cookie on the redirect to `/dashboard`: the first page after the login looks signed out.

Refresh with `loginClient.refreshTokens(refreshToken)`. Hearth rotates refresh tokens, so
store the new one when it is present.

---

## Required-action tokens

Hearth never issues a token to a user with pending required actions (for example email
verification or MFA enrolment). A browser login runs them at `/required-action/{ACTION}`
before any code is issued, and a REST login answers `400 required_actions_pending`. As a
defence, all three helpers refuse a token with `token_type: "required_action"`:
`hearthEdgeMiddleware` and `withHearthAuth` answer 401, and `getHearthClaims` returns `null`.

---

## Environment variables

| Variable | Used in | Description |
|----------|---------|-------------|
| `HEARTH_ISSUER_URL` | All | The realm's address, for example `https://hearth.example.com/realms/<realm-name>` |
| `HEARTH_AUDIENCE` | Token verification | Optional. The `aud` access tokens must carry. Default `hearth`; set your resource URI if the API is a registered protected resource |
| `HEARTH_CLIENT_ID` | Login | OAuth client ID registered in Hearth |
| `HEARTH_CLIENT_SECRET` | Login and callback | Client secret. **Never** prefix it with `NEXT_PUBLIC_` |
| `NEXT_PUBLIC_BASE_URL` | Login and callback | Public base URL, used to build the redirect URI |

---

## Runnable example

A complete Next.js 14 (App Router) example lives at
[`examples/typescript-nextjs/`](https://github.com/hearth-auth/hearth/tree/main/examples/typescript-nextjs).

## Next steps

- [TypeScript SDK guide](./typescript.md) — Express and Fastify middleware, server-side OAuth
  flows, browser PKCE and React hooks
- [Permission delivery modes](./typescript.md#permission-delivery-modes) — embedded,
  introspection and decision modes
- [RBAC guide](/docs/rbac) — roles, groups, permissions, and JWT claim structure
