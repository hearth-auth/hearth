# Hearth TypeScript SDK

TypeScript client for the [Hearth](https://github.com/hearth-auth/hearth) identity API.

> **SDK Specification:** This SDK must conform to the [Hearth SDK Common Specification](../../openspec/specs/sdk-support-contract/spec.md).

## Installation

```bash
npm install @hearth-auth/sdk
# or
yarn add @hearth-auth/sdk
# or
pnpm add @hearth-auth/sdk
```

SDK 6.x is for Hearth server 6.x: the major version of the SDK and of the server are the same.

**Node.js:** 22 or later on the server.

**Peer dependencies:** both optional. React (`>=17 <20`) is needed only if you import `@hearth-auth/sdk/react`. Next.js (`14.2.25` or later in the 14 line, or `15.2.3` and later) is needed only if you import `@hearth-auth/sdk/nextjs` or `@hearth-auth/sdk/nextjs/edge`.

| Import path | What it gives you |
|---|---|
| `@hearth-auth/sdk` | `HearthClient`, token verification, OAuth flows, Express/Fastify middleware, admin client, browser auth |
| `@hearth-auth/sdk/react` | `HearthProvider`, `useHasPermission` and the other React hooks |
| `@hearth-auth/sdk/nextjs` | `withHearthAuth` (Pages Router) and `getHearthClaims` (App Router Route Handlers) |
| `@hearth-auth/sdk/nextjs/edge` | `hearthEdgeMiddleware` for `middleware.ts` on the Edge Runtime |

---

## Quick start

```typescript
import { createHearth, HearthClient } from "@hearth-auth/sdk";

// Server-side client: discovery, token verification, OAuth flows
const client = new HearthClient({
  issuerUrl: "https://hearth.example.com/realms/<realm-slug>", // realm issuer (name), or the host root with realmId the name
  clientId: "<client-id>",
  clientSecret: "<client-secret>", // confidential clients only
  realmId: "<realm-name>",
  audience: "https://api.example.com", // expected `aud`; default "hearth"
});

const claims = await client.verifyToken(accessToken); // throws on a bad token
claims.subject();
claims.hasPermission("docs.write");

// RBAC facade — verifies the token, then checks its claims
const hearth = createHearth({
  baseUrl: "https://hearth.example.com",
  realmId: "<realm-name>",
  issuerUrl: "https://hearth.example.com/realms/<realm-slug>",
  getToken: () => currentAccessToken,
});
await hearth.hasPermission("docs.write");
```

Give `clientSecret` only on a server. Everybody can read what is in a web page, so a browser app has no secret and uses PKCE alone; the SDK writes a warning to the console when it finds one there.

`HearthClient` reads every endpoint URL from `{issuerUrl}/.well-known/openid-configuration` on first use and caches it. `httpTimeout` (default 10 000 ms) applies to every request it makes. Call `client.invalidateCache()` to drop the cached discovery document, JWKS and introspection client.

`createHearth` gives you an RBAC facade over the token `getToken()` returns. Each check verifies that token against the realm JWKS (fetched once, then cached) before it reads a claim.

### ID tokens

The SDK does not verify ID tokens. `verifyToken` accepts only access tokens: the header `typ` must be
`at+jwt` (RFC 9068), so it refuses an ID token and a refresh token.
To read who signed in, call the userinfo endpoint with the access token. If you need the
claims of the ID token itself, verify it with an OpenID Connect library: signature, `iss`,
`aud` (your client ID), `exp` and `nonce`.

### Audience

`verifyToken` always checks `aud` (RFC 9068 §4); the check cannot be turned off. The expected audience is the `audience` option, default `"hearth"` (exported as `DEFAULT_AUDIENCE`): the audience Hearth mints when a client names no resource. When `token.audience` is set in `hearth.yaml`, use that value. An API registered as a protected resource sets its resource URI. The client ID is not the audience: only ID tokens are checked against a client ID (OIDC Core). An empty `audience` throws `ConfigurationError`; a token whose `aud` does not contain the expected audience throws `TokenAudienceError`. `JwksClient` takes the same option, and `VerifyOptions.audience` overrides it for one `verify()` call.

---

## Server-side login (authorization code with PKCE)

`beginLogin` builds the authorization URL with a fresh PKCE verifier and `state`. Keep both in your server-side session; on the callback, check `state` and call `completeLogin`.

```typescript
// GET /login
const { authorizationUrl, state, codeVerifier } = await client.beginLogin(
  "https://app.example.com/callback",
  "openid profile email", // default: "openid"
);
session.oauth = { state, codeVerifier };
res.redirect(authorizationUrl);

// GET /callback
const query = new URL(req.url, "https://app.example.com").searchParams;
if (!session.oauth || query.get("state") !== session.oauth.state) throw new Error("state mismatch");
// No code comes back when the user pressed Deny, or the sign-in was refused.
if (query.get("error")) return res.redirect("/?login=failed"); // for example "access_denied"
const tokens = await client.completeLogin(
  query.get("code")!,
  session.oauth.codeVerifier,
  "https://app.example.com/callback",
);
// tokens.access_token, tokens.expires_in, tokens.refresh_token?, tokens.id_token?
```

`completeLogin(code, verifier, redirectUri)` is `exchangeCode(code, redirectUri, { codeVerifier })`. Call `exchangeCode` directly when you built the authorization URL yourself.

A third argument of `beginLogin` takes the login options:

```typescript
await client.beginLogin("https://app.example.com/callback", "openid profile email", {
  organization: "acme", // sign in to this organization (ID or slug); the token then carries it
  prompt: "login", // ask for the credentials again; "none" answers with an error in place of a page
  resource: "https://api.example.com", // the protected resource that the access token is for (its `aud`)
});
```

Both send `client_id` in the form body, plus `client_secret` when one is configured. A public client leaves `clientSecret` unset and relies on PKCE.

### Refreshing tokens

```typescript
const refreshed = await client.refreshTokens(tokens.refresh_token!);
// Store refreshed.refresh_token when present — Hearth rotates refresh tokens.
```

Pass a second argument to request a narrower scope.

### Other grants

| Method | Grant |
|---|---|
| `clientCredentials(scope?)` | Client credentials (RFC 6749 §4.4) |
| `startDeviceFlow(scope?)`, `pollDeviceToken(deviceCode, interval)` | Device authorization (RFC 8628) |
| `requestMagicLink(email)`, `exchangeMagicLink(token)` | Passwordless magic link (needs `realmId`) |

Every token-endpoint failure throws `OAuthFlowError` with `statusCode` and the OAuth `errorCode` (for example `invalid_grant`). A network failure or timeout has `statusCode` 0. When the user has actions to complete, such as verifying the email address, the calls throw `RequiredActionError` with their names in `requiredActions`; a new login leads the user through them.

### Browser apps

A single-page app has no server session to hold the verifier. Use `createHearthAuth`, or build the flow from `generateCodeVerifier`, `generateCodeChallenge` and `buildAuthorizationUrl`.

```typescript
import { createHearthAuth, HearthApiClient } from "@hearth-auth/sdk";

const auth = createHearthAuth(
  new HearthApiClient({ baseUrl: "https://hearth.example.com", realmId: "<realm-name>" }),
  {
    clientId: "<client-id>",
    redirectUri: "https://app.example.com/callback",
    hearthUrl: "https://hearth.example.com",
    realmSlug: "<realm-slug>",
    // storage: "sessionStorage" (default) | "localStorage" | "memory" | { getItem, setItem, removeItem }
    // storageKeyPrefix: "hearth_" (default). Two apps on one origin need different ones
    // scope: "openid profile email" (default)
  },
);

// At each start of the app: continue the session of an earlier page load
const signedIn = await auth.restoreSession();

// The sign-in button. Options: { scope?, organization?, prompt?, resource? }
await auth.startLogin();

// The callback page. Throws when Hearth sent `?error=...`, for example because the user pressed Deny
const query = new URLSearchParams(window.location.search);
await auth.handleCallback(query.get("code") ?? "", query.get("state") ?? "");

auth.getAccessToken(); // also getRefreshToken(), getIdToken(), isAuthenticated(), clearTokens()
```

A reload loses the access token, because it is only in memory. `restoreSession()` gets a new one with the stored refresh token. It resolves `true` when the user is signed in, and `false` when the user must sign in: no session is stored, Hearth refused it, or another tab continued it. It rejects when Hearth cannot be reached; the session is kept, so call it again.

`onTokenChange(listener)` calls `listener` after a login, a refresh, a logout and `clearTokens()`, also when another tab did it, and returns a function that stops it. Pass it to `createHearth` to keep the [React hooks](#react-integration) up to date.

The access token stays in memory. The refresh token, ID token and the PKCE verifier and `state` of a login in flight go to the configured `storage`, `sessionStorage` by default (scoped to one tab, cleared when it closes). `"memory"` does not survive the login redirect. Login and logout go to the realm that `hearthUrl` and `realmSlug` name.

The facade refreshes the access token before it expires, and tries again when that fails. When Hearth refuses the refresh token, it drops every token and `isAuthenticated()` returns `false`. Tabs that share a session (a duplicated tab, or `"localStorage"`) refresh one at a time, and pass the new tokens to each other over a `BroadcastChannel`; `logout()` in one tab ends the session in all of them. A copied tab that did not run while the other one refreshed, for example a suspended one, holds a used token: it drops its tokens without sending them, and needs a new sign-in. To notice this, the SDK keeps a SHA-256 of the newest refresh token in `localStorage`. At creation the facade removes the `hearth_refresh_token` and `hearth_id_token` that earlier releases left in `localStorage`; it keeps those of a live session.

---

## RBAC capabilities

Every predicate verifies the token returned by `getToken()` before it reads a claim: the EdDSA signature against the realm JWKS (fetched from `issuerUrl` once, then cached), plus `exp`, `nbf`, `iat`, `iss` (must equal `issuerUrl`) and `aud` (must contain `audience`, default `"hearth"`). When the token is absent or does not verify, every predicate resolves `false`.

```typescript
const hearth = createHearth({
  baseUrl: "https://hearth.example.com",
  realmId: "<realm-name>",
  issuerUrl: "https://hearth.example.com/realms/<realm-slug>", // required: the realm issuer
  audience: "hearth",                                           // optional; this is the default
  getToken: () => auth.getAccessToken(), // may also return a Promise
});
```

### `hasPermission(permission: string): Promise<boolean>`

Resolves `true` iff the token verifies and its `permissions` claim contains `permission`. Use this for feature gates and API guards.

```typescript
if (await hearth.hasPermission("docs.versions.read")) {
  renderVersionHistory();
}
```

### `hasRole(role: string): Promise<boolean>`

Resolves `true` iff the token verifies and its `roles` claim contains `role`. Useful for UI personalization and coarse-grained access.

```typescript
if (await hearth.hasRole("billing-admin")) {
  renderBillingPanel();
}
```

### `inGroup(group: string): Promise<boolean>`

Resolves `true` iff the token verifies and its `groups` claim contains the group slug.

```typescript
if (await hearth.inGroup("engineering")) {
  renderInternalToolingLink();
}
```

### `inOrg(org: string): Promise<boolean>`

Resolves `true` iff the token verifies and its `oid` claim equals the given org ID.

```typescript
if (await hearth.inOrg("6f1d0c1e-3b9a-4c2e-9d7f-1a2b3c4d5e6f") /* the org's id */) {
  renderAcmeContent();
}
```

### `client.permissions(): Promise<MePermissionsResponse>`

Calls `GET /v1/me/permissions` and returns the **freshly-resolved** RBAC claim set from the server. Unlike the predicates above, this reflects any role/group assignments made since the JWT was issued.

```typescript
const { roles, groups, permissions } = await hearth.client.permissions();
```

Use `client.permissions()` when you need post-issuance accuracy (e.g., after an admin operation). For every other check, prefer the local predicates — once the JWKS is cached they make no network call.

---

## React integration

The provider and the hooks live at `@hearth-auth/sdk/react`. The main entry point does not load React.

```tsx
import { createHearth } from "@hearth-auth/sdk";
import {
  HearthProvider,
  useHasPermission,
  useHasRole,
  useInGroup,
  useInOrg,
} from "@hearth-auth/sdk/react";

// 1. Create the facade once at app startup
const hearth = createHearth({
  baseUrl: "https://hearth.example.com",
  realmId: "<realm-name>",
  issuerUrl: "https://hearth.example.com/realms/<realm-slug>",
  getToken: () => auth.getAccessToken(), // auth = createHearthAuth(...)
  onTokenChange: auth.onTokenChange, // the hooks check again after a login, refresh or logout
});

// 2. Mount the provider at the root of your React tree
function App() {
  return (
    <HearthProvider client={hearth}>
      <Router />
    </HearthProvider>
  );
}

// 3. Use hooks anywhere in the tree — no prop drilling
function NavBar() {
  const canEdit   = useHasPermission("docs.write");
  const isAdmin   = useHasRole("admin");
  const inEng     = useInGroup("engineering");
  const isAcme    = useInOrg("6f1d0c1e-3b9a-4c2e-9d7f-1a2b3c4d5e6f");

  return (
    <nav>
      {canEdit   && <a href="/editor">Editor</a>}
      {isAdmin   && <a href="/admin">Admin</a>}
      {inEng     && <a href="/internal">Internal tools</a>}
      {isAcme    && <a href="/acme">Acme portal</a>}
    </nav>
  );
}
```

The hooks return `boolean`. Each runs the facade's asynchronous check after every render, and when `onTokenChange` tells of a new token, and returns its last result: `false` until the check resolves, and `false` when it rejects. Without `onTokenChange`, a login, restored session or logout shows only when your app renders again. All hooks return `false` when no `HearthProvider` is mounted, making them safe to call in tests without a provider.

---

## UserInfo and live permissions

`userinfo` calls the discovered `userinfo_endpoint`. It returns OIDC claims filtered by the granted scopes: `sub` is always present; `name` needs the `profile` scope; `email` and `email_verified` need `email`.

```typescript
const info = await client.userinfo(accessToken);
// info.sub, info.name?, info.email?, info.email_verified?, plus any other released claim
```

`mePermissions` calls `GET /v1/me/permissions` and returns the user's roles, groups and permissions as they are now on the server, including changes made after the token was issued. It needs `realmId`.

```typescript
const { roles, groups, permissions } = await client.mePermissions(accessToken);
```

---

## JWKS and discovery

```typescript
// The discovery document (cached after the first call)
const discovery = await client.discover();

// Verify an access token: EdDSA signature against the realm JWKS, then exp,
// nbf, iat (not in the future), iss (must equal issuerUrl) and aud (must
// contain `audience`, default "hearth").
const claims = await client.verifyToken(accessToken);
claims.subject();          // sub
claims.scopes();           // scope split into an array
claims.requiredActions();  // required_actions, [] when absent
claims.raw();              // the whole payload, frozen
```

The JWKS is cached; on an unknown `kid` it is fetched again once before the token is refused. `client.jwksClient()` returns the underlying `JwksClient` if you need it directly.

---

## Admin API

`AdminClient` wraps the `/admin/*` endpoints. Construct it with a bearer token that carries the `hearth.admin` permission. Empty arguments throw `ConfigurationError`.

```typescript
import { AdminClient } from "@hearth-auth/sdk";

const admin = new AdminClient("https://hearth.example.com", "<realm-uuid>", accessToken); // admin needs the realm UUID, not its name
```

Every list method takes `{ limit?, cursor? }` and returns `{ items, next_cursor }`. Pass `next_cursor` back as `cursor` until it is `null`. Every non-2xx response throws `HearthError` with `status` and `body` (parsed JSON, or the raw text when the body is not JSON).

### Users

```typescript
// Create a user
const user = await admin.createUser({
  email: "alice@example.com",
  displayName: "Alice",
});

// List users (paginated)
const page = await admin.listUsers({ limit: 50 });
// page.items: User[], page.next_cursor: string | null

// Get a user by ID
const same = await admin.getUser("<user-id>");

// Update a user
const updated = await admin.updateUser("<user-id>", {
  displayName: "Alice Smith",
  status: "USER_STATUS_ACTIVE", // the proto enum name; "active" is refused
});

// Delete a user
await admin.deleteUser("<user-id>");
```

### Realms

```typescript
// Realms are provisioned via hearth.yaml, not the admin API — there is no
// createRealm() or updateRealm() (the server returns 405).

// List realms (paginated)
const page = await admin.listRealms({ limit: 20 });

// Get a realm by ID
const realm = await admin.getRealm("<realm-id>");

// Delete a realm (cascades users, sessions, clients, assignments)
await admin.deleteRealm("<realm-id>");
```

### Clients, roles and groups

`createClient`, `getClient`, `updateClient`, `regenerateClientSecret`, `deleteClient`, `listClients`, and the same create/get/update/delete/list set for roles and groups.

### Roles of a user

```typescript
// Give a user a role, for the whole realm or (with org_id) in one organization
const assignment = await admin.assignUserRole("<user-id>", { role_id: "<role-id>" });
const assignments = await admin.listUserRoles("<user-id>"); // RoleAssignment[]
await admin.unassignRole(assignment.id);
```

Only a role that was made with `scope_kind: "organization"` or `"any"` (in `createRole`) can be given in one organization. The default
is `realm`; the server answers `400` when the two do not fit.

### Organizations

```typescript
// Create an organization (slug is immutable after creation)
const org = await admin.createOrganization({
  slug: "acme",
  display_name: "Acme Corp",
  mfa_required: true, // members need MFA even where the realm does not
});

// List, get, update, delete
const page = await admin.listOrganizations({ limit: 50 });
const same = await admin.getOrganization(org.id);
await admin.updateOrganization(org.id, { status: "suspended" });
await admin.deleteOrganization(org.id);

// Members: add at once, or invite by email (Hearth sends the link and never returns it)
await admin.addMember(org.id, { user_id: "<user-id>", role: "member" });
await admin.updateMember(org.id, "<user-id>", { role: "admin" });
const members = await admin.listMembers(org.id);
const invitation = await admin.createInvitation(org.id, { email: "bob@example.com", role: "member" });
await admin.revokeInvitation(org.id, invitation.id);
await admin.removeMember(org.id, "<user-id>"); // 409 for the last owner

// Extra org roles of one member (the user must already be a member)
await admin.addMemberRole(org.id, "<user-id>", "billing");
const roles = await admin.listMemberRoles(org.id, "<user-id>"); // ["billing"]
await admin.removeMemberRole(org.id, "<user-id>", "billing");
```

`Organization`, `CreateOrganizationParams` and `UpdateOrganizationParams` are exported types.

### Generated client

Routes and path parameters come from a client generated from Hearth's OpenAPI document (`src/generated/admin/schema.ts`, by `openapi-typescript`, called through `openapi-fetch`). Regenerate it with `make sdk-admin-gen` from the repository root; never edit it by hand.

---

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
| `AuthorizationModeMismatchError` | Introspection echoed a mode other than `expectedMode` |
| `RequiredActionError` | Hearth issues no tokens until the user completes the actions in `requiredActions`, for example `["VERIFY_EMAIL"]`. A magic-link exchange can throw it |

Any JWT-shaped string in an error message is replaced with `[redacted]`, so logging an error does not log a token.

An error behind a network or parse failure has the original error in `cause`, and its message names the reason, for example `connect ECONNREFUSED 127.0.0.1:8420` or `self-signed certificate`.

`AdminClient` and `HearthApiClient` throw `HearthError` on a non-2xx response: `status` is the HTTP status code, `body` the parsed JSON (or raw text). When the server cannot be reached they throw the `TypeError` of `fetch`, with the reason in its message.

```typescript
import { HearthError, OAuthFlowError, TokenVerificationError } from "@hearth-auth/sdk";

try {
  await client.verifyToken(token);
} catch (err) {
  if (err instanceof TokenVerificationError) return res.status(401).end();
  throw err;
}
```

---

## Dev bootstrap (development only)

The bootstrap endpoint creates a realm, admin user, session, assigns the `realm.admin` role, and returns tokens. It is available only when Hearth is running with `--dev`. In production, it returns 404.

```typescript
import { AdminClient, HearthApiClient } from "@hearth-auth/sdk";

const { realm_id, user_id, access_token, refresh_token } =
  await HearthApiClient.bootstrap("http://127.0.0.1:8420");

// Use realm_id and access_token to make subsequent requests
const admin = new AdminClient("http://127.0.0.1:8420", realm_id, access_token);
```

---

## Type reference

```typescript
// HearthClientConfig — constructor argument for HearthClient
interface HearthClientConfig {
  issuerUrl: string;            // e.g. "https://hearth.example.com/realms/<realm-slug>"; endpoints are discovered from it
  clientId?: string;            // needed for login flows, introspection
  audience?: string;            // expected `aud` on verifyToken; default "hearth"; always checked
  clientSecret?: string;        // confidential clients only; never in a web page
  realmId?: string;             // the realm's name (a UUID is refused), when issuerUrl is the server root; needed by authorize, mePermissions, magic link
  httpTimeout?: number;         // ms, default 10 000
  jwksTtl?: number;             // ms, default 5 minutes
  introspectionEndpoint?: string;
  expectedMode?: "embedded" | "introspection" | "decision";
}

// HearthOptions — argument to createHearth()
interface HearthOptions {
  baseUrl: string;
  realmId: string;
  issuerUrl: string;            // the realm issuer, e.g. "https://hearth.example.com/realms/acme"
  audience?: string;            // expected `aud`; default "hearth"
  // called on every predicate check
  getToken: () => string | null | undefined | Promise<string | null | undefined>;
  onTokenChange?: (listener: () => void) => () => void; // lets the React hooks check again
}

// HearthFacade — returned by createHearth(); each predicate verifies the token first
interface HearthFacade {
  hasPermission(permission: string): Promise<boolean>;
  hasRole(role: string): Promise<boolean>;
  inGroup(group: string): Promise<boolean>;
  inOrg(org: string): Promise<boolean>;
  client: { permissions(): Promise<MePermissionsResponse> };
  onTokenChange?: (listener: () => void) => () => void;
}

// LoginOptions — for beginLogin(), startLogin() and buildAuthorizationUrl()
interface LoginOptions {
  organization?: string;        // ID or slug
  prompt?: string;              // "login" | "consent" | "none"
  resource?: string;            // URI of a protected resource; becomes the token's `aud`
}

// AuthConfig — second argument to createHearthAuth(client, config)
interface AuthConfig {
  clientId: string;
  redirectUri: string;
  hearthUrl: string;            // e.g. "https://hearth.example.com"
  realmSlug: string;            // e.g. "acme"
  storage?: "sessionStorage" | "localStorage" | "memory" | TokenStorage; // default "sessionStorage"
  storageKeyPrefix?: string;    // default "hearth_"
  scope?: string;               // default "openid profile email"
}

// HearthBrowserAuth — returned by createHearthAuth()
interface HearthBrowserAuth {
  startLogin(opts?: LoginOptions & { scope?: string }): Promise<void>; // also as a click handler
  handleCallback(code: string, state: string): Promise<void>;
  restoreSession(): Promise<boolean>;                // at each start of the app
  onTokenChange(listener: () => void): () => void;   // returns a function that stops it
  refreshAccessToken(): Promise<void>;
  logout(): Promise<void>;
  getAccessToken(): string | null; // held in memory
  getRefreshToken(): string | null;
  getIdToken(): string | null;
  isAuthenticated(): boolean;
  clearTokens(): void;
}

// AuthorizeParams
interface AuthorizeParams {
  clientId: string;
  redirectUri: string;
  scope: string;
  state: string;
  userId: string;
  responseType?: string;       // default: "code"
  codeChallenge?: string;      // S256 challenge; required for PKCE
  codeChallengeMethod?: string; // "S256"
  nonce?: string;              // echoed in the ID token
}

// TokenExchangeParams
interface TokenExchangeParams {
  clientId: string;
  code: string;
  redirectUri: string;
  codeVerifier?: string; // required when codeChallenge was sent on authorize
}

// TokenResponse
interface TokenResponse {
  access_token: string;
  token_type: string;      // "Bearer"
  expires_in: number;      // seconds
  refresh_token?: string;  // absent for client credentials
  id_token?: string;       // present when `openid` was granted
  scope?: string;
}

// LoginBeginResult — returned by beginLogin()
interface LoginBeginResult {
  authorizationUrl: string;
  state: string;
  codeVerifier: string;
}

// UserInfoResponse
interface UserInfoResponse {
  sub: string;
  name?: string;
  email?: string;
  email_verified?: boolean;
  preferred_username?: string;
  [claim: string]: unknown;
}

// MePermissionsResponse — from GET /v1/me/permissions
interface MePermissionsResponse {
  roles: string[];
  groups: string[];
  permissions: string[];
  scope: string;
}

// User
interface User {
  id: string;
  email: string;
  display_name: string;
  status: string;
  created_at?: number; // microseconds since the Unix epoch
  updated_at?: number; // microseconds
}

// Realm
interface Realm {
  id: string;
  name: string;
  status: string;
  config: Record<string, unknown> | null;
  created_at?: number; // microseconds since the Unix epoch
  updated_at?: number; // microseconds
}

// OAuthClient — returned by registerClient()
interface OAuthClient {
  client_id: string;
  client_name: string;
  redirect_uris: string[];
  grant_types: string[];
  created_at?: number; // microseconds since the Unix epoch
}

// PageResponse<T> — paginated list
interface PageResponse<T> {
  items: T[];
  next_cursor: string | null; // pass as cursor on the next request, or null if last page
}

// HearthError
declare class HearthError extends Error {
  status: number;   // HTTP status code
  body: unknown;    // parsed JSON error body
}
```


## Troubleshooting

**`DiscoveryError`** — verify `issuerUrl` is reachable and returns a valid `/.well-known/openid-configuration`.

**`JWKSFetchError`** — check network connectivity to the JWKS endpoint. The SDK retries once on a cache miss before returning this error.

**`TokenExpiredError`** — the token's `exp` claim is in the past. Refresh the token or re-authenticate.

**`TokenInvalidError`** — JWT signature does not match any key in the JWKS. If the server recently rotated keys the SDK will re-fetch once automatically; persistent failures indicate a key mismatch.

**`TokenAudienceError`** — the token's `aud` claim does not contain the configured `audience` (default `"hearth"`). Set `audience` to the resource URI the token was issued for; the client ID is not the audience.

**`AuthorizationModeMismatchError`** — the server echoed an `access_token_authorization` mode
that differs from the SDK's `expectedMode` config or the `mode` passed to `requirePermission`.
Verify the `OAuthClient` admin setting matches the resource server's SDK configuration.

**`RequiredActionError`** — the user has actions to complete before Hearth gives out a token. Start a new login: Hearth shows their pages during it.

See [openspec/specs/sdk-support-contract/spec.md](../../openspec/specs/sdk-support-contract/spec.md) Section 5 for the full error taxonomy.

---

## Permission delivery modes (HEA-922/923)

Hearth supports three modes for delivering RBAC data to resource servers. Pick one when
registering the OAuth client; the SDK validates you stay consistent.

### Embedded (default)

RBAC claims (`permissions`, `roles`, `groups`) are embedded in the JWT at issuance. The
checker verifies the token first — EdDSA signature against the realm's JWKS, plus `exp`,
`nbf`, `iat`, `iss` and `aud` — and only then reads the claim. The JWKS
is cached, so after the first request there is no network traffic per check.

A token that does not verify returns `false`; the checker never trusts an unverified
payload.

```typescript
import { HearthClient, requirePermission } from "@hearth-auth/sdk";

const client = new HearthClient({
  issuerUrl: "https://auth.example.com/realms/<realm-name>",
  audience: "https://api.example.com", // expected `aud`; default "hearth"
});

const check = requirePermission("docs.write", { mode: "embedded", client });

// Verifies the token, then reads its permissions claim.
const allowed = await check(accessToken);
```

> **Security note.** Before v1.1 this checker called `decodeJwt` and trusted whatever the
> payload said, so an `alg: none` token carrying `permissions: ["admin.write"]` was
> accepted. If you pinned an older version, upgrade.

### Decision (per-request server check)

JWT carries only identity claims. The SDK calls `POST /oauth/authorize` on every check.
Fail-closed: any network or server error returns `false`.

```typescript
import { HearthClient, requirePermission } from "@hearth-auth/sdk";

const client = new HearthClient({
  issuerUrl: "https://auth.example.com/realms/<realm-name>",
});

// Low-level: call authorize() directly
const allowed = await client.authorize(accessToken, "docs.write");

// Middleware factory
const check = requirePermission("docs.write", { mode: "decision", client });
const allowed2 = await check(accessToken);
```

### Introspection (live RBAC via /introspect)

JWT carries only identity claims. The SDK calls `POST /introspect` and reads live RBAC from
the response. Throws `AuthorizationModeMismatchError` when the server echoes no mode, or one that
differs from what the middleware expects.

```typescript
import { HearthClient, requirePermission } from "@hearth-auth/sdk";

const client = new HearthClient({
  issuerUrl: "https://auth.example.com/realms/<realm-name>",
  clientId: "<client-id>",
  clientSecret: "<client-secret>",
  // optional: validate the server echoes the expected mode
  expectedMode: "introspection",
});

const check = requirePermission("docs.write", { mode: "introspection", client });
const allowed = await check(accessToken);
```

> **Design constraint**: the SDK MUST NOT silently fall back from one mode to another based on
> whether `permissions` is present in the JWT. The `mode` must always be set explicitly.
> Absence of a `permissions` claim in `embedded` mode means the user has no permissions, not
> that the SDK should try a network call.

---

## Server middleware (Express and Fastify)

`hearthMiddleware` and `hearthFastifyHook` verify the bearer token on each request, apply optional scope, role and permission guards, and attach the verified `Claims`. Both take the same options:

| Option | Meaning |
|---|---|
| `client` | The `HearthClient` to verify with. Create one per process so the JWKS cache is shared. |
| `mode` | `"embedded"`, `"introspection"` or `"decision"`. Default: `client.expectedMode`, then `"embedded"`. |
| `required` | Default `true`. When `false`, a request with no token goes through without claims. A token that is sent must still be valid. Cannot be combined with a guard. |
| `requiredScope` | Checked against the verified JWT in every mode. |
| `requiredRole` | Embedded mode: checked against the verified JWT. Introspection mode: against the live roles. Not available in decision mode. |
| `requiredPermission` | Checked per `mode` (see below). Decision mode needs it. |
| `organizationId`, `resource` | Sent with the decision-mode `POST /oauth/authorize` call. |

```typescript
import express from "express";
import { HearthClient, hearthMiddleware } from "@hearth-auth/sdk";

const client = new HearthClient({ issuerUrl: "https://hearth.example.com/realms/<realm-name>" });
const app = express();

app.get("/docs", hearthMiddleware({ client, requiredPermission: "docs.read" }), (req, res) => {
  res.json({ sub: req.hearthClaims!.subject() });
});
```

```typescript
import Fastify from "fastify";
import { hearthFastifyHook } from "@hearth-auth/sdk";

const app = Fastify();
app.addHook("onRequest", hearthFastifyHook({ client, requiredRole: "editor" }));
// request.hearthClaims is set in route handlers
```

Responses:

| Situation | Status |
|---|---|
| No bearer token (with `required`), or the token does not verify (also when `required` is `false`) | 401 |
| `token_type` is `required_action` (even when `required` is `false`) | 401 |
| Introspection mode: the token is no longer active | 401 |
| Missing scope, role or permission; decision mode denied; introspection failed or echoed no mode or another one | 403 |
| The issuer's keys cannot be fetched, so the token was not checked | 503 |

Every 401 carries `WWW-Authenticate: Bearer realm="hearth"`. Bodies are JSON: `{ "error": "unauthorized" | "forbidden" | "temporarily_unavailable", "error_description": "..." }`.

How `requiredPermission` is checked:

- **embedded** — from the `permissions` claim of the verified JWT. No network call. A token without the claim has no permissions; the middleware never falls back to another mode.
- **introspection** — from the live `permissions` returned by `POST /introspect`. Needs `clientId` and `clientSecret` on the client. `hearthClaims` then holds the live roles, permissions and groups in place of those of the token.
- **decision** — `POST /oauth/authorize` decides; the JWT claim is ignored. Needs `realmId` on the client and `requiredPermission` on the route.

A client that cannot serve the mode makes the factory throw `ConfigurationError` at startup, not on the first request.

For another framework, call `authenticateRequest(authorizationHeader, options)`. It returns `{ ok: true, claims }` or `{ ok: false, status, headers, body }` for you to send.

---

## Next.js

### Pages Router API routes

```typescript
// pages/api/profile.ts
import { withHearthAuth } from "@hearth-auth/sdk/nextjs";
import { hearth } from "../../lib/hearth"; // a module-scope HearthClient

export default withHearthAuth(
  (req, res) => {
    res.json({ sub: req.hearthClaims!.subject() });
  },
  { client: hearth, requiredPermission: "profile.read" },
);
```

`withHearthAuth` takes the same options as `hearthMiddleware`. On a 401, 403 or 503 the handler is not called.

### App Router Route Handlers

```typescript
// app/api/profile/route.ts
import { NextResponse } from "next/server";
import { getHearthClaims } from "@hearth-auth/sdk/nextjs";
import { hearth } from "@/lib/hearth";

export async function GET(request: Request) {
  const claims = await getHearthClaims(request, hearth);
  if (!claims) return NextResponse.json({ error: "unauthorized" }, { status: 401 });
  return NextResponse.json({ sub: claims.subject() });
}
```

`getHearthClaims` runs the same check as `withHearthAuth`, in the client's `expectedMode`. It returns `null` when there is no bearer token, or the token is not valid or no longer active. When the issuer's keys cannot be fetched it throws, because the token may be good. A third argument takes the guards; decision mode needs one: `getHearthClaims(request, hearth, { requiredPermission: "docs.write" })`.

### `middleware.ts` (Edge Runtime)

```typescript
// middleware.ts
import { NextResponse, type NextRequest } from "next/server";
import { HearthClient } from "@hearth-auth/sdk";
import { hearthEdgeMiddleware } from "@hearth-auth/sdk/nextjs/edge";

const guard = hearthEdgeMiddleware({
  // HEARTH_ISSUER_URL is the realm's address: https://<host>/realms/<realm>
  client: new HearthClient({ issuerUrl: process.env.HEARTH_ISSUER_URL! }),
  requiredScope: "api",
});

export async function middleware(request: NextRequest) {
  return (await guard(request)) ?? NextResponse.next();
}

export const config = { matcher: ["/api/:path*"] };
```

The guard resolves to `undefined` when the request may proceed, or to a 401, 403 or 503 JSON `Response`. It uses only `fetch` and Web Crypto, so it runs on the Edge Runtime. Create it at module scope so the discovery document and JWKS stay cached for the life of the isolate.

---

## Agent Authentication (M5)

Hearth supports AI agent identity and authorization via a set of REST endpoints and OAuth extensions. Enable with `agent_auth.capabilities.identity = true` (plus `advanced = true` for AATs and transaction tokens) in your `hearth.yaml`.

The SDK has no methods for these routes. An agent can make AATs and transaction tokens with its own token, and then leaves out its ID. The samples below use an administrator's token, with this helper:

```typescript
/** Send `body` as JSON with an admin bearer token, and return the decoded answer. */
async function post(path: string, body: unknown) {
  const resp = await fetch(`${baseUrl}${path}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${adminToken}`,
      "X-Realm-ID": realmId,
    },
    body: JSON.stringify(body),
  });
  if (!resp.ok) throw new Error(`${path}: HTTP ${resp.status}`);
  return resp.json();
}
```

### Agent CRUD + sign-in

The answer carries the agent's login once; the agent then signs in at the token endpoint as any
confidential client does.

```typescript
const agent = await post("/v1/agents", {
  display_name: "my-agent",
  owner_type: "user",
  owner_id: ownerUserId,
  scopes: ["docs:read"],
});

const signedIn = await fetch(`${baseUrl}/realms/${realmName}/token`, {
  method: "POST",
  body: new URLSearchParams({
    grant_type: "client_credentials",
    scope: "docs:read",
    client_id: agent.login.client_id,
    client_secret: agent.login.client_secret,
  }),
});
const { access_token } = await signedIn.json();
```

The realm must declare each scope (`docs:read` here, under `scopes` in `hearth.yaml`); an unknown
scope is refused. On its own, an agent gets only the scopes that its login lists. `POST /v1/agents/{id}/login/secret`
issues a new secret and ends the old one.

### DPoP-bound tokens (RFC 9449)

> The SDK does not check DPoP proofs. It therefore refuses a DPoP-bound access token (one with a `cnf` claim) with `401`, in every mode, and `verifyToken` throws `TokenInvalidError`. An API that uses this SDK cannot be called with a bound token; Hearth's own endpoints check the proof.
>
> A direct `introspect()` call does not refuse it: Hearth answers `active: true`, and the answer does not say that the token is bound. Code that makes this call must refuse a token with a `cnf` claim itself.

A bound access token is only good together with a proof signed by its EC key. To request one:

```typescript
import { generateKeyPairSync, sign, createHash, randomUUID } from "node:crypto";

const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
const pub = publicKey.export({ format: "jwk" });

// JWK thumbprint per RFC 7638 (lex-sorted required members)
const canonical = JSON.stringify({ crv: pub.crv, kty: pub.kty, x: pub.x, y: pub.y });
const thumbprint = createHash("sha256").update(canonical).digest("base64url");

function makeDPopProof(htm: string, htu: string, nonce?: string): string {
  const header = { alg: "ES256", jwk: { crv: "P-256", kty: "EC", x: pub.x, y: pub.y }, typ: "dpop+jwt" };
  const claims: Record<string, unknown> = {
    htm, htu, iat: Math.floor(Date.now() / 1000), jti: randomUUID(),
  };
  if (nonce) claims.nonce = nonce;
  const b64u = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");
  const input = `${b64u(header)}.${b64u(claims)}`;
  const sig = sign("SHA256", Buffer.from(input), { key: privateKey, dsaEncoding: "ieee-p1363" });
  return `${input}.${sig.toString("base64url")}`;
}

// 1st request — server always returns DPoP-Nonce
const resp1 = await fetch(tokenUrl, { method: "POST", headers: { DPoP: makeDPopProof("POST", tokenUrl) }, body });
const nonce = resp1.headers.get("dpop-nonce")!;

// 2nd request — include nonce; receive AT with cnf.jkt binding
const resp2 = await fetch(tokenUrl, { method: "POST", headers: { DPoP: makeDPopProof("POST", tokenUrl, nonce) }, body });
const { access_token } = await resp2.json();
// Decoded AT claims will contain: cnf: { jkt: "<thumbprint>" }
```

### RFC 8693 Token Exchange (OBO / act chain)

The application that the subject token was issued to must list the agent ID in
`token_exchange_clients`. The new token holds the user's tool permissions for its scopes, nothing else.

```typescript
const body = new URLSearchParams({
  grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
  subject_token: subjectToken,
  subject_token_type: "urn:ietf:params:oauth:token-type:access_token",
  requested_token_type: "urn:ietf:params:oauth:token-type:access_token",
  scope: "docs:read", // at most the subject token's scope
  client_id: agent.login.client_id,
  client_secret: agent.login.client_secret,
});
const resp = await fetch(`${baseUrl}/realms/${realmName}/token`, { method: "POST", body });
const { access_token } = await resp.json();
// Exchanged token contains: act: { sub: "<actor-client-id>" }  (RFC 8693 §4.1)
```

### Attenuating Authorization Tokens — AATs (Phase D)

```typescript
// Issue a root AAT for an agent
const rootAat = await post("/v1/aats", {
  agent_id: agent.id,
  tools: [
    { tool: "read_docs", actions: ["read"] },
    { tool: "search_files", actions: ["read"] },
  ],
  scope: [],
  expires_in_secs: 3600,
});

// Derive a child AAT with narrowed scope (child tools ⊆ parent tools)
const childAat = await post("/v1/aats/derive", {
  parent_aat: rootAat.aat,
  tools: [{ tool: "read_docs", actions: ["read"] }],
  scope: [],
  expires_in_secs: 300,
});
```

### Transaction tokens (single-use A2A, 60s TTL)

```typescript
// Issue a single-use transaction token binding agent-a → agent-b
const txn = await post("/v1/transaction-tokens", {
  requesting_agent_id: agent.id,
  target_agent_id: targetAgent.id,
  txn_id: `txn-${crypto.randomUUID()}`,
});

// Consume (single-use — second call returns 409)
await post("/v1/transaction-tokens/consume", {
  token: txn.token,
});
```

### Draft-standard tracking

The following IETF drafts underpin the agent-auth surface. The designated owner for re-checking draft advancement is **[@therecluse26](https://github.com/therecluse26)** (CTO). When a draft advances to RFC or a new revision ships, open an issue in the Hearth repository.

| Draft | Hearth feature | Check when |
|-------|----------------|-----------|
| `draft-oauth-ai-agents-on-behalf-of-user-02` | Delegation through token exchange, `act` claim | New revision or RFC publication |
| `draft-niyikiza-oauth-attenuating-agent-tokens` | AAT engine (`/v1/aats`) | New revision or RFC publication |
| `draft-oauth-transaction-tokens-for-agents` | Transaction tokens (`/v1/transaction-tokens`) | New revision or RFC publication |
| `draft-prakash-aip` | Agent identity model, Agent Card | New revision or RFC publication |
