# Changelog

All notable changes to `@hearth-auth/browser` and `@hearth-auth/node` are documented here.

## [Unreleased]

### Added
- The published package declares its license as `Apache-2.0`.

### Changed
- **The realm is given by its name, and every call goes under the issuer.** `issuerUrl` may be
  the realm issuer Hearth advertises (e.g. `https://hearth.example.com/realms/acme`) or the host
  root with the realm name in `realmId`; discovery, the expected `iss` and every realm call are
  derived from whichever you set, and no request carries an `X-Realm-ID` header. A `realmId` in
  the form of a UUID is refused with `ConfigurationError` at construction (use the realm's name or
  its address), as is a `realmId` that names a different realm than a `/realms/{name}` `issuerUrl`,
  or an `issuerUrl` carrying a query or fragment.
- **BREAKING: `HearthApiClient.admin(accessToken, realmId)` and `new AdminClient(baseUrl, realmId,
  …)` take the realm's UUID.** The admin API addresses a realm by its UUID (`GET /admin/realms`,
  or the realm page of the console), not by the name the main client uses; a name throws
  `ConfigurationError`. `admin()` no longer derives the realm from the main client.
- **The OIDC discovery document's `iss` field is no longer compared at discovery time** — only a
  token's own `iss` is checked, which matches the Go and Python SDKs. (A discovered endpoint must
  still share the issuer's origin and use `https`.)
- **BREAKING: `finishWebAuthnAuthentication` returns `WebAuthnAuthenticationCompleteResponse`**
  with `credential_id`, `user_id` and `sign_count`, as the server answers. It never returned
  tokens.
- **BREAKING: the lowest versions are Node.js 20, and Next.js 14.2.25 or 15.2.3** — token
  verification and PKCE never worked on Node.js 18, which has no global `crypto`. Older
  Next.js releases let a request bypass the middleware.
- **BREAKING: the React bindings moved to `@hearth-auth/sdk/react`** — `HearthProvider`,
  `HearthContext`, `useHasPermission`, `useHasRole`, `useInGroup` and `useInOrg`. The main
  entry point no longer loads React, so it works in a service without React and in Next.js
  server code. Change the import path; nothing else changes.
- **BREAKING: a plaintext `http` URL on a non-loopback host is refused.** `HearthClient`,
  `HearthApiClient`, `AdminClient`, `IntrospectionClient`, `JwksClient` and
  `HearthApiClient.bootstrap` throw `ConfigurationError` unless the configured URL is `https`;
  plaintext `http` is allowed only for a loopback host such as `localhost`, and a non-`http(s)`
  scheme or a URL with no host is also refused. If your backend uses an internal address such as
  `http://hearth:8420`, set the public issuer URL instead.
- **The decision check raises `ConfigurationError` on a `400`.** `authorize()` (decision mode)
  returns `false` only for a real refusal or a network error; a `400` (a malformed request, e.g. a
  misconfigured realm) now throws instead of hiding a setup mistake as a denial.

### Removed
- **BREAKING: session-version tracking**, together with the server feature — the
  `sessionVersions` option, `sessionVersionCacheAge()` and `stop()` of `createHearth`,
  `HearthClient.svSnapshot()` and `svDelta()`, `SessionVersionCache`,
  `SessionVersionRevokedError`, `SessionVersionCacheStaleError` and their types. To see a
  revoked session at once, use introspection or decision mode.

### Fixed
- `pollDeviceToken` accepts an optional `expiresInSeconds` (from `startDeviceFlow().expires_in`)
  and stops with `TokenExpiredError` once it elapses, instead of polling indefinitely when the
  server never approves or expires the code. A non-positive, non-finite or oversized
  `intervalSeconds` is clamped to `[5 s, 300 s]`, so a `0`/`-1` interval no longer busy-loops and a
  huge one no longer overflows the timer and fires at once.
- The React hooks (`useHasPermission`, `useHasRole`, `useInGroup`, `useInOrg`) no longer show a
  stale answer for a moment after their argument changes. When the checked permission, role,
  group or org changes, the hook returns `false` until the new check resolves, instead of
  keeping the previous subject's answer. Public hook signatures are unchanged.

### Security
- The OIDC discovery and JWKS responses are read as a size-capped stream (1 MiB), cancelling the
  body instead of trusting `Content-Length`, so a malfunctioning or hostile metadata endpoint
  cannot exhaust memory (`DiscoveryError` / `JWKSFetchError` when exceeded).
- `clientSecret` is no longer an enumerable property on `HearthClient` or `IntrospectionClient`,
  so it is left out of `JSON.stringify` and `console.log` output while staying readable for the
  token calls that need it.
- Browser auth `handleCallback` now surfaces an OAuth error redirect (`?error=…`) as a thrown
  error instead of attempting a doomed code exchange, and strips `code`, `state` and `error` from
  the address bar after handling, so the authorization code no longer lingers in history,
  bookmarks or the `Referer` of later requests.
- The OIDC discovery document is rejected with `DiscoveryError` when its `issuer` does not equal
  the configured `issuerUrl`, before its `jwks_uri` or `token_endpoint` is used. A misconfigured
  or substituted discovery document can no longer point the client at another issuer's keys or
  endpoints.
- Every discovered endpoint (`jwks_uri`, `authorization_endpoint`, `token_endpoint`,
  `device_authorization_endpoint`, `introspection_endpoint`, `userinfo_endpoint`) must share the
  issuer's origin and use `https`; plaintext `http` is accepted only on a loopback address
  (`localhost` and `127.0.0.1` are treated as one origin). A document that points an endpoint at
  another host, or serves one over plaintext on a public host, is refused with `DiscoveryError`.
- Every outbound request sets `redirect: "error"`, so the SDK refuses to follow an HTTP redirect:
  a 3xx is an error, not a silent hop to another host that would resend the request body (a client
  secret included) or take JWKS keys from there.
- **Breaking: `verifyToken` accepts only access tokens.** A token whose header `typ` is not
  `at+jwt` (RFC 9068) is refused with `TokenInvalidError`, so a refresh token or an ID token never
  works as an access token. Hearth sends this header from v5.0.0; upgrade the server first.
- **`authorize()` sends an empty `organizationId` or `resource`**, and Hearth refuses it. The SDK
  left it out, so the check ran without that limit.
- **`scopes()`, `hasScope()` and `requiredScope` read only the `scope` claim**, not a custom claim
  named `scopes`.
- **Admin calls refuse an id that would change the route** — an empty id, `.` or `..` now
  fails with `ConfigurationError` before a request is sent. The HTTP library resolved it as a
  path step, so the call could reach another object.
- **`hasRole()` and `hasPermission()` read only lists.** A string matched by a part of its text.
- **A DPoP-bound access token is refused** with `401` in every mode, and
  `verifyToken` throws `TokenInvalidError`. The SDK does not check DPoP proofs yet, so it accepted such
  a token from anyone who held it.
- **One token check behind every request helper** — `hearthMiddleware`, `hearthFastifyHook`,
  `withHearthAuth`, `hearthEdgeMiddleware` and `getHearthClaims` give the same answer for the
  same token and mode. `getHearthClaims` now follows the client's `expectedMode` and takes
  guards as a third argument. `requirePermission` checks the token's audience in every
  mode. **BREAKING:** when `token.audience` in `hearth.yaml` is not `hearth`, or your clients
  name a `resource`, set the client's `audience` to that value. In decision mode it now
  returns `false` for a string that is not a JWT, and does not ask Hearth.
- **BREAKING: a token whose header names no `kid` is refused**, as in the other SDKs.
- **`hearthFastifyHook` ends a refused request itself** — the route handler does not run after
  a refusal, also when the app has `onSend` hooks that wait, or the client hangs up early.
  **BREAKING:** the hook takes Fastify's `done` callback as its third argument and returns
  nothing. Pass it to `addHook`. A wrapper that calls it without `done` gets a `TypeError`.
- **BREAKING: a guard that would not hold is refused at setup** — an empty `requiredScope`,
  `requiredRole` or `requiredPermission`, also one that is `undefined` because an environment
  variable is not set, and `required: false` together with a guard, throw `ConfigurationError`.
- **BREAKING: roles follow the mode** — `requiredRole` reads the live roles in introspection
  mode. Decision mode needs `requiredPermission` and refuses `requiredRole` at setup.
- **BREAKING: a token that is sent must be valid**, also with `required: false`.
- **BREAKING: an introspection answer without `mode` is refused**, and only a boolean `true`
  counts as active.
- **BREAKING: `503` when the issuer's keys cannot be fetched**, not `401`, so that a client
  keeps a token that may be good. `getHearthClaims` throws in that case.
- **Access-token audience is always checked** — `HearthClient.verifyToken` and
  `JwksClient.verify` require `aud` to contain the expected audience (RFC 9068 §4):
  the new `audience` option, default `"hearth"` (exported as `DEFAULT_AUDIENCE`), the
  audience Hearth mints when a client names no resource. An API registered as a
  protected resource sets its resource URI. The client ID is not used as the audience.
  `VerifyOptions.audience` overrides it per call; an empty audience throws
  `ConfigurationError`.
- **A token whose `iat` lies in the future is refused** — more than the 5 s clock skew
  ahead throws `TokenNotYetValidError`, as in the other SDKs.
- **`createHearth` predicates verify the token** — `hasPermission`, `hasRole`, `inGroup`
  and `inOrg` check the EdDSA signature against the realm JWKS plus `exp`, `nbf`, `iat`,
  `iss` and `aud` before reading a claim, and resolve `false` for a token that does not
  verify.
- **`createHearthAuth` keeps tokens in `sessionStorage` by default** — the refresh token,
  ID token and PKCE verifier/state go to `sessionStorage`; the access token stays in
  memory. New `AuthConfig.storage` (`"sessionStorage"` | `"localStorage"` | `"memory"` |
  a custom `TokenStorage`) and `AuthConfig.storageKeyPrefix` (default `"hearth_"`). At
  creation the facade removes `hearth_refresh_token` and `hearth_id_token` from
  `localStorage` unless `localStorage` is the configured store.

### Changed
- **BREAKING: `createHearth` predicates are asynchronous** — `hasPermission`, `hasRole`,
  `inGroup` and `inOrg` return `Promise<boolean>`. `getToken` may return a string or a
  Promise. With `sessionVersions` enabled they may reject with
  `SessionVersionRevokedError` or `SessionVersionCacheStaleError`. The React hooks still
  return `boolean`: `false` until the check resolves.
- **BREAKING: `createHearth` requires `issuerUrl`** — the realm issuer (for example
  `https://hearth.example.com/realms/acme`) whose JWKS verifies the token. Optional
  `audience` sets the expected `aud`.
- **BREAKING: browser token getters moved onto the auth object** — the module-level
  `getAccessToken`, `getRefreshToken`, `getIdToken`, `isAuthenticated` and `clearTokens`
  exports are removed; call them on the object `createHearthAuth` returns
  (`auth.getAccessToken()`, ...).
- **`startWebAuthnRegistration` now requires a step-up proof (audit 2026-08-28 §4.18#2)** —
  the server refuses passkey enrolment carried by an access token alone with
  `403 step_up_required`, because a stolen token would otherwise mint a permanent
  credential. The method takes a second `stepUp: StepUpProof` argument: `{ password }`,
  `{ totp_code }`, or `{ assertion }`.

### Removed
- **`admin.createRealm()` and the `CreateRealmParams` type** — realms are
  provisioned via `hearth.yaml` and reconciled at startup, not through the admin
  API. The server returns `405 Method Not Allowed` for `POST /admin/realms`, so
  this method never worked against a real server. Manage realms in `hearth.yaml`
  and restart Hearth to apply changes; read them with `getRealm`/`listRealms`
  (HEA-2171).

### Fixed
- **`completeLogin` refuses an empty code verifier** with `ConfigurationError`, before any request.
- **Junk tokens no longer cause a key download each** — for tokens that name an unknown
  signing key, the client downloads the realm's keys at most once per 10 seconds. Requests that need the keys at the same time share one download.
- **Browser logout ends the Hearth session** — `createHearthAuth` sends the browser to the
  login and logout pages of the realm (`hearthUrl` plus `realmSlug`), whatever address its
  `HearthApiClient` has. With the server root, logout answered `400` and ended nothing.
- **A duplicated tab no longer signs the user out** — tabs that share a session take turns
  to refresh, and share the new tokens and the logout, with `sessionStorage` and
  `localStorage`. A copied tab that did not run while the other one refreshed drops its old
  tokens and needs a new sign-in; the other tab stays signed in. To notice this, the SDK keeps
  a SHA-256 of the newest refresh token in `localStorage`.
- **`createHearthAuth` works where the browser blocks storage**, with `"memory"` or a custom
  store. It threw at creation.
- **`handleCallback` refuses a callback when no login is running.** It accepted one without `state`.
- **`logout()` without an ID token returns to the application.** Hearth answered `400`.
- **A scheduled refresh that fails is tried again**, first after 5 s, then with a growing
  pause of up to 60 s. When Hearth refuses the refresh token (`invalid_grant`), the facade
  drops every token and `isAuthenticated()` turns `false`.
- **`HearthApiClient` and `AdminClient` requests end after 10 s** — new `httpTimeout`
  option (the fourth argument of `AdminClient`). An error page that is not JSON is a
  `HearthError` with a `null` body.
- **Device sign-in works for a client with a secret** — `startDeviceFlow` and `pollDeviceToken`
  send `clientSecret` when it is set. These two and `clientCredentials` throw
  `ConfigurationError` when the client has no credentials, before any request.
- **Introspection accepts every client secret** — the `IntrospectionClient` form-encodes the
  client ID and secret (RFC 6749 §2.3.1). A secret with `+`, `%` or non-ASCII characters
  got `401`.
- **`updateClient` stores the trust level and authorization mode it is given** — the SDK
  sends the words that the route reads. The proto names were stored as `third_party` and
  `embedded`. Both spellings are accepted.
- **JWKS fetch failures throw `JWKSFetchError`** (#635) — a refused connection or a timeout
  surfaced as the raw `fetch` error, a body that is not JSON as a `SyntaxError`, and a
  document without a `keys` array as a `jose` error. `JwksClient.verify()` and
  `HearthClient.verifyToken()` now throw `JWKSFetchError` for each, with the original error
  as its `cause`.

### Changed
- SDK brought into conformance with the [Hearth SDK Common Specification](../../openspec/specs/sdk-support-contract/spec.md).
- All 9 required error types from spec §5 are now exported.
- Full Claims API (spec §4) implemented on verified token objects.
- JWKS caching follows the 5-rule contract from spec §2.
- README updated with installation, quickstart, and troubleshooting sections (spec §10).
