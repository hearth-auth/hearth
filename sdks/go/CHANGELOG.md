# Changelog

All notable changes to `hearth-go` are documented here.

## [Unreleased]

### Security
- The discovery and JWKS responses are read with a 1 MiB cap, so a malfunctioning or hostile
  endpoint cannot exhaust client memory (`*DiscoveryError` / `*JWKSFetchError` when exceeded).
- Every discovered endpoint must share the client base URL's origin and use `https`; plaintext
  `http` is accepted only on a loopback address (`localhost` and `127.0.0.1` are treated as one
  origin). A discovery document that points the token, JWKS or another endpoint at a different
  host, or serves one over plaintext on a public host, is refused with `*DiscoveryError`.
- The discovery document's `issuer` must equal the configured issuer (RFC 8414 §3.3), ignoring one
  trailing slash. A document whose `issuer` differs, or that omits it, is refused with a
  `*DiscoveryError` that names both values; set the public issuer URL so they agree.
- The client refuses to follow HTTP redirects on every call to Hearth: a 3xx response is an
  error, not a silent hop to another host that would resend the request body (a client secret
  included) or take JWKS keys from there. A caller-supplied `*http.Client` is copied, not
  mutated. A trailing slash on the base URL is trimmed, so discovery no longer relies on a
  redirect to the clean path.
- **Breaking: plaintext `http` to a non-loopback host is refused.** Every request, and the login
  URL `BeginLogin` builds, now requires `https` unless the host is loopback
  (`localhost`/`127.0.0.1`); otherwise the call fails with `*ConfigurationError`. If your backend
  uses an internal address such as `http://hearth:8420`, set the public issuer URL instead.
- An empty organization on a permission check no longer fails open. A `CheckPermissionRequest`
  with an empty `OrganizationID` was sent with no `organization_id`, so Hearth answered for no
  organization (an unscoped decision) instead of refusing it. The field is now a `*string`
  (see Changed): `nil` is unscoped, and an explicit empty organization is sent and refused.
- **Breaking: `VerifyToken` accepts only access tokens.** A token whose header `typ` is not
  `at+jwt` (RFC 9068) is refused with `*TokenInvalidError`, so a refresh token or an ID token never
  works as an access token. Hearth sends this header from v5.0.0; upgrade the server first.
- **Claim names are read exactly** — a signed custom claim such as `Permissions` no longer
  replaces `permissions`.
- **Admin calls refuse an id that would change the route** — an empty id, `.` or `..` now
  fails with `*ConfigurationError` before a request is sent. The HTTP library resolved it as a
  path step, so the call could reach another object.
- **A token without an `exp` claim is refused** with `*TokenInvalidError`.
- **A DPoP-bound access token is refused** with `401` in every mode, and
  `VerifyToken` returns `*TokenInvalidError`. The SDK does not check DPoP proofs yet, so it accepted such
  a token from anyone who held it.
- **A signing key that Hearth withdraws stops working** — each JWKS fetch replaces
  the whole key set, so no restart is needed after a key rotation. A token whose header
  names no `kid` is refused.
- **`RequirePermission` checks the audience in every mode** — `ModeIntrospection` and
  `ModeDecision` now also refuse a token whose `aud` does not contain the client's audience
  (`WithAudience`, default `hearth`). **Breaking:** when `token.audience` in `hearth.yaml` is
  not `hearth`, or your clients name a `resource`, set `WithAudience` to that value. An
  introspection answer without a `mode` is denied.
- **gin: a custom `WithOnUnauthorized` handler no longer has to call `Abort`** — the
  middleware stops the handler chain itself.
- **Access-token audience is always checked** — `VerifyToken`, and the `HasPermission`,
  `HasRole`, `InGroup` and `InOrg` helpers that call it, require `aud` to contain the
  expected audience (RFC 9068 §4). New option `WithAudience("https://api.example.com")`
  and const `DefaultAudience` (`"hearth"`, the audience Hearth mints when a client names
  no resource). The optional per-call `audience` argument of `VerifyToken` overrides the
  client's. The client ID is not used as the audience; an empty `WithAudience` value
  keeps the default.

### Added
- `Client.AuthenticateToken`, `RefusalResponse` and `ErrNoToken`: the token check that the
  `net/http`, gin and echo middleware share. `JwksCache.GetKeyContext` takes a context.
- `ClaimsFromContext` works in every mode. In `ModeIntrospection` the claims hold the live
  roles, permissions and groups.

### Changed
- **The realm is given by its name, and every call goes under the issuer.** The first argument to
  `NewClient` may be the realm issuer Hearth advertises (e.g. `https://hearth.example.com/realms/acme`)
  or the server root with the realm name in the second argument; discovery, the expected `iss` and
  every realm call are derived from whichever you set, and no request carries an `X-Realm-ID`
  header. One client both verifies realm tokens and runs live permissions and the decision. A realm
  argument in the form of a UUID is a `*ConfigurationError` at construction (use the realm's name or
  its address), as is one that names a different realm than a `/realms/{name}` base URL, or a base
  URL carrying a query or fragment.
- **BREAKING: `Admin(accessToken, realmID)` takes the realm's UUID.** The admin API addresses a
  realm by its UUID (`GET /admin/realms`, or the realm page of the console), not by the name the
  main client uses; a name is a `*ConfigurationError`. `Admin` no longer derives the realm from
  the main client.
- **`CheckPermission` and `VerifyToken` return a construction-time misconfiguration as an error.**
  A client built with a realm UUID, or a realm that disagrees with the address, now surfaces that
  `*ConfigurationError` from these calls (found with `errors.As`) instead of a silent
  `Allowed=false` or a wrapped fetch error. `CheckPermission` also raises a `*ConfigurationError`
  on a `400` from the decision endpoint. It still fails closed (`Allowed=false`, no error) on a
  network error or a `5xx`. A misconfigured client now answers `5xx` from the middleware rather
  than denying every user: the `net/http` decision and introspection paths answer `500` (logged
  once), and `RefusalResponse` — shared by the `net/http`, gin and echo embedded middleware —
  maps a `*ConfigurationError` to `503` instead of `401`. The gin and echo middleware log that
  misconfiguration once per instance, as `net/http` does, so a misconfigured-client `503` is
  distinguishable in the log from a Hearth-unreachable `503`.
- **BREAKING: `CheckPermissionRequest.OrganizationID` is now `*string`.** A nil pointer omits
  the field, leaving the check unscoped; a non-nil pointer — even to `""` — is sent to the
  server, so an explicit empty organization now makes the decision fail closed, matching the
  TypeScript SDK. The old `string` with `omitempty` silently dropped an empty value and ran the
  check unscoped.
- **BREAKING: from v7.0.0 the module path is `github.com/hearth-auth/hearth/sdks/go/v7`** — change
  `/v6` to `/v7` in `go.mod` and in every import.
- **BREAKING: introspection mode without a client ID and a client secret fails** when you construct
  the middleware. Before, such an app answered `403` to every request.
- **BREAKING: the generated admin client follows the routes of v7.0.0** — methods that gained a body
  or query parameters have a new signature, and some generated types have a struct in their place. The
  `CHANGELOG.md` of the server names them.
- **BREAKING: from v6.0.0 the module path is `github.com/hearth-auth/hearth/sdks/go/v6`** — change
  `/v5` to `/v6` in `go.mod` and in every import. Nothing else changes from 5.0.0.
- **BREAKING: from v5.0.0 the module path is `github.com/hearth-auth/hearth/sdks/go/v5`** — change `/v4`
  to `/v5` in `go.mod` and in every import. Go needs the major version in the path.
- **BREAKING: `FinishWebAuthnAuthentication` returns `*WebAuthnAuthenticationCompleteResponse`**
  with `CredentialID`, `UserID` and `SignCount`, as the server answers. It never returned
  tokens: the old `TokenResponse` was always empty.
- **`Bootstrap` gives up after `DefaultHTTPTimeout`** — it had no time limit of its own.
- **`503`, not `401` or `403`, when Hearth's keys cannot be fetched** — the `net/http` (in
  `ModeEmbedded`), gin and echo middleware answer `503 Service Unavailable` without `WWW-Authenticate`, because
  the token was not checked.
- **gin and echo answer `401` with a `WWW-Authenticate` header**, and refuse a
  `required_action` token, as the `net/http` middleware does.
- **In `ModeEmbedded`, `OnRequiredAction` runs only for a token that verifies.** A forged
  one goes to `OnUnauthorized`.
- **`StartWebAuthnRegistration` now requires a step-up proof (audit 2026-08-28 §4.18#2)** —
  the server refuses passkey enrolment carried by an access token alone with
  `403 step_up_required`, because a stolen token would otherwise mint a permanent
  credential. The method takes a new `StepUpProof` argument; build one with
  `StepUpWithPassword`, `StepUpWithTOTPCode`, or `StepUpWithAssertion`.

### Removed
- **BREAKING: session-version tracking**, together with the server feature —
  `WithSessionVersions`, `SessionVersionConfig`, `SessionVersionCache`, `SvCheckResult` and
  its values, `Client.SessionVersionCacheAge`, `Client.Stop`, `SessionVersionRevokedError` and
  `SessionVersionCacheStaleError`. To see a revoked session at once, use introspection or
  decision mode.
- **`AdminClient.CreateRealm` and `CreateRealmRequest`** — realms are provisioned
  via `hearth.yaml` and reconciled at startup, not through the admin API. The
  server returns `405 Method Not Allowed` for `POST /admin/realms`, so this method
  never worked against a real server. Manage realms in `hearth.yaml` and restart
  Hearth to apply changes; read them with `GetRealm`/`ListRealms` (HEA-2171).
- **The `generated/hearth/authz/v1` package** — generated from a `.proto` that was
  removed, it was dead weight no SDK code imported and is no longer shipped. Nothing
  in the supported surface referenced it.

### Fixed
- **A discovery document that advertises no endpoints is no longer cached.** Such a response is
  treated as a failed discovery (`*DiscoveryError`), so a later call refetches once the server
  serves a complete document, instead of the client being wedged for its lifetime.
- **`CompleteLogin` refuses an empty code verifier** with `*ConfigurationError`, before any request.
- **The `Authorization` scheme may be written `bearer`** — its case does not count (RFC 9110 §11.1).
- **Junk tokens no longer cause a key download each** — for tokens that name an unknown
  signing key, the client downloads the realm's keys at most once per 10 seconds.
- **A confidential client can log in, refresh and use the device flow** — `CompleteLogin`,
  `ExchangeCode`, `RefreshTokens`, `StartDeviceFlow` and `PollDeviceToken` send the secret from
  `WithClientCredentials`. A request for another client ID does not carry it.
  `PollDeviceToken` without a client ID returns `*ConfigurationError`.
- **Calls no longer queue behind one slow fetch** — concurrent callers share one discovery
  or JWKS fetch, and a caller whose context ends returns at once.
- **Every HTTP call times out** (#633): `NewClient` built an `http.Client` with no
  timeout, so a server that never answered hung the caller. Every call, including
  discovery, JWKS and session-version fetches, now times out after `DefaultHTTPTimeout`
  (10 s). The new option `WithHTTPTimeout(d)` sets another limit; a zero or negative value
  keeps the default.
- **Endpoints come from discovery** (#633): `ClientCredentials`, `StartDeviceFlow`,
  `PollDeviceToken`, `ExchangeMagicLink`, `ExchangeCode`, `RefreshTokens`, `UserInfo` and
  `Introspect` called paths built from the base URL. They now use the `token_endpoint`,
  `device_authorization_endpoint`, `userinfo_endpoint` and `introspection_endpoint` of the
  discovery document at `{baseURL}/.well-known/openid-configuration`, fetched once per
  client. `VerifyToken` no longer guesses `{baseURL}/.well-known/jwks.json` when discovery
  fails or names no `jwks_uri`: every such call returns `*DiscoveryError`.
- **Token requests are form-encoded** (#633): the token and device-authorization calls
  sent JSON bodies. They now send `application/x-www-form-urlencoded` (RFC 6749 §2.3.1,
  RFC 8628 §3.1), which Hearth accepts; this replaces the JSON bodies of the earlier
  "Token endpoints now send JSON" entry.
- **No `X-Realm-ID` to realm endpoints** (#633): a client configured with a realm UUID
  sent `X-Realm-ID` to realm endpoints (`/realms/{realm}/...`) too, and the server refuses
  a header that does not name the realm in the path with `400 realm_mismatch`. The header
  now goes only to global endpoints.
- **`RequirePermission` answers 401 to a missing or invalid token** (#633): it answered
  `403` to a request without a token (through `OnDenied`), and sent `401` without
  `WWW-Authenticate`. A request without a token now gets `401` with `WWW-Authenticate:
  Bearer realm="hearth"` through `OnUnauthorized`; a token that does not verify, that
  introspection reports as inactive, that carries `token_type: required_action`, or whose
  session version is revoked or stale gets `401` with `error="invalid_token"` added. The
  middleware sets the header before calling `OnUnauthorized` or `OnRequiredAction`. A
  valid token without the permission still gets `403`; decision mode cannot tell a bad
  token from a missing permission, so both get `403`.
- **The handler can read the verified claims** (#633): in `ModeEmbedded`,
  `RequirePermission` now stores the verified `*Claims` in the request context under
  `ClaimsContextKey`; read them with `ClaimsFromContext(r.Context())`. Introspection and
  decision modes verify no token in the SDK and store none.
- **Token endpoints now send JSON, not form-encoding** — `ClientCredentials`,
  `StartDeviceFlow`, and `ExchangeMagicLink` previously posted
  `application/x-www-form-urlencoded` bodies to `/token` and
  `/device_authorization`. Hearth parses those endpoints with a JSON extractor
  and rejected the form bodies with HTTP 415, so these flows never worked
  against a real server. They now send `application/json`, matching
  `ExchangeCode`/`CompleteLogin`/`RefreshTokens` (HEA-1766, D-08).

### Added
- **Echo middleware adapter** — `sdks/go/hearth/echo` package (`hearthecho`) provides
  `HearthMiddleware`, `RequirePermission`, and `GetToken` for Echo v4 applications.
  Supports functional options `WithTokenExtractor` and `WithOnUnauthorized` (HEA-1599).

### Fixed
- **Module path corrected** — `go.mod` now declares `module github.com/hearth-auth/hearth/sdks/go`,
  matching the repo at `github.com/hearth-auth/hearth`. The old path (`github.com/anthropics/hearth/sdks/go`)
  caused `go get github.com/hearth-auth/hearth/sdks/go` to fail (HEA-1479).

### Added
- **`Client.CheckPermission(ctx, token, req)`** — calls `POST /oauth/authorize` (the
  decision endpoint, HEA-921/HEA-922) and returns whether the token holder has
  the requested permission. Fail-closed: network errors return `allowed=false` (HEA-925).
- **`Client.Introspect(ctx, req)`** — calls `POST /introspect` (RFC 7662) and returns
  the live claim set including the echoed `mode` field (HEA-925).
- **`RequirePermission(c, permission, cfg)`** — mode-aware `http.Handler` middleware
  factory. Supports three strategies controlled by `cfg.ExpectedMode`:
  - `ModeEmbedded` — decodes JWT claims locally; no network call.
  - `ModeIntrospection` — calls `/introspect`; verifies echoed mode matches
    `ExpectedMode` and rejects with `ModeMismatchError` on mismatch.
  - `ModeDecision` — calls `/oauth/authorize`; fail-closed on network errors.
  The middleware **never** silently falls back from decision/introspection to
  local checks based on whether `permissions` is present in the token (HEA-925).
- **`AccessTokenAuthorizationMode`** type with constants `ModeEmbedded`,
  `ModeIntrospection`, `ModeDecision`.
- **`ModeMismatchError`** — returned when introspection echoes a mode that differs
  from the configured `ExpectedMode`.
- **`AuthorizationDeniedError`** — returned when `CheckPermission` is called directly
  and the decision endpoint returns `allowed=false`.
- **`IntrospectRequest` / `IntrospectResponse`** types.
- **`CheckPermissionRequest` / `CheckPermissionResponse`** types.
- **`MiddlewareConfig`** type for configuring `RequirePermission`.

### Changed
- SDK brought into conformance with the [Hearth SDK Common Specification](../../openspec/specs/sdk-support-contract/spec.md).
- All 9 required error types from spec §5 are now exported.
- Full Claims API (spec §4) implemented on verified token objects.
- JWKS caching follows the 5-rule contract from spec §2.
- README updated with installation, quickstart, and troubleshooting sections (spec §10).
