# Changelog

All notable changes to the Hearth PHP SDK will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## [Unreleased]

### Security
- **Dependency minimums raised to patched versions** — the `composer.json` floors for
  `guzzlehttp/guzzle` (`^7.19.1`), `guzzlehttp/psr7` (`^2.13.4`), `lcobucci/jwt` (`^5.6.2`)
  and the `jane-php` runtimes (`^7.14.5`) now exclude every release with a published
  advisory in the previously allowed range, each set to the *lowest* patched version rather
  than the newest. The lock already pinned patched versions; raising the floors stops a
  downstream `composer update` from resolving a vulnerable release against these
  constraints. `jane-php/open-api-runtime` stays on the 7.x line — its remaining `< 8.2.0`
  advisory (generated clients sending every configured credential for operations with
  alternative security schemes) does not reach the generated admin client, which defines a
  single bearer scheme.
- **Generated admin client written by `jane-php/open-api-3` 7.14.5** — it refuses a path
  parameter of `.` or `..`, which the HTTP client would resolve to a path outside the
  admin API, and always sends a string body as it is. Before, a short string body that
  named an existing file was replaced by the content of that file.
- **Access-token audience is always checked** — `HearthClient::verifyToken()` and
  `TokenVerifier` require `aud` to contain the expected audience (RFC 9068 §4): the new
  `audience` named argument of `HearthClient` (and third argument of `TokenVerifier`),
  default `TokenVerifier::DEFAULT_AUDIENCE` (`'hearth'`), the audience Hearth mints when a
  client names no resource. An API registered as a protected resource sets its resource
  URI. The client ID is not used as the audience. An empty audience throws
  `ConfigurationException`. Laravel: config key `audience`, env `HEARTH_AUDIENCE`.

### Changed
- **Breaking: the SDK requires PHP 8.2 or later** — the `lcobucci/jwt` 5.6.2 floor (above)
  drops PHP 8.1, which no longer receives upstream security fixes, so `composer require`
  refuses the package on 8.1. `composer.json`, the README and the compatibility table are
  updated, and the resolver platform is set to 8.2 so the published minimum is the version
  that is actually installable.
- **A future `iat` throws `TokenNotYetValidException`** — a token whose `iat` is more than
  the 5 s clock skew ahead is not yet valid, the same error as a future `nbf` and the one
  the other SDKs raise (was `TokenInvalidException`). `getNotBefore()` returns the `iat`.
- **`startWebAuthnRegistration()` now requires a step-up proof (audit 2026-08-28 §4.18#2)** —
  the server refuses passkey enrolment carried by an access token alone with
  `403 step_up_required`, because a stolen token would otherwise mint a permanent
  credential. The method takes a second `array $stepUp` argument holding exactly one of
  `password`, `totp_code`, or `assertion`.

### Removed
- **`AdminClient::createRealm()`** — realms are provisioned via `hearth.yaml` and
  reconciled at startup, not through the admin API. The server returns
  `405 Method Not Allowed` for `POST /admin/realms`, so this method never worked
  against a real server. Manage realms in `hearth.yaml` and restart Hearth to
  apply changes; read them with `getRealm()`/`listRealms()` (HEA-2171).

### Fixed
- **`checkDecision()` asks the decision endpoint and fails closed** (#635) — it posted to the
  discovered OIDC `authorization_endpoint` instead of `POST /oauth/authorize`, and threw on a
  network error or an error answer. It now posts `$params` (`permission`, optional
  `organization_id` and `resource`) to `/oauth/authorize` with the token as a bearer credential,
  and returns `['allowed' => false]` on any failure without throwing; only an explicit
  `"allowed": true` allows. The endpoint reads the realm from `X-Realm-ID`: set the new
  `realmId` named argument of `HearthClient` (Laravel: config key `realm_id`, env
  `HEARTH_REALM_ID`). Without it the call throws `ConfigurationException` and sends nothing.
- **JWKS fetch failures throw `JWKSFetchException`** (#635) — an unreachable JWKS endpoint threw
  `NetworkException`, and a body that is not JSON a raw `JsonException`. Both now throw
  `JWKSFetchException`, with the original error as `getPrevious()`.

### Changed

- **§5 error taxonomy** — renamed exceptions to match the SDK Common Specification (HEA-963):
  - `JwksException` → `JWKSFetchException`
  - `TokenSignatureException` → `TokenInvalidException`
- **New exceptions added** — `DiscoveryException` (§5 `DiscoveryError`) and
  `TokenNotYetValidException` (§5 `TokenNotYetValidError`, exposes `getNotBefore()`).

### Added

- **`HearthClient`** — primary SDK entry point for resource-server and server-side
  authentication flows (HEA-954).
  - `verifyToken(string)` → `Claims` — Ed25519 JWT verification via JWKS with configurable
    token authorization modes: `embedded` (default), `introspection`, and `decision`.
  - `exchangeCode(string, string, ?string)` → `TokenResponse` — authorization code exchange
    with optional PKCE code verifier.
  - `getUserInfo(string)` → `UserInfoResponse` — OIDC UserInfo endpoint call.
  - `getJwksClient()`, `getTokenVerifier()`, `getIntrospectionClient()` — lazy sub-client
    accessors.
  - `discoverEndpoint(string)` → `string` — OIDC discovery document resolver (cached).

- **`Claims`** — typed accessor for verified JWT claims (HEA-954).
  - Standard OIDC claims: `subject()`, `issuer()`, `audiences()`, `expiry()`, `issuedAt()`,
    `jwtID()`, `scope()`, `scopes()`, `hasScope(string)`.
  - Hearth RBAC claims: `roles()`, `hasRole(string)`, `permissions()`, `hasPermission(string)`,
    `groups()`, `inGroup(string)`.
  - Organization claims: `organizationId()`, `inOrg(string)`, `orgGroups()`.
  - `tokenType()` — distinguishes `access`, `refresh`, and `required_action` tokens.
  - `get(string)` — raw claim accessor for custom or non-standard claims.

- **`AdminClient`** — admin SDK entry point for managing Hearth resources (HEA-954).
  Scoped per-realm; caller supplies an admin access token.
  - Users: `createUser`, `getUser`, `updateUser`, `deleteUser`, `listUsers`.
  - Realms: `createRealm`, `getRealm`, `updateRealm`, `deleteRealm`, `listRealms`.
  - OAuth clients: `createClient`, `getClient`, `updateClient`, `deleteClient`, `listClients`.
  - Roles: `createRole`, `getRole`, `updateRole`, `deleteRole`, `listRoles`.
  - Groups: `createGroup`, `getGroup`, `updateGroup`, `deleteGroup`, `listGroups`.
  - Org members: `addOrgMember`, `getOrgMember`, `updateOrgMember`, `removeOrgMember`,
    `listOrgMembers`.
  - All list methods return `PageResponse` with cursor-based pagination.

- **`TokenVerifier`** — standalone Ed25519 JWT verifier backed by `JwksClient` (HEA-954).
  Implements `Hearth\Contracts\TokenVerifierInterface`.

- **`JwksClient`** — JWKS fetcher with configurable TTL cache (default 300 s) (HEA-954).
  Implements `Hearth\Contracts\JwksClientInterface`.

- **`IntrospectionClient`** — RFC 7662 token introspection client (HEA-954).
  Returns `IntrospectionResult` with `active`, `sub`, `scope`, `clientId`, and raw claims.

- **PSR-15 middleware** — `Hearth\Middleware\HearthMiddleware` integrates with any PSR-15
  compatible dispatcher (Slim, Mezzio, etc.) (HEA-954). Reads `Authorization: Bearer`
  header; stores `Claims` under the `hearth.claims` request attribute.

- **Laravel integration** (HEA-955):
  - `Hearth\Laravel\HearthServiceProvider` — auto-discovered on Laravel 10/11/12;
    registers a `HearthClient` singleton under the `hearth` abstract and publishes
    `config/hearth.php` via `--tag=hearth-config`.
  - `hearth.auth` middleware alias — route-level token enforcement; honours
    `HEARTH_REQUIRE_AUTH` for optional-auth routes.
  - `Hearth\Laravel\Facades\Hearth` — static facade for `HearthClient`.
  - Config keys: `issuer_url`, `client_id`, `client_secret`, `jwks_ttl`,
    `introspection_endpoint`, `http_timeout`, `token_authorization_mode`, `require_auth`.
  - All keys read from environment variables (`HEARTH_*`) with sane defaults.

- **Type objects** (HEA-954):
  - `TokenResponse` — `accessToken`, `refreshToken`, `idToken`, `tokenType`, `expiresIn`,
    `scope`.
  - `UserInfoResponse` — `sub`, `name`, `email`, `emailVerified`, plus raw `claims()` map.
  - `IntrospectionResult` — `active`, `sub`, `scope`, `clientId`, raw `claims()` map.
  - `PageResponse<T>` — `items`, `nextCursor`, `hasMore` for paginated list endpoints.

- **Exception hierarchy** extending `Hearth\Exceptions\HearthException` (HEA-954):
  `ConfigurationException`, `TokenSignatureException`, `TokenExpiredException`,
  `TokenIssuerException`, `TokenAudienceException`, `RequiredActionException`,
  `JwksException`, `IntrospectionException`, `NetworkException`.

- **Test suite** — 7 unit test classes + 1 integration test class + 1 Laravel service
  provider test, all passing under PHPUnit 10 (HEA-956).
