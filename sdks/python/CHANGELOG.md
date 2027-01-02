# Changelog

All notable changes to `hearth-python` are documented here.

## [Unreleased]

### Security
- **Dependency minimums raised to patched versions** — the floors for `cryptography`
  (`>=50.0.0`), `pyjwt[crypto]` (`>=2.15.0`), `anyio` (`>=4.14.2`) and `pydantic` (`>=2.4`),
  and for the optional extras `starlette` (`>=1.3.1`, pinned directly as FastAPI's transitive
  HTTP core) and `django` (`>=5.2.20`), now exclude every release carrying a published
  advisory in the previously allowed range. Each floor is the *lowest* patched version, not
  the newest. The test suite passes on Python 3.11 resolved against these minimums.

### Changed
- **Breaking: introspection mode without a client ID and a client secret fails** when you construct
  the middleware (from 7.0.0). Before, such an app answered `403` to every request.
- **The realm is given by its name, and every call goes under the issuer.** `base_url` may be the
  realm issuer Hearth advertises (e.g. `https://hearth.example.com/realms/acme`) or the server
  root with the realm name in `realm_id`; the realm discovery, the expected `iss` and every realm
  call are derived from whichever you set, and no request carries an `X-Realm-ID` header. One
  client both verifies realm tokens and runs live permissions and the decision. A `realm_id` in
  the form of a UUID is refused with `ConfigurationError` at construction (use the realm's name or
  its address), as is a `realm_id` that names a different realm than a `/realms/{name}` base URL,
  or a base URL carrying a query or fragment.
- **Breaking: `AdminClient(base_url, admin_token, realm_id)` takes the realm's UUID.** The admin
  API addresses a realm by its UUID (`GET /admin/realms`, or the realm page of the console), not
  by the name the main client uses; a name raises `ConfigurationError`.
- **`check_permission()` raises `ConfigurationError` on a `400`.** It still fails closed
  (`allowed=False`, no raise) on a network error or a `5xx`, but a `400` — a malformed request,
  e.g. a misconfigured realm — now raises instead of a silent denial.
- **Breaking: a plaintext `http` URL on a non-loopback host is refused.** `HearthClient(...)`,
  `AdminClient(...)`, `HearthClient.bootstrap(...)` and `JwksCache(...)` raise `ConfigurationError`
  unless the URL is `https`; plaintext `http` is allowed only for a loopback host, and a
  non-`http(s)` scheme or a URL with no host is refused too. If your backend uses an internal
  address such as `http://hearth:8420`, set the public issuer URL instead.
- **Breaking: `AdminClient.list_realms()` is paginated.** It takes `cursor` and `limit` and
  returns a `PageResponse[Realm]` (was a plain `list[Realm]`), so a long realm list is no longer
  silently truncated to the first page. Read `.items` and follow `.next_cursor`.
- **Breaking: `introspect()` raises `IntrospectionError` for every failed introspection**: the
  endpoint cannot be reached or times out (was an `httpx` error), it answers with a status other
  than 200 (was `HearthError`), or its answer is not JSON or not a valid introspection response
  (was `ValueError`, `TypeError` or a `pydantic` error). The original error is on the exception's
  `.cause`; for a status other than 200 that is the `HearthError` with its status code and body.
- **Breaking: the package needs Python 3.11 or later.** It never worked on 3.10: `import hearth`
  failed there. pip on 3.10 now refuses the package.
- **Breaking: `HearthDjangoMiddleware` checks every Bearer token**, also without
  `HEARTH_PERMISSION`. A bad token gets `401` and the view does not run; before,
  `request.hearth_token` held it unchecked. In decision mode without `HEARTH_PERMISSION`,
  `request.hearth_token` stays `None` until `@require_permission` has checked the token.
  Without a client or with an unknown `HEARTH_MODE`, the middleware raises
  `ConfigurationError` at startup.
- **Breaking: the audience is checked in every mode.** When `token.audience` in `hearth.yaml`
  is not `hearth`, or your clients name a `resource`, set the client's `audience` to that
  value; without it, introspection and decision mode now answer `401`.
- **Breaking: an empty permission is refused at setup** — `None` or `""` for the ASGI and WSGI
  middleware or `require_permission()`, and an empty `HEARTH_PERMISSION` in the Django
  settings, raise `ConfigurationError`. Before, they turned the permission check off. For no
  global check in Django, leave `HEARTH_PERMISSION` out or set it to `None`.
- **Breaking: Django's `@require_permission` without a client raises `ConfigurationError`** on
  the first request. Before, it answered `403`.
- **Breaking: an unknown `mode` raises `ConfigurationError`** in every adapter.
- **Breaking: a decision-mode `HearthFastAPIDep` needs a permission**, its own or one from
  `require_permission()`.
- **`503` instead of `401` or `403`** when embedded mode cannot fetch the keys to verify a
  token.

### Removed
- **Breaking: `HearthClient.authorize()` and `AuthorizeResponse`.** The method did a `GET
  /authorize` and parsed a JSON body, but the server answers that endpoint with a `303`
  redirect to the sign-in page, so the call never worked. Use `begin_login()`, which builds the
  authorization URL (with PKCE) for the browser to open.
- **Breaking: the session-version feed**, together with the server feature —
  `HearthClient.sv_snapshot()` and `sv_delta()`, `SvSnapshotResponse`, `SvDeltaResponse` and
  `SvDeltaEntry`. To see a revoked session at once, use introspection or decision mode.

### Added
- The published package declares its license as `Apache-2.0`.
- **Handlers get the checked claims**: `request.hearth_claims` (Django),
  `scope["state"]["hearth_claims"]` (ASGI) and `environ["hearth.claims"]` (WSGI).
- `client_id` and `client_secret` for introspection default to the `HearthClient`'s own.

### Fixed
- **`@require_permission` (Django) now supports `async def` views.** The decorator detects a
  coroutine view and returns an async wrapper (running the permission check off the event loop),
  so an async view no longer returns an un-awaited coroutine and 500s.
- **`complete_login` refuses an empty code verifier** with `ConfigurationError`, before any request.
- **The `Authorization` scheme may be written `bearer`** — its case does not count (RFC 9110 §11.1).
- **A public client can sign in** — `complete_login`, `exchange_code` and `refresh_tokens` work
  without a client secret and then send none.
- **Junk tokens no longer cause a key download each** — for tokens that name an unknown
  signing key, the client downloads the realm's keys at most once per 10 seconds.
- **Passkey registration works** — `webauthn_register_begin` and
  `webauthn_register_complete` send the user's access token: the new `access_token` argument,
  or the client's own. Without one they raise `ConfigurationError`.
- **Device sign-in works for a client with a secret** — `start_device_flow` sends
  `client_secret` when it is set.
- **`poll_device_token(client_id=...)` for another client no longer sends the client's own
  `client_secret`.** It goes out only with the client ID that it belongs to.
- **`update_client` stores the trust level and authorization mode it is given** — the SDK
  sends the words that the route reads. The proto names were stored as `third_party` and
  `embedded`. `UpdateClientRequest` gains
  `access_token_authorization` and refuses an unknown value.
- **`@require_permission` for Django uses the `HEARTH_*` settings**: `HEARTH_MODE`, the
  client credentials, `HEARTH_ORGANIZATION_ID`, `HEARTH_RESOURCE`, and a client built from
  `HEARTH_BASE_URL` and `HEARTH_REALM_ID`. It read only `HEARTH_CLIENT`.
- **The ASGI middleware no longer fetches keys on the event loop.** Its checks run in threads of
  their own, so a slow Hearth does not hold up the `def` routes of the application. A process
  runs at most 40 checks at one time; more requests wait for a free thread.
- **The JWKS cache is thread-safe**, threads share one fetch, and the client's `timeout`
  applies to it. A JWKS document without a key list raises `JWKSFetchError`.
- **The device flow works** (#634): `start_device_flow()` posted to
  `/realms/{realm}/device/authorize`, which the server does not serve (`404`). It now
  posts to the `device_authorization_endpoint` of the realm's discovery document, fetched
  once per client. A discovery document that cannot be fetched, or that names no such
  endpoint, raises `DiscoveryError`.
- **The middleware answers 401 to a missing or invalid token** (#634):
  `RequirePermissionMiddleware`, `WsgiPermissionMiddleware`, `HearthDjangoMiddleware` and
  `@require_permission` answered `403`. They now answer `401` with `WWW-Authenticate:
  Bearer realm="hearth"`, with `error="invalid_token"` for a token that does not verify or
  that introspection reports as inactive. A valid token without the permission still gets
  `403`. Decision mode cannot tell a bad token from a missing permission, so both get
  `403`.

### Security
- The JWKS and the realm discovery document are each read with a 1 MiB cap (`JWKSFetchError` /
  `DiscoveryError` when exceeded), so a hostile or broken endpoint cannot exhaust client memory.
- Every discovered endpoint must share the base URL's origin and use `https`; plaintext `http` is
  accepted only on a loopback address (`localhost` and `127.0.0.1` are treated as one origin). A
  realm discovery document that points the token, JWKS or another endpoint at a different host, or
  serves one over plaintext on a public host, is refused with `DiscoveryError`.
- The discovery document's `issuer` must equal the configured issuer (RFC 8414 §3.3), ignoring one
  trailing slash. A document whose `issuer` differs, or that omits it, is refused with a
  `DiscoveryError` that names both values; set the public issuer URL so they agree.
- The HTTP clients refuse to follow redirects (`follow_redirects=False`), so a 3xx response cannot
  silently resend a request (a client secret included) to another host or take JWKS keys from there.
- `OAuthClient.secret` is kept out of the model's `repr`, so a freshly generated client secret is
  not shown when the object is logged or printed. The value is still readable as `.secret`.
- **Breaking: `verify_token` accepts only access tokens.** A token whose header `typ` is not
  `at+jwt` (RFC 9068) is refused with `TokenInvalidError`, so a refresh token or an ID token never
  works as an access token. Hearth sends this header from v5.0.0; upgrade the server first.
- **Admin calls refuse an id that would change the route** — an empty id, `.` or `..` now
  fails with `ValueError` before a request is sent. The HTTP library resolved it as a
  path step, so the call could reach another object.
- **A token without an `exp` claim is refused** with `TokenInvalidError`.
- **Roles, permissions and groups count only as lists.** A string matched by a part of its
  text, an object by a key.
- **A slow key download ends with the client's `timeout`**, and one malformed entry in the key
  set no longer stops the others.
- **A DPoP-bound access token is refused** with `401` in every mode, and
  `verify_token` raises `TokenInvalidError`. The SDK does not check DPoP proofs yet, so it accepted such
  a token from anyone who held it.
- **`HearthFastAPIDep` follows its `mode`**: introspection and decision mode ask Hearth on
  every request. The dependency verified the token locally in every mode, so a revoked
  token or a removed permission counted until the token expired.
- **The audience counts in introspection and decision mode too.** A token for another API
  gets `401`.
- **`organization_id` and `resource` apply in every mode.** Embedded and introspection mode
  ignored them.
- **A key that Hearth withdraws stops verifying** once the cache lifetime has passed. The
  cache kept every key it had seen until the process restarted.
- **A token without a `kid` is refused**, and so is an introspection answer without a
  `mode`.
- **Access-token audience is always checked** — `verify_token` requires `aud` to contain
  the expected audience (RFC 9068 §4): the new `HearthClient(..., audience=...)` keyword,
  default `"hearth"` (`hearth.client.DEFAULT_AUDIENCE`), the audience Hearth mints when a
  client names no resource. An API registered as a protected resource sets its resource
  URI. `verify_token(token, audience=...)` and the FastAPI dependency's `audience=`
  override it. An empty `audience` raises `ConfigurationError`.
- **RBAC predicates verify the token** — `has_permission`, `has_role`, `in_group` and
  `in_org` call `verify_token` before reading a claim and return `False` for a token that
  does not verify.

### Changed
- **BREAKING: `has_permission`, `has_role`, `in_group` and `in_org` are instance
  methods** — call them on a configured client:
  `HearthClient(base_url, realm_id="acme").has_permission(token, "docs.write")`.
- **`webauthn_register_begin()` now requires a step-up proof (audit 2026-08-28 §4.18#2)** —
  the server refuses passkey enrolment carried by an access token alone with
  `403 step_up_required`, because a stolen token would otherwise mint a permanent
  credential. Pass exactly one of the new keyword arguments `password=`, `totp_code=`,
  or `assertion=`.

### Removed
- **`AdminClient.create_realm` and `CreateRealmRequest`** — realms are provisioned
  via `hearth.yaml` and reconciled at startup, not through the admin API. The
  server returns `405 Method Not Allowed` for `POST /admin/realms`, so this method
  never worked against a real server. Manage realms in `hearth.yaml` and restart
  Hearth to apply changes; read them with `get_realm`/`list_realms` (HEA-2171).

### Added
- **`generate_pkce_pair()`** — RFC 7636 S256 PKCE helper; returns a `PkcePair(code_verifier, code_challenge)` (HEA-1561).
- **`JwksCache`** — JWKS key cache with TTL, `Cache-Control: max-age` respect, 24-hour cap, and re-fetch on cache miss. Supports OKP/Ed25519 keys; silently skips unrecognised `kty` values per spec §2 (HEA-1561).
- **`HearthClient.verify_token(token, audience?, issuer_url?)`** — full Ed25519/EdDSA local signature verification backed by `JwksCache`; performs all five mandatory JWT validation steps (signature, exp, iss, aud, iat); returns typed `Claims` on success and typed §5 errors on failure. Does not delegate to introspection (HEA-1561 §7.1).
- **`HearthClient.client_credentials(scope?)`** — Client Credentials grant (RFC 6749 §4.4) for M2M authentication; `client_id` and `client_secret` are sent as `application/x-www-form-urlencoded` body fields (HEA-1561 §7.2).
- **`HearthClient.start_device_flow(scope?)`** — initiates Device Authorization Flow (RFC 8628); returns `DeviceAuthorizationResponse` with `device_code`, `user_code`, and `verification_uri` (HEA-1561 §7.2).
- **`HearthClient.poll_device_token(device_code)`** — single-probe device token poll; returns `None` on `authorization_pending`/`slow_down`; raises `TokenExpiredError` on `expired_token` (HEA-1561 §7.2).
- **`HearthClient.request_magic_link(email)`** — initiates passwordless magic-link email via `POST /v1/{realm}/auth/magic-link`; silently passes 202 responses (enumeration resistance); surfaces 429 as `HearthError` (HEA-1561 §7.2).
- **`HearthClient.sv_snapshot(access_token)`** — fetches full session-version snapshot from `GET /oauth/session-versions/snapshot` (HEA-1561).
- **`HearthClient.sv_delta(access_token, since)`** — fetches session-version deltas from `GET /oauth/session-versions?since=<seq>`; returns `None` on 204 (HEA-1561).
- **`DeviceAuthorizationResponse`**, **`SvDeltaEntry`**, **`SvDeltaResponse`**, **`SvSnapshotResponse`**, **`PkcePair`** Pydantic models / dataclasses added to public exports.
- `HearthClient` constructor now accepts `client_id`, `client_secret`, `jwks_ttl` keyword parameters.
- `TokenResponse.refresh_token` is now `Optional[str]` (client-credentials responses do not include a refresh token).

### Changed
- `HearthClient.has_permission`, `has_role`, `in_group`, `in_org` predicates now use `Claims.decode` internally instead of `pyjwt.decode`; behaviour is unchanged.
- **`cryptography>=41`** added as an explicit dependency (previously implicit via `pyjwt[crypto]`).

- **`client.check_permission(access_token, permission, **opts)`** — calls `POST /oauth/authorize`
  for a live per-request permission decision (decision mode). Fail-closed: any network or server
  error returns `CheckPermissionResponse(allowed=False)` rather than raising (HEA-926).
- **`client.introspect(access_token, client_id, **opts)`** — calls RFC 7662
  `POST /realms/{realm_id}/introspect`. Response includes a `mode` field that middleware
  MUST validate against the configured expected mode (HEA-926).
- **`RequirePermissionMiddleware`** — ASGI middleware (Starlette, FastAPI) that enforces
  a named permission using an explicit `mode`. Never auto-detects mode from JWT claim
  presence (HEA-926 design constraint).
- **`WsgiPermissionMiddleware`** — WSGI middleware (Flask, Django) with identical
  mode-awareness contract (HEA-926).
- **`AuthorizationModeMismatchError`** — raised when the introspection response echoes a
  mode that differs from the configured expectation; middleware maps this to a 403 denial.
- **`AccessTokenAuthorizationMode`** type alias (`Literal["embedded", "introspection", "decision"]`).
- **`IntrospectRequest`**, **`IntrospectResponse`**, **`CheckPermissionRequest`**,
  **`CheckPermissionResponse`** Pydantic models.

### Changed
- SDK brought into conformance with the [Hearth SDK Common Specification](../../openspec/specs/sdk-support-contract/spec.md).
- All 9 required error types from spec §5 are now exported.
- Full Claims API (spec §4) implemented on verified token objects.
- JWKS caching follows the 5-rule contract from spec §2.
- README updated with installation, quickstart, and troubleshooting sections (spec §10).
