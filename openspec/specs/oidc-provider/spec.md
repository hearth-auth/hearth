# oidc-provider Specification

## Purpose
Hearth's OIDC and OAuth 2.0 authorization-server profile: endpoints, PKCE, JAR, PAR, response modes, discovery, resource indicators, and the request encodings it accepts.

## Requirements

### Requirement: Supported OIDC and OAuth 2.0 specifications
Hearth SHALL implement OpenID Connect Core 1.0 and the related specifications in the table below.

| Specification | Strength |
|---------------|----------|
| OpenID Connect Core 1.0 | MUST |
| OpenID Connect Discovery 1.0 | MUST |
| OpenID Connect Dynamic Client Registration 1.0, registration (RFC 7591) | MUST |
| OAuth 2.0 (RFC 6749) | MUST |
| OAuth 2.0 PKCE (RFC 7636), `S256` only | MUST |
| OAuth 2.0 Token Introspection (RFC 7662) | MUST |
| OAuth 2.0 Token Revocation (RFC 7009) | MUST |
| OAuth 2.0 Device Authorization Grant (RFC 8628) | MUST |
| OAuth 2.0 Authorization Server Issuer Identification (RFC 9207) | MUST |
| JWT-Secured Authorization Requests (JAR, RFC 9101) | MUST |
| Pushed Authorization Requests (PAR, RFC 9126) | MUST |
| JWT Profile for OAuth 2.0 Access Tokens (RFC 9068) | MUST |
| OAuth 2.0 Demonstrating Proof of Possession (DPoP, RFC 9449) | MUST |
| OAuth 2.0 Token Exchange (RFC 8693) | MUST |
| OpenID Connect RP-Initiated Logout 1.0 | MUST |

#### Scenario: Full authorization code flow over HTTP
- **WHEN** a client runs authorize, then exchanges the code at the token endpoint, then validates the tokens
- **THEN** it receives an access token and an ID token, and both validate

#### Scenario: An authorization code is used twice
- **WHEN** a client exchanges the same authorization code a second time
- **THEN** the second exchange is refused

#### Scenario: An expired authorization code
- **WHEN** a client exchanges an authorization code after it expired
- **THEN** the exchange is refused

#### Scenario: An unregistered redirect URI
- **WHEN** an authorization request names a `redirect_uri` that is not registered on the client
- **THEN** the request is refused, and the browser is not redirected to that URI

#### Scenario: A device client polls too fast
- **WHEN** a device client polls the token endpoint faster than the `interval` it was given
- **THEN** the response is the RFC 8628 `slow_down` error

### Requirement: PKCE with S256 is required for every client
Every authorization request SHALL carry `code_challenge` and `code_challenge_method=S256`, for every public client and for every confidential client whose `require_pkce` setting is `true` (RFC 9700 §2.1.1). `require_pkce` SHALL default to `true`. An admin SHALL be able to set it to `false` for one confidential client (a client that authenticates at the token endpoint with a client secret or `private_key_jwt`), through `hearth.yaml` or the admin API, and for no other client; dynamic client registration SHALL NOT set it. A public client SHALL need PKCE whatever its stored setting says. `S256` is the only supported method: a request that carries `code_challenge` SHALL be checked as for every other client. A token request that carries `code_verifier` for a code issued without `code_challenge` SHALL be refused with `invalid_grant` (RFC 9700 §4.8.2). There SHALL be no global or per-realm opt-out: config validation SHALL refuse `oidc.require_pkce_for_confidential_clients: false` as a removed opt-out, so the server does not start with it.

#### Scenario: A public client omits the code challenge
- **WHEN** a public client sends an authorization request without `code_challenge`
- **THEN** the request is refused

#### Scenario: The code verifier is checked on exchange
- **WHEN** a client exchanges a code with a `code_verifier` whose S256 hash does not equal the `code_challenge`
- **THEN** the exchange is refused

#### Scenario: The plain method is requested
- **WHEN** an authorization request carries `code_challenge_method=plain`
- **THEN** the request is refused

#### Scenario: A confidential client omits the code challenge
- **WHEN** a confidential client with `require_pkce: true` (the default) sends an authorization request without `code_challenge`
- **THEN** the request is refused

#### Scenario: A confidential client without the PKCE requirement
- **WHEN** a confidential client with `require_pkce: false` sends an authorization request without `code_challenge`
- **THEN** a code is issued
- **AND** the client exchanges it with its client authentication and no `code_verifier`

#### Scenario: A verifier for a code without a challenge
- **WHEN** a client sends a `code_verifier` to exchange a code that was issued without `code_challenge`
- **THEN** the exchange is refused with `invalid_grant`

#### Scenario: A public client cannot drop the requirement
- **WHEN** an admin creates or updates a public client with `require_pkce: false`, through the admin API or `hearth.yaml`
- **THEN** the write is refused
- **AND** a `hearth.yaml` config validation error names `require_pkce`

#### Scenario: The removed opt-out is configured
- **WHEN** `hearth.yaml` sets `oidc.require_pkce_for_confidential_clients: false`
- **THEN** config validation fails and names `oidc.require_pkce_for_confidential_clients`

### Requirement: Tokens are signed with Ed25519 except RS256 ID tokens
Hearth SHALL sign and validate access, refresh and required-action tokens with `EdDSA` (Ed25519) and the realm's own signing key. The single exception is the ID token and the logout token of a client that registered `id_token_signed_response_alg: RS256`, which Hearth SHALL sign with `RS256` (OIDC Core §15.1, Back-Channel Logout §2.4). For every other client both are signed with `EdDSA`. Hearth SHALL never issue or advertise `HS256` or `alg:none`. Discovery SHALL advertise `id_token_signing_alg_values_supported: ["RS256", "EdDSA"]` on both the global document and the realm-scoped document.

#### Scenario: An unsigned token is presented
- **WHEN** a token with `alg=none` is presented for validation
- **THEN** it is refused, whatever its claims say

#### Scenario: HMAC key confusion
- **WHEN** a token signed with HMAC, using a public key as the secret, is presented
- **THEN** it is refused

#### Scenario: Discovery lists both ID token algorithms
- **WHEN** a client fetches `/.well-known/openid-configuration` or `/realms/{realm}/.well-known/openid-configuration`
- **THEN** `id_token_signing_alg_values_supported` is `["RS256", "EdDSA"]`

### Requirement: Clients choose the ID token algorithm at registration
A client's ID tokens SHALL be signed with the algorithm in its `id_token_signed_response_alg` (OIDC Dynamic Client Registration §2). The only accepted values SHALL be `RS256` and `EdDSA`, matched case-sensitively. Any other value, including `none`, every `HS*`, `ES256` and `PS256`, SHALL be refused at registration and at update: `invalid_client_metadata` on the RFC 7591 endpoints, `400` elsewhere. The value SHALL be resolved at registration and stored explicitly:

| Surface | Value when omitted |
|---------|--------------------|
| Dynamic Client Registration (`POST /register`, `POST /realms/{realm}/register`) | `RS256`; the registration response echoes the resolved value (RFC 7591 §3.2.1) |
| Admin REST `POST /clients`, `POST /admin/applications` | `EdDSA` |
| `PATCH /admin/applications/{id}` | unchanged |
| The console, `hearth.yaml` applications, backup import, migration import | `EdDSA` |

A client record stored before this setting existed carries no value and SHALL read as `EdDSA`.

#### Scenario: DCR without the parameter
- **WHEN** a client registers through `POST /realms/{realm}/register` without `id_token_signed_response_alg`
- **THEN** the client is stored with `RS256`
- **AND** the registration response carries `id_token_signed_response_alg: RS256`

#### Scenario: An HMAC algorithm is requested
- **WHEN** a client registers with `id_token_signed_response_alg: HS256`
- **THEN** registration fails with `invalid_client_metadata`

#### Scenario: Admin creation without the parameter
- **WHEN** an admin creates a client through `POST /admin/applications` without `id_token_signed_response_alg`
- **THEN** the client's ID tokens are signed with `EdDSA`

### Requirement: Each realm has at most one RSA ID-token key
The RSA ID-token key SHALL be per realm, RSA-3072, used with RSASSA-PKCS1-v1_5 SHA-256. A stored RSA key with a modulus under 2048 bits SHALL be refused on load. The key SHALL be created the first time a client in the realm selects `RS256`, at registration, update or import; issuance provisions it as a fallback. Concurrent provisioning SHALL converge on one key. A realm with no `RS256` client SHALL have no RSA key.

#### Scenario: The first RS256 client creates the key
- **WHEN** the first client in a realm registers with `id_token_signed_response_alg: RS256`
- **THEN** the realm gets an RSA-3072 ID-token key

#### Scenario: Concurrent provisioning
- **WHEN** two RS256 clients in one realm with no RSA key register at the same time
- **THEN** the realm ends with exactly one RSA key

### Requirement: The realm JWKS publishes the RSA ID-token key
The realm JWKS SHALL be published at `/.well-known/jwks.json` relative to the issuer URL. When the realm has an RSA ID-token key, the JWKS SHALL publish it beside the Ed25519 key as `{"kty": "RSA", "alg": "RS256", "use": "sig", "kid", "n", "e", "x-key-role": "id-token-signing"}`, together with any retiring RSA key still inside its grace window. The key SHALL appear as soon as the first `RS256` client is registered, before that client can be issued an ID token.

#### Scenario: JWKS after the first RS256 registration
- **WHEN** a relying party fetches the realm JWKS right after the first RS256 client registers
- **THEN** the JWKS contains the RSA key with `x-key-role: id-token-signing`

#### Scenario: JWKS endpoints differ per realm
- **WHEN** a client fetches the JWKS of two different realms
- **THEN** the two key sets differ

### Requirement: Signing-key rotation rotates the RSA key too
`POST /admin/realms/{id}/rotate-signing-key` SHALL rotate the realm's RSA ID-token key together with its Ed25519 key, with the same grace semantics. The old RSA `kid` SHALL stay published, and SHALL stay accepted as an `id_token_hint`, until the grace deadline. `grace_period_secs: 0` SHALL revoke it immediately. Rotation SHALL never create an RSA key for a realm that has none.

#### Scenario: Rotation with a grace period
- **WHEN** an admin rotates a realm's signing key with a grace period
- **THEN** the JWKS publishes the new and the old RSA key until the deadline
- **AND** an `id_token_hint` signed with the old RSA key is accepted until the deadline

#### Scenario: Rotation of a realm without RS256 clients
- **WHEN** an admin rotates the signing key of a realm that has no RSA key
- **THEN** the realm still has no RSA key

### Requirement: Backups carry the RSA ID-token key
A backup archive SHALL carry the RSA ID-token key and its retiring predecessors (`id_token_signing_key.json`, `retiring_id_token_signing_keys.json`), re-sealed under the destination's KEK on restore. An archive that has `RS256` clients but no RSA key SHALL refuse to restore unless `--allow-missing-signing-key` is passed.

#### Scenario: Restore across KEKs
- **WHEN** an archive with an RSA ID-token key is restored on a server with a different KEK
- **THEN** ID tokens signed with the key before backup still verify after restore

#### Scenario: Archive with RS256 clients and no RSA key
- **WHEN** an operator restores an archive that has RS256 clients but no RSA key, without `--allow-missing-signing-key`
- **THEN** the restore refuses and writes nothing

### Requirement: JWT authorization requests
Hearth SHALL accept a `request` parameter that holds a signed JWT on an authorization request (RFC 9101). A `request` JWT is optional. It MAY be sent directly to `/authorize` or pushed through PAR. When one is present, Hearth SHALL enforce:

- The `request` JWT MUST be signed with a key from the client's registered JWKS.
- `iss` in the JWT MUST be the `client_id` of the client. A `client_id` in the JWT, when present, MUST match the `client_id` query parameter.
- `aud` in the JWT MUST name the issuer of the realm, the JWT MUST NOT be expired, and its `jti` MUST be new.

The supported signing algorithms (`request_object_signing_alg_values_supported`) SHALL be `EdDSA` (Ed25519), `RS256`, `PS256` and `ES256`.

#### Scenario: A request object overrides a query parameter
- **WHEN** a request object carries a `scope` that differs from the `scope` query parameter
- **THEN** the request object's `scope` is used

#### Scenario: A request object for another client
- **WHEN** the request object's `client_id` differs from the `client_id` query parameter
- **THEN** the request is refused

#### Scenario: A request object with an invalid signature
- **WHEN** the request object is not signed by a key in the client's JWKS
- **THEN** the request is refused

### Requirement: Only the query and fragment response modes are supported
`/authorize` SHALL return its response in one of two modes: `query`, the default for `response_type=code`, or `fragment`. Any other `response_mode` in the query, including `query.jwt`, `fragment.jwt` and `jwt`, SHALL be refused with an error redirect in the default mode, carrying `error=invalid_request` and `error_description=unsupported_response_mode`. One in a request object or in a pushed request SHALL be refused at `/authorize` with `400` and no redirect. Beside a request object the `response_mode` query parameter SHALL be ignored (RFC 9101 §6.3). Every authorization redirect, success and error alike, SHALL carry the RFC 9207 `iss` parameter.

#### Scenario: A JARM response mode is requested
- **WHEN** an authorization request carries `response_mode=query.jwt`
- **THEN** the browser is redirected in `query` mode with `error=invalid_request` and `error_description=unsupported_response_mode`

#### Scenario: Fragment mode
- **WHEN** an authorization request carries `response_mode=fragment` and succeeds
- **THEN** the code, `state` and `iss` are returned in the URI fragment

#### Scenario: An error redirect carries the issuer
- **WHEN** an authorization request fails with an error redirect
- **THEN** the redirect carries the `iss` parameter

### Requirement: Discovery advertises the supported profile
The `/.well-known/openid-configuration` document SHALL advertise, among other fields:

| Field | Value |
|-------|-------|
| `authorization_response_iss_parameter_supported` | `true` |
| `pushed_authorization_request_endpoint` | `{issuer}/as/par` |
| `response_modes_supported` | `["query", "fragment"]` |
| `request_object_signing_alg_values_supported` | `["RS256", "PS256", "ES256", "EdDSA"]` |
| `dpop_signing_alg_values_supported` | `["ES256", "EdDSA"]` |
| `end_session_endpoint` | `{issuer}/end_session` |
| `introspection_endpoint_auth_methods_supported` | `["client_secret_basic", "client_secret_post", "private_key_jwt"]` |
| `revocation_endpoint_auth_methods_supported` | `["none", "client_secret_basic", "client_secret_post", "private_key_jwt"]` |

`introspection_endpoint_auth_methods_supported` SHALL never list `none`. Discovery SHALL NOT advertise `require_pushed_authorization_requests`. The realm-scoped document at `GET /realms/{realm}/.well-known/openid-configuration` and the global document SHALL both include every field, `end_session_endpoint` included.

#### Scenario: A relying party reads the realm document
- **WHEN** a relying party fetches `/realms/{realm}/.well-known/openid-configuration`
- **THEN** the document carries every field in the table, with `{issuer}` the realm issuer

#### Scenario: Introspection never advertises none
- **WHEN** a client reads `introspection_endpoint_auth_methods_supported`
- **THEN** the list does not contain `none`

#### Scenario: PAR is not required
- **WHEN** a client reads the discovery document
- **THEN** it has no `require_pushed_authorization_requests` field

### Requirement: Each realm is its own issuer
Each realm SHALL be its own OIDC issuer, `{oidc.issuer}/realms/{name}`, which is the `issuer` of the realm discovery document (`/realms/{name}/.well-known/openid-configuration`). Every artifact a realm issues SHALL carry that issuer, whichever route (realm-scoped or `X-Realm-ID`) produced it: ID tokens from the code exchange and the device grant, access and refresh tokens, the RFC 9207 `iss` authorization-response parameter, logout tokens and the front-channel `iss` parameter (OIDC Core §3.1.3.7 step 2, Discovery §4.3). The server-level document at `/.well-known/openid-configuration` SHALL describe the host itself, with `issuer` = `oidc.issuer`. Its endpoints need an `X-Realm-ID` header, and no realm token carries its issuer.

#### Scenario: A token issued through the header route
- **WHEN** a client obtains tokens from `POST /token` with `X-Realm-ID`
- **THEN** the tokens' `iss` equals the `issuer` of `/realms/{name}/.well-known/openid-configuration`

#### Scenario: Discovery documents differ per realm
- **WHEN** a client fetches the discovery documents of two realms
- **THEN** each document's `issuer` names its own realm

### Requirement: Pushed authorization requests
PAR SHALL be available to every client and SHALL never be required. A client MAY call `/authorize` directly instead. The pushed request SHALL be stored under the authenticated client. A request object in a pushed request MUST carry that client as `iss`, and, when it has a `client_id` claim, as `client_id` too (RFC 9101 §6.3); otherwise the push SHALL be refused with `400`. Both JSON authorize routes (`POST /authorize` with `X-Realm-ID` and `POST /realms/{realm}/authorize`) SHALL accept a `request_uri` (RFC 9126): the pushed entry is consumed, single-use, and supplies every parameter, and a `client_id` in the body MUST match it.

#### Scenario: A pushed request is used twice
- **WHEN** a client uses the same `request_uri` a second time
- **THEN** the second use is refused

#### Scenario: A request object names another client
- **WHEN** a client pushes a request object whose `iss` is a different client
- **THEN** the push is refused with `400`

### Requirement: The authorization endpoint has a browser path and a machine path
`GET /realms/{realm}/authorize` SHALL answer `303 See Other` to the UI authorize page `/ui/realms/{realm}/oauth/authorize`, preserving every query parameter. `GET /authorize` SHALL do the same to `/ui/oauth/authorize`. A `POST` to either path with `Content-Type: application/x-www-form-urlencoded` is a browser authorization request (OIDC Core §3.1.2.1): it SHALL answer `303 See Other` to the same UI authorize page, with every posted parameter in the query string, so that it gets the same checks as a GET. A `POST` with any other `Content-Type` is the machine path for server-to-server flows. `POST /realms/{realm}/authorize` on the machine path SHALL return a JSON authorization code that the caller can exchange at `/token`. The machine path SHALL require a valid Bearer token. The token's `sub` claim SHALL be the user identity, and any `user_id` field in the request body SHALL be ignored.

#### Scenario: A SPA redirects the browser to the advertised endpoint
- **WHEN** a browser sends `GET /realms/{realm}/authorize?client_id=…&state=…`
- **THEN** the response is `303` to `/ui/realms/{realm}/oauth/authorize` with the same query string

#### Scenario: A relying party sends the authorization request as a form POST
- **WHEN** a browser sends `POST /realms/{realm}/authorize` with `Content-Type: application/x-www-form-urlencoded` and the body `client_id=…&state=…`
- **THEN** the response is `303` to `/ui/realms/{realm}/oauth/authorize` with the posted parameters as the query string
- **AND** no Bearer token is needed

#### Scenario: An unauthenticated machine authorize
- **WHEN** a caller posts a JSON body to `/realms/{realm}/authorize` without a Bearer token
- **THEN** the request is refused and no code is minted

#### Scenario: A body names another user
- **WHEN** a caller posts to `/realms/{realm}/authorize` with a valid Bearer token and a `user_id` that names another user
- **THEN** the code is minted for the token's `sub`

### Requirement: A non-interactive authorize speaks only for its own client
The JSON authorize routes cannot show a consent screen, so they SHALL mint a code only for a client the Bearer token may speak for. A token issued to a client (RFC 9068 `client_id` claim) MAY authorize that client only. A token that names no client, a Hearth first-party session token, MAY authorize a first-party client only. Any other request SHALL be refused with `403` and `error_code: "HEARTH_CLIENT_MISMATCH"` before any side effect. The consent rule (a third-party client needs a recorded consent covering the scopes, `HEARTH_CONSENT_REQUIRED`) and the MFA-use rule SHALL still apply on top. The global and the realm-scoped route SHALL apply the same rule.

#### Scenario: A third-party token targets a first-party client
- **WHEN** a token issued to a third-party client posts to `/realms/{realm}/authorize` naming a first-party public client
- **THEN** the response is `403` with `error_code: "HEARTH_CLIENT_MISMATCH"`
- **AND** no code is minted

#### Scenario: A third-party client without consent
- **WHEN** a third-party client's own token authorizes that client for scopes the user has not consented to
- **THEN** the request is refused with `HEARTH_CONSENT_REQUIRED`

### Requirement: OAuth POST endpoints accept form and JSON bodies
The OAuth 2.0 and OIDC POST endpoints below SHALL accept both `application/x-www-form-urlencoded` and `application/json`. The `Content-Type` header selects the decoder. A form body and the equivalent JSON body SHALL produce identical behaviour, and authentication, DPoP and rate-limit checks SHALL run identically on both. Any other content type SHALL be refused with `415 Unsupported Media Type`.

| Endpoint | Header-routed path | Realm-scoped twin | RFC mandating form |
|----------|--------------------|-------------------|--------------------|
| Token | `POST /token` | `POST /realms/{realm}/token` | RFC 6749 §4.1.3 |
| Revocation | `POST /revoke` | `POST /realms/{realm}/revoke` | RFC 7009 §2.1 |
| Introspection | `POST /introspect` | `POST /realms/{realm}/introspect` | RFC 7662 §2.1 |
| Device Authorization | `POST /device_authorization` | `POST /realms/{realm}/device_authorization` | RFC 8628 §3.1 |
| Pushed Authorization Request | `POST /as/par` | `POST /realms/{realm}/as/par` | RFC 9126 §2.1 |

Client credentials in the request body (`client_id` / `client_secret`, RFC 6749 §2.3.1) SHALL be honoured on the form path as well as the header path. Dynamic client registration (`POST /register`, RFC 7591) and the JSON permission-decision endpoint SHALL remain JSON-only.

#### Scenario: A form-encoded token request
- **WHEN** a client posts a form-encoded body to `/realms/{realm}/token`
- **THEN** the request is not refused with `415`

#### Scenario: A form-encoded request on the global endpoints
- **WHEN** a client posts a form-encoded body with `X-Realm-ID` to `/token`, `/revoke` or `/introspect`
- **THEN** the body is parsed

#### Scenario: An unsupported content type
- **WHEN** a client posts `text/plain` to `/token`
- **THEN** the response is `415 Unsupported Media Type`

### Requirement: The token endpoint refuses unknown grant types
`POST /token` and `POST /realms/{realm}/token` SHALL refuse a `grant_type` they do not support with `400` and `{"error":"unsupported_grant_type"}` (RFC 6749 §5.2). The response SHALL NOT echo the caller's `grant_type` back.

#### Scenario: An unknown grant type
- **WHEN** a client posts `grant_type=urn:example:unknown` to `/realms/{realm}/token`
- **THEN** the response is `400` with `error` `unsupported_grant_type`
- **AND** the body does not contain `urn:example:unknown`

### Requirement: Revocation is restricted to the caller's own tokens
`/revoke` and its realm twin SHALL revoke a token only when it was issued to the authenticated client (RFC 7009 §2.1). The issuing client SHALL be resolved, in order:

| Token shape | Issuing client |
|-------------|----------------|
| Carries `act` (RFC 8693 exchanged, delegated tokens) | the outermost `act.sub`: the client that performed the exchange |
| Carries `azp` (ID tokens) | `azp` |
| Carries `fid` and no `azp` (access and refresh tokens from the `authorization_code` and `device_code` grants and from the magic-link grant, and every rotation of them) | the grant family's `client_id` |
| Sessionless (`sid = "none"`: `client_credentials`, `jwt-bearer`) | `sub`, the client itself |
| Anything else | none |

Required-action completion, and console, admin and bootstrap logins SHALL record no client on the grant family. Audience membership SHALL NOT confer ownership. A token issued to no client SHALL NOT be revocable through these endpoints by any client. A delegated token (one carrying `act`) SHALL be revoked by its `jti`, leaving the subject's session live. A token issued to another client SHALL be a silent no-op: the response is `200`, identical to the response for an invalid token (RFC 7009 §2.2), and nothing is revoked or audited.

#### Scenario: A client revokes another client's token
- **WHEN** a client posts another client's access token to `/revoke`
- **THEN** the response is `200`
- **AND** the token stays valid and no audit event is written

#### Scenario: A resource server revokes a token naming it in `aud`
- **WHEN** a resource server's client posts a user token whose `aud` names it but which was issued to another client
- **THEN** nothing is revoked

#### Scenario: A delegated token is revoked
- **WHEN** the exchanging client revokes a token it obtained by token exchange
- **THEN** that token stops validating
- **AND** the subject token's session stays live

#### Scenario: A first-party session token is presented
- **WHEN** any client posts a Hearth first-party session token to `/revoke`
- **THEN** nothing is revoked

### Requirement: An exchanged token keeps the subject's introspection audience
Token exchange SHALL record the exchanging client in `act.sub` and SHALL NOT set `azp` on the exchanged token. A resource server that introspects a delegated token SHALL be judged by the same rule as for the subject token: for a user-session token the clients that `rbac-token-claims` names, and for a machine token the machine subject's own client or an `aud` member.

#### Scenario: A resource server introspects an exchanged user token
- **WHEN** a resource server that is an `aud` member introspects a token exchanged from a user's access token
- **THEN** the response is `active: true`

### Requirement: Token exchange is limited to registered confidential clients
On `POST /token` (realm from `X-Realm-ID`) and `POST /realms/{realm}/token`, the token exchange grant (`urn:ietf:params:oauth:grant-type:token-exchange`) SHALL apply a per-client policy before it reads the subject token:

- The client MUST be a registered client whose status is `active`. An archived or unknown client SHALL be refused with `401 invalid_client`.
- The client MUST be confidential: it has a client secret or `private_key_jwt` keys. A public client SHALL be refused with `400 unauthorized_client`.
- The client's `grant_types` MUST include `urn:ietf:params:oauth:grant-type:token-exchange`, else `400 unauthorized_client`.

A `subject_token` that is expired, revoked, or not an access token SHALL be refused with `400 invalid_grant`.

#### Scenario: A public client exchanges a token
- **WHEN** a public client calls the token exchange grant
- **THEN** the response is `400 unauthorized_client`

#### Scenario: The grant type is not registered
- **WHEN** a confidential client whose `grant_types` lacks the token-exchange grant calls it
- **THEN** the response is `400 unauthorized_client`

#### Scenario: An archived client
- **WHEN** an archived client calls the token exchange grant
- **THEN** the response is `401 invalid_client`

### Requirement: Token exchange targets come from an allowlist
Each `audience` and `resource` value in a token exchange MUST either be an audience the subject token already carries, or equal the `resource_uri` of a protected resource in the realm's identity registry. Any other value SHALL be refused with `400 invalid_target` (RFC 8693 §2.2.2). `audience` SHALL replace the minted `aud`. `resource` SHALL replace it too, so the exchanged token does not keep Hearth's audience. A subject token MAY be one that is bound to a protected resource. A value the subject token already carries in `aud` SHALL be kept verbatim. Any other accepted target SHALL be minted into `aud` in canonical form. There SHALL be no admin REST write API for the registry.

#### Scenario: The audience is a registered protected resource
- **WHEN** a client exchanges a token with `audience=https://mcp.acme.example` and the realm's `protected_resources` lists that URI
- **THEN** the exchanged token's `aud` is `https://mcp.acme.example`

#### Scenario: An unregistered audience
- **WHEN** a client exchanges a token with an `audience` that is neither in `protected_resources` nor in the subject token's `aud`
- **THEN** the response is `400 {"error":"invalid_target"}`

#### Scenario: A resource token cannot come back to Hearth
- **WHEN** a client exchanges a token whose `aud` is a protected resource with `audience=hearth`
- **THEN** the response is `400 {"error":"invalid_target"}`

### Requirement: Resource indicators have one canonical form
Every resource indicator Hearth handles SHALL be compared in one canonical form: the YAML `protected_resources[].resource_uri` at config load, an exchange's `audience` and `resource`, an authorization grant's `resource`, and RBAC's resource scope lookup. The canonical form SHALL:

- lowercase the scheme and the host, and keep the case of the path and the query;
- drop the scheme's default port (`:443` for `https`, `:80` for `http`);
- drop trailing slashes (`https://mcp.acme.example/` becomes `https://mcp.acme.example`, `/v1/` becomes `/v1`);
- keep the query verbatim;
- refuse fragments, userinfo and a missing host.

Config load SHALL refuse a `resource_uri` that is not a valid resource indicator or has surrounding whitespace, a `resource_uri` declared twice in one realm after canonicalization, an `mcp:`-prefixed bundle name that is not `mcp:{category}:{action}`, and, outside `--dev`, a `resource_uri` that is not `https`, loopback included.

#### Scenario: Two spellings of one resource
- **WHEN** a realm registers `https://mcp.acme.example/api` and a client exchanges with `audience=HTTPS://MCP.Acme.Example:443/api/`
- **THEN** the exchange is accepted as the same resource

#### Scenario: Path case and port are significant
- **WHEN** a client exchanges with `audience=https://mcp.acme.example/API`, `http://mcp.acme.example/api` or `https://mcp.acme.example:8443/api`
- **THEN** each answers `invalid_target`

#### Scenario: A duplicate after canonicalization
- **WHEN** one realm's YAML lists `https://rs.example.com/api` and `HTTPS://RS.example.com:443/api/`
- **THEN** config load fails

### Requirement: Account and realm-feed endpoints take first-party tokens only
Endpoints that act with the user's full authority over their own account SHALL judge the client the token was issued to (RFC 9068 `client_id`; none means a first-party session token). `GET /oauth/consents`, `POST /webauthn/register/begin`, `POST /webauthn/register/complete`, `GET /webauthn/credentials`, `DELETE /webauthn/credentials/{credential_id}` and the DCR initial access token (`POST /register`, both forms) SHALL refuse a third-party client's token with `403`, whatever permissions the realm's claim profile released to it. `DELETE /oauth/consents/{client_id}` SHALL refuse a third-party client's token unless `client_id` is that client itself.

#### Scenario: A third-party app lists the user's consents
- **WHEN** a third-party client's token calls `GET /oauth/consents`
- **THEN** the response is `403`

#### Scenario: A third-party app registers a passkey
- **WHEN** a third-party client's token calls `POST /webauthn/register/begin`
- **THEN** the response is `403`

#### Scenario: An app disconnects itself
- **WHEN** a third-party client's token calls `DELETE /oauth/consents/{client_id}` with its own `client_id`
- **THEN** the consent is revoked

#### Scenario: An app revokes consent to another app
- **WHEN** a third-party client's token calls `DELETE /oauth/consents/{client_id}` naming another client
- **THEN** the response is `403`

### Requirement: Passkey removal requires a step-up proof
`DELETE /webauthn/credentials/{credential_id}` SHALL require in its JSON body the proof that `mfa-policy` asks for a change of sign-in methods: `totp_code` or `assertion`, the same proof enrolment takes. Without one it SHALL answer `403 step_up_required`. The browser console's passkey removal (`POST /ui/account/passkeys/{id}/delete`) SHALL require the same proof. A locked-out account (too many wrong passwords or TOTP codes) SHALL get `429 too_many_attempts` (`HEARTH_RATE_LIMITED`) with `Retry-After` on every step-up surface.

#### Scenario: Removal without a proof
- **WHEN** a first-party token whose sign-in proved no second factor calls `DELETE /webauthn/credentials/{credential_id}` with no step-up proof
- **THEN** the response is `403 step_up_required` and the passkey stays

#### Scenario: The last way to sign in
- **WHEN** the passkey is the last way to sign in to the account
- **THEN** the response is `409` with `error_code` `HEARTH_LAST_SIGN_IN_METHOD` and the passkey stays

#### Scenario: A locked-out account
- **WHEN** a locked-out account attempts a passkey removal with a step-up proof
- **THEN** the response is `429 too_many_attempts` with `Retry-After`

### Requirement: A hosted form submission never ends in a redirect off Hearth's origin
The UI `Content-Security-Policy` SHALL set `form-action 'self'`, in dev and in production, with no extra origins. Browsers apply `form-action` to every redirect that follows a form submission. So when one of these hosted form POSTs would answer `303 See Other`, Hearth SHALL answer `200` with a continue page instead:

- the sign-in form: realm, realm-scoped and admin
- the TOTP, email-OTP and required-MFA-enrolment second-factor forms
- the required-action forms
- the consent form, approve and deny

The continue page SHALL navigate to the redirect target with a `Refresh: 0;url=…` header and a matching `<meta http-equiv="refresh" content="0;url=…">`. It SHALL show a link to the same target. It SHALL NOT carry a `Location` header. The response SHALL keep every `Set-Cookie` header of the redirect it replaces. A `GET` to these routes, and any response that is not `303`, SHALL be unchanged.

#### Scenario: Sign-in for a client on another origin
- **WHEN** a user submits the sign-in form during an authorization request for a client whose `redirect_uri` is on another origin
- **THEN** the response is `200` with a continue page whose target is the UI authorize URL
- **AND** a browser that follows the page reaches the client's `redirect_uri` with an authorization code

#### Scenario: Consent is approved
- **WHEN** a user approves the consent form
- **THEN** the response is `200` with a continue page whose target is the client's `redirect_uri` with `code` and `state`

#### Scenario: Consent is denied
- **WHEN** a user denies the consent form
- **THEN** the response is `200` with a continue page whose target is the client's `redirect_uri` with `error=access_denied`

#### Scenario: The session cookie survives
- **WHEN** a sign-in form submission succeeds
- **THEN** the continue page response sets the session cookie and the CSRF cookie

#### Scenario: Dev mode keeps the strict directive
- **WHEN** Hearth runs with `--dev` and a browser loads a `/ui` page
- **THEN** the CSP `form-action` directive is exactly `'self'`

### Requirement: Public metadata answers cross-origin reads
Hearth SHALL send `Access-Control-Allow-Origin: *` on every response of its OIDC discovery, RFC 8414, RFC 9728 and JWKS documents (`/jwks` and `/certs` too), and of `/register`, for the server and for each realm. Hearth SHALL NOT send `Access-Control-Allow-Credentials` on these responses, and SHALL NOT add `Access-Control-Allow-Origin: *` to any other route.

#### Scenario: An SPA on another origin reads the realm JWKS
- **WHEN** a page on `https://app.example.com` sends `GET /realms/acme/.well-known/jwks.json` to Hearth on another origin
- **THEN** the response carries `Access-Control-Allow-Origin: *` and no `Access-Control-Allow-Credentials`

#### Scenario: An SPA on another origin reads discovery
- **WHEN** a page on another origin sends `GET /realms/acme/.well-known/openid-configuration`
- **THEN** the response carries `Access-Control-Allow-Origin: *`

#### Scenario: A browser app registers itself
- **WHEN** a page on `https://app.example.com` registers a client with the redirect address `https://app.example.com/cb`
- **THEN** the page can read the registration, and later the token answers for that client

#### Scenario: A credentialed endpoint stays closed
- **WHEN** a page on an origin that the application of the presented token did not register sends `GET /userinfo` with an `Origin` header
- **THEN** the response carries no `Access-Control-Allow-Origin`

### Requirement: A request can demand a fresh sign-in
A browser authorization request with `prompt=login` or `prompt=select_account`, or with a `max_age` (seconds) less than the time since the session's last completed interactive sign-in, SHALL make the user sign in again before a code is issued (OIDC Core §3.1.2.1). The sign-in page is where a user picks another account. With `prompt=none` the request SHALL get `login_required` instead. A `max_age` that is not a non-negative integer SHALL get `invalid_request`. The forced sign-in SHALL be a normal sign-in: a new session, and the old one revoked.

#### Scenario: prompt=login on a live session
- **WHEN** a signed-in browser sends an authorization request with `prompt=login`
- **THEN** the response is a redirect to the realm's sign-in page, and no code is issued
- **AND** after the user signs in, the request issues a code from a new session

#### Scenario: prompt=select_account on a live session
- **WHEN** a signed-in browser sends an authorization request with `prompt=select_account`
- **THEN** the response is a redirect to the realm's sign-in page, and no code is issued

#### Scenario: max_age older than the session's sign-in
- **WHEN** a signed-in browser sends an authorization request with `max_age=0`
- **THEN** the response is a redirect to the realm's sign-in page

#### Scenario: A silent request that needs a sign-in
- **WHEN** a signed-in browser sends an authorization request with `prompt=none` and `max_age=0`
- **THEN** the client gets `error=login_required` with its `state`, and no code

### Requirement: The request resumes once after a forced sign-in
After a forced sign-in, the authorize request SHALL go on to the code without a second forced sign-in only with a resume marker that is signed by the server, bound to the realm and to the other request parameters, at most 10 minutes old, issued before the session's sign-in completed, and not used before. Any other marker SHALL force the sign-in again.

#### Scenario: A replayed resume marker
- **WHEN** the request that resumed after a forced sign-in is sent again with the same marker
- **THEN** the response is a redirect to the sign-in page

#### Scenario: A marker without a new sign-in
- **WHEN** the browser follows the resume URL without signing in again
- **THEN** the response is a redirect to the sign-in page

### Requirement: The ID token carries auth_time
Every ID token from a code that a browser session authorized SHALL carry `auth_time` (OIDC Core §2), the time when the user signed in, in seconds. For a sign-in at Hearth this is the creation time of the session, which is when its interactive sign-in completed, including any required second factor. For a sign-in through a provider it SHALL be the time that the provider states, never later than its answer; if the provider states none, the ID token SHALL carry no `auth_time`. The same SHALL hold for the ID token of a device grant. An ID token from a code that a bearer token authorized SHALL carry the `auth_time` of the sign-in that the token's session comes from, and none if that time is not known.

#### Scenario: auth_time in the ID token
- **WHEN** a code that a browser session authorized is exchanged
- **THEN** the ID token carries `auth_time`, the time that session's sign-in completed

#### Scenario: auth_time of a provider sign-in
- **WHEN** a user returns from a provider whose ID token says `auth_time` two hours ago
- **THEN** Hearth's ID token carries that time

#### Scenario: auth_time of a code from an app's token
- **WHEN** an app authorizes a code with a token that it got two hours after the user signed in
- **THEN** the ID token of that code carries the time of the sign-in

### Requirement: A delegated token does not stand in for the user
A token that carries `act` (RFC 8693) lets an actor call an API for a user. It SHALL NOT be the user's own sign-in. The JSON authorize routes SHALL refuse it with `403` and `error_code: "HEARTH_CLIENT_MISMATCH"`, for every client and before any side effect. The consent and passkey endpoints SHALL refuse it with `403`, whatever client the subject token was issued to.

#### Scenario: A delegated token asks for a code
- **WHEN** a client exchanges a user's token and posts the result to `/authorize` or `/realms/{realm}/authorize`
- **THEN** the response is `403` with `error_code: "HEARTH_CLIENT_MISMATCH"`
- **AND** no code is minted

#### Scenario: A delegated token lists consents
- **WHEN** an exchanged token calls `GET /oauth/consents`
- **THEN** the response is `403`

### Requirement: A non-interactive authorize never widens the bearer's scope
The JSON authorize routes SHALL refuse a request whose granted scope holds a value that the Bearer token's `scope` does not, or whose permissions are more than the Bearer token has now, with `400 invalid_scope`. When a permission scope limits the Bearer token, the request SHALL name such a scope too, because a grant without one carries the user's full permissions. A first-party session token without a `scope` is not limited.

#### Scenario: More scope than the token has
- **WHEN** a token with `scope` `openid` asks for a code with `openid profile`
- **THEN** the response is `400 invalid_scope`

#### Scenario: The same scope name at another resource
- **WHEN** a token without a resource and with `scope` `notes:use` asks, with a pushed request, for `notes:use` at a resource where that name carries a permission the token does not have
- **THEN** the response is `400 invalid_scope`

#### Scenario: A limited token asks without its permission scope
- **WHEN** a token with `scope` `openid docs.view` asks for a code with `openid`
- **THEN** the response is `400 invalid_scope`

### Requirement: A token for a protected resource cannot start a non-interactive authorize
The JSON authorize routes SHALL refuse a Bearer token for a protected resource with `401 invalid_token`, whatever `resource` the request names.

#### Scenario: A token for one resource asks for a code
- **WHEN** a token for a protected resource asks for a code for that resource, for another one or without `resource`
- **THEN** the response is `401 invalid_token`

### Requirement: The OAuth endpoints behave the same at both addresses
Each OAuth endpoint SHALL answer at the root, with the realm in `X-Realm-ID`, and under `/realms/{name}`, with the realm in the path. Both addresses SHALL give the same status, body, headers and metrics. Under `/realms/{name}` a request needs no `X-Realm-ID`. One that disagrees with the path SHALL be refused with `400 realm_mismatch`, and an unknown realm SHALL answer `404 realm_not_found`.

#### Scenario: The decision endpoint under the realm's address
- **WHEN** a resource server posts to `/realms/{name}/oauth/authorize` without `X-Realm-ID`
- **THEN** the answer is the same as from `/oauth/authorize` with `X-Realm-ID`

#### Scenario: The header names another realm
- **WHEN** a request to `/realms/{name}/token` carries the `X-Realm-ID` of another realm
- **THEN** the response is `400` with `error: "realm_mismatch"`

### Requirement: A registered browser origin can use the token endpoints
A preflight for `/token`, `/revoke`, `/introspect` or `/device_authorization` SHALL succeed without an `X-Realm-ID` value, which a browser never sends, and SHALL allow the headers `Authorization`, `Content-Type`, `DPoP` and `X-Realm-ID`. The response SHALL carry `Access-Control-Allow-Origin` only when the client lists the origin in `cors_origins`, on a grant and on a refused grant, and SHALL then expose `DPoP-Nonce`. It SHALL NOT carry `Access-Control-Allow-Credentials`.

#### Scenario: A browser app redeems a code
- **WHEN** a page on an origin in the client's `cors_origins` posts a code to `/token` or `/realms/{name}/token`
- **THEN** the preflight passes and the token response names that origin

#### Scenario: An origin that is not registered
- **WHEN** a page on any other origin sends the same request
- **THEN** the response has no `Access-Control-Allow-Origin`

### Requirement: A missing grant parameter is an invalid request
A token request that lacks a parameter its grant needs SHALL be refused with `400` and `error: "invalid_request"`, with the parameter named in `error_description` (RFC 6749 §5.2). A code that was issued with a `code_challenge` and is redeemed without `code_verifier` SHALL be refused with `invalid_grant`, and a request that has every other parameter but names no client with `401 invalid_client`, for each grant that needs a client. A refresh of a token of a public client needs none.

#### Scenario: No refresh token
- **WHEN** a client posts `grant_type=refresh_token` without `refresh_token`
- **THEN** the response is `400` with `error: "invalid_request"`

### Requirement: A token exchange has one target
A token exchange that names two different targets in `resource` and `audience` SHALL be refused with `400 invalid_target`. A client that needs both asks for one token each.

#### Scenario: Two targets
- **WHEN** a client exchanges a token with `resource` and `audience` set to two different protected resources
- **THEN** the response is `400 {"error":"invalid_target"}`

### Requirement: Only the signed parameters of a request object count
Beside a `request` JWT, Hearth SHALL ignore the same parameters in the query or the form, and SHALL treat one that the JWT leaves out as absent (RFC 9101 §6.3). One parameter is an exception: on a push, a `dpop_jkt` in the form or the key of a DPoP proof SHALL count when the JWT has no `dpop_jkt`, and SHALL be refused when it differs from the one in the JWT. For a JWT sent directly to `/authorize` it SHALL honour `max_age` in the JWT. It SHALL refuse a `code_challenge_method` other than `S256`. `request` together with `request_uri` SHALL be refused.

#### Scenario: A parameter is only outside the request object
- **WHEN** a request object has no `prompt` and the query carries `prompt=none`
- **THEN** Hearth handles the request as one without `prompt`

### Requirement: A push may carry its parameters in the request object alone
`POST /as/par` SHALL accept a body that holds only the client's authentication, `client_id` and `request` (RFC 9126 §3). A body that carries `request_uri` SHALL be refused with `400 invalid_request`.

#### Scenario: Only a request object
- **WHEN** a client pushes `request` without a `redirect_uri` form field
- **THEN** the push succeeds with the `redirect_uri` of the request object

### Requirement: The JSON authorization endpoint does not skip a page the user must see
`POST /authorize` with a JSON body cannot show a page. It SHALL refuse a pushed request whose `prompt` asks for one with `400` and `login_required`, `consent_required` or `account_selection_required`. It SHALL refuse a user who has a pending required action with `400 required_actions_pending`.

#### Scenario: A pushed prompt for a new sign-in
- **WHEN** a client pushes `prompt=login` and sends the `request_uri` in a JSON body
- **THEN** the answer is `400` with `error: "login_required"` and no code

#### Scenario: A pending password change
- **WHEN** a user who must change their password is named by the bearer token
- **THEN** the answer is `400` with `error: "required_actions_pending"` and no code

### Requirement: Every form of an authorization request can carry max_age
`max_age` SHALL count in the query, in a request object, in a pushed form and in a pushed request object. A pushed `max_age` that is not a non-negative integer SHALL be refused with `400 invalid_request`. The browser page SHALL ask for a new sign-in when the last one is older, and SHALL finish the same request afterwards, also when it came from a single-use `request_uri` or request object. `POST /authorize` with a JSON body SHALL answer `400 login_required` instead.

#### Scenario: A pushed max_age and an older sign-in
- **WHEN** a signed-in browser opens a pushed request with `max_age=0`
- **THEN** the user signs in again and the app gets a code

#### Scenario: The JSON endpoint and an older sign-in
- **WHEN** a client pushes `max_age=0` and sends the `request_uri` to the JSON endpoint
- **THEN** the answer is `400` with `error: "login_required"` and no code

### Requirement: A protected request may leave out state
Hearth SHALL accept an authorization request without `state` when it carries a `code_challenge` or a `nonce` (RFC 9700 §2.1), in the query, in a pushed request and in a signed request object. The answer SHALL then have no `state`. A request with none of the three SHALL be refused.

#### Scenario: PKCE without state
- **WHEN** a client sends an authorization request with `code_challenge` and no `state`
- **THEN** it gets a code, and the redirect has no `state` parameter

### Requirement: A missing scope is named in the error
When a client that must name its scopes sends an authorization request without `scope`, the error SHALL be `invalid_scope` with a description that says the `scope` parameter is required.

#### Scenario: A third-party client sends no scope
- **WHEN** a third-party client sends an authorization request without `scope`
- **THEN** its redirect address gets `error=invalid_scope` and that description

### Requirement: One check decides whether a token is still alive
Hearth SHALL use the same check wherever it accepts an access token: bearer authentication, `/userinfo`, introspection, the permission decision, the tool check and token exchange. A token SHALL be refused when it has expired, when its realm is not active, when its session has ended or belongs to another user, when it was revoked, and when the app that holds it was archived or deleted after the token was issued. Introspection SHALL answer `active: false` for a token that the check refuses.

Archiving or deleting an app SHALL end all grants of the app. Withdrawing the consent for an app SHALL end that user's grants of the app, and SHALL leave the user's browser session alone. A code or a device approval that is being redeemed at that moment SHALL give no usable token, and a device approval that is being given at that moment SHALL NOT be stored. An app that is made active again SHALL NOT get back a grant from before. A resource server that checks tokens itself, without a call to Hearth, accepts them until they expire.

#### Scenario: An app is archived
- **WHEN** an administrator archives an app that holds a user's access token
- **THEN** `/userinfo` refuses the token and introspection answers `active: false`

#### Scenario: Consent is withdrawn
- **WHEN** a user withdraws the consent for an app
- **THEN** the app's access token, refresh token and unused authorization code for that user are refused
- **AND** the user stays signed in to Hearth in the browser

#### Scenario: Consent is withdrawn while a code is redeemed
- **WHEN** an app redeems an authorization code at the moment the user withdraws the consent
- **THEN** the app holds no access token or refresh token that works

#### Scenario: An app is made active again
- **WHEN** an app has an unused authorization code, is archived, and is made active again
- **THEN** the code is refused

### Requirement: An unused grant ends with the session that approved it
An authorization code and a device approval SHALL be redeemable only while the browser session that approved them is live. Hearth SHALL NOT issue an authorization code for a session that has ended. A redemption that found the browser session live at the moment of a plain sign-out counts as finished before the sign-out, and is treated like one that was.

#### Scenario: The browser signs out before the code is used
- **WHEN** a user signs out between the authorization and the code exchange
- **THEN** the exchange answers `invalid_grant`

### Requirement: A refresh needs an active user with nothing left to do
A refresh SHALL be refused with `invalid_grant` while the user is not active or has a pending required action. A required action SHALL NOT end the grant: when the user has finished it, the same refresh token SHALL work.

#### Scenario: A required action is added
- **WHEN** an administrator requires a user to change their password, and an app refreshes
- **THEN** the refresh answers `invalid_grant`
- **AND** when the action is no longer pending, the same refresh token works

### Requirement: A verification link confirms the address it was sent to
A link that verifies an email address SHALL be refused when the user's address has changed since the link was sent.

#### Scenario: The address changes before the link is opened
- **WHEN** a verification link was sent and the user's address is changed
- **THEN** the link does not verify the new address

### Requirement: A browser request refused at code issuance goes back to the app
When the browser authorization flow refuses a request at code issuance because of the request itself, the server SHALL redirect to the client's registered redirect URI with `error=invalid_request`, an `error_description` that names the reason, the `state` and the `iss`. When the client is not registered for the `authorization_code` grant, the error SHALL be `unauthorized_client` (RFC 6749 §4.1.2.1). When the server cannot store or read what it needs because the disk is full or the cluster is unavailable, the answer SHALL be a `503` page that asks to try again. Approving the consent page with no scope selected SHALL answer `access_denied` and SHALL store no consent.

#### Scenario: A nonce is used again
- **WHEN** a signed-in user opens an authorization URL whose `nonce` already produced a code
- **THEN** the request is not refused, and the app receives a new code

#### Scenario: A method is missing
- **WHEN** a signed-in user opens an authorization URL that has `code_challenge` and no `code_challenge_method`
- **THEN** the app receives `error=invalid_request` with its `state`, and a description that names `code_challenge_method`

#### Scenario: An app without the code grant
- **WHEN** a signed-in user opens an authorization URL of a client whose `grant_types` lack `authorization_code`
- **THEN** the app receives `error=unauthorized_client` with its `state`

#### Scenario: The disk is full
- **WHEN** a signed-in user opens a valid authorization URL and the server's disk is full
- **THEN** the answer is a `503` page

#### Scenario: No scope is selected
- **WHEN** the user approves the consent page with no scope selected
- **THEN** the app receives `error=access_denied` and no consent is stored

### Requirement: A consent decision goes only to a current redirect URI
Before the server sends a decision on the consent page to the app, it SHALL check that the client is active and still has the redirect URI. When it does not, the server SHALL show an error page and SHALL NOT redirect.

#### Scenario: The redirect URI was removed while the page was open
- **WHEN** an administrator removes the redirect URI and the user then presses Deny
- **THEN** the server answers `400` and does not redirect

### Requirement: A revocation says when it is not complete
Revoking a session SHALL end every refresh token that was issued for it. If one of them cannot be ended, Hearth SHALL still end the others and SHALL answer with the error. A repeated request SHALL end what is left.

#### Scenario: One grant cannot be ended
- **WHEN** a session is revoked and the write that ends its refresh token fails
- **THEN** the request answers with the error, the session is ended, and the same request ends the refresh token when it is sent again

#### Scenario: A refresh during a revocation
- **WHEN** a refresh succeeds after a revocation of the same grant has read it and before the revocation is stored
- **THEN** the revocation ends the newest refresh token too

### Requirement: A deleted user leaves no grant behind
Deleting a user SHALL delete the stored records of the user's sessions, refresh tokens and delegations. A token that was issued in the user's name SHALL be refused.

#### Scenario: A user with delegations is deleted
- **WHEN** a user is deleted after an agent exchanged the user's token
- **THEN** the token of the agent is refused and no record of the delegation is left

### Requirement: Only a spent refresh token counts as reused
Hearth SHALL end a grant because of a reused refresh token only if the presented token is not the newest one in the record of the whole cluster. A node whose copy of the record is older SHALL look again.

#### Scenario: The newest token reaches a node that is behind
- **WHEN** one node has renewed a refresh token and the client presents the new token to a node that does not have the change yet
- **THEN** the refresh succeeds and the session stays signed in

#### Scenario: A spent token reaches a node that is behind
- **WHEN** a client presents a refresh token that was already used to a node that does not have the last change yet
- **THEN** the refresh is refused and the grant and its session end

### Requirement: The RSA key signs ID tokens and logout tokens only
The RSA key SHALL sign only the ID tokens and the logout tokens of a client that registered `id_token_signed_response_alg: RS256`, and the signer SHALL refuse any other token. Every path that validates an access, refresh or required-action token (`validate_token`, introspection, `userinfo`, the refresh grant, SDK `verifyToken`) SHALL accept `EdDSA` alone. Hearth SHALL verify `RS256` only where it receives back an ID token it issued: an `id_token_hint` at RP-initiated logout, and an ID token presented to `/revoke`, which ends its session as an `EdDSA` ID token does.

#### Scenario: An RS256 ID token is used as an access token
- **WHEN** an RS256 ID token is presented as a Bearer token to `/userinfo`
- **THEN** it is refused

#### Scenario: An RS256 ID token is revoked
- **WHEN** a client presents its RS256 ID token to `/revoke`
- **THEN** the token's session ends

### Requirement: Token answers describe the token they carry
Every successful `/token` answer SHALL carry `expires_in` equal to the access token's `exp` minus `iat`, and `scope` equal to the access token's scope; the member SHALL be absent when the token has none. This SHALL hold for every grant type. An access token of a session SHALL expire no later than that session.

#### Scenario: A realm with its own token lifetime
- **WHEN** a realm sets a 300-second access token lifetime and a client refreshes a grant
- **THEN** the answer has `expires_in: 300` and the granted `scope`

### Requirement: A refresh can ask for less scope
A refresh request MAY carry `scope`. The access token SHALL then carry only the requested scopes. The grant is the scope of the sign-in, and the token SHALL carry those requested scopes that the user can have now. A scope outside the grant SHALL be refused with `400 invalid_scope`, and the refresh token SHALL stay usable. The grant itself SHALL keep its scope.

#### Scenario: Less scope
- **WHEN** a client with the scopes `openid profile` refreshes with `scope=openid`
- **THEN** the access token has the scope `openid`
- **AND** the next refresh without `scope` gives `openid profile`

#### Scenario: More scope
- **WHEN** the same client refreshes with `scope=openid phone`
- **THEN** the response is `400 invalid_scope`

#### Scenario: A scope that the user has again
- **WHEN** a user loses and regains the role behind a scope of the sign-in, and the client refreshes with that scope
- **THEN** the access token carries it

### Requirement: Userinfo returns the configured claims unchanged
`/userinfo` SHALL return every claim that the realm's claim profile releases to it, each with its stored type. `email_verified` SHALL be `true` only when the returned `email` is the user's own verified address.

#### Scenario: A value that looks like a number
- **WHEN** a user's display name is `007`
- **THEN** `/userinfo` answers `"name": "007"`

#### Scenario: A mapped e-mail address
- **WHEN** a realm maps `email` to a user attribute with a different address
- **THEN** `/userinfo` answers `"email_verified": false`

### Requirement: A device sign-in matches a browser sign-in
The ID token of a device grant SHALL carry the claims that the realm's claim profile gives an ID token, and the scope that was granted. The ID token SHALL carry `auth_time` of the approving session, and the ID token and the access token SHALL carry the `amr` values of that session. `verification_uri` SHALL be the realm's own page, `/ui/realms/{realm}/device`.

#### Scenario: Approval from a session of another realm
- **WHEN** a browser signed in to another realm opens `verification_uri`
- **THEN** it is sent to the sign-in page of the device's realm

### Requirement: A signed-out browser signs in once
A browser with no session in the realm of an authorization request counts as signed out, also when it has a session in another realm. The endpoint SHALL check the request first, except a plain request without `prompt=none` from a client that is named by the address of a metadata document, which it checks after the sign-in. A `prompt=none` request from such a client that Hearth has not stored yet SHALL get `400`. With `prompt=none` it SHALL redirect to the client with `error=login_required`, for plain, pushed and signed requests. Otherwise it SHALL send the browser to the sign-in page, and one sign-in SHALL satisfy `prompt=login` and `max_age`.

#### Scenario: A silent pushed request
- **WHEN** a signed-out browser presents a pushed request that has `prompt=none`
- **THEN** it is redirected to the client with `error=login_required`

### Requirement: A silent request answers for the user it names
With `prompt=none` and an `id_token_hint` that is not an ID token of the signed-in user, the authorization endpoints SHALL answer `login_required`. `prompt=none` together with another value SHALL be refused with `invalid_request`. A silent request that needs a second factor SHALL be answered with `login_required`, and SHALL leave the browser session as it is.

#### Scenario: Another user
- **WHEN** a client sends `prompt=none` with the ID token of a user who is not the signed-in one
- **THEN** the answer is `login_required`

### Requirement: A request shown in time stays usable during sign-in
A pushed or signed request SHALL be used up when a browser first presents it, and SHALL be refused afterwards and after its expiry (RFC 9126 §4). When the user must sign in first, the browser SHALL finish the same request after the sign-in, however long that takes.

#### Scenario: A slow sign-in
- **WHEN** a browser presents a pushed request in time and the user needs five minutes to sign in
- **THEN** the client receives a code
- **AND** a second use of the same request is refused

### Requirement: Native-app redirect addresses
A client MAY register `http` redirect URIs on `localhost`, `127.0.0.1` and `[::1]`, and private-use scheme URIs with one slash, such as `com.example.app:/callback`. A request SHALL match a registered `127.0.0.1` or `[::1]` URI on any port when the host, path and query are equal. Every other URI SHALL match exactly.

#### Scenario: A port chosen at run time
- **WHEN** a client registered `http://127.0.0.1/cb` and sends `http://127.0.0.1:51004/cb`
- **THEN** the request is accepted

### Requirement: The nonce belongs to the app
Hearth SHALL put the `nonce` of an authorization request in the ID token unchanged, and SHALL NOT refuse a `nonce` that was sent before: the app compares it (OIDC Core §3.1.2.1, §3.1.3.7). An authorization code SHALL still work once.

#### Scenario: A sign-in link is opened twice
- **WHEN** a signed-in user opens the same authorization URL twice, and it has a `nonce`
- **THEN** the app receives a new code each time

### Requirement: The sign-in page gets the login hint
When an authorization request with a `login_hint` sends the browser to the sign-in page, the address of that page SHALL carry the `login_hint`. This SHALL hold for plain, pushed and signed requests. A hint outside a signed request SHALL be ignored. When Hearth does not know the realm yet, the hint stays in the request inside `return_to`, and the sign-in page fills in the address from there.

#### Scenario: A signed-out user
- **WHEN** a signed-out browser sends an authorization request with `login_hint=ada@example.com`
- **THEN** the address of the sign-in page has `login_hint=ada@example.com`

### Requirement: prompt=consent shows the consent page
A browser authorization request with `prompt=consent` SHALL show the consent page, also when consent is recorded and also for a first-party client (OIDC Core §3.1.2.1). For a first-party client Hearth SHALL NOT store the decision. A request that named a permission SHALL stay limited to the permissions that it named, whatever the user ticks. Discovery SHALL advertise `prompt_values_supported: ["none", "login", "consent", "select_account"]`.

#### Scenario: A first-party app asks for consent
- **WHEN** a signed-in user opens an authorization request of a first-party client with `prompt=consent`
- **THEN** the consent page is shown
- **AND** approving it gives the app a code and stores no consent

#### Scenario: The user unticks the only permission
- **WHEN** a first-party app asks for `openid docs.view` with `prompt=consent`, and the user approves only `openid`
- **THEN** the token holds no permission

### Requirement: A wrong response type goes back to the app
When a browser authorization request, plain or signed, names a known client and one of its redirect URIs, and its `response_type` is not `code`, the server SHALL redirect to that URI with `error=unsupported_response_type`, or with `error=invalid_request` when it is missing (RFC 6749 §4.1.2.1). The server SHALL check the client and the redirect URI first. When either is wrong it SHALL show an error page with status `400` and SHALL NOT redirect.

#### Scenario: An unsupported type
- **WHEN** a browser sends an authorization request with `response_type=token` and a registered redirect URI
- **THEN** the app receives `error=unsupported_response_type` with its `state`

#### Scenario: An unregistered redirect URI
- **WHEN** a browser sends the same request with an unregistered redirect URI
- **THEN** the answer is an error page with status `400` and no redirect

### Requirement: A device sign-in can start from one link
The device authorization answer SHALL carry `verification_uri_complete`: the `verification_uri` with the `user_code` in the query (RFC 8628 §3.2). The device page SHALL fill in the code from that link, also when the user signs in first. Opening the link SHALL NOT approve anything: the user goes on to the page that shows the application and the code, and decides there. The page SHALL ignore case, spaces and punctuation in a code (RFC 8628 §6.1).

#### Scenario: A signed-out user opens the link
- **WHEN** a signed-out user opens `verification_uri_complete` and signs in
- **THEN** the device page shows the code in its field, and the device still waits

#### Scenario: A code typed with a dash
- **WHEN** a user enters the code `ABCDEFGH` as `abcd-efgh`
- **THEN** the page shows the application that asks

### Requirement: A magic link is redeemed by an application
The token endpoint SHALL authenticate the client of a `urn:hearth:grant-type:magic-link` request like the client of the `authorization_code` grant, before it reads the link. A request without a known client SHALL get `401 invalid_client`. A third-party application and an agent SHALL get `400 unauthorized_client`, because the user saw no consent page. A refusal of the client, and of a scope for a user who already has an account, SHALL NOT use up the link. The tokens SHALL be issued to that client: they carry its `client_id`, the scopes that the request names, the second-factor rule of the application applies, and a DPoP proof binds them. The answer SHALL hold a refresh token only if the application may use the `refresh_token` grant. A link that is used, overtaken or expired, and a missing second factor, SHALL be `400 invalid_grant`. The client does not need to list the grant in its `grant_types`.

#### Scenario: No client is named
- **WHEN** a caller redeems a magic link at `/token` without a `client_id`
- **THEN** the response is `401 invalid_client`
- **AND** the link still works

#### Scenario: The application requires a second factor
- **WHEN** an application with `mfa_required: true` redeems a magic link
- **THEN** it gets `400 invalid_grant` and no token

#### Scenario: The scope names a permission that the user lacks
- **WHEN** an application redeems a magic link with `scope=openid docs.view`, and the user holds other permissions but not `docs.view`
- **THEN** the token and its refreshes carry no permission

#### Scenario: The application proves a key
- **WHEN** the request carries a valid DPoP proof
- **THEN** the access token names the key in `cnf.jkt`, and `token_type` is `DPoP`

### Requirement: A machine token lives as long as the realm says
A token from the `client_credentials` or the `jwt-bearer` grant SHALL live for the access-token lifetime of the realm, and `expires_in` SHALL say so.

#### Scenario: A realm with short tokens
- **WHEN** a realm sets an access-token lifetime of 60 seconds
- **THEN** a `client_credentials` token expires 60 seconds after it was issued
- **AND** `expires_in` is `60`

### Requirement: A refused access token comes with a challenge
A `401` of `/userinfo`, `/v1/me/permissions` and `/oauth/consents` SHALL carry `WWW-Authenticate` (RFC 6750 §3, RFC 9449 §7.1). A request without a token SHALL get `Bearer` without an `error`. A request with a refused token SHALL get `error="invalid_token"`, or the DPoP error with `algs` when the token is bound or was sent with the `DPoP` scheme.

#### Scenario: An expired token
- **WHEN** a client sends an expired access token to `/userinfo`
- **THEN** the response is `401` with `WWW-Authenticate: Bearer` and `error="invalid_token"`

### Requirement: OAuth refusals use the names of the standard
Every refusal of the token, pushed-authorization, revocation, introspection and device-authorization endpoints SHALL be a JSON body with `error` and `error_code`. A body that cannot be read, a missing parameter and an unregistered redirect address SHALL be `invalid_request`. A known grant that the client may not use SHALL be `400 unauthorized_client`; `unsupported_grant_type` is for a grant that Hearth does not know. A token exchange without `subject_token_type` SHALL be `400 invalid_request` (RFC 8693 §2.1).

#### Scenario: A client uses a grant it does not have
- **WHEN** a client without `client_credentials` in its `grant_types` asks for that grant
- **THEN** the response is `400` with `error` `unauthorized_client`

#### Scenario: A body that is not JSON
- **WHEN** a client posts `{` as `application/json` to `/token`
- **THEN** the response is `400` with `error` `invalid_request`

### Requirement: A token shows its own application the claims it grants
The answers of `/userinfo` and `/v1/me/permissions`, refusals too, SHALL carry `Access-Control-Allow-Origin` for an origin that the application of the presented token registered, and for no other origin. `/userinfo` SHALL NOT show a role, group or permission that the presented token does not grant.

#### Scenario: A page of the application
- **WHEN** a page on a registered origin of the application sends its access token to `/userinfo`
- **THEN** the response names that origin in `Access-Control-Allow-Origin`

#### Scenario: A page of another origin
- **WHEN** a page on an unregistered origin sends the same request
- **THEN** the response carries no `Access-Control-Allow-Origin`

### Requirement: Discovery describes the realm
The discovery document SHALL name `registration_endpoint` only when the realm accepts dynamic registration. In this, the document at the root address SHALL follow the default realm, or the only realm of the server. It SHALL state `frontchannel_logout_supported` and `frontchannel_logout_session_supported` as `true`. The protected-resource document SHALL list in `scopes_supported` only scopes that the realm knows.

#### Scenario: Registration is off
- **WHEN** the `dcr_policy` of the realm is `disabled`
- **THEN** its discovery document has no `registration_endpoint`
- **AND** the root document has none either, when this is the default realm or the only one

### Requirement: Introspection names the actor
The introspection answer of a delegated token SHALL carry the `act` claim of that token (RFC 8693 §4.1).

#### Scenario: A resource server introspects an exchanged token
- **WHEN** a resource server introspects a token from a token exchange
- **THEN** the answer carries `act.sub`, the client that performed the exchange
