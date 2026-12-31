## ADDED Requirements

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
A token request that lacks a parameter its grant needs SHALL be refused with `400` and `error: "invalid_request"`, with the parameter named in `error_description` (RFC 6749 §5.2). A code that was issued with a `code_challenge` and is redeemed without `code_verifier` SHALL be refused with `invalid_grant`, and a request that names no client with `401 invalid_client`.

#### Scenario: No refresh token
- **WHEN** a client posts `grant_type=refresh_token` without `refresh_token`
- **THEN** the response is `400` with `error: "invalid_request"`
