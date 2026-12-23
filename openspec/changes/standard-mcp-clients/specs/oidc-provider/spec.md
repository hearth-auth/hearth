## ADDED Requirements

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

## MODIFIED Requirements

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
- **WHEN** a page on another origin sends `GET /userinfo` with an `Origin` header
- **THEN** the response carries no `Access-Control-Allow-Origin`
