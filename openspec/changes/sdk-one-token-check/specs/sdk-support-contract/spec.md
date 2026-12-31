## ADDED Requirements

### Requirement: One token check for every adapter
Within one SDK, every request adapter SHALL give the same answer for the same token, guards and authorization mode. The check SHALL work as follows:

1. The configured audience is checked in every mode, and a `required_action` token is refused. In embedded mode the token is verified locally (`verifyToken()`). In introspection and decision mode the SDK verifies it locally too, or uses its claims only after Hearth accepted that same token.
2. In introspection mode, roles, groups and permissions come from the introspection answer only, in the guards and in the claims that the handler gets. The answer has no organization groups, so those claims have none. The answer counts as active only when `active` is the JSON boolean `true`, and is refused when `mode` is missing or is not `introspection`.
3. In decision mode, every accepted request has asked `POST /oauth/authorize`. A guard that the endpoint cannot decide (a role), or a decision-mode setup without a permission, SHALL raise `ConfigurationError` at setup, or on use where the SDK builds the check then (the FastAPI dependency and the Django decorator). Two setups do not raise: Go's `RequirePermission` cannot return an error, and with an empty permission it refuses every request; the Django middleware without `HEARTH_PERMISSION` checks nothing (point 4).
4. A token that is sent SHALL be valid, also on a route where a token is optional. Only a request without a token is anonymous. The one exception is the Django middleware in decision mode without `HEARTH_PERMISSION`: it has nothing to ask Hearth, so it checks no token and hands none over.
5. When the token must be verified locally and the discovery document or the JWKS cannot be fetched, the middleware SHALL answer `503 Service Unavailable` without `WWW-Authenticate`. The token was not checked, so the answer SHALL NOT say that it is invalid.
6. After a refusal, the framework SHALL NOT run the route handler, also when the application registers other hooks, or the client closes the connection early.
7. The TypeScript middleware SHALL raise `ConfigurationError` at setup for an empty scope, role or permission guard, also one given as `undefined`, and for a guard on a route where a token is optional. The Python ASGI and WSGI middleware and `require_permission` SHALL raise it for an empty permission, `None` included. The Django middleware SHALL raise it at startup when `HEARTH_PERMISSION` is set to an empty value; only an absent setting or `None` means no global check.

#### Scenario: Role removed after issuance, introspection mode
- **WHEN** the token's `roles` claim holds `editor`, the introspection answer lists no roles, and the route requires the role `editor`
- **THEN** the middleware answers `403`

#### Scenario: Token for another API, introspection mode
- **WHEN** the client's audience is `https://api.example.com`, and Hearth reports a token active whose `aud` is only `hearth`
- **THEN** the middleware answers `401`

#### Scenario: Decision mode without a permission
- **WHEN** an application sets up a TypeScript, ASGI or WSGI middleware in decision mode without a required permission
- **THEN** setup fails with `ConfigurationError`

#### Scenario: Bad token on an optional route
- **WHEN** a request with an expired token reaches a route where a token is optional
- **THEN** the middleware answers `401`

#### Scenario: Issuer unreachable
- **WHEN** a request in embedded mode carries a token, no keys are cached, and the issuer does not answer
- **THEN** the middleware answers `503`, and the handler does not run

#### Scenario: Fastify app with onSend hooks
- **WHEN** a Fastify app has two async `onSend` hooks, and a request without a token reaches `hearthFastifyHook`
- **THEN** the client gets `401`, and the route handler does not run

#### Scenario: Client hangs up on a refused request
- **WHEN** a Fastify 4 or 5 app has an `onSend` hook that waits, and a client sends a request without a token and closes the connection at once
- **THEN** the route handler does not run

#### Scenario: Guard on an optional route
- **WHEN** an application sets up a TypeScript middleware with `required: false` and a required role
- **THEN** setup fails with `ConfigurationError`

#### Scenario: Next.js Route Handler in introspection mode
- **WHEN** `getHearthClaims` runs with a client whose `expectedMode` is `introspection`, and the token's session was revoked
- **THEN** it returns `null`

#### Scenario: Empty permission in the Django settings
- **WHEN** a Django project sets `HEARTH_PERMISSION` to an empty string
- **THEN** the middleware raises `ConfigurationError` at startup

### Requirement: Malformed claims grant nothing
Every supported SDK SHALL refuse a token without an `exp` claim with `TokenInvalidError`. A `roles`, `permissions` or `groups` claim that is not a list SHALL grant nothing.

#### Scenario: Token without exp
- **WHEN** an SDK verifies a correctly signed token that has no `exp` claim
- **THEN** it answers `TokenInvalidError`

#### Scenario: Permissions as a string
- **WHEN** a verified token has the string `no-docs.edit-here` as its `permissions`
- **THEN** a check for the permission `docs.edit` fails

## MODIFIED Requirements

### Requirement: Resource-server middleware
Every server-side SDK (TypeScript on Node.js, Go, Python, PHP) MUST provide HTTP middleware that:

1. Extracts the bearer token from `Authorization: Bearer <token>`.
2. Verifies the token locally, through JWKS, by default. Introspection is opt-in.
3. On success, injects the verified claims into the request context under a well-known key.
4. On a missing or invalid token, answers `401 Unauthorized` with a `WWW-Authenticate` header that starts with `Bearer realm="hearth"`. In decision mode the Go and Python middleware MAY answer `403` for a token that Hearth does not accept, because the endpoint does not tell it from a missing permission. When the keys cannot be fetched, the TypeScript, Go and Python middleware answers `503` (see "One token check for every adapter"), and PHP answers `401`.
5. On insufficient scope or role, answers `403 Forbidden`.
6. On a token with `token_type === "required_action"`, MUST answer `401 Unauthorized`. The supported SDKs name the cause: Go hands a `RequiredActionError` with the pending actions to `OnRequiredAction`, TypeScript names it in `error_description`, and Python in the challenge (`error="required_action"`). PHP answers a plain `401`. Such a token MUST NOT be accepted for general API access. Hearth issues no such token; the check is defensive.
7. Does not call `next` when authentication fails.

The middleware SHALL follow the configured authorization mode: verify, introspect or decide. The browser code of `@hearth-auth/sdk` is exempt from the middleware requirement, but MUST provide equivalent helpers for SPA route guards.

#### Scenario: No token
- **WHEN** a request without an `Authorization` header reaches the middleware
- **THEN** the middleware answers `401` with `WWW-Authenticate: Bearer realm="hearth"`, and the handler does not run

#### Scenario: Valid token reaches the handler
- **WHEN** a request carries a valid token that holds the required permission
- **THEN** the handler runs, and can read the verified claims from the request context

#### Scenario: Missing permission
- **WHEN** a request carries a valid token without the required permission
- **THEN** the middleware answers `403`, and the handler does not run

#### Scenario: Required-action token
- **WHEN** a request carries a token with `token_type: "required_action"`
- **THEN** the middleware answers `401`, and the handler does not run
