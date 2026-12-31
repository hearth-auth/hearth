## ADDED Requirements

### Requirement: Login options
The call that starts a login SHALL take the options `organization` (the ID or the slug), `prompt` and `resource`, and SHALL send each one as the `/authorize` parameter of the same name. An option that is not set SHALL NOT appear in the URL. The SDK SHALL NOT offer an option that `/authorize` does not know.

| SDK | Call |
|---|---|
| TypeScript | `client.beginLogin(redirectUri, scope?, options?)`, `startLogin(client, options)`, `buildAuthorizationUrl(options)`, and `startLogin(options?)` of `createHearthAuth` |
| Go | `client.BeginLoginWith(ctx, redirectURI, LoginOptions)` |
| Python | `client.begin_login(redirect_uri, scopes, organization=, prompt=, resource=)` |

#### Scenario: Sign in to an organization
- **WHEN** an application starts a login with `organization` set to `acme`, and a member of `acme` signs in
- **THEN** the access token carries the organization's ID as `oid`, and the SDK's organization check for that ID is true

#### Scenario: No options
- **WHEN** an application starts a login without these options
- **THEN** the authorization URL has no `organization`, `prompt` or `resource` parameter

### Requirement: Several scopes in one call
A call that takes several scopes as separate arguments SHALL request all of them.

#### Scenario: Two scopes in Go
- **WHEN** a Go application calls `ClientCredentials(ctx, "read:users", "write:reports")`
- **THEN** the token request has the scope `read:users write:reports`

### Requirement: Browser session after a reload
The access token lives in memory, so a page load starts without one. `createHearthAuth` SHALL offer `restoreSession()`, which gets a new access token with the stored refresh token.

- It SHALL resolve to `true` when the page holds a usable access token afterwards.
- It SHALL resolve to `false` when no session is stored, or when Hearth refused the refresh token.
- It SHALL reject on a network or server failure, and SHALL keep the stored session.

A stored session belongs to one realm and one client ID: `createHearthAuth` for another SHALL NOT send, show or remove its tokens.

`createHearthAuth` SHALL offer `onTokenChange(listener)`, which calls the listener after each login, refresh and end of the session, also when another tab caused it. The React hooks SHALL check again when the token changes.

#### Scenario: Reload
- **WHEN** a signed-in user reloads the page, and the app calls `restoreSession()`
- **THEN** it resolves to `true`, `isAuthenticated()` returns `true`, and a mounted `useHasPermission()` shows the permission without another render by the app

#### Scenario: Two applications on one origin
- **WHEN** an application with the same storage and prefix but another client ID calls `restoreSession()`
- **THEN** it resolves to `false`, no request is sent, and the stored session stays

#### Scenario: Hearth cannot be reached
- **WHEN** the app calls `restoreSession()` while Hearth cannot be reached
- **THEN** the call rejects, the stored refresh token stays, and a later call can succeed

## MODIFIED Requirements

### Requirement: Error types
Every SDK MUST define and expose these 10 error types. Language-native error handling applies: Go uses sentinel errors and named types, Python uses exceptions, TypeScript uses typed `Error` subclasses, PHP uses `\Throwable`.

| Error | When thrown |
|---|---|
| `ConfigurationError` | Required configuration is missing, or the issuer URL is invalid |
| `DiscoveryError` | The OIDC discovery endpoint is unreachable, or returned invalid JSON |
| `JWKSFetchError` | The JWKS endpoint is unreachable, or returned an invalid response (not an unknown `kid`) |
| `TokenExpiredError` | The `exp` claim is in the past |
| `TokenNotYetValidError` | The `nbf` claim is in the future, beyond the 5 s clock skew |
| `TokenInvalidError` | Invalid signature, malformed JWT, algorithm mismatch, or a `kid` absent from the JWKS after one re-fetch |
| `TokenIssuerError` | `iss` does not match the configured issuer |
| `TokenAudienceError` | `aud` does not contain the expected audience |
| `IntrospectionError` | The introspection endpoint is unreachable, or returned an error |
| `RequiredActionError` | Hearth issues no tokens because the user has pending actions, or a token with `token_type === "required_action"` is presented as an access token |

TypeScript classes, Go types and Python exceptions use the names in the Error column. PHP classes end in `Exception` instead: `ConfigurationException`, `DiscoveryException`, `JWKSFetchException`, `TokenExpiredException`, `TokenNotYetValidException`, `TokenInvalidException`, `TokenIssuerException`, `TokenAudienceException`, `IntrospectionException`, `RequiredActionException`.

#### Scenario: Unknown kid error name
- **WHEN** each SDK verifies a token whose `kid` is not published
- **THEN** each SDK reports `TokenInvalidError` (PHP `TokenInvalidException`)

#### Scenario: Discovery failure error name
- **WHEN** the discovery endpoint answers with HTML instead of JSON
- **THEN** the SDK throws `DiscoveryError`

### Requirement: Required-action errors
`RequiredActionError` SHALL expose the names of the pending actions (for example `["VERIFY_EMAIL", "UPDATE_PASSWORD"]`), filled from the `actions` of the server's answer, or from the presented token's `required_actions` claim: TypeScript `requiredActions`, Go `RequiredActions`, Python `required_actions`, PHP `getRequiredActions()`. It SHALL carry no redirect URL: the server never supplies one.

A call that asks for tokens (code exchange, refresh, device flow, magic link) SHALL raise it when the server answers `{"error": "required_actions_pending", "actions": [...]}`. Hearth issues no required-action token; that check is defensive. In browser and OIDC flows nothing reaches the application: Hearth runs the pending actions itself, at `/required-action/{ACTION}` during `/authorize`, before it issues an authorization code.

#### Scenario: Required-action token at the middleware
- **WHEN** the middleware receives a token with `token_type: "required_action"` and `required_actions: ["VERIFY_EMAIL"]`
- **THEN** the SDK raises `RequiredActionError` whose pending actions are `["VERIFY_EMAIL"]`, with no redirect URL

#### Scenario: Pending actions in the answer
- **WHEN** a token call gets `400` with `{"error": "required_actions_pending", "actions": ["VERIFY_EMAIL"]}`
- **THEN** the SDK raises `RequiredActionError` whose pending actions are `["VERIFY_EMAIL"]`

### Requirement: SDK documentation
Every SDK SHALL contain:

- a `README.md` with installation, configuration, usage examples and a quickstart that reaches a first verified token in under 5 minutes;
- a full API reference, generated from source or written by hand;
- one runnable example per supported framework;
- a troubleshooting section that covers the common errors of the error taxonomy;
- one line that says which server the SDK is for: the SDK and the server have the same major version, so SDK 6.x is for Hearth server 6.x.

#### Scenario: Troubleshooting a common error
- **WHEN** a developer gets `TokenAudienceError` and opens the SDK README
- **THEN** the troubleshooting section explains the error and how to fix it
