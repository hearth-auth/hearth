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

`createHearthAuth` SHALL offer `onTokenChange(listener)`, which calls the listener after each login, refresh and end of the session, also when another tab caused it. The React hooks SHALL check again when the token changes.

#### Scenario: Reload
- **WHEN** a signed-in user reloads the page, and the app calls `restoreSession()`
- **THEN** it resolves to `true`, `isAuthenticated()` returns `true`, and a mounted `useHasPermission()` shows the permission without another render by the app

#### Scenario: Hearth cannot be reached
- **WHEN** the app calls `restoreSession()` while Hearth cannot be reached
- **THEN** the call rejects, the stored refresh token stays, and a later call can succeed
