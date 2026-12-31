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
- It SHALL resolve to `false` when no session is stored, when Hearth refused the refresh token, or when another tab continued the session and this tab holds a used token.
- It SHALL reject on a network or server failure, and SHALL keep the stored session.

A stored session belongs to one realm and one client ID: `createHearthAuth` for another SHALL NOT send or show its tokens, and SHALL NOT remove them, except that a completed login replaces the session that the store holds under the same prefix.

`createHearthAuth` SHALL offer `onTokenChange(listener)`, which calls the listener after each login, refresh and end of the session, also when another tab caused it. When the app passes `onTokenChange` to `createHearth`, the React hooks SHALL check again when the token changes.

#### Scenario: Reload
- **WHEN** a signed-in user reloads the page, and the app has passed `onTokenChange` to `createHearth` and calls `restoreSession()`
- **THEN** it resolves to `true`, `isAuthenticated()` returns `true`, and a mounted `useHasPermission()` shows the permission without another render by the app

#### Scenario: Two applications on one origin
- **WHEN** an application with the same storage and prefix but another client ID calls `restoreSession()`
- **THEN** it resolves to `false`, no request is sent, and the stored session stays

#### Scenario: Hearth cannot be reached
- **WHEN** the app calls `restoreSession()` while Hearth cannot be reached
- **THEN** the call rejects, the stored refresh token stays, and a later call can succeed

## MODIFIED Requirements

### Requirement: Per-SDK symbol names
Every SDK SHALL expose each canonical method under the language-specific name in this table. A rule that says "every SDK MUST expose `verifyToken()`" means the name in the Canonical column, in the form of each SDK's column.

| Canonical | TypeScript (`@hearth-auth/sdk`) | Go (`hearth`) | Python (`hearth`) | PHP (`HearthClient`) |
|---|---|---|---|---|
| client construction | `new HearthClient(config: HearthClientConfig)` | `hearth.NewClient(baseURL, realmID, opts...)` | `HearthClient(base_url, realm_id, ...)` | `new HearthClient(issuerUrl, clientId?, clientSecret?, ...)` |
| discovery | `HearthClient.discover()` | internal, on first endpoint use | `HearthClient.discovery()` | `HearthClient::discoverEndpoint(key)` |
| JWKS | `HearthClient.jwksClient()`, `JwksClient.fetchKeys()` | internal | `HearthClient.jwks()` | `HearthClient::getJwksClient()` |
| `verifyToken(token)` | `client.verifyToken(token)` | `client.VerifyToken(ctx, token, aud...)` | `client.verify_token(token)` | `$client->verifyToken($token)` |
| `introspect(token)` | `client.introspect(token)` | `client.Introspect(ctx, req)` | `client.introspect(token, ...)` | `$client->getIntrospectionClient()->introspect(...)` |
| `exchangeCode(code, redirectUri, codeVerifier?)` | `HearthClient.exchangeCode(code, redirectUri, opts?)`; `beginLogin(redirectUri, scope?, options?)` / `completeLogin(code, verifier, redirectUri)` | `Client.ExchangeCode(ctx, TokenRequest)`; `Client.BeginLogin` / `Client.BeginLoginWith` / `Client.CompleteLogin` | `HearthClient.exchange_code(code, client_id, client_secret, redirect_uri, code_verifier=None)`; `begin_login` / `complete_login` | `HearthClient::exchangeCode($code, $redirectUri, $codeVerifier)` |
| `refreshTokens(refreshToken)` | `HearthClient.refreshTokens(refreshToken, scope?)` | `Client.RefreshTokens(ctx, clientID, refreshToken)` | `HearthClient.refresh_tokens(refresh_token, ...)` | `HearthClient::refreshToken($refreshToken)` |
| `clientCredentials(scope?)` | `client.clientCredentials(scope?)` | `client.ClientCredentials(ctx, scope...)` | `client.client_credentials(scope?)` | `$client->clientCredentials($scope)` |
| `startDeviceFlow(scope?)` | `client.startDeviceFlow(scope?)` | `client.StartDeviceFlow(ctx, scope...)` | `client.start_device_flow(scope?)` | `$client->startDeviceFlow($scope)` |
| `pollDeviceToken(deviceCode, interval)` | `client.pollDeviceToken(deviceCode, intervalSeconds)` | `client.PollDeviceToken(ctx, deviceCode)` (platform exception) | `client.poll_device_token(device_code, client_id=None)` (platform exception) | `$client->pollDeviceToken($deviceCode, $interval, $sleepFn = null)` |
| `requestMagicLink(email)` | `client.requestMagicLink(email)` | `client.RequestMagicLink(ctx, email)` | `client.request_magic_link(email)` | `$client->requestMagicLink($email)` |
| `exchangeMagicLink(token)` | `HearthClient.exchangeMagicLink(token)` | `Client.ExchangeMagicLink(ctx, token)` | `HearthClient.exchange_magic_link(token)` | `HearthClient::exchangeMagicLink($token)` |
| `userInfo(accessToken)` | `HearthClient.userinfo(accessToken)` | `Client.UserInfo(ctx, accessToken)` | `HearthClient.userinfo(access_token?)` | `HearthClient::getUserInfo($accessToken)` |
| `permissions(accessToken)` | `HearthClient.mePermissions(accessToken)` | `Client.Permissions(ctx, token)` | `HearthClient.permissions(access_token?)` | `HearthClient::getMyPermissions($accessToken)` |
| `checkPermission(token, permission, organizationId?, resource?)` | `HearthClient.authorize(token, permission, opts?)` (platform exception) | `Client.CheckPermission(ctx, token, CheckPermissionRequest)` | `HearthClient.check_permission(token, permission, ...)` | `HearthClient::checkDecision($accessToken, $params)` (platform exception) |
| middleware | `hearthMiddleware(options)` (Express), `hearthFastifyHook(options)` (Fastify), `authenticateRequest(header, options)`; Next.js `withHearthAuth`, `getHearthClaims` (`@hearth-auth/sdk/nextjs`), `hearthEdgeMiddleware` (`@hearth-auth/sdk/nextjs/edge`) | `RequirePermission(client, permission, cfg)` | `RequirePermissionMiddleware` (ASGI), `WsgiPermissionMiddleware` | `HearthMiddleware` (PSR-15) |
| PKCE | `generateCodeVerifier()`, `generateCodeChallenge(verifier)`, `buildAuthorizationUrl(params)`, `startLogin(client, opts)` | `GeneratePKCE()` | `generate_pkce_pair()` | `HearthClient::generatePkce()` |
| browser auth flow | `createHearthAuth(client, config)` returning `startLogin()`, `handleCallback()`, `logout()`, `refreshAccessToken()`, `restoreSession()`, `onTokenChange(listener)`; `getAccessToken()`, `isAuthenticated()`, `clearTokens()` | N/A (server SDK) | N/A (server SDK) | N/A (server SDK) |
| admin client | `AdminClient` | `Client.Admin(accessToken, realmID)` returning `AdminClient` | `AdminClient(base_url, admin_token, realm_id)` | `AdminClient` |

These deviations from the canonical shape are intentional and permanent:

- **Go and Python poll the device token once per call.** Go `PollDeviceToken(ctx context.Context, deviceCode string) (*TokenResponse, error)` and Python `poll_device_token(device_code, client_id=None)` take no interval. Each call makes one poll. It returns `nil` (Go) or `None` (Python) while the server answers `authorization_pending` or `slow_down`. The caller waits and calls again, and owns the interval.
- **TypeScript OAuth flows live on `HearthClient`.** `beginLogin`, `completeLogin`, `exchangeCode`, `refreshTokens`, `clientCredentials`, `startDeviceFlow`, `pollDeviceToken` and `requestMagicLink` are methods of `HearthClient`, the primary entry point.
- **TypeScript names the decision check `authorize()`.** `HearthClient.authorize(token, permission, opts?)` has the same behavioural contract as `checkPermission()`.
- **PHP names the decision check `checkDecision()`.** `HearthClient::checkDecision($accessToken, $params)` takes the decision parameters (`permission`, `organization_id`, `resource`) as an array.
- **Go, Python and PHP generate PKCE values as a pair.** `GeneratePKCE()` returns a `PKCEPair`, `generate_pkce_pair()` a `PkcePair`, and `HearthClient::generatePkce()` a `PkceChallenge`; each holds the verifier and its `S256` challenge.

#### Scenario: Canonical name maps to a Go symbol
- **WHEN** a rule says every SDK MUST expose `verifyToken()`
- **THEN** the Go SDK satisfies it with `Client.VerifyToken(ctx, token, aud...)`

#### Scenario: TypeScript decision check
- **WHEN** a TypeScript application needs the decision-mode permission check
- **THEN** it calls `HearthClient.authorize(token, permission, opts?)`, which behaves as `checkPermission()`

### Requirement: Browser login flow
The TypeScript browser SDK SHALL implement, through `createHearthAuth(client, config)`:

- **PKCE authorization code flow** (RFC 7636): `startLogin()` redirects; `handleCallback()` exchanges the code for tokens.
- **Realm endpoints**: login and logout SHALL use the realm's authorization and end-session endpoints, also when the application configures the server root.
- **Silent refresh**: renew the access token with the refresh token before it expires, 60 s before expiry or at 80% of the lifetime, whichever is later. A scheduled refresh that fails for a temporary reason SHALL be tried again with a growing pause. When the server refuses the refresh token (`invalid_grant`), the SDK SHALL drop every token, and `isAuthenticated()` SHALL return `false`.
- **One refresh at a time**: concurrent calls to `refreshAccessToken()` SHALL share one token request and its result. Hearth rotates the refresh token on each use, and it treats a second use of the same token as replay and revokes the whole token family. So two parallel requests with one token sign the user out. This holds across browser tabs too: with `sessionStorage` (which the browser copies into a duplicated tab) and `localStorage`, tabs that share a session SHALL take turns and share the new tokens, where the browser has the Web Locks API and `BroadcastChannel`. A copied tab that did not run while another tab refreshed holds a used token: the SDK SHALL NOT send it, and SHALL drop that tab's tokens. For this it MAY keep a digest of the newest refresh token in `localStorage`, never a token. The SDK SHALL send nothing to other tabs with the in-memory or a custom store.
- **Callback check**: `handleCallback()` SHALL refuse a callback whose `state` is not the stored one, also when no login is running.
- **Logout**: clear the local session, and redirect to RP-initiated logout. Without an ID token, which Hearth needs to end a session, redirect to the application's origin.
- **Storage abstraction**: default `sessionStorage`; pluggable (`localStorage`, in-memory, custom). The storage key prefix is configurable.
- **Cross-tab state sync**: `logout()` in one tab SHALL clear the session in the tabs that share it. Syncing a login is optional.

`handleCallback()` needs no required-action detection. Hearth runs pending required actions itself, at `/required-action/{ACTION}` during `/authorize`, before it issues a code. The callback carries an ordinary `code`, or an `error` when the login was refused (for example `access_denied` when the user pressed Deny); `handleCallback()` rejects with it. The exchange of a code yields an ordinary access token. The server never adds a `required_action_redirect_uri` callback parameter, and never issues a `token_type === "required_action"` token from the code exchange.

#### Scenario: Login round trip
- **WHEN** a single-page app calls `startLogin()`, and the user signs in and returns to the callback
- **THEN** `handleCallback()` exchanges the code with the PKCE verifier, and the app holds an access token

#### Scenario: Custom storage
- **WHEN** the app configures an in-memory store and the key prefix `myapp_`
- **THEN** the SDK keeps its state there under keys that start with `myapp_`, and writes nothing to `sessionStorage`

#### Scenario: Logout
- **WHEN** the app calls `logout()`
- **THEN** the SDK clears the local session, and redirects to the realm's end-session endpoint

#### Scenario: The refresh token is not kept in `localStorage`
- **WHEN** a single-page app uses `createHearthAuth` with no storage option, and signs in
- **THEN** the SDK writes no token to `localStorage`; its state lives in `sessionStorage`

#### Scenario: Two refresh calls at the same time
- **WHEN** an app calls `refreshAccessToken()` twice before the first call completes (for example, from an effect that React's `StrictMode` runs twice)
- **THEN** the SDK sends one refresh-token request, both calls complete with its result, and the rotated refresh token is stored
- **AND** a call after that request completes sends a new request

#### Scenario: Logout with the server root configured
- **WHEN** the app configures the server root and a realm name, and calls `logout()`
- **THEN** the browser goes to `{root}/realms/{realm}/end_session`, and Hearth ends the session

#### Scenario: Duplicated tab
- **WHEN** a signed-in tab is duplicated, and the copy refreshes the session on load
- **THEN** both tabs hold tokens that Hearth accepts, also after the first tab's own scheduled refresh

#### Scenario: Copied tab that missed a refresh
- **WHEN** a tab with a copy of the session did not run while the first tab refreshed, and then refreshes itself
- **THEN** it sends no request, drops its tokens and `isAuthenticated()` returns `false`, and the first tab stays signed in

#### Scenario: Temporary failure of a scheduled refresh
- **WHEN** the scheduled refresh gets a `502` or no connection, and the server answers again later
- **THEN** the SDK refreshes the session without a call from the app

#### Scenario: Refused refresh token
- **WHEN** Hearth answers a refresh with `invalid_grant`
- **THEN** the store holds no refresh token or ID token, and `isAuthenticated()` returns `false`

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
| `RequiredActionError` | Hearth issues no tokens because the user has pending actions; in Go and PHP also when a token with `token_type === "required_action"` is presented as an access token |

TypeScript classes, Go types and Python exceptions use the names in the Error column. PHP classes end in `Exception` instead: `ConfigurationException`, `DiscoveryException`, `JWKSFetchException`, `TokenExpiredException`, `TokenNotYetValidException`, `TokenInvalidException`, `TokenIssuerException`, `TokenAudienceException`, `IntrospectionException`, `RequiredActionException`.

#### Scenario: Unknown kid error name
- **WHEN** each SDK verifies a token whose `kid` is not published
- **THEN** each SDK reports `TokenInvalidError` (PHP `TokenInvalidException`)

#### Scenario: Discovery failure error name
- **WHEN** the discovery endpoint answers with HTML instead of JSON
- **THEN** the SDK throws `DiscoveryError`

### Requirement: Required-action errors
`RequiredActionError` SHALL expose the names of the pending actions (for example `["VERIFY_EMAIL", "UPDATE_PASSWORD"]`), filled in TypeScript, Go and Python from the `actions` of the server's answer, and in Go and PHP from the presented token's `required_actions` claim: TypeScript `requiredActions`, Go `RequiredActions`, Python `required_actions`, PHP `getRequiredActions()`. It SHALL carry no redirect URL: the server never supplies one.

In the TypeScript, Go and Python SDKs, a call that asks for tokens (code exchange, refresh, device flow, magic link) SHALL raise it when the server answers `{"error": "required_actions_pending", "actions": [...]}`. Hearth issues no required-action token; that check is defensive. In browser and OIDC flows nothing reaches the application: Hearth runs the pending actions itself, at `/required-action/{ACTION}` during `/authorize`, before it issues an authorization code.

#### Scenario: Required-action token at the middleware
- **WHEN** the middleware receives a token with `token_type: "required_action"` and `required_actions: ["VERIFY_EMAIL"]`
- **THEN** the middleware answers `401` and the handler does not run; in Go, `OnRequiredAction` gets a `RequiredActionError` whose pending actions are `["VERIFY_EMAIL"]`, with no redirect URL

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
