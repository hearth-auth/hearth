## MODIFIED Requirements

### Requirement: Admin client entry point
Every SDK SHALL ship an `AdminClient` type for the Hearth admin API (`/admin/*`), separate from the resource-server `HearthClient`. The TypeScript, Python and PHP SDKs construct it directly. The Go SDK builds it with `Client.Admin(accessToken, realmID)`, which reuses the client's base URL and HTTP client; `realmID` is the UUID of the realm, not the name that the client was built with. `AdminClient` takes:

| Parameter | Type | Required | Meaning |
|---|---|---|---|
| `base_url` | string | Yes | Root URL of the Hearth instance, no trailing slash |
| `realm_id` | string | Yes | ID of the realm to administer |
| `access_token` | string | Yes | A valid access token whose subject holds the `admin` role in the target realm |

`AdminClient` SHALL NOT perform OIDC discovery, and SHALL NOT manage the token lifecycle; the caller obtains and refreshes the admin token, typically through a confidential client's `client_credentials` grant. Every request SHALL send `Authorization: Bearer {access_token}` and `X-Realm-ID: {realm_id}`.

#### Scenario: Headers on every admin call
- **WHEN** an application lists users through `AdminClient`
- **THEN** the request carries `Authorization: Bearer {access_token}` and `X-Realm-ID: {realm_id}`, and the SDK fetched no discovery document

#### Scenario: Go admin client from the client
- **WHEN** a Go application calls `Client.Admin(accessToken, realmID)`
- **THEN** it gets an `AdminClient` that sends that token and that `realmID` on every call

### Requirement: SDK client configuration
Every SDK SHALL expose one primary entry point, configured as below.

| SDK | Entry point | Configuration | Checked at construction |
|---|---|---|---|
| TypeScript | `new HearthClient(config)` | `issuerUrl` (required), `clientId`, `clientSecret`, `jwksTtl` (ms), `introspectionEndpoint`, `httpTimeout` (ms), `realmId`, `expectedMode`, `audience` | `ConfigurationError` when `issuerUrl` is missing, is not a valid URL, is not secure or carries a query or a fragment, when `realmId` is a UUID or differs from the realm in `issuerUrl`, or when `audience` is empty |
| Go | `hearth.NewClient(baseURL, realmID, opts...)` | options `WithClientCredentials(clientID, clientSecret)`, `WithJWKSTTL(ttl)`, `WithAudience(audience)`, `WithHTTPTimeout(timeout)` | nothing at construction; the first call returns a `ConfigurationError` for a realm given as a UUID, a base URL with a query or a fragment, a plain-`http` base URL on a host that is not loopback, or a realm that differs from the one in the base URL |
| Python | `HearthClient(base_url, realm_id, access_token=None, client_id=None, client_secret=None, jwks_ttl=None, timeout=30.0, audience="hearth")` | the parameters listed | `ConfigurationError` for an empty audience, a base URL that is insecure or carries a query or a fragment, a realm given as a UUID, or a realm that differs from the one in the base URL |
| PHP | `new HearthClient($issuerUrl, $clientId, $clientSecret, $jwksTtl, $introspectionEndpoint, $httpTimeout = 10, $tokenAuthorizationMode, ...)` | the parameters listed, plus optional PSR-18 and PSR-17 objects | `ConfigurationException` when `issuerUrl` is empty |

- The client ID is required for flows that need a client identity. The client secret is required for confidential-client flows.
- Only the TypeScript and PHP SDKs accept an override for the discovered introspection URL.
- The timeout for every outbound HTTP call SHALL default to 10 s. The Python SDK's `timeout` defaults to 30 s.
- The JWKS TTL defaults to 5 min. "JWKS cache rules" states how each SDK combines it with `Cache-Control`.

#### Scenario: Issuer URL is not a URL
- **WHEN** an application constructs the TypeScript `HearthClient` with an `issuerUrl` that is not a valid URL
- **THEN** construction fails with `ConfigurationError`, and the SDK sends no request

#### Scenario: Empty issuer URL in PHP
- **WHEN** an application constructs the PHP `HearthClient` with an empty `issuerUrl`
- **THEN** construction fails with `ConfigurationException`

#### Scenario: Default HTTP timeout
- **WHEN** the TypeScript or PHP client is constructed without a timeout, and an outbound call gets no answer
- **THEN** the call fails after 10 s

#### Scenario: Python default timeout
- **WHEN** the Python client is constructed without `timeout`, and an outbound call gets no answer
- **THEN** the call fails after 30 s

### Requirement: SDK capability registry
Every SDK SHALL ship every capability below that applies to it, unless a platform exception in this specification exempts it. An SDK that lacks an applicable capability, with no exception, is non-conforming.

| C-ID | Capability | Applies to |
|---|---|---|
| C-01 | Client configuration | All SDKs |
| C-02 | OIDC discovery | All SDKs |
| C-03 | JWKS fetch and cache | All SDKs |
| C-04 | Token verification (`verifyToken`) | All SDKs |
| C-05 | Token introspection | All SDKs |
| C-06 | Claims API | All SDKs |
| C-07 | Error taxonomy | All SDKs |
| C-08 | Authorization code exchange | All SDKs |
| C-09 | Refresh token flow | All SDKs |
| C-10 | Client credentials flow | All SDKs |
| C-11 | Device authorization flow | All SDKs |
| C-12 | Magic link, send and exchange | All SDKs |
| C-13 | UserInfo endpoint | All SDKs |
| C-14 | Permissions query | All SDKs |
| C-15 | Decision check permission | All SDKs |
| C-16 | HTTP middleware | Server SDKs |
| C-17 | PKCE utilities | TypeScript browser SDK |
| C-18 | Browser auth flow | TypeScript browser SDK |
| C-19 | Admin SDK | All SDKs |

#### Scenario: Server SDK without middleware
- **WHEN** a server SDK ships without HTTP middleware (C-16), and no platform exception names it
- **THEN** the SDK is non-conforming

#### Scenario: Server SDK without a browser flow
- **WHEN** the Go, Python or PHP SDK ships without the browser auth flow (C-18)
- **THEN** the SDK is still conforming, because C-18 applies only to the TypeScript browser SDK

### Requirement: Per-SDK symbol names
Every SDK SHALL expose each canonical method under the language-specific name in this table. A rule that says "every SDK MUST expose `verifyToken()`" means the name in the Canonical column, in the form of each SDK's column.

| Canonical | TypeScript (`@hearth-auth/sdk`) | Go (`hearth`) | Python (`hearth`) | PHP (`HearthClient`) |
|---|---|---|---|---|
| client construction | `new HearthClient(config: HearthClientConfig)` | `hearth.NewClient(baseURL, realmID, opts...)` | `HearthClient(base_url, realm_id, ...)` | `new HearthClient(issuerUrl, clientId?, clientSecret?, ...)` |
| discovery | `HearthClient.discover()` | internal, on first endpoint use | `HearthClient.discovery()` | `HearthClient::discoverEndpoint(key)` |
| JWKS | `HearthClient.jwksClient()`, `JwksClient.fetchKeys()` | internal | `HearthClient.jwks()` | `HearthClient::getJwksClient()` |
| `verifyToken(token)` | `client.verifyToken(token)` | `client.VerifyToken(ctx, token, aud...)` | `client.verify_token(token)` | `$client->verifyToken($token)` |
| `introspect(token)` | `client.introspect(token)` | `client.Introspect(ctx, req)` | `client.introspect(token, ...)` | `$client->getIntrospectionClient()->introspect(...)` |
| `exchangeCode(code, redirectUri, codeVerifier?)` | `HearthClient.exchangeCode(code, redirectUri, opts?)`; `beginLogin(redirectUri, scope?)` / `completeLogin(code, verifier, redirectUri)` | `Client.ExchangeCode(ctx, TokenRequest)` | `HearthClient.exchange_code(code, client_id, client_secret, redirect_uri, code_verifier=None)` | `HearthClient::exchangeCode($code, $redirectUri, $codeVerifier)` |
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
| browser auth flow | `createHearthAuth(client, config)` returning `startLogin()`, `handleCallback()`, `logout()`; `getAccessToken()`, `isAuthenticated()`, `clearTokens()` | N/A (server SDK) | N/A (server SDK) | N/A (server SDK) |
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

### Requirement: Token getter on the claim-check client
The TypeScript SDK SHALL build its claim-check facade with `createHearth({ baseUrl, realmId, issuerUrl, getToken })`, for example `createHearth({ baseUrl, realmId, issuerUrl, getToken: () => currentAccessToken })`. The SDK SHALL call `getToken` on every check, and SHALL wait for its result when it is a Promise. It MUST NOT cache the token internally: tokens change through the application's auth flow, and the getter is the contract. The facade SHALL verify the token against `issuerUrl`, and SHALL use `baseUrl` and `realmId` only for the live permission query. The Go, Python and PHP SDKs take the token on each call instead.

#### Scenario: Token changes between checks
- **WHEN** the application's token changes from one without `docs.edit` to one with it, and the application calls `hasPermission("docs.edit")` again
- **THEN** the second call returns `true`

### Requirement: SDK prohibitions
An SDK MUST NOT:

- poll any endpoint for permission changes;
- hold persistent connections (SSE, WebSocket, streaming RPC) for cache coherence;
- accept a `subject` parameter in any check method: the subject is always the bearer-token user, as the token itself enforces;
- expose vocabulary from earlier tuple-based authorization models;
- persist decoded permissions to disk or across process restarts. Tokens are short-lived; persistence is the application's job, if it needs it.

#### Scenario: No subject parameter
- **WHEN** a developer looks for a way to check another user's permission with `hasPermission`
- **THEN** no check method accepts a subject; the check always applies to the bearer token's user

#### Scenario: Restart drops decoded permissions
- **WHEN** a process restarts
- **THEN** the SDK holds no permissions from before the restart

## REMOVED Requirements

### Requirement: Session-version cache
**Reason**: No configuration key or API could switch session versions on, so no released server ever issued an `sv` claim. The cache had nothing to check.
**Migration**: Use `introspection` or `decision` mode where a revocation must take effect at once, or a shorter `access_token_ttl`.
