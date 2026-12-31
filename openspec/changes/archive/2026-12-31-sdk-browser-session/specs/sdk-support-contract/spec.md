## MODIFIED Requirements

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

`handleCallback()` needs no required-action detection. Hearth runs pending required actions itself, at `/required-action/{ACTION}` during `/authorize`, before it issues a code. The callback always carries an ordinary `code`, and the exchange yields an ordinary access token. The server never adds a `required_action_redirect_uri` callback parameter, and never issues a `token_type === "required_action"` token from the code exchange.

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
