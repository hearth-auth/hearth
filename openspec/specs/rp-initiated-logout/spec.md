# rp-initiated-logout Specification

## Purpose
OIDC RP-initiated logout: the end-session endpoint, its hints and redirects, and the fan-out of logout to relying parties.

## Requirements

### Requirement: RP-initiated logout endpoints
Hearth SHALL implement OpenID Connect RP-Initiated Logout 1.0 on two endpoints:

| Endpoint | Method | Realm resolution |
|----------|--------|------------------|
| `/end_session` | `GET`, `POST` | `X-Realm-ID` header (machine clients) |
| `/realms/{realm}/end_session` | `GET`, `POST` | URL path (browser and SPA clients) |

The realm-path endpoint SHALL also clear the Hearth UI session cookies in its response, so a browser redirect after logout forces re-authentication on the next `/authorize` visit.

#### Scenario: A browser logs out through the realm path
- **WHEN** a browser calls `GET /realms/{realm}/end_session` with a valid `id_token_hint`
- **THEN** the session is revoked
- **AND** the response clears the Hearth UI session cookies

#### Scenario: A machine client logs out
- **WHEN** a client calls `POST /end_session` with `X-Realm-ID` and a valid `id_token_hint`
- **THEN** the session is revoked

### Requirement: Logout request parameters
Every logout parameter SHALL be optional:

| Parameter | Rule |
|-----------|------|
| `id_token_hint` | A previously issued ID token: `EdDSA`, or `RS256` for a client that registered it, verified against the realm's active and in-grace keys. It SHALL be accepted when expired. It identifies the session to revoke. |
| `post_logout_redirect_uri` | The URI to send the browser to after logout. It SHALL be used only when the request names a client and the URI is one of that client's registered `post_logout_redirect_uris`. Otherwise it SHALL be dropped silently: the logout still succeeds, with no redirect. |
| `client_id` | The client identifier. When it is absent, the client SHALL be the verified hint's `azp`, or else the hint's `aud` when that holds exactly one value (RP-Initiated Logout 1.0 §3). A hint with more than one `aud` and no `azp` names no client. |
| `state` | An opaque value echoed to `post_logout_redirect_uri` as `?state=…`. |

When no front-channel page is served and no `post_logout_redirect_uri` survives validation, the endpoint SHALL answer `200`. When the request's `Accept` header includes `text/html`, the body SHALL be an HTML page that tells the user they are signed out. Otherwise the body SHALL be `{"message":"logged out"}`.

#### Scenario: An expired hint
- **WHEN** a client calls `/end_session` with an expired but validly signed `id_token_hint`
- **THEN** the session the hint names is revoked

#### Scenario: A hint signed with a retiring key
- **WHEN** a client presents an `id_token_hint` signed with a key that is inside its rotation grace window
- **THEN** the hint is accepted

#### Scenario: A registered redirect with state
- **WHEN** a client calls `/end_session` with `client_id`, a registered `post_logout_redirect_uri` and `state=xyz`
- **THEN** the browser is redirected to that URI with `?state=xyz`

#### Scenario: An unregistered redirect
- **WHEN** a client calls `/end_session` with no `Accept` header, a valid `id_token_hint`, `client_id` and a `post_logout_redirect_uri` that the client did not register
- **THEN** the session is revoked
- **AND** the response is `200` with `{"message":"logged out"}`, with no redirect

#### Scenario: The hint names the client
- **WHEN** a client calls `/end_session` with a valid `id_token_hint` whose `aud` is that client, and a `post_logout_redirect_uri` that the client registered, but no `client_id`
- **THEN** the session is revoked
- **AND** the browser is redirected to that URI

#### Scenario: The hint names a client that did not register the URI
- **WHEN** a client calls `/end_session` with a valid `id_token_hint` and a `post_logout_redirect_uri` that the hint's client did not register, and no `client_id`
- **THEN** the session is revoked
- **AND** the browser is not redirected to that URI

#### Scenario: A redirect without client_id
- **WHEN** a client calls `/end_session` with a valid `id_token_hint` that has more than one `aud` and no `azp`, a `post_logout_redirect_uri`, and no `client_id`
- **THEN** the session is revoked
- **AND** the browser is not redirected to that URI

#### Scenario: A browser with no redirect
- **WHEN** a browser calls `/realms/{realm}/end_session` with `Accept: text/html` and a valid `id_token_hint`, and no redirect survives validation
- **THEN** the response is `200` with an HTML page that tells the user they are signed out

### Requirement: Logout requires a hint and is idempotent
A logout request without an `id_token_hint` SHALL be refused with `400 invalid_request`. When the session the hint names is already gone, the endpoint SHALL still complete the logout without an error, so logout is idempotent.

#### Scenario: No hint
- **WHEN** a client calls `/end_session` with no `id_token_hint`
- **THEN** the response is `400 invalid_request`

#### Scenario: The session was already ended
- **WHEN** a client calls `/end_session` with `client_id`, a registered `post_logout_redirect_uri` and an `id_token_hint` whose session was already revoked
- **THEN** the browser is redirected to `post_logout_redirect_uri` without an error

### Requirement: The hint must belong to the named client
When a request carries both `id_token_hint` and `client_id`, the endpoint SHALL refuse a hint whose `aud` does not contain that `client_id` with `400 invalid_request` (RP-Initiated Logout §2). The check SHALL run before anything is revoked.

#### Scenario: A hint issued to another client
- **WHEN** a client calls `/end_session` with its own `client_id` and an `id_token_hint` issued to a different client
- **THEN** the response is `400 invalid_request`
- **AND** no session is revoked

### Requirement: Logout fans out to the session's relying parties
On a successful logout, Hearth SHALL notify every client that holds a grant family in the ended session. Each such client with a `backchannel_logout_uri` SHALL receive a back-channel logout token. When any such client has a `frontchannel_logout_uri`, the response SHALL be an HTML page with one hidden iframe per front-channel logout URI. When a validated `post_logout_redirect_uri` is present, that page SHALL carry a 2-second meta refresh to it, with `?state=…` when the request carries `state`. A logout token's `iss`, `sub` and `sid` SHALL be the exact strings the session's ID tokens carry (the realm issuer, the user's bare UUID and the session's bare UUID), because the relying party matches them against the ID token it holds (Back-Channel Logout §2.4, §2.6). Its `aud` SHALL be the issued `client_id`. The front-channel iframe URL SHALL carry the same `iss` and `sid` (Front-Channel Logout §2). A failed back-channel delivery SHALL NOT fail the user's logout.

#### Scenario: A back-channel logout token
- **WHEN** a user with a session at a client that registered a `backchannel_logout_uri` logs out
- **THEN** that client receives a logout token whose `iss`, `sub` and `sid` equal those of its ID token
- **AND** whose `aud` is its `client_id`

#### Scenario: A client the session never used
- **WHEN** a user logs out and a client in the realm with a `backchannel_logout_uri` holds no grant family in that session
- **THEN** that client receives no logout token

#### Scenario: A front-channel logout page
- **WHEN** a user with a session at a client that registered a front-channel logout URI logs out without `post_logout_redirect_uri`
- **THEN** the response is a page with an iframe to that URI carrying `iss` and `sid`

#### Scenario: A front-channel page with a redirect
- **WHEN** the same user logs out with `client_id`, a registered `post_logout_redirect_uri` and `state=xyz`
- **THEN** the response is the iframe page
- **AND** the page carries a 2-second meta refresh to `post_logout_redirect_uri` with `?state=xyz`

### Requirement: Logout ends the browser session that signed the user in
The session of an app SHALL record the browser session that approved it: the browser session on the UI path, or the bearer token's session on the non-interactive surfaces. RP-initiated logout SHALL end the browser session of the session that the hint names, with every app session that was opened from it, on both endpoints. A session that is already gone SHALL NOT fail the logout.

#### Scenario: A back-end logout ends the browser session
- **WHEN** a user signs in through the UI, a client exchanges the code, and the client's back end calls `POST /end_session` with `X-Realm-ID` and the ID token as `id_token_hint`
- **THEN** the user's browser session is revoked
- **AND** the next `/authorize` from that browser shows the sign-in page

#### Scenario: Two apps in one browser
- **WHEN** a user opened apps A and B from one browser and logs out at A
- **THEN** the refresh tokens of A and of B are refused

#### Scenario: Another browser stays signed in
- **WHEN** the same user is also signed in from a second browser, and logs out from the first one
- **THEN** the second browser's session and the apps opened from it stay valid

#### Scenario: A code minted before the link existed
- **WHEN** a token session has no link, and its ID token is used as `id_token_hint`
- **THEN** the token session is revoked, and the logout succeeds

### Requirement: Registered post-logout redirect URIs are validated when stored
When an OAuth client's `post_logout_redirect_uris` are set — through the admin API, the `hearth.yaml` application config, or config reconcile — each entry SHALL satisfy the same rules as a registered redirect URI: it SHALL be an absolute URI; its scheme SHALL be `https`, or `http` only for a loopback host (`localhost`, `127.0.0.1`, `[::1]`), or a custom native-app scheme; it SHALL NOT contain a fragment; and it SHALL NOT contain a wildcard. An entry that breaks these rules SHALL be refused: the admin API SHALL answer `400`, and a `hearth.yaml` holding such a value SHALL fail the configuration check so the server does not start. The check SHALL run whenever the field is set; a value already stored, or restored from a backup or record import, SHALL NOT be re-validated until the field is set again.

#### Scenario: The admin API refuses a disallowed value
- **WHEN** a client is updated with a `post_logout_redirect_uris` entry that is a `javascript:` URI, a wildcard, a value with a fragment, or a non-loopback `http` URI
- **THEN** the request is refused with `400` and the client's stored list is unchanged

#### Scenario: A redirect-shaped value is accepted
- **WHEN** a client is updated with `post_logout_redirect_uris` holding an `https` URI, a loopback `http` URI, or a native-app custom-scheme URI
- **THEN** the values are stored

#### Scenario: A hearth.yaml with a bad value does not start
- **WHEN** a `hearth.yaml` application declares a `post_logout_redirect_uris` entry that breaks the rules
- **THEN** the configuration check reports the field and the server does not start

#### Scenario: A stored value is not re-validated
- **WHEN** a client holds a `post_logout_redirect_uris` value stored before this check and is updated without sending the `post_logout_redirect_uris` field
- **THEN** the update succeeds and the stored value is unchanged

### Requirement: Logout parameters can come in a form body
`POST /end_session` and `POST /realms/{realm}/end_session` SHALL read the logout parameters from an `application/x-www-form-urlencoded` body. A parameter in the body SHALL take precedence over the same parameter in the query.

#### Scenario: A form logout
- **WHEN** a client posts `id_token_hint` in a form body
- **THEN** the session the hint names is revoked

### Requirement: Every ended session notifies its clients
Each time a live session ends by revocation or by deletion of its user, Hearth SHALL send one back-channel logout token, with the `sid` of that session, to each client that holds a grant family in it. This includes the app sessions that end together with a sign-in. Suspending a realm sends no notices. A failed notice SHALL NOT fail the revocation. When a client cannot be reached, or answers `408`, `429` or `5xx`, Hearth SHALL send the same token again, at most three times, after 2, 10 and 30 seconds. After any other answer Hearth SHALL NOT send it again. A repeat that is waiting when the server stops is lost. Hearth SHALL send at most 64 notices at a time.

#### Scenario: An administrator disables a user
- **WHEN** an administrator disables a user who is signed in to a client with a `backchannel_logout_uri`
- **THEN** that client receives a logout token

#### Scenario: A client that is restarting
- **WHEN** a client answers a logout token with `503`, and answers the repeat with `200`
- **THEN** the client has received the token twice, with the same `jti`, and Hearth sends it no more

#### Scenario: A client that refuses the token
- **WHEN** a client answers a logout token with `400`
- **THEN** Hearth does not send it again

#### Scenario: Two clients in one browser
- **WHEN** a user signed in to clients A and B from one browser logs out at A
- **THEN** A and B each receive one logout token with the `sid` of their own ID token

#### Scenario: A session ended on the account page
- **WHEN** a user ends one of their browser sessions on the account page, and a client was opened from it
- **THEN** that client receives a logout token

### Requirement: A sign-out from the Hearth pages loads the logout frames
When a user signs out in the Hearth UI and a client of that browser session has a `frontchannel_logout_uri`, the answer SHALL be a page with one hidden frame per client, and SHALL go on to the sign-in page after 2 seconds. Without such a client it SHALL redirect to the sign-in page at once.

#### Scenario: A client with a front-channel address
- **WHEN** a user who signed in to a client with a `frontchannel_logout_uri` signs out in the Hearth UI
- **THEN** the page has a frame with that address, `iss` and `sid`

### Requirement: Logout tokens expire
A logout token SHALL carry `exp`, 120 seconds after `iat`.

#### Scenario: Expiry
- **WHEN** Hearth sends a logout token
- **THEN** its `exp` is `iat` plus 120

### Requirement: Logout tokens use the algorithm of the client's ID tokens
Hearth SHALL sign a logout token with the algorithm and the key that sign the ID tokens of the same client (OIDC Back-Channel Logout 1.0 §2.4): `RS256` for a client that registered `id_token_signed_response_alg: RS256`, and `EdDSA` for every other client. When the key cannot be used, Hearth SHALL NOT use another one. It SHALL log the client, and the logout answer SHALL name the client in `clients_not_told` when it is a JSON answer.

#### Scenario: Two clients with different algorithms
- **WHEN** a user logs out of an `RS256` client and an `EdDSA` client in one browser
- **THEN** each logout token has the `alg` and the `kid` of that client's ID token

### Requirement: Only an ID token is a logout hint
The `id_token_hint` of a logout request SHALL be an ID token. Hearth SHALL refuse any other kind of token there, and SHALL then end no session.

#### Scenario: An access token as the hint
- **WHEN** a client calls `/end_session` with a valid access token as `id_token_hint`
- **THEN** the request is refused
- **AND** the session of that token stays

### Requirement: A front-channel page with nowhere to go says signed out
When the front-channel logout page is served and no `post_logout_redirect_uri` survives validation, the page SHALL tell the user that they are signed out. It SHALL work without a script.

#### Scenario: No address to go to
- **WHEN** a user with a session at a client that registered a front-channel logout URI logs out without `post_logout_redirect_uri`
- **THEN** the page has the hidden frame and says "You are signed out"

### Requirement: A sign-out that failed is reported
When a user signs out in the Hearth UI and the session cannot be ended, the answer SHALL be an error page and SHALL leave the browser's cookies as they are, so that the user can sign out again.

#### Scenario: The store does not answer
- **WHEN** a user signs out in the Hearth UI while no write is possible
- **THEN** the answer is an error page with no `Set-Cookie`
- **AND** the same form works when writes are possible again
