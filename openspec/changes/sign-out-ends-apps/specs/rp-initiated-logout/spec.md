## MODIFIED Requirements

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

### Requirement: Every ended session notifies its clients
Each time a live session ends by revocation or by deletion of its user, Hearth SHALL send one back-channel logout token, with the `sid` of that session, to each client that holds a grant family in it. This includes the app sessions that end together with a sign-in. Suspending a realm sends no notices. A failed notice SHALL NOT fail the revocation. Hearth SHALL send at most 64 notices at a time.

#### Scenario: An administrator disables a user
- **WHEN** an administrator disables a user who is signed in to a client with a `backchannel_logout_uri`
- **THEN** that client receives a logout token

#### Scenario: Two clients in one browser
- **WHEN** a user signed in to clients A and B from one browser logs out at A
- **THEN** A and B each receive one logout token with the `sid` of their own ID token

#### Scenario: A session ended on the account page
- **WHEN** a user ends one of their browser sessions on the account page, and a client was opened from it
- **THEN** that client receives a logout token
