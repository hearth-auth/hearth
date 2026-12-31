## MODIFIED Requirements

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
