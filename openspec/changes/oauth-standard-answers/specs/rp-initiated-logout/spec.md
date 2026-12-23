## ADDED Requirements

### Requirement: Logout parameters can come in a form body
`POST /end_session` and `POST /realms/{realm}/end_session` SHALL read the logout parameters from an `application/x-www-form-urlencoded` body. A parameter in the body SHALL take precedence over the same parameter in the query.

#### Scenario: A form logout
- **WHEN** a client posts `id_token_hint` in a form body
- **THEN** the session the hint names is revoked

### Requirement: Every ended session notifies its clients
Each time a live session ends by revocation or by deletion of its user, Hearth SHALL send a back-channel logout token to each client that holds a grant family in that session. When a user signs out in the Hearth UI or by RP-initiated logout, the clients of the other token sessions that the browser session authorized SHALL be notified too, each with its own `sid`, and once: a token session whose clients were notified SHALL NOT notify them again. Suspending a realm sends no notices. A failed notice SHALL NOT fail the revocation. Hearth SHALL send at most 64 notices at a time.

#### Scenario: An administrator disables a user
- **WHEN** an administrator disables a user who is signed in to a client with a `backchannel_logout_uri`
- **THEN** that client receives a logout token

#### Scenario: Two clients in one browser
- **WHEN** a user signed in to clients A and B from one browser logs out at A
- **THEN** A and B each receive a logout token with the `sid` of their own ID token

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

## REMOVED Requirements

### Requirement: Logout tokens are signed with EdDSA for every client
**Reason**: A client validates a logout token like its ID tokens (OIDC Back-Channel Logout 1.0 §2.6).
**Migration**: An `RS256` client validates logout tokens with `RS256` keys from the realm JWKS.
