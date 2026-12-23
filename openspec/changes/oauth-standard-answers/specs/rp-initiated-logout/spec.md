## ADDED Requirements

### Requirement: Logout parameters can come in a form body
`POST /end_session` and `POST /realms/{realm}/end_session` SHALL read the logout parameters from an `application/x-www-form-urlencoded` body. A parameter in the body SHALL take precedence over the same parameter in the query.

#### Scenario: A form logout
- **WHEN** a client posts `id_token_hint` in a form body
- **THEN** the session the hint names is revoked

### Requirement: Every ended session notifies its clients
Each time a live session ends by revocation or by deletion of its user, Hearth SHALL send a back-channel logout token to each client that holds a grant family in that session. When a user signs out in the Hearth UI or by RP-initiated logout, the clients of the other token sessions that the browser session authorized SHALL be notified too, each with its own `sid`. Suspending a realm sends no notices. A failed notice SHALL NOT fail the revocation.

#### Scenario: An administrator disables a user
- **WHEN** an administrator disables a user who is signed in to a client with a `backchannel_logout_uri`
- **THEN** that client receives a logout token

#### Scenario: Two clients in one browser
- **WHEN** a user signed in to clients A and B from one browser logs out at A
- **THEN** A and B each receive a logout token with the `sid` of their own ID token

### Requirement: Logout tokens expire
A logout token SHALL carry `exp`, 120 seconds after `iat`.

#### Scenario: Expiry
- **WHEN** Hearth sends a logout token
- **THEN** its `exp` is `iat` plus 120
