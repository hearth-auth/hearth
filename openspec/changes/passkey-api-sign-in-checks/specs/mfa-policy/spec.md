## ADDED Requirements

### Requirement: The passkey API applies the sign-in rules
`POST /webauthn/auth/complete` SHALL answer `200` only for an active user in an active realm that allows sign-in with a passkey. Otherwise the answer SHALL NOT name the user.

#### Scenario: Disabled user
- **WHEN** a disabled user completes the ceremony with a valid passkey
- **THEN** the response is `401` without a `user_id`, and the audit log holds a `login_failed` event

#### Scenario: Suspended realm
- **WHEN** a user of a suspended realm completes the ceremony
- **THEN** the response is `403`

#### Scenario: Passkey sign-in is not allowed
- **WHEN** `allowed_auth_methods` of the realm leaves out `passkey`
- **THEN** the response is `403`

### Requirement: Hearth offers only passkey algorithms that it can check
The account page and the set-up page SHALL offer the browser ES256 and EdDSA, in this order, and no other algorithm.

#### Scenario: Ed25519 passkey
- **WHEN** a device creates an Ed25519 passkey on the account page
- **THEN** the registration succeeds, and the passkey signs the user in
