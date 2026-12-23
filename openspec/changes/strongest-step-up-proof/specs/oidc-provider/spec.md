## MODIFIED Requirements

### Requirement: Passkey removal requires a step-up proof
`DELETE /webauthn/credentials/{credential_id}` SHALL require in its JSON body the proof that `mfa-policy` asks for a change of sign-in methods: `totp_code` or `assertion`, the same proof enrolment takes. Without one it SHALL answer `403 step_up_required`. The browser console's passkey removal (`POST /ui/account/passkeys/{id}/delete`) SHALL require the same proof. A locked-out account (too many wrong passwords or TOTP codes) SHALL get `429 too_many_attempts` (`HEARTH_RATE_LIMITED`) with `Retry-After` on every step-up surface.

#### Scenario: Removal without a proof
- **WHEN** a first-party token whose sign-in proved no second factor calls `DELETE /webauthn/credentials/{credential_id}` with no step-up proof
- **THEN** the response is `403 step_up_required` and the passkey stays

#### Scenario: The last way to sign in
- **WHEN** the passkey is the last way to sign in to the account
- **THEN** the response is `409` with `error_code` `HEARTH_LAST_SIGN_IN_METHOD` and the passkey stays

#### Scenario: A locked-out account
- **WHEN** a locked-out account attempts a passkey removal with a step-up proof
- **THEN** the response is `429 too_many_attempts` with `Retry-After`

### Requirement: The ID token carries auth_time
Every ID token from a code that a browser session authorized SHALL carry `auth_time` (OIDC Core §2): the creation time of that session in seconds, which is when its interactive sign-in completed, including any required second factor. An ID token from a code that a bearer token authorized SHALL carry the `auth_time` of the sign-in that the token's session comes from, and none if that time is not known.

#### Scenario: auth_time in the ID token
- **WHEN** a code that a browser session authorized is exchanged
- **THEN** the ID token carries `auth_time`, the time that session's sign-in completed

#### Scenario: auth_time of a code from an app's token
- **WHEN** an app authorizes a code with a token that it got two hours after the user signed in
- **THEN** the ID token of that code carries the time of the sign-in
