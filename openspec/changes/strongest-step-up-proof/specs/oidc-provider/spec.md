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
