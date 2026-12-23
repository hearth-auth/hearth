## Why

A user changes sign-in methods on the account page or through the REST API. Hearth accepted a password there from a user who also held a second factor, and accepted no proof at all, however old the sign-in, from a user who held neither. The account page asked every user for a password or code, also those who had none.

## What Changes

- A change of sign-in methods needs the strongest proof that the user has.
- A passkey that gives this proof must verify the user.
- A sign-in within the last 5 minutes is the proof for a user who has no password, TOTP or passkey. It also counts when it used a second factor.
- The account pages ask only for a proof that the user can give, and link to a new sign-in when one is needed.
- A TOTP or passkey that the realm no longer offers still counts as held.
- A set-up that an app or a device approval starts needs a sign-in within the last 5 minutes.
- A started TOTP set-up can be read and finished only in the session that started it.
- A password change on the account page asks for the second factor, and unlinking an outside sign-in asks for the proof.
- The last way to sign in cannot be removed by the user.
- The user gets a mail when a sign-in method is added, the password is changed on the account page, or an outside sign-in is unlinked. A failed mail is audited.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `mfa-policy`: the proof for a change of sign-in methods, and the mail.
- `oidc-provider`: passkey removal takes the same proof.

## Impact

- **Code:** `src/identity/step_up.rs`, the account pages, the WebAuthn REST handlers, the e-mail service.
- **API:** `POST /webauthn/register/begin` and `DELETE /webauthn/credentials/{credential_id}` refuse a `password` from an account that holds TOTP or a passkey.
- **API:** `DELETE /webauthn/credentials/{credential_id}` can answer `409`.
- **Audit:** new action `sign_in_notice_failed`.
- **UI:** the account page, the TOTP page and the page of linked accounts.
