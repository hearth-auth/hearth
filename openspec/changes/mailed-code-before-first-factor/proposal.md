## Why

An administrator often makes or imports an account with a first password that other people know or can guess. Hearth let whoever signed in first with that password set up the second factor of the account. From then on the factor belonged to that person, also in a realm that requires MFA.

## What Changes

- Somebody who proved only a password confirms a code that Hearth mails to the address of the account, and sets up the first second factor after that. This holds for the set-up at sign-in, for the set-up that an application or a device asks for, and for the account pages.
- **BREAKING:** `POST /webauthn/register/begin` answers `403 step_up_required` when it would register the first second factor of somebody who proved only a password. The person confirms the mailed code on the account page or at a set-up page first.
- Nothing changes on a server that delivers no mail (no mail service, or `email.transport: log`), for an account without a real address, and for somebody who signed in with a mailed link, a mailed code or an outside provider.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `mfa-policy`: a new requirement for the set-up of the first second factor.

## Impact

- Code: `src/identity/second_factors.rs`, `src/identity/engine/sessions.rs`, `src/protocol/step_up.rs`, `src/protocol/web/mailed_code.rs`, `src/protocol/web/required_action/`, `src/protocol/web/account/`, `src/protocol/http/mfa.rs`.
- Operators: a server whose mail transport is configured but fails stops the first set-up. The guides say how to go on.
