## Why

Four small gaps around accounts and webhooks:

- The admin API gave back the signing secret of a webhook in every answer, so each caller that may read webhooks could sign messages in Hearth's name.
- Somebody who adds a second factor often does so because another person may be signed in. Hearth did not offer to end the other sessions.
- An administrator could not help a user who no longer gets e-mail codes: the only switch was the one for the whole realm.
- A user could "change" the password to the same one, although a forced change already refuses it.

A password change also wrote three audit events for one act.

## What Changes

- **BREAKING:** the answers of `/admin/webhooks` do not hold `secret`.
- After a user added an authenticator app or a passkey on the account page, the page offers to sign out the other devices.
- An administrator turns off e-mail codes for one user in the console. Hearth does not ask that user to set them up again.
- A password change refuses the current password as the new one.
- A password change writes one `credential_changed` event with the user as the actor.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `mfa-policy`: the offer after a new factor, and e-mail codes that an administrator turned off.
- `credential-hashing`: a password change needs another password.
- `outbound-calls`: a webhook secret is write-only.
- `audit-log`: one event for one password change.

## Impact

- Code: `src/protocol/http/admin/webhooks.rs`, `src/protocol/web/account.rs`, `src/protocol/web/admin/users.rs`, `src/identity/engine/passwords.rs`, `src/identity/engine/mfa.rs`, `src/identity/types/user.rs`.
- Integrators: a script that reads a webhook secret from the API has to keep its own copy. The generated Python client of an earlier SDK expects the field.
- Stored data: a user record gets one more field. Records without it are read as before.
