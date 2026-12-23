## Why

Whoever registers an address chooses the password of the account. The owner of the address confirms it from a mail. When that happens in another browser, Hearth cannot know that both are the same person.

## What Changes

- The registration mail stays one click in the browser that registered.
- In any other browser the page asks for the password chosen at registration. The right one keeps everything.
- The page also lets the person choose a new password. That removes the earlier password, second factors, passkeys, provider links and sessions, and ends the links mailed before.
- The link is used up only when the account becomes active. A wrong password does not end it. Wrong passwords count like a failed sign-in.
- **BREAKING**: a registration for an address whose account was deleted in the last 90 days answers like any other registration. It still creates no account.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `abuse-prevention`: the registration mail, and A-20 for a self-registration.

## Impact

- **Code:** `src/identity/engine/address_proof.rs`, `src/identity/engine/registration.rs`, `src/protocol/web/handlers/verify_email.rs`, one new page.
- **People who registered before the upgrade** and open the mail afterwards are asked for their password, because their browser has no mark yet.
- The first administrator's mail and the mail after a provider sign-in work as before.
