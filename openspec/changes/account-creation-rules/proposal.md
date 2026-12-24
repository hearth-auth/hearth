## Why

Users can be created in seven ways, and the rules differed. Some ways skipped the user quota. The console and the first setup stored an account before they checked its password, so a refused password left an account that blocked the next try. A user whose verification link was lost could not get a new one.

## What Changes

- The user quota is checked for the admin API, the console, SCIM, an outside provider, registration and invitations. Simultaneous creations can still pass it by as many as run at the same moment.
- The console and the first setup check the password first and store the account in one write.
- The first setup can be repeated with the same address after a refused password or a failed mail. It closes once an administrator is active.
- Registering again, or signing in with the right password, sends a new verification link to an account that waits.
- Registering the address of another account sends its owner a mail that points to the sign-in page. The page shows the same text in every case.
- The verification page of a sign-in sends one mail an hour on its own, and further mails on a button, at most three an hour.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `abuse-prevention`: the user quota, the first setup and verification mails.

## Impact

- **Code:** `src/identity/engine/users.rs`, `registration.rs`, `account_email.rs`, `src/identity/onboarding.rs`, `src/protocol/web/required_action.rs`.
- **Library users:** `RegisterUserResponse` has `mail`, the mail to send; `create_user_with_password` and `request_verification_link` are new.
