## Why

An account that registered itself waits (`PendingVerification`) until somebody proves that the address is theirs. A directory or an administrator can also change its status. That says who the account belongs to; it does not say that the person who chose the password is that person.

## What Changes

- **BREAKING**: when a status change over SCIM, the admin API or the console takes an account out of `PendingVerification` before its address was verified, Hearth removes the sign-in methods set until then: password, TOTP, recovery codes, passkeys and links to external providers. The owner of the address sets a new password with "forgot password" or a mail that an administrator sends.
- Sessions and mailed links of that account end with the change. The audit log, the admin API response and the console name the kinds of methods that were removed.
- The console's edit page can set a password for a user who has none, for realms without email.
- Accounts that an administrator set back to `PendingVerification` keep their sign-in methods. Imported and restored accounts that wait follow the rule; accounts from `hearth.yaml` are active from the start.
- Self-registration stores the account and its password in one write.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `abuse-prevention`: a waiting account that somebody else activates.

## Impact

- **Code:** `src/identity/engine/unproven_sign_in.rs`, `user_write.rs`, `users.rs`, `registration.rs`, `account_email.rs`, `password_reset.rs`; the user edit page and the admin API user update.
- **Operators:** nothing to configure. A person whose waiting account is activated this way sets a new password once.
