## Why

An account that registered itself waits (`PendingVerification`) until somebody proves that the address is theirs. A directory or an administrator can also change its status. That says who the account belongs to; it does not say that the person who chose the password is that person.

## What Changes

- **BREAKING**: when a status change over SCIM, the admin API or the console takes an account out of `PendingVerification` before its address was verified, Hearth removes the sign-in methods set until then: password, TOTP, recovery codes, passkeys and links to external providers. The owner of the address sets a new password with "forgot password" or a mail that an administrator sends.
- Self-registration stores the account and its password in one write.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `abuse-prevention`: a waiting account that somebody else activates.

## Impact

- **Code:** `src/identity/engine/users.rs`, `registration.rs`, `federation.rs`.
- **Operators:** nothing to configure. A person whose waiting account is activated this way sets a new password once.
