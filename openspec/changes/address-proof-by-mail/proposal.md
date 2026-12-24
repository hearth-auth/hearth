## Why

A user whose verification link was lost could use a password reset link or a magic link, which are mailed to the same address, and the account still waited for verification. An invitation to the address of a deleted user stayed open.

## What Changes

- A used password reset link or magic link activates an account that waits for verification.
- If the address was never verified, the sign-in methods that were set before are removed in the same write.
- An account that a magic link creates has a verified address.
- Deleting a user withdraws the open invitations to the user's address.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `abuse-prevention`: proof of an address by mail, and invitations to a deleted user.

## Impact

- **Code:** `src/identity/engine/address_proof.rs`, `password_reset.rs`, `account_email.rs`, `memberships.rs`, `user_write.rs`.
- **Users:** a waiting user who signs in with a magic link has no password afterwards and sets a new one.
