## Why

Passwords, passkeys, TOTP state and the counter of mailed sign-in codes were read, changed and written back without a check that the stored record was still the one that was read. Two requests at the same moment could undo each other: a sign-in could restore a password or a second factor that was replaced or removed a moment earlier. The realm-wide index of passkey IDs had no owner check.

## What Changes

- A write to a password, passkey or TOTP record applies only to the record that was read. If the record changed, the request looks at the new record and decides again.
- A password and its history are stored in one write.
- A passkey ID is registered once per realm. **BREAKING**: registering an ID that is already registered as a discoverable passkey, or that the same user already has, is refused.
- Removing a passkey, or the user who has it, removes the index entry only if it belongs to that user.
- The limit on mailed sign-in codes counts requests that arrive at the same moment.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `credential-hashing`: a hash upgrade and a password change at the same moment.
- `mfa-policy`: passkey ownership, removed factors, the mailed-code limit.
