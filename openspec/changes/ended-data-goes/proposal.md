## Why

Several kinds of rows had no cleanup: links and codes sent by mail, marks of used proofs, decided approval requests, old invitations, webhook deliveries, retired signing keys. They stayed on disk for ever, some with an e-mail address in clear. An expired invitation also blocked a new one for the same address. A deleted user left mailed links with the address behind. The system realm was not cleaned at all.

## What Changes

- Each kind of row that ends has a cleanup. A guard test fails when a new kind of key has no entry that says who deletes it.
- The cleanup goes on in rounds over all realms, the system realm included, until nothing expired is left. One realm with very many rows does not hold up the others.
- A mark that something was used goes only when the thing itself is refused as expired, with a margin for clocks that differ.
- An approval request is kept 90 days after it was decided or expired.
- An invitation is kept 90 days after its end. An expired invitation does not block a new one.
- A webhook delivery is kept 30 days, and goes with its webhook.
- Only the leader prunes the audit log.
- A revoked delegation is kept until the token it was made from has expired.
- When the clock is more than a day ahead of the newest time the store knows, nothing is deleted by age for a day.
- Deleting a user also deletes the links that were mailed to the user.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `agent-approvals`: how long a request is kept.
- `abuse-prevention`: what is kept of an invitation and of a deleted user, and what a wrong clock may delete.
- `delegated-authorization`: how long a revocation holds.

## Impact

- `src/identity/cleanup/`, `src/identity/realm_rounds.rs`, `src/identity/engine/{memberships,user_write,retired_keys}.rs`, `src/webhook/engine.rs`.
- The IDs of agent transactions are not part of this change. The change `transaction-ids-end` gives them a limit.
- The times are fixed, with one exception: `security.system_realm_audit_retention_days`, because the daily prune now covers the operators' audit log (90 days by default).
