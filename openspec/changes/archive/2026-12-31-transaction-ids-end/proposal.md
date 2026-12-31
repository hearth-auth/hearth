## Why

Hearth refuses a second transaction token for a transaction ID that already has one. The rule named no time limit, so Hearth kept one row for each transaction for ever. A transaction token lives for 60 seconds, so the protection does not need that.

## What Changes

- Hearth remembers a transaction ID for 24 hours after its token expired. After that, the ID can get a new token.
- The time in the row decides, not the moment when the cleanup runs. The cleanup deletes the row later.
- Rows that earlier releases wrote follow the same rule and go too.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `delegated-authorization`: how long a transaction ID is refused.

## Impact

- `src/identity/engine/txn.rs`, `src/identity/cleanup/ended.rs`.
- No new configuration and no change of the stored format.
- A client that uses one ID again on purpose gets a new token after that time. A client should use a new random ID for each transaction, as before.
