## Why

An email change wrote the email index and the user record in separate steps, and moved the index before it had checked the rest of the request. A refused or failed update left the user reachable only under the new address, and repeating it answered "duplicate". Updates of the same user at the same moment overwrote each other, so a disable could be lost, and two requests could register one address at once.

## What Changes

- A user record, its email address and its list indexes are stored in one conditional write. A request that is refused or fails changes nothing.
- An update applies to the record as it is at the moment of the write. If the record changed since it was read, the update is applied again to the new record.
- An address has one owner: creating, importing or changing to an address that someone else took in the meantime answers "duplicate". Deleting a user frees only an address that belongs to that user.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `abuse-prevention`: a requirement for user writes next to A-19 and A-20.
