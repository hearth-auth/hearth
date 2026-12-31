## Why

Each audit event carries a sequence number and the hash of the chain up to it. The chain check, retention and the export walked the events in the order of their times instead. After the server's clock was set back, the two orders differ, so the check answered "not ok" although nobody changed an event, and a backup with such a chain could not be restored.

## What Changes

- The chain check, retention, the audit row quota and the export follow the sequence numbers. Events keep the time the clock showed.
- The check does not stop writes, and a write during the check does not make it answer "not ok".
- Retention removes events from the beginning of the sequence only, so what is left stays checkable. This sets two limits, which the guide names.
- A restore into an empty realm keeps the recorded times also when they are out of order.

## Capabilities

### New Capabilities
- `audit-log`: the order of the audit chain, what the check covers, and what retention removes.

### Modified Capabilities
None.

## Impact

- **Code:** `src/audit/`, `src/backup/import.rs`, the two handlers of the chain check.
- **Stored data:** no change. A realm whose only irregularity was a clock step verifies after the upgrade.
- **Not covered:** two cluster nodes that append at the same moment (open item G4 in `docs/dev/CONSISTENCY.md`).
