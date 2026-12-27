## Why

Most changes write their audit event after the change. When a cluster changes its leader in between, the change stays and its event is lost. In three fault tests between 39 and 64 of about 23,000 to 28,000 confirmed changes had no event, all around a change of the leader, and the callers had read a success. An audit log that misses changes exactly when the cluster is in trouble does not do its job.

## What Changes

- A node that made a change keeps its audit event when no leader takes it, and writes it when a leader answers again, also after a restart.
- Each event has an ID from the node that made the change. The leader writes a late event only if no event with that ID is in the chain, so an event whose first answer was lost is not written twice.
- A late event holds the time of the change in `metadata.changed_at_micros`. Its `timestamp` stays the time of the leader (C3).
- Webhooks get a late event once, when it is written.
- A write that waits while the Raft core of its node stops answers with an unknown outcome instead of `500`.
- **BREAKING (cluster mode only):** the message that carries an audit event to the leader has a new field. All nodes must run a version with it; stop the whole cluster for the upgrade.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `cluster-consistency`: adds the promise that a change that was made gets its audit event.

## Impact

- `src/audit/`: `append_after_change` and `pay_owed` of the audit engine, `src/audit/engine/owed.rs`, and the task that writes late events.
- `src/identity/engine/`: the recorders say whether they run before or after their change.
- `src/cluster/`: snapshots leave the kept events out, and an install leaves them in place.
- Docs: `docs/dev/CONSISTENCY.md`, `docs/guides/clustering.md`, `docs/guides/auditing.md`.
