## Why

In cluster mode the audit chain of a realm broke when two nodes recorded events at the same time (G4 in `docs/dev/CONSISTENCY.md`). Each node read the end of the chain under its own lock and wrote the next event with a plain batch, so two events could continue from the same place. A broken chain looks the same as a changed log, so the tamper evidence failed exactly when a cluster was busy. Each event also took one log entry of its own, which held one realm to about 130 events a second with 5 ms per commit.

## What Changes

- The leader continues the chain. A follower sends its event, and the rows and conditions that belong to it, to the leader in one call (`ForwardAuditedWrite`), and answers after it has applied the leader's entry.
- The leader writes the events that wait for a realm in one log entry, up to 512 events or 1 MiB. One entry per realm is under way at a time.
- Every write that moves the end of a chain (append, import, retention prune) carries the condition that the end is still where the writer read it. So an old and a new leader cannot both continue from one place.
- A realm's chain key is written only if none exists yet.
- An event that cannot join the chain is refused with `503` and `HEARTH_CLUSTER_UNAVAILABLE`, and nothing is written.
- **BREAKING (cluster mode only):** all nodes must run a version with this call. A follower whose leader does not know it refuses audited writes with `503`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `cluster-consistency`: adds promise W7, one linear audit chain under concurrent events on different nodes.

## Impact

- `proto/hearth/cluster/v1/raft.proto` and the code generated from it: `ForwardAuditedWrite`.
- `src/cluster/`: the call, its server side, and the `AuditChainWriter` trait that the audit engine implements.
- `src/audit/`: append, import and prune; callers pass rows and conditions instead of a closure.
- `src/storage/`: `chain_on_leader` and `enqueue_audit_batch`.
- Single-node mode keeps its group commit; it writes the same rows.
- Docs: `docs/dev/CONSISTENCY.md`, `docs/guides/clustering.md`, `docs/guides/configuration-reference.md`.
