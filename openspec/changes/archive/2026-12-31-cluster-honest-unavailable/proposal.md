## Why

`HEARTH_CLUSTER_UNAVAILABLE` promises that nothing was written, so a client may send the request again. Two paths broke the promise:

- A request that makes a write and then does something else, such as reading the user's sessions or writing the audit event, answered "unavailable" when the node lost the cluster in between. The write was there.
- When a new leader cuts an entry of the old leader out of its log, openraft gives the same error as for a write it never took. Hearth took it for "never proposed" and sent the write again, although another node could still hold the first one and commit it.

## What Changes

- A request remembers that one of its writes was made or has an unknown outcome. Whatever fails after that for want of the cluster answers "unknown outcome". The same holds on a single node when the write limit refuses a later write.
- A write that was cut out of this node's log answers "unknown outcome" and is not sent again.
- An audit event that cannot be written after its change was made is logged at `error` with the action and the ID of the target.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `cluster-consistency`: "unavailable" speaks for the whole request.

## Impact

- `src/storage/write_trace.rs` (new), `src/cluster/engine/adapter.rs`, `src/cluster/engine/forwarding.rs`, `src/cluster/log_store.rs`, `src/identity/facade.rs`, `src/protocol/http/limits.rs`.
- Docs: `docs/dev/CONSISTENCY.md`, `docs/guides/clustering.md`, `docs/guides/error-codes.md`.
