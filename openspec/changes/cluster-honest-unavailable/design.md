## Decision

Every "unavailable" is made in one place, the storage adapter of the cluster (`src/cluster/engine/adapter.rs`). It asks whether the request has written before, and then says "unknown outcome" instead. So no caller has to translate errors, and a new call is covered without a change.

`WriteTrace` is a flag that belongs to one HTTP request. The request layer opens it (`apply_request_timeout`), the identity facade carries it to the blocking thread, and the adapter sets and reads it there. Work outside a request, such as start-up or a background task, has no flag and keeps today's answers.

A cut entry is seen by a counter in the Raft log store that goes up with each truncation, before openraft answers the waiting callers. If it moved while a proposal waited and openraft answers "not the leader", the entry may have been in the log. A truncation of other entries at that moment gives "unknown" for a write that was never taken. That is safe, and truncations are rare.

## Limits

- A conditional write that found its condition false counts as a write. The answer can then be "unknown" although nothing was written.
- The audit event is a write of its own. When the node loses the cluster between the change and the event, the change stays without its event. The log line at `error` names both.
