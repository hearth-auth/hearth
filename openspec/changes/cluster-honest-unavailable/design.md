## Decision

Every "unavailable" is made in one place, the storage adapter of the cluster (`src/cluster/engine/adapter.rs`). It asks whether the request has written before, and then says "unknown outcome" instead. So no caller has to translate errors, and a new call is covered without a change.

`WriteTrace` is a flag that belongs to one HTTP request. The request layer opens it (`apply_request_timeout`), the identity facade carries it to the blocking thread, and the adapter sets and reads it there. Work outside a request, such as start-up or a background task, has no flag and keeps today's answers.

A cut entry is seen by a counter in the Raft log store that goes up with each truncation, before openraft answers the waiting callers. If it moved while a proposal waited and openraft answers "not the leader", the entry may have been in the log. A truncation of other entries at that moment gives "unknown" for a write that was never taken. That is safe, and truncations are rare.

## Every source of "unavailable"

The adapter turns three cluster errors into "unavailable". Each stands for a call that no node has taken:

| Error, and where it is made | Why no node has the write |
|---|---|
| `NotLeader`: this node steps down (`await_step_down`) | The check comes before the proposal. |
| `NotLeader`: no leader, or no cluster ID, within the write bound (`await_leader`, `await_cluster_id`) | openraft refused the proposal without a log entry, and nothing was sent. |
| `NotLeader`: two leaders refused, or the routing rounds are used up | Each leader answered "not the leader" or "too late", or no connection to it could be made. A lost answer ends the call as "unknown". |
| `LeaderBusy` | The leader refuses for want of a permit, before it reads the command. |
| `ReadsFenced` | It is a read. |
| The write limit of a single node | The write did not start. |

A leader answers a forwarded write "not the leader" only after openraft refused it and no log cut happened meanwhile. Otherwise it answers "unknown", and the follower passes that on.

If the request wrote before, all of them become "unknown outcome" in the function `unavailable`. No other code makes this error.

## Limits

- A conditional write that found its condition false counts as a write. The answer can then be "unknown" although nothing was written.
- The audit event is a write of its own. When the node loses the cluster between the change and the event, the change stays without its event. The log line at `error` names both.
