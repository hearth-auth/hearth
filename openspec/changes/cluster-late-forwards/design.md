## Context

openraft gives a proposal its place in the log when it arrives, and a timed-out gRPC call does not take back bytes that are already sent. So nothing limited how long after its sending a forwarded write could be proposed.

## Decision

The leader refuses late calls by its own clock, the way a follower already dates its contact with the leader (`cluster-read-echo-dating`), turned round.

- The stamp is the leader's read-gate clock and process epoch, taken when it sends an `AppendEntries`. The follower notes it once Raft has accepted the request, under the leader's node ID, and keeps the newest.
- A forward carries the stamp and `good_for_ms`, the time the follower still waits. The leader proposes only while `now - stamp < good_for_ms`. The follower received the stamp before it sent the call and starts to wait no earlier than that, so the leader's limit is reached before the follower gives up.
- The check runs directly before the proposal. For a membership change this is after the preflight and the log purge, which may wait.
- openraft queues proposals in order of arrival. So a write that passed the check is ahead of every write that a client sends after it got the answer "unknown outcome", also when the queue is long.
- A refusal means "not written". The follower waits for a newer stamp than the refused one and sends the write again within its own deadline.
- A follower without a stamp of the leader it knows (right after an election or a restart) waits for that leader's next `AppendEntries`, at most one tick (`375 ms`) on a healthy cluster. It stops waiting when it hears from another leader, and looks for the leader again.

## Alternatives considered

| Option | Verdict |
|---|---|
| Compare the sender's wall clock with the leader's | Rejected: C1, safety must not depend on clocks that agree |
| A fixed bound at the leader (`write_timeout_ms` plus 2 s after the stamp) | Rejected: a second attempt starts later in the follower's wait, so the fixed bound would end after the follower gave up |
| Close the connection when a call times out | Rejected: misses bytes that already left the node |
| Give each write an ID and refuse repeats | Does not order an old write against newer ones; that is G7, a separate matter |

## Risks / Trade-offs

- [The first forward after an election waits for the new leader's first `AppendEntries`] → One tick; inside the write's own bound.
- [A leader process that is stopped between the check and the queue can propose late when it continues] → The two follow each other without a wait. A stop longer than the election timeout lets another leader take over, and the old one's entry then never commits.
- [A membership change makes two log entries when it retires a node ID] → The check covers the start of the change. A change that began in time runs to its end, as before.
- [Peer wire change] → Needs a full-cluster restart, as this release does already.
