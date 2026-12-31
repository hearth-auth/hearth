## Context

`RaftCommand` had one conditional command, `PutIfAbsent`. In-process locks cover races on one node only, and not every writer takes them.

## Decision

- A condition compares the stored bytes with the bytes that were read. No version column and no change of a row format.
- A refused batch writes nothing and is no error: the caller reads again and decides again. After a refusal a follower has applied the entry that refused it, so its next read shows the change that caused it.
- Writers that end a session (revoke, suspend, delete, eviction) stay unconditional: they write a final state, which no later write may undo. Only a write that extends a session needs the condition.

## Alternatives considered

| Option | Verdict |
|---|---|
| Proxy each refresh to the leader | Rejected: it does not cover a writer that skips the in-process lock |
| A version number in each row | Rejected: a format change of every row, for the same answer |

## Risks / Trade-offs

- [A session under constant change makes a refresh try again] → Each refusal means another write succeeded, so the attempts end.
- [Raft log change] → No deployed clusters; mixed versions are unsupported.
