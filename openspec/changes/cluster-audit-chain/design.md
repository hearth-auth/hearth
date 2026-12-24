## Context

Each realm has one chain. An event's `integrity_hash` is an HMAC over the previous event's hash and its own fields, and a signed head records where the chain ends. The per-realm lock around "read the head, write the event" holds within one process only.

## Decisions

### 1. The leader continues the chain

A guard on the head alone keeps the chain in one piece, but nodes then race for every event. Measured with three nodes and one realm, sign-ins on all three for 30 seconds: 3130, 4 and 7 sign-ins, and one waited 30 seconds. The leader wins every race because its round trip is shorter. With the leader as the only writer: 2100, 1661 and 1665, none refused, the slowest 0.33 seconds.

Pruning and import move the end of the chain too, so a follower sends the leader each batch of them. A prune on a follower that only retried lost every race against the leader's own events.

The per-realm key stays in the audit engine. The cluster layer calls it through the `AuditChainWriter` trait, so `cluster` does not depend on `audit`.

### 2. The condition on the head stays

An old leader can still have a write under way when a new one starts. Each write names the head it continues from (`WriteBatchIf`, W9), so one of the two is refused, reads the head again and continues from there, at most 32 times.

### 3. Waiting events share one entry

One entry per event limits a realm to one event per commit. The leader takes all waiting events of a realm into one entry. An event whose own condition does not hold, or whose rows overlap with an earlier event of the same entry, is written alone, so its refusal does not refuse the others.

An entry stops at 512 events or 1 MiB, counted over events, rows and conditions, so an event above the 4 MiB limit of a cluster write fails alone. The leader looks at the realm again before it writes: an event that waited while its realm was deleted is refused.

An event that waits holds no thread. The first one in the queue gets the turn to write; a waiter that goes away passes the turn on.

Measured on one host, release build, 5 ms added to every commit, 32 clients per node:

| Load | Before | After |
|---|---|---|
| Refresh, one realm | 127/s, chain broken | 2,532/s |
| Refresh, four realms | 410/s, chain broken | 2,041/s |
| Sign-in, one realm | 126/s, chain broken | 2,606/s |
| Sign-in, four realms | 428/s, chain broken | 1,985/s |
| Refresh, one realm, 128 clients per node | 152/s, chain broken | 3,952/s |

### 4. An answer goes out only after its entry is committed

If the leader's answer is lost, the outcome is unknown and the follower answers so (W3). It does not send the event again, so an event is in the chain once or not at all.

## Alternatives considered

| Option | Verdict |
|---|---|
| Guard and retry on every node | Rejected: followers starve, see decision 1 |
| Several entries of one realm under way at once | Not needed: with one, the chain is not the limit at the measured load |
| Compute the chain when the entry is applied | Rejected: the state machine would need every realm's key |
| A follower chains the event itself when the leader does not know the call | Rejected: brings back the race; no rolling upgrade reaches this version |

## Risks / Trade-offs

- [The leader does the hashing for all nodes] → Off the hot path; at most 64 threads write for followers at once.
- [The Jepsen `audit` test injects no faults] → `tests/cluster_audit_chain.rs` covers a leader that dies and a lost answer.
