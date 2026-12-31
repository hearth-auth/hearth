## Context

A follower's read gate opens for `read_lag_threshold_ms` from a contact. Until now the contact was dated from the `AppendEntries` request's arrival. R2 needs every write the leader acknowledged before the contact's date to be in the request's `leader_commit`, which holds only for writes acknowledged before the leader built the request. Arrival is later than that by the time on the wire, which Hearth does not bound: openraft's call timeout drops the future, not the bytes already in the TCP buffer (#957: about 6 s after a partition healed).

## Decision (owner, 2026-11-27)

Date the contact from the follower's own clock, echoed by the leader.

- The follower stamps each `AppendEntries` answer with its read-gate clock and a random per-process epoch, after it has made the answer.
- Each leader peer client keeps the stamp of its latest answer and sends it in each request. openraft 0.9 builds a request on one client, reading the commit index, only after the previous call returned, so the echoed stamp is older than the request. A new client (a new leadership) starts with no echo.
- The follower dates the contact from the echoed time when the epoch is its own and the time is not after its clock now; otherwise the request is no contact.
- So for a contact dated `t`: every write acknowledged before `t` was acknowledged before the leader built the request, and is in its commit index, which the follower has applied before the contact counts. A late request echoes an old stamp, and its contact has expired when it arrives. No clock is compared across nodes.
- The threshold default and floor become `1250 ms`. openraft 0.9 ticks every `1.5 ×` the heartbeat interval (`375 ms`) and sends a heartbeat only on a tick. An idle follower's echo is one tick old on arrival, so its contact must last two ticks (`750 ms`), until the next heartbeat counts. An answer that is lost or times out never updates the leader's echo, so the next heartbeat echoes the answer before it again, and the contact must last three ticks (`1125 ms`). The floor is three ticks plus a `125 ms` margin for the time from arrival to the recorded contact and for the tick's jitter, derived in code from the heartbeat interval (`ClusterConfig::MIN_READ_LAG_THRESHOLD_MS`).

## Alternatives considered

| Option | Verdict |
|---|---|
| Keep arrival dating; count a request only if the echo is under a delivery bound `D` (say `1000 ms`) | Rejected: R2 is still exceeded by up to `D` |
| Abort the connection when a call times out, so buffered requests are dropped | Rejected: misses delays in the network and on the receiver; each timeout on a slow link costs a new mTLS handshake |
| Date from the echo with a `500 ms` threshold | Rejected: an idle follower's gate would close for about one round trip after each heartbeat |

## Risks / Trade-offs

- [One round trip without contact after an election, a follower restart or a reconnect] → The first request of a new client carries no echo; `/readyz` reports `not_in_contact` meanwhile.
- [Weaker default staleness bound, 1250 ms instead of 500 ms] → Owner decision (1000 ms, then 1250 ms once the 375 ms openraft tick was found); the bound now holds whatever the network delay.
- [Peer wire change] → No deployed clusters; mixed versions are unsupported.
