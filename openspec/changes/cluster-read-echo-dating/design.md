## Context

A follower's read gate opens for `read_lag_threshold_ms` from a contact. Until now the contact was dated from the `AppendEntries` request's arrival. R2 needs every write the leader acknowledged before the contact's date to be in the request's `leader_commit`, which holds only for writes acknowledged before the leader built the request. Arrival is later than that by the time on the wire, which Hearth does not bound: openraft's call timeout drops the future, not the bytes already in the TCP buffer (#957: about 6 s after a partition healed).

## Decision (owner, 2026-11-27)

Date the contact from the follower's own clock, echoed by the leader.

- The follower stamps each `AppendEntries` answer with its read-gate clock and a random per-process epoch, after it has made the answer.
- Each leader peer client keeps the stamp of its latest answer and sends it in each request. openraft 0.9 builds a request on one client, reading the commit index, only after the previous call returned, so the echoed stamp is older than the request. A new client (a new leadership) starts with no echo.
- The follower dates the contact from the echoed time when the epoch is its own and the time is not after its clock now; otherwise the request is no contact.
- So for a contact dated `t`: every write acknowledged before `t` was acknowledged before the leader built the request, and is in its commit index, which the follower has applied before the contact counts. A late request echoes an old stamp, and its contact has expired when it arrives. No clock is compared across nodes.
- The threshold default and floor become `1000 ms`. An idle follower's echo is about one heartbeat (`250 ms`) plus one round trip old on arrival, so the contact lasts about `750 ms` past each heartbeat, three heartbeats of margin.

## Alternatives considered

| Option | Verdict |
|---|---|
| Keep arrival dating; count a request only if the echo is under a delivery bound `D` (say `1000 ms`) | Rejected: R2 is still exceeded by up to `D` |
| Abort the connection when a call times out, so buffered requests are dropped | Rejected: misses delays in the network and on the receiver; each timeout on a slow link costs a new mTLS handshake |
| Date from the echo with a `500 ms` threshold | Rejected: an idle follower's gate would close for about one round trip after each heartbeat |

## Risks / Trade-offs

- [One round trip without contact after an election, a follower restart or a reconnect] → The first request of a new client carries no echo; `/readyz` reports `not_in_contact` meanwhile.
- [Weaker default staleness bound, 1000 ms instead of 500 ms] → Owner decision; the bound now holds whatever the network delay.
- [Peer wire change] → No deployed clusters; mixed versions are unsupported.
