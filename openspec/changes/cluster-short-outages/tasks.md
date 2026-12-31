## 1. Tests first

- [x] 1.1 `tests/cluster_grpc_loopback.rs`: a node that was cut off comes back and the term does not change; a step-down of three and of five nodes keeps the reads and takes writes again soon; a write that waits for an election goes to the same leader in its new term. All four are red on the old code.
- [x] 1.2 `tests/cluster_serve_admin_status.rs`, real processes: a leader that gets `SIGTERM` hands over, the others serve reads all the time, and a write ends in under 3 s.
- [x] 1.3 `src/webhook/dispatcher/ownership_tests.rs`: one node sends each delivery, the leader takes over those of a node that is gone, and an event waits for a cluster that cannot take writes.

## 2. Implementation

- [x] 2.1 `GetLeaderContact`, `TakeLeadership` and their identity checks.
- [x] 2.2 `Elections`, the hand-over, and the shutdown order in `hearth serve`.
- [x] 2.3 Forwarding leaves out a leadership.
- [x] 2.4 Owners of webhook deliveries.
- [x] 2.5 The gauges.

## 3. Close-out

- [x] 3.1 `CHANGELOG.md`, `docs/dev/CONSISTENCY.md`, `docs/dev/ARCHITECTURE.md` §12.5, `docs/guides/clustering.md`, `docs/guides/upgrading.md`, `docs/guides/configuration-reference.md`, `docs/guides/webhooks.mdx`.
- [x] 3.2 Jepsen: the suite passes with the new elections, `register` and `set` with partitions, pauses and kills included.
