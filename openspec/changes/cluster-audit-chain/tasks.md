## 1. One chain

- [x] 1.1 Tests with two audit engines on one store: concurrent events, a prune and an import against an append, one chain key. Red with the plain batch.
- [x] 1.2 The condition on the head for append, import and prune; `put_if_absent` for the chain key.
- [x] 1.3 Callers pass rows and conditions instead of a closure.

## 2. The leader continues the chain

- [x] 2.1 `tests/cluster_three_node_control_coherence.rs`: sign-ins on three nodes at once; none is refused, every node gets on, the chain verifies on every node. Red without the change.
- [x] 2.2 `ForwardAuditedWrite`, `AuditChainWriter`, `chain_on_leader`.
- [x] 2.3 Waiting events share one entry; tests for overlapping claims, a waiter that goes away, and the limits per entry.
- [x] 2.4 `tests/cluster_audit_chain.rs`: a lost answer, a leader without a chain writer, and a leader that dies with events waiting.
- [x] 2.5 Followers prune and import through the leader; an event that is too large fails alone; an event that waits while its realm is deleted is not written.

## 3. Close-out

- [x] 3.1 `docs/dev/CONSISTENCY.md`, `docs/guides/clustering.md`, `docs/guides/configuration-reference.md`.
- [x] 3.2 The Jepsen `audit` test is expected to pass, and does: five nodes, 600 s, 11,918 acknowledged changes, the same 11,929 events on every node, the chain verifies on each. That test injects no faults; a leader that dies is covered by `tests/cluster_audit_chain.rs`.
