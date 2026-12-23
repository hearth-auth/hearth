## 1. Tests first (red)

- [x] 1.1 `src/storage/engine/tests/conditional_writes.rs`, `src/cluster/state_machine/tests.rs`, `tests/cluster_follower_write_forwarding.rs`: conditional batches lose no update on one node, in log order, and from three nodes.
- [x] 1.2 `src/identity/engine/tests/session_rmw_race.rs`: a revoke, a suspend and a user deletion between a refresh's read and its write.
- [x] 1.3 `tests/cluster_refresh_revocation.rs`: a revoke on the leader during a refresh on a follower; the spent token and its successor in one log entry; a refresh refused as unavailable is retried.

## 2. Implementation

- [x] 2.1 `StorageEngine::write_batch_if` and `RaftCommand::WriteBatchIf`.
- [x] 2.2 `commit_refresh_rotation` and `refresh_session` write conditionally.

## 3. Close-out

- [x] 3.1 `docs/dev/CONSISTENCY.md` §2 and §4, `docs/dev/ARCHITECTURE.md` §16.3.
