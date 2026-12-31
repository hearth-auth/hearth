## 1. Node-local rows (G3)

- [x] 1.1 Tests first, `src/cluster/state_machine/tests/owed_rows.rs` and `src/identity/keys/tests.rs`: a snapshot holds no node-local row; an install keeps the node's own, takes none from the payload, and leaves nothing of a realm that is gone; every tracker encoder says which kind it is.
- [x] 1.2 `is_node_local_key`, the snapshot builder and the install.
- [x] 1.3 A cluster test: a follower keeps its own count over a snapshot install (`tests/cluster_peer_message_size.rs`).

## 2. Repeated requests (G7)

- [x] 2.1 Tests first: `tests/cluster_grpc_loopback.rs` (a repeat writes nothing on any node, a refused request can be sent again), `tests/cluster_serve_admin_status.rs` (over HTTP, three processes), `src/protocol/http/limits.rs` (which requests get a mark).
- [x] 2.2 The mark in `WriteTrace` and `ClusterStorageAdapter`, the header, the error code, the cleanup.

## 3. Clocks (G8)

- [x] 3.1 Tests in `tests/cluster_three_node_control_coherence.rs` with one clock per node.
- [x] 3.2 C3 restated in the documents.

## 4. Apply and replication

- [x] 4.1 Tests first: one disk sync per batch; the pause before the next try; a 4 MiB entry over a slow link, with an old and a new peer; a node forgets a realm that another node deleted; a follower that comes back far behind is ready.
- [x] 4.2 The implementation of each.

## 5. What a node keeps in memory (V1, V3)

- [x] 5.1 Tests first, `src/identity/engine/tests/control_reload.rs` and `tests/cluster_three_node_control_coherence.rs`: a control whose bump never comes binds on every node; a bump refused as "not the leader" is retried; a suspension is announced again after its sessions ended; pages of users from two nodes; a retired key that another node restores; each kind of control on a follower.
- [x] 5.2 The implementation of each.

## 6. Close-out

- [x] 6.1 `CHANGELOG.md`, `docs/dev/CONSISTENCY.md`, `docs/dev/ARCHITECTURE.md`, `docs/guides/clustering.md`, `docs/guides/error-codes.md`.
- [x] 6.2 Jepsen: `register`, `set`, `same-node` and `single-use` with 600 s of faults each.
- [x] 6.3 The write rate, measured again (`docs/guides/clustering.md` P-1).
