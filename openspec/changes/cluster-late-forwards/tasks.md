## 1. Tests first (red)

- [x] 1.1 `tests/cluster_grpc_loopback.rs`: a forwarded write, and a forwarded membership change, held on the wire until its caller gave up, change nothing when they are delivered. Red before the fix.
- [x] 1.2 `tests/cluster_grpc_loopback.rs`: a write refused as too late goes through with the next stamp; the first write after an election succeeds from every node; a forward that takes a second is taken the first time.
- [x] 1.3 `src/cluster/read_gate.rs`, `src/cluster/leader_stamps.rs`: the limit itself, a stamp of another process, no stamp, the newest stamp, another leader.

## 2. Implementation

- [x] 2.1 `raft.proto` and the generated code.
- [x] 2.2 Leader: stamp each `AppendEntries`; refuse late calls directly before the proposal.
- [x] 2.3 Follower: keep the newest stamp, send it with each forward, send again after `too late`.
- [x] 2.4 Refuse a request timeout that is not more than 3 s longer than the write bound; count `too_late` on the leader; send a refused membership change again once.

## 3. Close-out

- [x] 3.1 `docs/dev/CONSISTENCY.md` W3, the clustering guide, the configuration reference.
- [ ] 3.2 Jepsen `same-node`, `register`, `set` and `single-use` with 600 s of faults each.
