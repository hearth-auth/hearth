## 1. Tests first (red)

- [x] 1.1 `src/cluster/engine.rs`: an `AppendEntries` delivered long after it was sent, with its commit index already applied, opens no gate; red against arrival dating.
- [x] 1.2 `src/cluster/read_gate.rs`: an echo counts from its own time; an echo of another process or from the future is no contact. `src/cluster/engine.rs`: idle heartbeats keep a follower in contact at the default threshold. `tests/cli_config.rs`: `1249` and the former floors `500` and `1000` are refused, `1250` validates. `src/cluster/engine.rs`: on openraft's `375 ms` tick an idle follower stays in contact at the default threshold, also when one heartbeat answer is lost. `src/cluster/network.rs`: over mTLS, a peer client echoes the stamp of its latest answer, and a new client echoes none. `src/cluster/server.rs`: the server hands the echo to the dispatcher and answers with its stamp.
- [x] 1.3 `src/cluster/engine.rs`, through the engine's dispatcher (`RaftRpcHandler` over a clustered `ClusterEngine`): accepted heartbeats with no echo, an echo of another process, one from the future or one older than the threshold leave the gate closed; the echo of the previous answer opens it. Red with the dispatcher reverted to arrival dating.

## 2. Implementation

- [x] 2.1 `raft.proto` and `src/cluster/generated/`: `FollowerStamp`, `follower_stamp`, `follower_stamp_echo`.
- [x] 2.2 Follower: stamp each answer; date the contact from the echo (`ReadGate::echoed_ms_at`).
- [x] 2.3 Leader: each peer client echoes the stamp of its latest answer.
- [x] 2.4 `cluster.read_lag_threshold_ms`: default and floor `1250 ms`, three `375 ms` openraft ticks plus `125 ms` (`ClusterConfig::MIN_READ_LAG_THRESHOLD_MS`).

## 3. Close-out

- [x] 3.1 `CHANGELOG.md` (`### Fixed` #957, `### Changed` breaking), `docs/dev/CONSISTENCY.md` §3, `docs/guides/clustering.md`, `docs/guides/configuration-reference.md`, the Jepsen `staleness` threshold.
- [x] 3.2 Jepsen `staleness` passes three runs, and the full suite shows only the expected failures. Two earlier runs failed on a checker defect, not a stale read: an `:ok` write whose first attempt timed out landed again after later writes (every node, the leader included, showed the register step back), and `write-outcome` and `overwritten-by` in `staleness.clj` did not excuse it. Fixed test-first; with the fix, three runs pass, both failing histories re-check valid, and the full suite's only other failures are G4 (`audit`) and G9 (`replace`).
