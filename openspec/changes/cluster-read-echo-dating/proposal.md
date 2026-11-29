## Why

The Jepsen test `staleness` failed on 2026-11-27 (#957). Three nodes that had just rejoined after a partition served reads 512-605 ms after a write was acknowledged, while `read_lag_threshold_ms` was 500 ms. During the partition the leader's `AppendEntries` calls to the cut-off nodes timed out, but their bytes stayed in the leader's TCP send buffer. A TCP retransmit delivered them after the heal, up to about 6 s after they were sent. A follower dated its contact from a request's arrival, while the request's commit index dated from its sending. So a request held on the wire opened the read gate on state seconds old. `docs/dev/CONSISTENCY.md` §3 stated this as an unenforced assumption ("delivered within 1 s").

## What Changes

- Each answer to an `AppendEntries` carries the follower's monotonic clock reading and a random per-process epoch (a `FollowerStamp`). The leader echoes the latest stamp it received from that follower in each request it sends next. The follower dates the contact from the echoed time, not from the arrival. A request without a valid echo (none yet, another process's epoch, or a time ahead of the follower's clock) is no contact. The other contact rules stay: the leader's quorum-acknowledgement age under `2000 ms`, the request reaching the leader's commit index, and the follower having applied it.
- openraft 0.9 sends a heartbeat once per tick, every `375 ms` (`1.5 ×` the `250 ms` heartbeat setting), so an echo is one tick old when it arrives, and two when one answer was lost. The default and the floor of `cluster.read_lag_threshold_ms` rise from `500 ms` to `1250 ms` (three ticks plus a `125 ms` margin), so a healthy follower stays in contact through one lost answer. The heartbeat setting stays at `250 ms`.
- **BREAKING (cluster mode only):** the peer wire format gains the stamp and its echo. A leader on an older build sends no echo, so a follower on this build is never in contact with it. Mixed-version clusters are unsupported. A configured `read_lag_threshold_ms` below `1000` no longer validates.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `cluster-consistency`: R2 dates a follower's contact from its own clock as the leader echoes it, and the threshold floor is `1250 ms`.

## Impact

- `proto/hearth/cluster/v1/raft.proto` and its committed generated code: `FollowerStamp`, `AppendEntriesResponse.follower_stamp`, `AppendEntriesRequest.follower_stamp_echo`.
- `src/cluster/read_gate.rs`, `src/cluster/engine.rs`, `src/cluster/server.rs`, `src/cluster/network.rs`: the stamp, the echo, the contact dating.
- `src/config/`: default and floor of `cluster.read_lag_threshold_ms`.
- Docs: `docs/dev/CONSISTENCY.md` §3, `docs/guides/clustering.md`, `docs/guides/configuration-reference.md`; the Jepsen `staleness` checker's threshold.
