## Why

A follower forwards a write to the leader and waits for the answer up to its write bound. When a partition holds the forward in a TCP buffer, the caller is told "unknown outcome", and the forward reaches the leader after the partition heals. The leader then proposed it. The old write got its place in the log after newer writes that were already acknowledged, and replaced them. A forwarded membership change had the same path.

## What Changes

- Every `AppendEntries` carries a stamp of the leader: its monotonic clock and the random epoch of its process.
- A follower sends the newest stamp of the present leader back with each write and membership change it forwards, together with the time it will wait for the answer.
- The leader refuses a call without such a deadline, with a stamp of another process, or past the deadline, directly before it proposes. The answer is "too late, not written". A follower that is still waiting sends the write again with a newer stamp.
- W3 promises more: a write with an unknown outcome is in the log before every write that is sent after that answer, or it is never written.
- The metric `hearth_cluster_forwarded_writes_total` has a new outcome, `too_late`, counted by the leader.
- With a `cluster:` section, `operational.request_timeout_secs` must be more than 3 s longer than `cluster.write_timeout_ms`.
- **BREAKING (cluster mode only):** the peer wire format gains the stamp and the deadline. A leader on this build refuses the forwarded writes of an older build. Mixed-version clusters are unsupported.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `cluster-consistency`: W3 bounds when a write with an unknown outcome can still take effect.

## Impact

- `proto/hearth/cluster/v1/raft.proto` and its generated code: `AppendEntriesRequest.leader_stamp`, `ForwardDeadline`, `ForwardWriteRequest.deadline`, `ForwardMembershipChangeRequest.deadline`.
- `src/cluster/`: the stamp, the deadline check, the retry.
- Docs: `docs/dev/CONSISTENCY.md` W3, `docs/guides/clustering.md`, `docs/guides/configuration-reference.md`.
