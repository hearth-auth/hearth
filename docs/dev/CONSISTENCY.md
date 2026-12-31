# Cluster Consistency

Status: **Reference.** The normative promises — the ones Hearth
meets today — are in `openspec/specs/cluster-consistency/spec.md`, including R2, R3, R4 and V2
(`cluster-read-fencing`) and S1–S5 (`cluster-file-snapshots`), both archived 2026-11-27, and W6
(`cluster-membership-changes`, archived 2026-12-04), all under `openspec/changes/archive/`. The
membership rules are in `openspec/specs/cluster-membership/spec.md`. W7
(`cluster-audit-chain`, archived 2026-12-31), and W8 and C3
(`cluster-local-state-and-clock`, archived 2026-12-31) are in the first spec too.
The Jepsen harness that tests them is described in [`jepsen/README.md`](../../jepsen/README.md).
This document keeps the target model, the evidence for each status and the items that were open
(G1 to G9, all closed).
Requirement levels follow RFC 2119 (MUST / SHOULD / MAY).
Scope: what a client of a multi-node Hearth cluster may rely on — for writes, reads,
revocations, clocks and membership. The implementation lives under `src/cluster/`, with the
cluster-facing parts of the identity engine under `src/identity/engine/`.

This document defines the **target** model. Every promise carries a status:

- **Implemented** — the code is built to meet it. A failing test against it is a bug.
- **Not yet implemented (G-n)** — the code does not meet it yet. Section 8 says what is
  missing. A failing test against it is expected and measures progress, not a defect.

Where an **Implemented** promise and the code disagree, that is a bug in one of them — file an
issue. Single-node mode (no `cluster:` section) is outside this document: it has one copy of
the data and every read sees every acknowledged write.

Each promise has an ID (`W1`, `R2`, …). Tests, issues and the Jepsen harness cite these IDs.

---

## 1. Scope and terms

Cluster mode is on when `hearth.yaml` has a `cluster:` section (`src/cli/serve/storage.rs:69`). All
application storage then goes through `ClusterStorageAdapter` (`src/cli/serve/storage.rs:104`) over a
`ClusterEngine` (`src/cluster/engine.rs`), which replicates with `openraft` 0.9.

| Term | Meaning |
|---|---|
| **Committed** | The Raft entry is durable on a majority of voters. |
| **Applied** | A node's state machine has written the entry's effect to its local storage. |
| **Acknowledged** | Hearth answered the HTTP request with success. |
| **Unknown outcome** | Hearth answered `503` with `HEARTH_CLUSTER_WRITE_OUTCOME_UNKNOWN`. The write may or may not have committed. |
| **Unavailable** | Hearth answered `503` with `HEARTH_CLUSTER_UNAVAILABLE`. No write of the request was proposed, or the read was refused. |
| **Stale read** | A read that does not show a write that was acknowledged before the read began. |
| **In contact** | A node has heard from the current leader of the highest term it knows within `read_lag_threshold_ms`. |
| **Node-local state** | State one node holds for itself. It is not replicated (section 7). |

Both `503` codes carry `Retry-After: 2` (`src/protocol/http.rs:180-198`). Their wire codes are
defined in `src/identity/error/wire_codes.rs:190-197`.

---

## 2. Write promises

| ID | Promise | Status |
|---|---|---|
| **W1** | An acknowledged write is committed. It survives the loss of any minority of voters, including `kill -9`, power loss and restart. | Implemented |
| **W2** | Acknowledged writes are never lost and never reordered. Every node applies committed entries in log order. | Implemented |
| **W3** | A write answered with **unknown outcome** MAY have committed or MAY NOT. It has its place in the log before every write that is sent after that answer, or it is never written: it never replaces a newer acknowledged write. Clients MUST treat it as unknown and re-read before retrying. A `504` ("request timed out") is an unknown outcome too, with one limit for a request that makes several writes (see "a request that times out" below). A write answered **unavailable** was not committed. | Implemented (cluster-late-forwards) |
| **W4** | A single-use claim (`PutIfAbsent`) succeeds at most once across the cluster, for any number of racing nodes. | Implemented |
| **W5** | A counter increment (`IncrementU64`) counts at most once per log entry, also when a snapshot install re-applies entries. | Implemented |
| **W6** | A membership change loses no acknowledged write. After a node is added, promoted, removed or replaced, every voter shows every write acknowledged before and during the change, also when the leader changes, a partition happens or a node is killed with `kill -9` during it. | Implemented (cluster-membership-changes) |
| **W7** | The audit hash chain stays one linear chain when two nodes append at the same time. | Implemented (cluster-audit-chain) |
| **W8** | A client that sends an `Idempotency-Key` with a `POST` or `PATCH` to the admin API or SCIM can send the same request again after an unknown outcome: the change is made at most once. The first replicated write of the request is conditional on a mark for the key and writes that mark in the same log entry, so the log order decides. A repeat after that answers `409` `HEARTH_REQUEST_REPEATED`, or the refusal that the changed state causes, and changes nothing. A mark is kept for 24 hours. | Implemented (cluster-local-state-and-clock) |
| **W9** | A conditional write (`WriteBatchIf`) takes effect only if every row it names is unchanged at the write's own place in the log. A refused one changes nothing. | Implemented (cluster-conditional-writes) |

W8 was W6 until 2026-12-02. The `cluster-membership-changes` spec gave W6 to the membership
promise. The mark covers the request, not each of its writes: when a request of several changes
ended between two of them, a repeat is refused too. The client reads what is there and sends the
missing part as a new request. A `PUT` or `DELETE` needs no key: its repeat has the same result. Rows
beside the change take no mark: audit events, DPoP proof IDs and the secrets that a node makes at
first use (`WriteTrace::beside_the_change`). A write that is merged with its audit event takes none
either. The bulk import, a move of users to another realm, the restore of a backup and `/admin/cluster/` do not have this promise
and refuse the header.

Evidence:

- **W1, W2.** Every replicated write becomes a `RaftCommand` and is proposed with
  `Raft::client_write` (`src/cluster/engine/forwarding.rs:114`). The leader answers after commit and its
  own apply. A follower forwards the command to the leader (`engine/forwarding.rs:187-298`) and answers
  only after its own state machine has applied the same index. Each Raft log append is a redb
  commit before openraft is told the I/O completed (`src/cluster/log_store.rs:356-388`). Each
  applied entry is one atomic `write_batch` with its applied index (`state_machine.rs:541-552`).
  The storage engine fsyncs every write in production (`SyncMode::EveryWrite`,
  `src/storage/engine.rs:124-127`).
- **W1 does not hold under `--dev`.** `StorageConfig::dev` uses `SyncMode::None`
  (`src/storage/engine.rs:101-104`). A test of W1 MUST run a production storage config.
- **W3.** A timed-out proposal is not cancelled, so it can still commit (`engine.rs:838-850`).
  A forwarded write is retried only when it provably never entered a log (`engine.rs:826-836`).
  The mapping from cluster errors to the two `503` codes is in `engine.rs:1744-1765`.
- **W3, a forwarded write that arrives late.** A forward can lie in a TCP buffer through a
  partition and reach the leader long after the caller was told "unknown". So every
  `AppendEntries` carries a stamp of the leader: its own monotonic clock and the random epoch of
  its process. The follower keeps the newest stamp from the leader it follows
  (`src/cluster/leader_stamps.rs`) and sends it back with each write and membership change it
  forwards, together with the time that it will wait for the answer (at most
  `cluster.write_timeout_ms` plus 2 s). Directly before the proposal the leader refuses the call
  when the epoch is not its own, when there is no stamp, or when its own clock is past the stamp
  plus that time (`ReadGate::in_time`). The follower had the stamp before it sent the call, so
  this limit passes before the follower gives up. No clock is compared across nodes; only the
  length of the wait is, and two clocks measure it at the same speed. openraft takes proposals
  in the order they arrive, so a write proposed in time is ahead of every write sent after the
  answer. A refusal is "not written": the follower waits for a newer stamp and sends the write
  again within its own deadline, or answers **unavailable**; a membership change is sent again
  once. Right after an election a follower
  waits for the first `AppendEntries` of the new leader before it forwards. An audited write can
  still arrive before the new leader may read, because no quorum has answered it yet. The leader
  answers that one like a late write, so the follower sends it to the same leader again. Tests
  (`tests/cluster_grpc_loopback.rs`):
  `a_forwarded_write_delivered_after_its_caller_gave_up_is_not_written`,
  `a_forwarded_membership_change_delivered_after_its_caller_gave_up_changes_nothing`,
  `a_write_refused_as_too_late_is_sent_again_with_a_newer_stamp`,
  `an_event_that_reaches_a_leader_before_its_followers_answer_is_sent_to_it_again`,
  `a_membership_change_refused_as_too_late_is_sent_again_with_a_newer_stamp`.
- **W3, a request that has written.** Most requests write more than once: the change, then its
  audit event, sometimes a clean-up. When the node loses the cluster in between, the answer is
  **unknown outcome**, never **unavailable**. Every "unavailable" is made by
  `WriteTrace::unavailable`, for the storage adapter (`src/cluster/engine/adapter.rs`) and for the
  limit on identity calls. It asks a flag of the request whether a write was made before. Tests: `tests/cluster_honest_unavailable.rs`.
- **W3, the audit event of a change that was made.** The event has an ID from the node that made
  the change. When its write fails as **unavailable** or **unknown outcome**, the node keeps the
  event in a row of its own (`rl:audit_owed:` in the system realm, `src/audit/engine/owed.rs`), and
  a task of the server (`run_owed_audit_payer`) sends it to the leader until the leader answers. The
  leader looks for the ID among the events of the actor from one hour before the change on, and
  writes the event only if it is not there. The write holds only if the chain still ends where the
  leader began to look, so the look and the write are one step. The long part of the look runs
  before the lock of the chain. Under the lock the leader looks at the events since then and counts
  them against the numbers of the chain; if one is missing from the count, it looks at all of them
  again. The row goes away after the answer. A snapshot does not carry these rows, and an install
  leaves them in place.
  **The first write must be over.** It does not look for the ID, so the node waits until that write
  can no longer land: the write timeout, the 2 s that a forwarded call gets on top, and two of the
  longest election timeouts (18 s by default, `write_window`). The leader checks the deadline of a
  forwarded event against its own clock after each read of the head and before each proposal, and no
  other leader takes the event. A proposal names the head that it extends: it is in the log before
  the late write reads the head, or it no longer holds. A leader that is paused for longer than the
  margin has lost its place. The wait is stored with the event and runs on the monotonic clock
  from the moment at which the node kept the event, after a restart from the moment at which it
  found the row, so a changed wall clock neither shortens nor prolongs it. When an attempt fails
  after a second or more, the events that the same request makes in the next second are kept without
  an attempt (`WriteTrace::recent_vain_wait`). They have no first write, so their wait is zero.
  Only a caller that keeps its change does this (`append_after_change`). One that records before
  its change, or takes the change back when the event fails, uses `append`.
  **Limits:** a node that dies between the change and the event loses the event, and the caller got
  no answer. A change whose own write has an unknown outcome gets no event, although it can be there.
  A row that the node cannot read stays, takes one of the places, and is logged at `error` once per
  start. A node whose disk is lost loses the events it kept. A node keeps at most 10,000,
  and logs at `error` the action and the ID of the target of an event that it cannot keep.
  Clocks that differ by more than an hour can make an event with an unknown outcome appear twice.
  Tests: `tests/cluster_owed_audit.rs`, `tests/owed_audit_events.rs`, and `audit-events` in Jepsen.
- **W3, a node whose Raft core stops.** A write that waits for the core at that moment can be in
  the log, so its answer is **unknown outcome**.
- **W3, a write that a new leader cut off.** openraft answers "not the leader" both for a write
  that it never took and for an entry that a new leader removed from this node's log. Another
  node can still hold that entry. The log store counts its truncations; when one happened while
  the proposal waited, the answer is **unknown outcome** and the write is not sent again.
- **W3, a request that times out.** After `operational.request_timeout_secs` the client gets a
  `504`, but the call goes on in its blocking task, so its writes can still be made. With a
  `cluster:` section the server refuses a timeout that is not more than 3 s longer
  than `cluster.write_timeout_ms` (`validate_cluster_all`), so a request that makes one
  write and starts it at once has that write's place in the log before the `504`. **Limit:** a
  request can make several writes one after the other, or wait before it writes. A write that
  it has not sent when the `504` goes out is still made afterwards, and can then come after a
  newer write of the client. The task is not stopped between two writes: that would leave half
  of the change, for example a disabled user whose sessions are still open.
- **W4.** Single-use artifacts are claimed with a `consumed:` marker through `put_if_absent`,
  evaluated inside the state machine's apply (`state_machine.rs:573`). The list of artifacts is in
  [ARCHITECTURE.md §16.3](./ARCHITECTURE.md#163-cluster-read-consistency).
- **W7.** The leader writes the audit events of all nodes, those that wait together in one entry
  (`src/audit/engine/together.rs`). Each entry holds only if the chain still ends where its writer
  read it (`head_to_extend`, `src/audit/engine/append.rs`), so an old and a new leader cannot both
  continue it. A change that a follower forwards with its event carries the same deadline as in W3,
  and the leader checks it at the same point, directly before the proposal. It does not forward such
  a change a second time (`write_batch_in_time`, `src/cluster/engine/forwarding.rs`).
  Tests: `tests/cluster_audit_chain.rs` and
  `sign_ins_on_every_node_at_once_write_one_audit_chain`.
- **W5.** The counter keeps a sidecar row with the index of the last entry that moved it
  (`increment_once`, `state_machine.rs:807`).
  Until #818 was fixed, a snapshot could hold the effects of entries after the index its META
  declared, and an installing node then re-applied those entries. The sidecar kept counters
  right, but a re-applied `PutIfAbsent` answered `false` where the leader had answered `true`.
  S1 below closes this for every command.
- **W6.** Every change to the voters goes through openraft's joint consensus: while the
  configuration is joint, an entry commits only with a majority of the old voters and a
  majority of the new ones. A learner counts toward no quorum, and is promoted only once it has
  caught up. The leader refuses a change whose joint or new voter set has no majority among
  the voters in recent contact with it (`plan_membership_change`,
  `src/cluster/membership_plan.rs`). Section 6 has the model. `tests/cluster_membership.rs`
  reads every acknowledged write on the new voter after an add caught up by log
  (`a_learner_catches_up_by_log_is_promoted_and_serves_every_acknowledged_write`) and by
  snapshot (`a_learner_added_after_compaction_catches_up_by_snapshot`), after a replace
  (`a_dead_voter_is_replaced_by_a_learner_in_one_joint_change`), and on every live node after a
  leader cut off between the joint and the final entry
  (`the_next_leader_finishes_a_joint_change_the_old_leader_left`) and after a partition in the
  joint phase (`a_partition_in_the_joint_phase_commits_nothing_and_converges_after_the_heal`).
  The Jepsen `membership` and `replace` tests check it under partitions and `kill -9`,
  the leader's included (section 9).
- **W9.** `RaftCommand::WriteBatchIf` is checked in the state machine's apply, in the same step
  as its batch (`tests/cluster_follower_write_forwarding.rs`,
  `conditional_batches_from_every_node_lose_no_update`). A refused batch answers `false`, and the
  caller reads again: the answering node has applied the entry that refused it.

### Snapshot promises

| ID | Promise | Status |
|---|---|---|
| **S1** | A snapshot that declares index N holds the effects of every entry up to N and of none after N, while the node keeps applying. | Implemented |
| **S2** | A build and an install each raise a node's anonymous memory by less than 512 MiB at 1,000,000 users. | Implemented (build 8.1 MiB; install 51.9 MiB into an empty store, 346 MiB over a full one; [snapshot-memory.md](../perf/snapshot-memory.md)) |
| **S3** | Snapshot files, partial ones included, are encrypted under a per-file key wrapped by the node's system KEK. | Implemented |
| **S4** | A received snapshot is checked whole before it changes the store; a failed check leaves the store and the Raft core untouched, and the leader can send it again. | Implemented |
| **S5** | A built or installed snapshot is durable before it is reported, and is served again after a restart; partial files are removed at start-up. | Implemented |

Evidence (`cluster-file-snapshots`): the builder reads the point-in-time view taken in
`get_snapshot_builder` (`a_snapshot_holds_the_state_at_its_index_only`,
`a_conditional_write_after_the_snapshot_point_answers_alike`); files are sealed by
`storage::sealed_file` (`snapshot_files_hold_no_plaintext`); `SnapshotFile::shutdown` checks a
received file (`a_corrupted_transfer_is_refused_and_can_be_sent_again`); `SnapshotStore::keep`
renames after fsync and syncs the directory, and `SnapshotStore::recover` runs at open
(`a_snapshot_survives_a_restart`, `recovery_keeps_the_newest_good_snapshot_at_or_below_applied`).
Memory: `examples/snapshot_memory.rs`.

---

## 3. Read promises

Hearth does **not** promise linearizable reads. Reads are served from the local storage of the
node that receives the request. Sending all traffic to the leader is not a full fix: a leader
that has lost its quorum does not know it is deposed and keeps serving reads.

| ID | Promise | Status |
|---|---|---|
| **R1** | **Read-your-writes on the same node.** After a write is acknowledged by node N, a read on node N shows it. | Implemented |
| **R2** | **Bounded staleness.** A node MUST serve reads only while it is **in contact**. Otherwise it MUST answer **unavailable**. A read served by a node in contact misses no write acknowledged more than `read_lag_threshold_ms` before the read began. | Implemented (cluster-read-fencing) |
| **R3** | **Monotonic reads on one node.** Two reads on the same node never go backwards in log order. | Implemented (cluster-read-fencing) |
| **R4** | **No partial state.** No read observes a partly installed snapshot. | Implemented (cluster-read-fencing) |
| **R5** | A client that reads on a different node than the one it wrote to gets R2, not R1. | Implemented (as a statement of scope) |

Evidence:

- **R1.** The follower waits for its own apply before it answers a forwarded write
  (`engine.rs:891-902`, `await_applied` at `:895`). The leader answers after its own apply.
- **R2.** Every read, and every credential check (V2), asks the node's read gate
  (`src/cluster/read_gate.rs`): one atomic word that holds a deadline on a monotonic clock and
  two holds. A **follower** moves the deadline to `read_lag_threshold_ms` after a time of its
  own clock that each accepted `AppendEntries` echoes, under four conditions: the request
  echoes a stamp of this follower process (below); the leader's quorum acknowledged it less
  than 2 s before it sent the request (`leader_quorum_ack_age_ms`, so a deposed leader cut off
  with one follower cannot keep that follower in contact); the request reaches the leader's
  commit index; and the follower has applied that index (`record_contact_once_applied`). A
  **leader** moves it to `read_lag_threshold_ms` after its last quorum acknowledgement
  (`millis_since_quorum_ack`, read by the 50 ms lag monitor). The lag hold still closes the gate
  when `(last_log_index − last_applied) × 5 ms` exceeds the threshold. A closed gate answers
  `503` `HEARTH_CLUSTER_UNAVAILABLE`, and `/readyz` reports `not_in_contact`,
  `replication_lag` or `installing_snapshot`. The threshold may not be below 1250 ms, so a
  healthy follower stays in contact between heartbeats, also when one answer is lost. No read uses
  `ensure_linearizable` or a read index: R2 is bounded staleness, not linearizability.
  One exception: a voter that the leader asks to take over does not wait for its own lease. With
  five voters, a leader that asks two of them, and within one heartbeat loses both and a third,
  can keep the last follower in contact for up to 2 s longer than the threshold.
- **R2 contact dating (#957).** Each answer to an `AppendEntries` carries a `FollowerStamp`:
  the follower's read-gate clock when it answered, and a random epoch of the follower process.
  Each leader peer client keeps the stamp of its latest answer and echoes it in every request
  it sends next; openraft builds a request on a client, and reads the commit index it carries,
  only after the previous call returned. The follower dates the contact from the echoed time,
  never from the arrival. So for a contact dated `t`, every write the leader acknowledged
  before `t` is in the request's commit index, which the follower has applied before the
  contact counts, however long the request spent on the wire (for example in a TCP buffer
  through a partition, delivered when it heals: before #957 such a request, dated from its
  arrival, opened the gate on state seconds old). An echo of another epoch (the follower
  restarted, and its clock with it), a time after the follower's clock, or no echo at all (the
  first request of a new peer client: a new leader, or a membership change) is no contact, so
  contact resumes about one round trip after an election, a restart or a heal. No clock is
  compared across nodes. openraft 0.9 sends a heartbeat only on a tick, every 375 ms (1.5 x
  the 250 ms heartbeat setting), so an idle follower's echo is a tick old when it arrives and
  its contact must last two ticks; when one answer is lost or times out, the leader echoes the
  answer before it again, and the contact must last three ticks. Hence the `1250 ms` floor:
  three ticks plus a 125 ms margin (`ClusterConfig::MIN_READ_LAG_THRESHOLD_MS`). The
  deposed-leader bound no longer assumes delivery within 1 s either: a request delivered late
  is dated from before its sending.
- **R3, R4.** `install_snapshot` sets the gate's install hold before Phase 1 of
  `restore_snapshot_in_place` deletes a key. It clears the hold only after `on_replicated_reset`
  has rebuilt the node-local caches, and leaves the deadline at zero, so only an
  `AppendEntries` after the install opens the gate. A contact during the install is ignored; a
  failed install never clears the hold. The fence does not depend on `read_lag_threshold_ms`
  (`src/cluster/state_machine_install_fence.rs`).

---

## 4. Revocation promises

Revocations matter most for an identity server: a session, token or permission that was
revoked must stop working on every node.

| ID | Promise | Status |
|---|---|---|
| **V1** | After a revocation is acknowledged, every node **in contact** rejects the revoked session, token (JTI) or permission within: replication delay + `RELOAD_MIN_SPACING` (200 ms) + `EPOCH_SYNC_INTERVAL_MICROS` (200 ms) + the time that a reload takes (it reads the realms, the revoked tokens and the blocked keys). When the bump of the control epoch is lost, `BUMP_GRACE` (500 ms) + `IDLE_RECHECK` (1 s) come on top. | Implemented — measured with delays on the peer links (section 9) |
| **V2** | A node that is not in contact MUST NOT accept a credential that it cannot prove is still live. It MUST answer unavailable instead (same rule as R2). | Implemented (cluster-read-fencing) |
| **V3** | A revocation that cannot bump the control epoch is never forgotten. It is retried until it succeeds, and every other node that applies the row and sees no bump reloads by itself. | Implemented |
| **V4** | A refresh under way on any node never makes a revoked, suspended or deleted session live again. It spends its token and stores the successor in one log entry. | Implemented (cluster-conditional-writes) |

Evidence:

- Applied rows reach node-local caches through the Raft observer
  (`src/identity/engine/state.rs:110-175`): RBAC rows, the audit chain head, revoked JTIs,
  the control epoch and realm signing-key epochs.
- Session revoke and user deletion bump the control epoch (`bump_control_epoch`,
  `src/identity/engine/epochs.rs:20`). On every other node the reloader then drops the session and token-claims
  caches (`src/identity/engine/control.rs:781-786`). Reloads are at least `RELOAD_MIN_SPACING`
  apart (`control.rs:122`).
- A revocation, a session end or a refresh that finds no row on its own node asks the log
  before it answers: a conditional write with no rows that expects the row to be absent
  (`row_or_agreed_absence`, `src/identity/engine/write_if.rs`). So it also reaches a session that
  another node made a moment ago (`src/identity/engine/tests/stale_read_single_use.rs`).
- An owed bump is retried with backoff, also when the node is told that it is not the leader: a
  node that cannot reach a healthy leader gets the same answer, and no election follows. A node that
  becomes leader bumps the epoch once.
- A node that applies the end of a session, a change of a realm record or a change of a blocked
  DPoP key expects a bump. If no reload starts within `BUMP_GRACE`, it reloads by itself
  (`expect_a_bump_for_this_row`, `src/identity/engine/control.rs`). So a control also binds when the
  node that made it lost power before the bump.
- The cost: while sessions end, a node reloads up to about twice per second, for its own changes
  too. A session that a session limit removes has no bump, and costs every node a reload as well.
- Suspending a realm bumps the epoch again after its sessions have ended, so a reload in between
  does not keep a session that was still there.
- **V2.** `validate_token`, the session lookup, refresh, introspection, the `/oauth/authorize`
  permission decision and token exchange ask `StorageEngine::serves_reads` before any cache. On
  a cluster node that is the read gate (R2); on a single node it is always `Ok`. A refusal
  answers `503` `HEARTH_CLUSTER_UNAVAILABLE`, never `401`, `active: false` or
  `allowed: false`, so a client retries on another node instead of dropping a token that may be
  valid (`src/identity/engine/tests/read_fence.rs`). The warm `validate_token` path still
  allocates nothing (`tests/cluster_read_gate_hot_path.rs`).
- **V4.** `commit_refresh_rotation` (`src/identity/engine/refresh_commit.rs`) and
  `refresh_session` write on the condition that the session row still has the bytes they read
  (`tests/cluster_refresh_revocation.rs`).
- Access tokens already issued stay valid until they expire. That is the normal JWT trade-off
  and is outside V1 — see the `rbac-token-claims` spec ([openspec/specs/rbac-token-claims/spec.md](../../openspec/specs/rbac-token-claims/spec.md)).

---

## 5. Clock promises

| ID | Promise | Status |
|---|---|---|
| **C1** | Safety does not depend on clocks. W1–W5 and R1 hold under any clock skew. Clocks may only affect liveness (elections) and expiry. | Implemented |
| **C2** | Expiry checks tolerate up to `CLOCK_SKEW_SECS` (60 s) of skew between nodes (`mod.rs:204`, `src/identity/tokens.rs:64`). | Implemented |
| **C3** | Every node stores the same time for a record: the time of the node that handled the request. Records that two nodes handled can be out of order by up to the clock offset between those nodes. | Implemented |
| **C4** | A node warns when its clock differs from the leader's by more than 1 s. | Implemented (warn only) |

Evidence:

- Raft timers: heartbeat 250 ms (openraft ticks, and sends heartbeats, every 375 ms), election
  timeout 1,500–3,000 ms (`raft_config` in `engine.rs`).
- **C1.** `clocks_that_are_days_apart_break_no_write_or_read_promise` in
  `tests/cluster_three_node_control_coherence.rs` runs three nodes whose clocks are days apart and
  jump during the test. Every node writes, claims, counts and reads back at the same time, through
  four changes of the leader. Raft timers and the read gate use the monotonic clock of each node.
- **C3.** The node that handles a request builds the record with its own clock, and the record
  replicates as bytes, so no other clock changes it. Two tests in
  `tests/cluster_three_node_control_coherence.rs` give each node its own clock:
  `a_user_created_on_a_follower_with_a_fast_clock_has_its_time_on_every_node` and
  `records_created_on_nodes_with_skewed_clocks_keep_each_nodes_time`. An audit event has the time
  of the leader, because the leader handles its append to the chain (W7).
- **C4.** Every `RaftCommand` carries a `leader_timestamp`, and the leader restamps forwarded
  commands. Only the clock-offset warning reads it (`src/cluster/engine/clock_offset.rs`). It is
  never written into a record.

---

## 6. Membership

Membership changes **online**, one operator call at a time, through joint consensus (OpenSpec
change `cluster-membership-changes`, #942, archived 2026-12-04). The normative rules are in
`openspec/specs/cluster-membership/spec.md`. The operator procedures are in the
[clustering guide](../guides/clustering.md#changing-the-membership-hearth-cluster-members).

**The first membership.** It is set once, from `cluster.peers`, when the cluster first starts:
the node with the lowest ID calls `initialize` if Raft is not yet initialised
(`self_initialise_if_designated`, `src/cluster/engine.rs`), or an operator calls
`POST /admin/cluster/bootstrap`. The initialising node first writes a random cluster ID to its
`raft.db`. After that, a node takes the membership and every peer address from its Raft state,
never from `cluster.peers`. Editing `cluster.peers` and restarting changes nothing. A node whose
`cluster.peers` names other voters than the membership logs a `WARN` and reports
`peers_drift: true` on `/admin/cluster/status` and `GET /admin/cluster/members`
(`src/cluster/peers_drift.rs`). It starts either way.

**Changes.** Each change is one call to the `/admin/cluster/members` routes, directly or through
the `hearth cluster members` CLI. The caller needs a system-realm `hearth.admin` token. Any
member takes the call and forwards it to the leader (the `ForwardMembershipChange` peer RPC).
The leader checks the refusal rules in one pure function (`plan_membership_change`,
`src/cluster/membership_plan.rs`), then runs the change in a task of its own
(`src/cluster/engine_membership.rs`), so a caller that stops waiting cannot leave the cluster
joint. Each committed change writes one audit event in the system realm.

- **Add.** A new node starts with `cluster.join_existing: true`. It never initialises a
  cluster, and waits with no deadline to be added. The leader adds it as a **learner** (openraft
  `add_learner`, never with `blocking: true`). A learner replicates the log but counts toward no
  quorum, and its `/readyz` answers `503` `learner`. It catches up by log or by snapshot. A
  leader whose log was never purged first takes a snapshot and purges its log up to it, so the
  learner also gets the rows written before the log began (`purge_before_add`).
- **Promote.** The leader promotes a learner only when its matched index is within 100 entries
  of the leader's last log index on two metrics reports in a row, and its `GetNodeInfo`
  preflight reports the node ID it was added under, the cluster ID, the leader's build
  version, and that its own KEK unwraps the stored signing key (`src/cluster/engine_preflight.rs`).
  Otherwise it answers `409` `HEARTH_CLUSTER_LEARNER_NOT_READY` with the reason.
- **Remove and replace.** The leader first writes the node ID to the replicated retired-ID set
  (`RaftCommand::RetireNode`, row `\0raft:retired`), then proposes the change. A replace moves
  the voters to the current set without the dead voter and with a caught-up learner, in one
  joint change (`ReplaceAllVoters`). A retired ID can never be added again.
- **Joint consensus.** Every change to the voters passes through a joint configuration (openraft
  `change_membership`): while it lasts, an entry commits only with a majority of the old voters
  and a majority of the new ones.

The leader answers `409` to a change while a membership entry is uncommitted or the
configuration is joint (`HEARTH_CLUSTER_MEMBERSHIP_IN_PROGRESS`), a change that leaves fewer
voters than before and fewer than 3 (`HEARTH_CLUSTER_TOO_FEW_VOTERS`), a change whose joint or
new voter set has no majority among the voters that acknowledged the leader in the last 6 s,
two election timeouts (`HEARTH_CLUSTER_NO_QUORUM_AFTER_CHANGE`), a node ID that is retired or a
member at another address (`HEARTH_CLUSTER_NODE_ID_USED`), another member's address
(`HEARTH_CLUSTER_ADDRESS_IN_USE`), and a remove or replace of the leader itself
(`HEARTH_CLUSTER_TARGET_IS_LEADER`).

**An unknown outcome.** A change whose commit is not confirmed within `cluster.write_timeout_ms`
answers `503` `HEARTH_CLUSTER_MEMBERSHIP_OUTCOME_UNKNOWN`. The caller re-reads
`GET /admin/cluster/members`. Every call is idempotent on its target state: a repeated call
whose target holds answers success and proposes nothing.

**An interrupted change.** If the leader stops after the joint entry commits, openraft leaves the
cluster joint. A node that wins an election while the configuration is joint proposes the newest
voter set, never the older one (`finish_joint`), and writes the change's audit event with the
system as the actor. A change whose joint entry never committed may be lost with the old
leader; `GET /admin/cluster/members` shows which.

**A removed node.** A node becomes removed when a majority of the other voters it knows answer it
`REMOVED`, or when its ID is retired and the committed membership no longer holds it. One such
answer makes it ask the other voters with `GetNodeInfo`. A learner hears no more `AppendEntries`
once it is removed, so after 6 s of silence it asks them too. A removed node stops voting and campaigning, writes a mark to
`raft.db` so it stays removed after a restart, and its `/readyz` answers `503` `removed`
(`src/cluster/removal.rs`).
A node that knows no voters yet cannot count a majority, so one answer is enough for it. Without
this rule a learner that was removed before it caught up would wait for ever. Only a node that
applied the removal gives the answer, and a removed ID never comes back.

**Peer identity.** Every peer RPC carries the cluster ID and the sender's and receiver's node
IDs, and every peer certificate names its node ID (URI SAN `urn:hearth:node:<id>`,
`src/cluster/peer_identity.rs`). A node refuses an RPC meant for another node (`WRONG_NODE`),
from another cluster (`WRONG_CLUSTER`), from a retired ID (`REMOVED`), or whose certificate
names another node (`CERTIFICATE_MISMATCH`). A node without a cluster ID adopts the first one
from a leader RPC its Raft accepts, and has it in `raft.db` before it answers. A node serves a
Raft RPC (`AppendEntries`, `InstallSnapshot`, `Vote`) from a sender its own membership lacks,
because a node that is behind holds an older membership (#988). It refuses a forwarded write, a
forwarded membership call and `GetNodeInfo` from a node that is not a member (`NOT_A_MEMBER`).

Measured at 1,000,000 users on four c7i.large nodes (`cluster-membership-changes` task 4.4,
`docs/perf/2026-12-03-aws-learner-add-1m.md`): a learner started on an empty data directory
caught up 60 s after the add. Its anonymous RSS rose 253 MiB and the leader's rose 28 MiB, within
the 512 MiB budget.

What this does not cover:

- A node restarted by hand under its old, still-member ID on an empty data directory has
  forgotten its Raft vote. Raft's safety proof assumes a node never forgets its vote. So a node
  without a cluster ID takes no part in Raft, votes included, until every peer in its
  `cluster.peers` has answered that it belongs to no cluster, and its process ends when one
  answers that it does. With `cluster.join_existing` it never votes before it has a cluster ID,
  and its process ends when the sender of a Raft RPC counts it as a voter. Not detected: a node
  that starts on an older copy of its own data directory with `raft.db` (a disk snapshot, a file
  backup), which holds a cluster ID and an older vote; and a node with `cluster.join_existing`
  whose leader runs a release that does not send the role. The guides forbid it: a
  replacement always gets a new ID.
- Since #988, a holder of a cluster-CA certificate for a node ID that is not retired, who also
  knows the cluster ID, can send `AppendEntries`, `InstallSnapshot` and `Vote`. A node asks the
  others before it starts an election (below), but a voter does not check that a sender did, so a
  forged `Vote` with a higher term can force a step-down. The owner
  accepted this on 2026-12-01: a stolen node certificate is already a compromised node.
- `POST /admin/cluster/transfer-leadership` is an untargeted step-down: openraft 0.9.25 has no
  targeted transfer. While the node steps down it takes no new proposals: its own writes wait,
  and it answers forwarded ones "not the leader". It keeps its heartbeats, so all nodes serve
  reads, and asks followers that hold its whole log to campaign (`src/cluster/engine/step_down.rs`).
  A leader that gets `SIGTERM` or `SIGINT` does the same before its peer server stops, for at most
  5 s and at most half of `operational.shutdown_timeout_secs`.

**Elections.** openraft 0.9.25 has no PreVote. Hearth switches openraft's elections by timeout off
and on (`src/cluster/engine/elections.rs`): a node may campaign only while a majority of each voter
configuration, itself included, answers `GetLeaderContact` with "no leader". A voter that does not
answer does not count. So a node that was cut off, paused or restarted joins the running leader and
does not raise the term. The votes themselves are openraft's, unchanged.

---

## 7. Node-local state

These are **not** replicated. A client MUST NOT expect them to agree between nodes.

| State | Where | Effect for clients |
|---|---|---|
| Attempt trackers: user login, IP login, magic-link, password-reset, registration | `put_node_local` / `delete_node_local` (`engine.rs:1781-1797`); callers in `src/identity/engine/rate_limit.rs`, `magic_links.rs`, `password_reset.rs` and `registration.rs` | Lockout counts are per node. An attacker spread over N nodes gets N budgets. The lock after wrong second-factor codes is not in this list: its count is one replicated record per user (`mfa:guesses:`). |
| Rate limiters and the KDF admission gate | in memory | Limits are per node. |
| Session, claims, RBAC, realm-status and blocklist caches | in memory | Kept coherent by the observer and the control epoch (V1). |
| Raft applied-state rows (`\0raft:sm:applied`, `\0raft:sm:membership`) | `state_machine.rs:766-780` | Excluded from snapshots. |

Attempt-tracker rows are node-local by design. Audit events that a node keeps for later
(`rl:audit_owed:`, see W3) are node-local too. A snapshot carries neither (`is_node_local_key`,
`src/core/keyspace.rs`). A node that installs a snapshot keeps its own rows, drops such rows from a
snapshot of an older build, and deletes every row of a realm that the snapshot no longer has.

The secret that signs the browser cookies and the DPoP nonce secret of a realm are replicated: the
node that needs one first stores it, with a conditional write, and all nodes use the stored one.

---

## 8. Not yet implemented

No item is open. Each row names the promise that the item blocked, and what closed it.

| ID | Blocked | Closed by |
|---|---|---|
| **G1** | R2, V2 | OpenSpec change `cluster-read-fencing` (2026-11): the read gate's contact check, the leader's quorum-ack age on each `AppendEntries`, the apply wait, and the credential checks that ask the gate before any cache. Before it, the gate measured only the unapplied backlog, and a partitioned follower or a deposed leader served reads and accepted revoked sessions with no time limit. |
| **G2** | R3, R4 | The same change: a snapshot install holds the gate closed from before its delete phase until a contact after the cache rebuild. Before it, reads during an install saw a partly installed store. |
| **G3** | Section 7 | OpenSpec change `cluster-local-state-and-clock` (2026-12): snapshots carry no node-local rows, and an install keeps the node's own. Before it, a snapshot replaced a node's lockout counts with those of the node that built it. |
| **G4** | W7 | OpenSpec change `cluster-audit-chain` (2026-12): the leader writes the audit events of all nodes. Before it, the audit chain of a realm broke when two nodes recorded events at the same time. |
| **G5** | Section 6 | OpenSpec change `cluster-membership-changes` (#942; PRs #955 to #995, 2026-11 and 2026-12): the `/admin/cluster/members` routes and the `hearth cluster members` CLI add, promote, remove and replace members on a running cluster, through joint consensus, one change at a time (section 6, W6). Before it, no code called `add_learner` or `change_membership`: a dead voter stayed a voter, and a 3-node cluster with one dead node tolerated no further failure. |
| **G6** | [ARCHITECTURE.md §12.5](./ARCHITECTURE.md#125-graceful-shutdown) | OpenSpec change `cluster-short-outages` (2026-12): a stopping leader hands over before its peer server stops (section 6). Before it, a graceful stop left the cluster without a leader for 4.5 to 6 s, and a step-down over the API stopped the heartbeats and did the same to the reads. |
| **G7** | W8 | OpenSpec change `cluster-local-state-and-clock` (2026-12): `Idempotency-Key`. Before it, a client had to read the state before each retry. |
| **G8** | C3 | C3 restated (2026-12). It promised the time of the leader's clock, which the records do not have: the state machine applies records as bytes and cannot set a time inside them. C3 now promises what the code does, and two tests with one clock per node check it (section 5). |
| **G9** | Section 6 | `cluster-membership-changes`, like G5: a replacement joins as a learner under a node ID never used before, a removed ID is retired for the life of the cluster, and peers check each other's node ID and cluster ID. A wiped node that initialises a cluster of its own gets a new cluster ID, and the real cluster refuses its RPCs. Before it, the documented replacement restarted a node under its old ID on an empty data directory, which discards its saved vote; in a Jepsen `replace` run (2026-10-07) a node replicating to the wiped node aborted on an integer underflow in openraft's progress tracking. A live member's ID on a data directory without its `raft.db` takes no part in Raft, and its process ends as soon as a peer tells it that it was a member. Still not detected: an older copy of the data directory that contains `raft.db` (section 6). Both stay forbidden. |

---

## 9. Jepsen test mapping

Each row is one test of the Jepsen suite; "Test" is its name in the catalog
(`jepsen/src/jepsen/hearth/core.clj`) and in `make jepsen TEST=<name>`. "Expected" says how the
suite reads the result: **pass** is required; **xfail** is an expected failure that tracks a
G-item and flips to **pass** when the G-item lands (`jepsen/expectations.edn`).

| Promise | Test | Workload | Faults | Checker | Expected |
|---|---|---|---|---|---|
| W1, W2, W3 | `register` | Write one user attribute per key; every node reads every key after the heal | Partitions, leader isolation, `kill -9` and restart | Knossos per key over the writes and final reads (an `:info` write may or may not have happened); every node reads the same final value | pass |
| W1 | `set` | Add unique users; every node reads the full set after the heal | Partitions, `kill -9` | Every acknowledged add is in every node's final read; no failed add is | pass |
| W4 | `single-use` | Every node redeems the same refresh token | Partitions, `kill -9` | At most one success per token | pass |
| W5 | none | — | — | Unit tests only (see below) | unit tests |
| W7 | `audit` | Audited admin changes on every node at once; every node verifies the audit chain | none | The chain verifies on every node | pass |
| W3, the audit event | `audit-events` | Create users on every node; 60 s after the heal every node lists the users and their events | Partitions, leader isolation, `kill -9` and restart | Every acknowledged user has one `user_created` event, no user has two, no refused creation left a user, and every event has a user | pass |
| R1 | `same-node` | Write, then read back on the same node | Partitions, leader isolation | The read shows the write | pass |
| R2 | `staleness` | One writer writes increasing values; every node reads | Partitions, leader isolation | No read returns less than a write acknowledged more than `read_lag_threshold_ms` before it began | pass |
| R3, R4 | `snapshot` | Cut one node off, write past the snapshot point, heal; read the node while it installs the snapshot | Timed partition; `read_lag_threshold_ms` raised for this test only | No read goes backwards or misses data; at least one install logged | pass |
| V1 | `revocation` | Revoke a session, then validate it on every node | Delays on the peer links | Rejected on every node within the V1 bound | pass |
| V2 | `revocation-isolated` | Cut one node off, revoke a session elsewhere, validate it on the cut-off node | Timed partition | The cut-off node never accepts the session after the bound | pass |
| W6, section 6 | `replace` | The `set` workload on 3 voters and 2 spare nodes while voters are replaced: the voter is killed, a free node starts with a Raft ID never used and `cluster.join_existing`, and the admin API adds it and puts it in the voter's place | Partitions, the replacement, `kill -9` of the leader a few ms into a replace call | The `set` checkers on every member after the heal; the membership checker | pass |
| W6, section 6 | `membership` | The `set` and `register` workloads on 3 voters and 2 spare nodes while the admin API adds learners (new IDs, `cluster.join_existing`), promotes them, removes members and replaces voters | Partitions, `kill -9` and restart, `kill -9` of the leader a few ms into a membership call | The `set` and `register` checkers on every member after the heal; the membership checker: every live member reports the same membership, one the history's acknowledged and unknown calls can produce, with no voter whose removal was acknowledged and at least 3 voters | pass |
| — | `noop` | No client operations | none | Setup, faults, log collection and convergence work | pass |

The `snapshot` test raises `cluster.read_lag_threshold_ms`, so the lag hold cannot hide a
partial install: only the install fence (R4) keeps reads away from it. Before G2 closed, the
realm admin's token was refused `401` or `403` mid-install, because the session, grant or client
behind it was gone; the test counts that as missing data. A read answered `503` is a failed
operation, which the checker does not count.

`audit` passed first on 2026-12-23, on the `cluster-audit-chain` change: 600 s, 11,918 acknowledged
changes on five nodes, and the chain verified on each. It was an expected failure (G4) before.
The test injects no faults: `tests/cluster_audit_chain.rs` covers a leader that dies.

Last full runs: three consecutive `make jepsen` runs with a 300 s fault phase per test, from
2026-12-01 11:11 PM to 2026-12-02 2:09 AM EST, on the `test/jepsen-membership` branch with
main's fixes for #988 and #991: each 11 pass, 0 fail, 1 xfail (`audit` G4), 0 xpass. They are
the proof runs for `membership` and `replace` (`cluster-membership-changes` task 4.3).

Two tests ran again on 2026-12-23 on `main` (dc654478) with a 600 s fault phase: `same-node` and
`snapshot`, both pass. Two earlier nightly runs were red. In one, `same-node` read an old value
after a newer acknowledged write: a write with an unknown outcome (W3) committed late and replaced
the user record. Since then a change of a user names the record that it read (W9), and the leader
refuses it when the record has changed. In the other, `snapshot` found one node behind for more
than 60 s after a partition. Its cause is not proven; a peer connection that went silent could
hold up the last part of a snapshot, and is now closed after 15 seconds.

Before that, on 2026-11-27, `make jepsen` with a 300 s fault phase per test, on the
`cluster-read-fencing` branch: 9 pass, 0 fail, 2 xfail (`audit` G4, `replace` G9), 0 xpass.
In that run the staleness writer was found to record a write as failed when its first
attempt timed out and the others were refused. The server still held that write (W3) and
committed it after the heal, so the checker now treats such a write as indeterminate. A read
of its value is excused only until a later acknowledged write is shown to have landed after
it: either a read showed the value before that write was invoked, or a node showed the value
and later showed that write. `staleness` passed again with this checker on 2026-11-27
(300 s fault phase, 4058 reads checked).

C1 has no Jepsen test: Docker containers share one kernel clock, so a node cannot be given its own
skew. An integration test covers it (section 5).

W5 has no Jepsen test. The only replicated counter is the control epoch, and no API returns
its value; `/metrics` exports only `hearth_control_epoch_bump_failures_total` and
`hearth_control_epoch_bumps_owed`. Every election also bumps it, so a final count could not
separate test bumps from election bumps. The unit tests in `src/cluster/state_machine/tests.rs`
(`increment_command_returns_successive_values`, `a_replayed_increment_is_not_counted_twice`)
cover W5, including a replayed entry. A Jepsen test needs a counter an API can read back.

Node-local state (section 7) is out of scope for these checkers: a test MUST NOT expect lockout
counts or rate limits to agree between nodes.
