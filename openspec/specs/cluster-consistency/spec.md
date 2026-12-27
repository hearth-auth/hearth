# cluster-consistency Specification

## Purpose
What a client of a multi-node Hearth cluster may rely on for writes, reads, revocations and clocks. Cluster mode is experimental; `docs/dev/CONSISTENCY.md` keeps the target model and the open items.

## Requirements

### Requirement: Scope and terms
This capability SHALL apply in cluster mode only. Cluster mode is on when `hearth.yaml` has a `cluster:` section. Single-node mode has one copy of the data, and every read there sees every acknowledged write.

The terms below SHALL have one meaning in this capability:

| Term | Meaning |
|---|---|
| Committed | The Raft entry is durable on a majority of voters. |
| Applied | A node's state machine has written the entry's effect to its local storage. |
| Acknowledged | Hearth answered the HTTP request with success. |
| Unknown outcome | Hearth answered `503` with `HEARTH_CLUSTER_WRITE_OUTCOME_UNKNOWN`. |
| Unavailable | Hearth answered `503` with `HEARTH_CLUSTER_UNAVAILABLE`. |
| In contact | The node has heard from the current leader of the highest term it knows within `read_lag_threshold_ms`. |

Each promise in this capability has an ID (`W1`, `R1`, `V1`, `C1`, …). Tests and issues SHALL cite promises by ID.

#### Scenario: No cluster section
- **WHEN** `hearth.yaml` has no `cluster:` section
- **THEN** the promises in this capability do not apply
- **AND** a read shows every write acknowledged before the read began

### Requirement: W1 Acknowledged writes are committed
An acknowledged write SHALL be committed. It SHALL survive the loss of any minority of voters, including `kill -9`, power loss and restart. This promise SHALL hold for the production storage configuration. It does not hold under `--dev`, because `--dev` storage does not fsync.

#### Scenario: A minority is killed after the acknowledgement
- **WHEN** a write is acknowledged on a 5-node cluster
- **AND** two nodes are killed with `kill -9` and restarted
- **THEN** every node shows the write after it has caught up

#### Scenario: The leader is killed after the acknowledgement
- **WHEN** the leader acknowledges a write and is then killed with `kill -9`
- **THEN** the new leader shows the write

### Requirement: W2 Acknowledged writes keep their order
Acknowledged writes SHALL never be lost and never reordered. Every node SHALL apply committed entries in log order.

#### Scenario: Two writes to the same record
- **WHEN** write A to a record is acknowledged before write B to the same record is sent
- **THEN** after the cluster heals, every node shows the value of write B

### Requirement: W3 Unknown and unavailable write answers
A write answered with **unknown outcome** MAY have committed or MAY NOT. A client MUST treat it as unknown and re-read before it retries. A write answered **unavailable** SHALL NOT have committed. Both answers SHALL carry `Retry-After: 2`.

#### Scenario: The leader dies during a forwarded write
- **WHEN** a follower forwards a write and the leader dies before the follower learns the outcome
- **THEN** the follower answers `503` with `HEARTH_CLUSTER_WRITE_OUTCOME_UNKNOWN` and `Retry-After: 2`
- **AND** the write may or may not be visible after the cluster heals

#### Scenario: An unavailable write never appears
- **WHEN** a write is answered `503` with `HEARTH_CLUSTER_UNAVAILABLE`
- **THEN** no node ever shows that write

### Requirement: W4 A single-use claim succeeds at most once
A single-use artifact SHALL be redeemed successfully at most once across the cluster, for any number of racing nodes and under any network partition.

#### Scenario: Racing redemptions on different nodes
- **WHEN** clients on five nodes redeem the same single-use artifact at the same time
- **THEN** at most one redemption succeeds

### Requirement: W5 A counter increment counts once per log entry
A replicated counter increment SHALL count at most once per log entry. This SHALL also hold when a snapshot install re-applies entries.

#### Scenario: Re-applied entries after a snapshot install
- **WHEN** a node installs a snapshot and then applies log entries that the snapshot already covers
- **THEN** each counter holds the same value as on a node that applied each entry once

### Requirement: R1 Read-your-writes on the same node
After node N acknowledges a write, a read on node N SHALL show that write. This applies when the write was sent to a follower and forwarded to the leader, too.

#### Scenario: A write forwarded by a follower
- **WHEN** a client sends a write to a follower and the follower acknowledges it
- **THEN** the client's next read on that follower shows the write

### Requirement: R5 Reads are local to the receiving node
A node SHALL serve a read from its own local storage. Hearth SHALL NOT promise linearizable reads. A client MUST NOT expect a read on one node to show a write acknowledged by another node.

#### Scenario: A read on a different node
- **WHEN** node A acknowledges a write
- **AND** the client then reads on node B
- **THEN** the read may not show the write yet

### Requirement: V1 Revocations reach every node in contact
After a revocation of a session, a token (JTI) or a permission is acknowledged, every node in contact SHALL reject the revoked item. It SHALL do so within the replication delay plus `400 ms` (the `200 ms` reload spacing plus the `200 ms` epoch sync interval). Access tokens issued before the revocation stay valid until they expire, as the `rbac-token-claims` capability states.

#### Scenario: A session revoked on the leader
- **WHEN** an operator revokes a session on the leader and the revocation is acknowledged
- **THEN** each follower in contact rejects the session within the replication delay plus `400 ms`

### Requirement: V3 An owed revocation epoch bump is never forgotten
A revocation that cannot bump the control epoch at once SHALL be retried until the bump succeeds, or until the next leader's election bump covers it.

#### Scenario: The bump fails during a leader change
- **WHEN** a session revocation commits but the epoch bump that follows it fails
- **THEN** the node retries the bump with backoff
- **AND** if a new leader is elected first, its election bump makes every node drop its session caches

### Requirement: C1 Safety does not depend on clocks
W1–W5 and R1 SHALL hold under any clock skew between nodes. Clocks MAY affect only liveness (elections) and expiry checks.

#### Scenario: A node's clock jumps
- **WHEN** one node's clock jumps forward by an hour during a write workload
- **THEN** no acknowledged write is lost
- **AND** at most one redemption of a single-use artifact succeeds

### Requirement: C2 Expiry checks tolerate clock skew
Expiry checks SHALL tolerate up to `60` seconds of clock skew between nodes.

#### Scenario: A token checked on a node with a slow clock
- **WHEN** a node whose clock is `30` seconds behind the issuing node validates a token
- **THEN** the token is not rejected as not yet valid

### Requirement: C4 A node warns about clock offset from the leader
A node SHALL log a warning when its clock differs from the leader's by more than `1` second. It SHALL estimate the offset from the leader timestamps of the entries it receives that the leader has not yet committed, take the smallest age over a `30`-second window, and warn at most once per window. Replication delay alone SHALL NOT cause the warning. The warning SHALL NOT change how the node answers requests.

#### Scenario: A follower's clock drifts
- **WHEN** a follower's clock is `2` seconds ahead of the leader's
- **AND** the follower receives new entries for `30` seconds
- **THEN** the follower logs one clock-offset warning
- **AND** it keeps serving requests

#### Scenario: A follower catches up after a restart
- **WHEN** a follower whose clock agrees with the leader's receives entries the leader committed while it was down
- **THEN** the follower logs no clock-offset warning

### Requirement: Node-local state is per node
Attempt trackers (user login, IP login, MFA, magic link, password reset, registration), rate limiters and the KDF admission gate SHALL be per node. A client MUST NOT expect lockout counts or rate limits to agree between nodes. When `hearth.yaml` does not configure the session-cookie secret or the DPoP nonce secret, each process SHALL generate its own, so a cookie or nonce from one node fails on another.

#### Scenario: Failed logins spread over two nodes
- **WHEN** a client fails a login three times on node A and three times on node B
- **THEN** each node counts three failures, not six

#### Scenario: A session cookie from another node
- **WHEN** the session-cookie secret is not configured
- **AND** a browser sends a session cookie issued by node A to node B
- **THEN** node B does not accept the cookie

### Requirement: S1 A snapshot holds one point in time
A Raft snapshot that declares last log index N SHALL hold the effects of every entry up to N and of no entry after N. It SHALL hold this while the building node keeps applying entries.

#### Scenario: Entries apply during a build
- **WHEN** a node starts a snapshot build at applied index N
- **AND** the node applies entries N+1 to N+100 before the build ends
- **THEN** the snapshot holds the effects of entries up to N only

#### Scenario: A conditional write after the snapshot point
- **WHEN** entry N+1 is a `PutIfAbsent` that applies while a snapshot of index N is built
- **AND** a follower installs that snapshot and then applies entry N+1
- **THEN** the follower's response for entry N+1 matches the leader's

### Requirement: S2 Snapshot memory is bounded
Building, sending, receiving and installing a snapshot SHALL use memory that does not grow with the size of the store. On a store of 1,000,000 users, a build and an install SHALL each raise the node's anonymous resident memory by less than 512 MiB.

#### Scenario: A 1M-user snapshot
- **WHEN** a node builds a snapshot of a 1,000,000-user store
- **AND** another node installs it
- **THEN** neither node's anonymous resident memory rises by 512 MiB or more

### Requirement: S3 Snapshot files are encrypted at rest
A node SHALL keep snapshots as files under its data directory. Every snapshot file, including a partial one, SHALL be encrypted with a per-file key wrapped by the node's storage key-encryption key, as its SST and WAL files are. No snapshot file SHALL hold a key or value of the store in plaintext.

#### Scenario: A plaintext marker in the store
- **WHEN** a node builds a snapshot of a store that holds a value with a known marker string
- **THEN** no file under the data directory's snapshot directory contains that marker

### Requirement: S4 A received snapshot is checked before it changes the store
A node SHALL check a received snapshot end to end (every encrypted chunk, the record stream, the row and realm counts and the digest) before it deletes or writes any key of its store. A snapshot that fails the check SHALL leave the store unchanged, SHALL NOT stop the node's Raft core, and the leader SHALL be able to send it again.

#### Scenario: A corrupted transfer
- **WHEN** a byte of a snapshot changes between the leader and the receiving node
- **THEN** the receiving node refuses the snapshot
- **AND** its store holds the same keys and values as before the transfer
- **AND** a later transfer of the same snapshot installs

### Requirement: S5 A snapshot survives a restart
A node SHALL make a built or installed snapshot durable before it reports it: the file, its name and its directory SHALL be synced to disk. After a restart the node SHALL serve that snapshot without building a new one. A node SHALL NOT report a snapshot whose last log index is above its applied index. Partial snapshot files left by a crash SHALL be removed when the node starts.

#### Scenario: A restart after a build
- **WHEN** a node builds a snapshot and is then killed with `kill -9` and restarted
- **THEN** the node reports the same snapshot after the restart
- **AND** it does not build a snapshot at start-up

#### Scenario: A crash during a build
- **WHEN** a node is killed during a snapshot build
- **THEN** at the next start the partial file is gone
- **AND** the node reports the snapshot it had before the build, or none

### Requirement: R2 Bounded staleness
A node SHALL serve a read only while it is in contact. A node that is not in contact SHALL answer the read with `503` and `HEARTH_CLUSTER_UNAVAILABLE`. A read served in contact SHALL show every write acknowledged over `read_lag_threshold_ms` before it began. A leader SHALL count as in contact only while a quorum acknowledged it within the threshold. A follower SHALL count a leader message as contact only if a quorum acknowledged that leader under `2000 ms` before it was sent.

#### Scenario: A follower is cut off from the leader
- **WHEN** a follower has not heard from the leader for longer than `read_lag_threshold_ms`
- **THEN** every read on that follower answers `503` with `HEARTH_CLUSTER_UNAVAILABLE`

#### Scenario: A leader loses its quorum
- **WHEN** a leader has had no quorum acknowledgement for longer than `read_lag_threshold_ms`
- **THEN** every read on that leader answers `503` with `HEARTH_CLUSTER_UNAVAILABLE`

#### Scenario: A follower of a deposed leader
- **WHEN** a leader and one follower are cut off from the other voters
- **AND** the other voters elect a new leader and acknowledge a write
- **THEN** a read on that follower answers `503` with `HEARTH_CLUSTER_UNAVAILABLE`, or shows the write

#### Scenario: A follower in contact
- **WHEN** a write is acknowledged on the leader
- **AND** a read begins on a follower in contact more than `read_lag_threshold_ms` later
- **THEN** the read shows the write

#### Scenario: A threshold below the heartbeat floor
- **WHEN** `cluster.read_lag_threshold_ms` is less than `2 ×` the Raft heartbeat interval of `250 ms`, that is less than `500 ms`
- **THEN** `hearth config validate` exits with `1` and names `cluster.read_lag_threshold_ms`

### Requirement: R3 Monotonic reads on one node
Two reads on the same node SHALL NOT go backwards in log order. A read that begins after another read on the same node completed SHALL show the same state or a later one. This SHALL hold while the node installs a snapshot.

#### Scenario: Reads during a snapshot install
- **WHEN** a node installs a snapshot while a client reads one record on it in a loop
- **THEN** no read returns an older value than a read on that node that completed before it began

### Requirement: R4 No partial state
No read SHALL observe a partly installed snapshot. From the start of a snapshot install until the install and the rebuild of node-local caches finish, the node SHALL answer reads with `503` and `HEARTH_CLUSTER_UNAVAILABLE`. This SHALL hold for any value of `read_lag_threshold_ms`.

#### Scenario: A read arrives mid-install
- **WHEN** a read arrives on a node while it installs a snapshot
- **THEN** the node answers `503` with `HEARTH_CLUSTER_UNAVAILABLE`
- **AND** the node never answers that a record that exists before and after the install is missing

#### Scenario: A credential checked mid-install
- **WHEN** a valid admin token is presented to a node while it installs a snapshot
- **THEN** the node answers `503`, never `401` or `403`

### Requirement: V2 A node out of contact accepts no credential
A node that is not in contact SHALL NOT accept a session, an access token or a refresh token. It SHALL answer `503` with `HEARTH_CLUSTER_UNAVAILABLE` instead. This SHALL apply to token validation served from in-memory caches, too. A node SHALL NOT accept a credential while it installs a snapshot.

#### Scenario: A session revoked while a node is cut off
- **WHEN** a node is cut off from the cluster
- **AND** the rest of the cluster revokes a session
- **THEN** the cut-off node answers `503` to that session after `read_lag_threshold_ms`
- **AND** it never accepts the session again before it learns of the revocation

#### Scenario: Single-node mode
- **WHEN** `hearth.yaml` has no `cluster:` section
- **THEN** token validation never answers `503` for lack of contact

### Requirement: W6 Acknowledged writes survive a membership change
A membership change SHALL NOT lose an acknowledged write. After a node is added, promoted, removed or replaced, every voter SHALL show every write acknowledged before the change and during it. This SHALL hold when the leader changes, a partition happens or a node is killed with `kill -9` during the change.

#### Scenario: A voter is replaced under load
- **WHEN** clients write to a 3-voter cluster while a dead voter is replaced by a new node
- **THEN** after the cluster converges, every voter, the new one included, shows every acknowledged write

#### Scenario: The leader is killed during a change
- **WHEN** the leader is killed with `kill -9` while a promote is in its joint phase
- **THEN** after the cluster converges, every voter shows every write acknowledged before the kill

### Requirement: A change that was made gets its audit event
When a change was made and the cluster cannot take its audit event, the node SHALL keep the event on its own disk and SHALL write it when a leader answers again, also after a restart of the node. The event SHALL be in the audit chain exactly once, also when the first attempt had an unknown outcome: the node SHALL NOT send the event again while the first attempt can still land. A change that records several events SHALL be done in full, with every event recorded or kept, also when one of them fails. A late event SHALL hold the time of the change in its metadata, and its timestamp SHALL be the time of the leader. Webhooks SHALL get it when it is written. A node SHALL limit the number of events that it keeps, and SHALL log at `error` an event that it cannot keep.

This does not cover a node that stops between the change and the event, or that never comes back, a change whose own write has an unknown outcome, or nodes whose clocks differ by more than an hour.

#### Scenario: The leader is lost between a change and its event
- **WHEN** a node makes a change and loses the leader before the audit event is written
- **AND** a new leader is elected
- **THEN** every node holds one event for the change

#### Scenario: The answer of the leader is lost
- **WHEN** the leader writes an audit event and its answer does not reach the node that made the change
- **THEN** every node holds one event for the change

#### Scenario: The first attempt is still under way
- **WHEN** the leader is still about to write an audit event that the node counts as failed
- **THEN** every node holds one event for the change

#### Scenario: A change with several events
- **WHEN** three members leave an organization in one request and the leader is lost before their events are written
- **THEN** there is one event for each member

#### Scenario: The node starts again
- **WHEN** a node that keeps an audit event restarts and catches up from a snapshot
- **THEN** the event is written once

#### Scenario: The realm is deleted meanwhile
- **WHEN** a node keeps an audit event of a realm that is then deleted
- **THEN** the event is dropped and the realm's storage stays empty

### Requirement: A refused change leaves no late event
A request that writes its audit event before the change, or takes the change back when the event fails, SHALL NOT keep the event for later.

#### Scenario: An operator token without its event
- **WHEN** an operator token is requested and its audit event cannot be written
- **THEN** the request is refused
- **AND** no event for the token is written later

### Requirement: A write that a stopping node held has an unknown outcome
When the Raft core of a node stops while a write waits for it, the write SHALL answer `503` with `HEARTH_CLUSTER_WRITE_OUTCOME_UNKNOWN`.

#### Scenario: The leader stops with writes waiting
- **WHEN** a leader stops while followers wait for writes that they forwarded
- **THEN** none of these writes answers `500`
