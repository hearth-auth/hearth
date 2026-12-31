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
A write answered with **unknown outcome** MAY have committed or MAY NOT. It SHALL have its place in the log before every write that is sent after that answer, or it SHALL never be written. A client MUST treat it as unknown and re-read before it retries. A write answered **unavailable** SHALL NOT have committed. Both answers SHALL carry `Retry-After: 2`.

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
After a revocation of a session, a token (JTI) or a permission is acknowledged, every node in contact SHALL reject the revoked item. It SHALL do so within the replication delay plus `400 ms` (the `200 ms` reload spacing plus the `200 ms` epoch sync interval) plus the time that the node needs to read its control rows again. When the epoch bump of the revocation is lost, the limit of V3 applies instead. Access tokens issued before the revocation stay valid until they expire, as the `rbac-token-claims` capability states.

#### Scenario: A session revoked on the leader
- **WHEN** an operator revokes a session on the leader and the revocation is acknowledged
- **THEN** each follower in contact rejects the session within the replication delay plus `400 ms` plus the time of one reload

### Requirement: V3 An owed revocation epoch bump is never forgotten
A revocation that cannot bump the control epoch at once SHALL be retried until the bump succeeds, also when the node is told that it is not the leader. A node that applies the end of a session, a change of a realm record or a change of a blocked DPoP key, and sees no bump after it, SHALL start to reload its control caches by itself within `2 s`.

#### Scenario: The bump fails during a leader change
- **WHEN** a session revocation commits but the epoch bump that follows it fails
- **THEN** the node retries the bump with backoff
- **AND** if a new leader is elected first, its election bump makes every node drop its session caches

#### Scenario: The node stops between the revocation and the bump
- **WHEN** a session revocation commits and the node that made it stops before the epoch bump
- **THEN** every other node in contact rejects the session within `2 s` plus the time of one reload after it applied the revocation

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
Attempt trackers (user login, IP login, magic link, password reset, registration), rate limiters and the KDF admission gate SHALL be per node. A client MUST NOT expect lockout counts or rate limits to agree between nodes, except for the count of wrong second-factor codes, which SHALL be one count for all nodes.

#### Scenario: Failed logins spread over two nodes
- **WHEN** a client fails a login three times on node A and three times on node B
- **THEN** each node counts three failures, not six

#### Scenario: A session cookie from another node
- **WHEN** a browser sends a session cookie issued by node A to node B
- **THEN** node B accepts the cookie, because the secret that signs it is not per node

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
A node SHALL serve a read only while it is in contact. A node that is not in contact SHALL answer the read with `503` and `HEARTH_CLUSTER_UNAVAILABLE`. A read served in contact SHALL show every write acknowledged over `read_lag_threshold_ms` before it began. A leader SHALL count as in contact only while a quorum acknowledged it within the threshold. A follower SHALL count a leader message as contact only if a quorum acknowledged that leader under `2000 ms` before it was sent. A follower SHALL date a contact no later than the leader sent the message, by its own clock as the leader echoes it.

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

#### Scenario: A leader message delayed on the wire
- **WHEN** a leader message reaches a follower more than `read_lag_threshold_ms` after the leader sent it
- **THEN** that message gives the follower no contact

#### Scenario: A threshold below the heartbeat floor
- **WHEN** `cluster.read_lag_threshold_ms` is less than three Raft ticks of `375 ms` (openraft 0.9 ticks, and sends heartbeats, at `1.5 ×` the `250 ms` heartbeat interval) plus a `125 ms` margin, that is less than `1250 ms`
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

### Requirement: W7 The audit chain stays one linear chain
Each realm's audit chain SHALL stay one linear chain when any number of nodes record audit events at the same time, also while the leader changes. Every node that has applied the same log SHALL hold the same chain. An event that cannot join the chain SHALL leave none of its rows in the chain. A request that writes its event before or together with its change SHALL then be refused with `503`. An event of a change that was already made is kept and written later, as far as "A change that was made gets its audit event" says. An event with an unknown outcome SHALL be in the chain at most once.

#### Scenario: Concurrent audited changes on different nodes
- **WHEN** users sign in to one realm on every node at the same time
- **AND** every node has applied the last of those sign-ins
- **THEN** no sign-in was refused because of the audit chain
- **AND** `POST /admin/audit/verify` answers `"ok": true` on every node
- **AND** every node holds one event for each sign-in

#### Scenario: The leader dies with events waiting
- **WHEN** the leader dies while followers record audit events
- **AND** a new leader is elected
- **THEN** each event that was acknowledged is in the chain once
- **AND** each event with an unknown outcome is in the chain once or not at all
- **AND** the chain verifies on every node that is left

#### Scenario: The leader cannot continue the chain
- **WHEN** a follower serves a request that writes its audit event before or together with its change, and its leader cannot continue the chain
- **THEN** the request answers `503` with `HEARTH_CLUSTER_UNAVAILABLE`
- **AND** no node holds the event

#### Scenario: Retention and import on any node under load
- **WHEN** a node prunes or imports audit events while every node records events in the same realm
- **THEN** the prune and the import succeed on every node
- **AND** the chain verifies on every node

### Requirement: W9 A conditional write is decided at its place in the log
A conditional write SHALL take effect only if each row it names has the stated value, or is absent where that is the condition, at the write's own place in the log. The check and the write SHALL be one step on every node. A conditional write that is refused SHALL change nothing.

#### Scenario: Two nodes update the same row
- **WHEN** two nodes read the same row and each sends a conditional write that depends on the value it read
- **THEN** one write takes effect
- **AND** the other is refused and changes nothing

### Requirement: V4 A refresh never undoes a revocation
After a session is revoked, or ended by a realm suspension or a user deletion, a refresh that was already under way on any node SHALL NOT make the session live again and SHALL NOT return tokens. A refresh SHALL spend the presented token and store its successor in one log entry.

#### Scenario: A revoke during a refresh on another node
- **WHEN** a refresh on a follower has read a live session
- **AND** a revocation of that session is acknowledged on the leader before the refresh writes
- **THEN** the refresh is refused and the session stays revoked on every node

#### Scenario: A refresh is refused as unavailable
- **WHEN** a refresh is answered `503` with `HEARTH_CLUSTER_UNAVAILABLE`
- **THEN** the same refresh token still works when the cluster is available again

### Requirement: Requests cannot stop a cluster node
A cluster node SHALL go on taking part in Raft, and SHALL go on answering `/readyz`, however many requests wait for a write at the same moment. A request that finds the queue full SHALL be answered `503` with `Retry-After`.

#### Scenario: A burst of writes on one node
- **WHEN** more write requests than the node has threads reach one node of a healthy cluster at the same moment
- **THEN** `/readyz` answers during the burst
- **AND** the node serves writes again after the burst without a restart
- **AND** every node holds every write that was acknowledged

#### Scenario: A request body that arrives slowly
- **WHEN** a client sends a write request, other than one under `/admin/backup` or `/admin/cluster`, and then its body slowly
- **THEN** the request takes no place among the running ones until its body, or the first 1 MiB of it, has arrived

### Requirement: Writes in flight do not close the read gate
The leader SHALL have fewer writes in flight than the number that closes its read gate. A further write SHALL wait for a place, and one that gets none within `cluster.write_timeout_ms` SHALL be answered as not written. The leader SHALL check the deadline of a forwarded write after this wait.

#### Scenario: More writes than the gate allows
- **WHEN** 600 writes reach a healthy leader at the same moment
- **THEN** its read gate stays open and every write completes

#### Scenario: A forwarded write waits past its deadline
- **WHEN** a forwarded write gets its place after its deadline
- **THEN** the leader does not write it

### Requirement: Only the leader applies hearth.yaml
In a cluster only the leader SHALL apply `realms`, `auth` and `email.branding` of `hearth.yaml` to the store. The cluster SHALL remember the last 100 files that it applied. Without a reload on the leader it SHALL NOT apply one of these files again when a later file replaced it. A node whose file differs from the last applied one SHALL answer `503` on `/readyz` with the reason `config_differs`, and SHALL say so in its log, with the way out. `realms.<name>.web` and all other settings are not stored in the cluster and SHALL NOT be a part of this comparison.

#### Scenario: Nodes start together with a new realm
- **WHEN** three nodes start or reload at the same time with a realm that the store does not have
- **THEN** the realm is created once, and every node becomes ready

#### Scenario: A node restarts with an older file
- **WHEN** a node restarts with a file that lacks a realm of the applied file
- **THEN** the realm stays active, and the node reports `config_differs` until it has the applied file

#### Scenario: The leader stops while it applies a file
- **WHEN** the leader dies after it has stored a part of a new file
- **THEN** the file does not count as applied, and the next leader that has it applies it completely

#### Scenario: The leader changes during a rollout
- **WHEN** a node with a file that the cluster never applied becomes the leader
- **THEN** it applies that file, and a node that still has the earlier file changes nothing

### Requirement: A part that could not be applied is never silent
A start and a reload SHALL apply every part of `hearth.yaml` that they can. When a part cannot be applied, the server SHALL keep running with what is stored for that part, and the file SHALL NOT count as applied. This SHALL hold for a single server, for the leader of a cluster, for a start and for a reload. Only a file that the check refuses, a store that cannot be read, or a `server.default_realm` that neither the file nor the store has, SHALL stop the start of a single server.

Until every part is applied, Hearth SHALL answer `/readyz` with `200` and `"config": "not_applied"`, SHALL set the metric `hearth_config_not_applied` to `1`, and SHALL name each realm and part in its log and in `/admin/cluster/status`. `/readyz` SHALL NOT name them. In a cluster the leader SHALL try again by itself. `hearth config reload` SHALL wait for the result, print it, and fail when the file was not loaded or a part was not applied. On a node that does not lead, it SHALL say whether the cluster has applied the file. It SHALL NOT fail because the cluster has not taken this file. It SHALL fail when the cluster took this file and a part is not applied, or the leader is not done with it.

#### Scenario: A role of the file meets a role made by hand
- **WHEN** the file declares a role that Hearth does not take over, and no longer names the realm `old`
- **THEN** `old` is switched off, every node answers `"config": "not_applied"`, and `hearth config reload` fails and names the role

#### Scenario: The cause is gone
- **WHEN** the role made by hand is deleted
- **THEN** the leader applies the rest of the file without a command

### Requirement: Nodes compare the settings that they must share
A cluster node SHALL compare its settings with the other nodes when it starts, when the leader changes, and at least once a minute. It SHALL send only digests that are keyed with the cluster ID, and only over the peer connection. It SHALL never send, log or show a value.

A node SHALL answer `503` on `/readyz` with the reason `config_differs` and the name of the setting when its issuer differs, or when it and the other side cannot both check the passwords that the other one stores. The value of the majority of the voters is the right one. Without a majority it is the value of the leader. A voter that does not answer keeps the values that it had when it answered last. A node SHALL NOT be ready before it compared its values, and a node that has not sent its values yet does not count as one that answered. The process SHALL keep running. When all nodes have the same values, every node SHALL be ready.

Every other setting SHALL be named in the log and in `/admin/cluster/status` when it differs from the leader's file, except the settings that belong to a node, the key-encryption key, and `realms`, `auth` and `email.branding` (see "Only the leader applies hearth.yaml"). `realms.<name>.web` SHALL be compared here. The node SHALL stay ready.

#### Scenario: The issuer changes on one node after the other
- **WHEN** the first of three nodes restarts with a new issuer
- **THEN** only that node is not ready
- **WHEN** the second node restarts with it
- **THEN** only the third node is not ready, until it restarts with it too

#### Scenario: The cluster has no cluster ID
- **WHEN** the nodes of a cluster that a release before 4.16.0 formed start with the same settings
- **THEN** they compare digests that are keyed with the all-zero ID, and every node is ready

#### Scenario: All nodes start together, one with another pepper
- **WHEN** three nodes start at the same time and one of them has another pepper
- **THEN** that node is never ready, whether it leads or not

#### Scenario: A node with another pepper leads while a correct node restarts
- **WHEN** the node with another pepper becomes the leader and one of the two other nodes is down
- **THEN** the leader stays not ready, and the third node stays ready

#### Scenario: The pepper is rotated in three steps
- **WHEN** every node first learns to check the new pepper, then stores with it, then forgets the old one
- **THEN** every node stays ready in every step

#### Scenario: A token lifetime differs
- **WHEN** a follower has another `token.access_token_ttl` than the leader
- **THEN** its log and the cluster status name the setting, and it stays ready

### Requirement: All nodes share the browser and nonce secrets
The secret that signs browser cookies and the DPoP nonce secret of a realm SHALL be stored and replicated. A node SHALL make one only if none is stored, and that check and the write SHALL be one step. A secret SHALL be sealed with the storage key when one is set. It SHALL stay the same after a restart.

#### Scenario: A restart
- **WHEN** a node restarts while a browser holds a session cookie
- **THEN** the browser is still signed in

#### Scenario: Two nodes start at the same moment on an empty store
- **WHEN** both find no cookie secret
- **THEN** both use the one that was stored first

### Requirement: A passkey ceremony can end on another node
A node SHALL accept the answer to a passkey challenge that another node handed out. A challenge SHALL be bound to its realm, to its user when it was made for one, and to its purpose (add a passkey, or sign in). It SHALL expire after five minutes.

#### Scenario: Another node gets the answer
- **WHEN** node A hands out a sign-in challenge and the browser sends the correct answer to node B
- **THEN** node B signs the user in

#### Scenario: A challenge from another realm
- **WHEN** an answer to a challenge of one realm is sent to another realm
- **THEN** the node refuses it

### Requirement: A passkey challenge is used once in the whole cluster
An answer of a registered passkey SHALL use the challenge up on all nodes, also when the answer is refused.

#### Scenario: One answer reaches two nodes at once
- **WHEN** the same correct answer reaches node A and node B at the same moment
- **THEN** exactly one of them signs the user in

### Requirement: A stranger's passkey requests store no challenge data
Handing out a challenge SHALL NOT write to the store. An answer of a passkey that is not registered SHALL NOT store that the challenge was used.

#### Scenario: Many challenges
- **WHEN** a client asks for many sign-in challenges and answers none
- **THEN** the store does not grow

### Requirement: A request that times out has an unknown outcome
A client MUST treat a `504` as an unknown outcome. A write that the request had not yet sent when its `504` went out MAY still be made afterwards.

#### Scenario: A request with several writes times out
- **WHEN** a request that makes several writes gets a `504` between two of them
- **THEN** the later writes may still be made, also after a write that the client sends next

### Requirement: A request outlasts its write
With a `cluster:` section, the server SHALL refuse a configuration whose `operational.request_timeout_secs` is not more than 3 s longer than `cluster.write_timeout_ms`, and SHALL name the smallest allowed value.

#### Scenario: A request timeout of 13 s with the default write bound
- **WHEN** `cluster:` is set, `cluster.write_timeout_ms` is not, and `operational.request_timeout_secs` is 13
- **THEN** the server does not start, and the report names the field and the value 14

### Requirement: The leader refuses a forwarded call that comes too late
The leader SHALL refuse a forwarded write or membership change, without proposing it, when the call reaches it after the forwarding node stopped waiting. It SHALL decide this by its own monotonic clock, from a stamp of its own that the forwarding node sends back, and SHALL refuse a call that carries no stamp or the stamp of another process.

#### Scenario: A refused call whose sender still waits
- **WHEN** the leader refuses a forwarded write or membership change as too late and the forwarding node still waits
- **THEN** the forwarding node sends the call again with a newer stamp
- **AND** the leader has counted a refused write as `too_late` in `hearth_cluster_forwarded_writes_total`

#### Scenario: A forwarded write arrives after a partition heals
- **WHEN** a partition holds a forwarded write until its caller got the answer "unknown outcome"
- **AND** a newer write to the same record is acknowledged
- **AND** the partition heals and the old write reaches the leader
- **THEN** the leader refuses the old write and every node shows the newer one

#### Scenario: The first write after an election
- **WHEN** a new leader was just elected and a follower receives a write
- **THEN** the follower forwards it once it has heard from the new leader, and the write succeeds within its bound

### Requirement: Node-local state stays on its node
A node's attempt-tracker state SHALL NOT leave the node; the count of wrong second-factor codes is not part of it (see "Node-local state is per node"). A snapshot SHALL NOT carry it. When a node installs a snapshot, it SHALL keep its own attempt-tracker state for every realm that the snapshot contains. It SHALL NOT take another node's attempt-tracker state. When a realm is absent from the snapshot, the node SHALL remove all of that realm's data, attempt-tracker state included.

#### Scenario: A follower installs a snapshot
- **WHEN** a client fails a login three times on a follower and five times on the leader
- **AND** the follower falls behind and installs a snapshot from the leader
- **THEN** the follower still counts three failures for that user
- **AND** the follower does not count the leader's five failures

#### Scenario: A follower restarts after a snapshot install
- **WHEN** a follower that counted failed logins installs a snapshot
- **AND** the follower restarts
- **THEN** the follower restores its own failure count, not the leader's

#### Scenario: A realm deleted while a follower was behind
- **WHEN** a follower holds attempt-tracker state for a realm
- **AND** the realm is deleted while the follower is cut off
- **AND** the follower installs a snapshot that does not contain the realm
- **THEN** the follower holds no data for that realm

### Requirement: C3 Every node stores the same timestamp for a record
A timestamp stored in a replicated record SHALL be identical on every node. It SHALL come from the clock of the node that handled the request. Timestamps of records that different nodes handled MAY be out of order by up to the clock offset between those nodes.

#### Scenario: A user created on a follower with a fast clock
- **WHEN** a follower whose clock is `10` seconds ahead of the leader's creates a user
- **THEN** every node stores the same creation time for that user
- **AND** that creation time is the follower's clock reading

#### Scenario: Records created on two nodes with skewed clocks
- **WHEN** node A, whose clock is `2` seconds behind node B's, creates a user one second after node B creates another
- **THEN** every node stores node A's user with the earlier creation time

### Requirement: W8 A repeated request changes nothing twice
When a `POST` or `PATCH` request to the admin API or SCIM with an `Idempotency-Key` header has made a change, every later request with the same key, method, path and `X-Realm-ID` SHALL change nothing, on every node, for at least 24 hours, also when the outcome of the first one is unknown. Such a repeat SHALL answer `409` with `HEARTH_REQUEST_REPEATED`, or with the refusal that the changed state causes, or with a success when nothing is left to change. A request that provably changed nothing SHALL NOT block its repeat. A bulk import, a move of users to another realm, a restore of a backup and a change of the cluster itself do not have this promise: they SHALL refuse the header with `400`.

#### Scenario: The answer was lost
- **WHEN** a client creates a webhook with an `Idempotency-Key`, gets no answer, and sends the same request to another node
- **THEN** the webhook exists once
- **AND** the second request answers `409` with `HEARTH_REQUEST_REPEATED`

#### Scenario: The first request changed nothing
- **WHEN** a request with an `Idempotency-Key` answers `503` with `HEARTH_CLUSTER_UNAVAILABLE`
- **AND** the client sends it again when the cluster has a leader
- **THEN** the second request makes the change

#### Scenario: A request without this promise
- **WHEN** a client sends an `Idempotency-Key` with `POST /admin/users/import`
- **THEN** the server answers `400` and changes nothing

#### Scenario: A key that cannot be used
- **WHEN** a client sends a key that is not one value of 1 to 255 visible ASCII characters with a change
- **THEN** the server answers `400` and changes nothing

### Requirement: A large entry crosses a slow link
A leader SHALL copy a log entry of the largest allowed size to a follower over a link that cannot carry it within one heartbeat. While it does so, the follower SHALL keep its contact with the leader, and the leader SHALL stay the leader. A follower SHALL append an entry only when it holds all of its bytes from one leader and term.

#### Scenario: A write of almost 4 MiB on a slow link
- **WHEN** a client writes almost 4 MiB and the links to the followers carry a fraction of it per heartbeat
- **THEN** every node has the write
- **AND** the term does not change

### Requirement: Pages of users from different nodes
A client that reads the user list by position SHALL get every user when no user is removed during the read, also when different nodes answer the pages. A user MAY come twice when users were removed before.

#### Scenario: The pages come from two nodes
- **WHEN** node B served a page of users, node A then created users, and a client reads the first page from node A and the next one from node B
- **THEN** no user is missing and none is listed twice

### Requirement: A node asks before it starts an election
A node SHALL start an election only when a majority of the voters, itself included, has no leader, or when the leader asks it to take over (M1). During a membership change this holds for each voter configuration. A voter that does not answer SHALL NOT count towards that majority. A voter of an older release that does not know the question SHALL count. A follower has a leader while it heard, within the election timeout, from a leader that a quorum acknowledged within the election timeout.

#### Scenario: A node that was cut off comes back
- **WHEN** a follower loses its connections to the other nodes for longer than the election timeout
- **AND** the connections come back
- **THEN** the leader and its term do not change
- **AND** the other nodes keep serving reads and writes

#### Scenario: The leader is gone
- **WHEN** the leader stops answering
- **AND** a majority of the voters can reach each other
- **THEN** they elect a new leader

### Requirement: M1 A leader hands over before a graceful shutdown
When a cluster node that is the leader receives a shutdown signal, it SHALL hand over the leadership before it stops its Raft peer connections, for at most `5` seconds and at most half of `operational.shutdown_timeout_secs`. During a handover all nodes SHALL keep serving reads, and a write SHALL wait for the new leader within its usual time limit. When no node takes over in time, the node SHALL log a warning and stop.

#### Scenario: The leader is stopped with SIGTERM
- **WHEN** the leader of a healthy cluster receives `SIGTERM`
- **THEN** another node becomes leader before the old leader's process exits
- **AND** the other nodes keep serving reads
- **AND** a write on another node ends in less time than the election timeout

#### Scenario: No successor can be elected
- **WHEN** the leader receives `SIGTERM` while a majority of the other voters is down
- **THEN** the node logs a warning
- **AND** the process exits within `operational.shutdown_timeout_secs`

### Requirement: One node sends each webhook delivery
In a cluster, the node that records an event SHALL send its webhook deliveries. Another node SHALL NOT send a delivery while its owner works on it. When the owner is gone, the leader SHALL take over its deliveries. A receiver MAY get an event twice when a node stops, or is cut off for more than three minutes, between the request and the record of its result.

#### Scenario: Nodes restart while a delivery waits
- **WHEN** a delivery waits for its next attempt
- **AND** another node of the cluster restarts
- **THEN** the receiver gets each attempt once

#### Scenario: The node that owns a delivery does not come back
- **WHEN** the node that recorded an event stops before the delivery ends
- **THEN** the leader sends the attempts that are left

#### Scenario: An event during an outage
- **WHEN** a node records an event while the cluster can take no write
- **AND** the cluster takes writes again within `5` minutes
- **THEN** the webhook receives the event

### Requirement: Unavailable speaks for the whole request
A request that made a write, or that has a write with an unknown outcome, SHALL NOT answer `HEARTH_CLUSTER_UNAVAILABLE`. When it cannot go on, it SHALL answer `HEARTH_CLUSTER_WRITE_OUTCOME_UNKNOWN`.

#### Scenario: A node loses the cluster after the first write of a request
- **WHEN** a request disables a user and the node is cut off before it has ended the user's sessions
- **THEN** the node answers `503` with `HEARTH_CLUSTER_WRITE_OUTCOME_UNKNOWN`

#### Scenario: A node loses the cluster before the request writes
- **WHEN** a node is cut off and then receives a write
- **THEN** it answers `503` with `HEARTH_CLUSTER_UNAVAILABLE`

### Requirement: A write that was in a log is not sent again
When a new leader removes an entry from a node's log, that node SHALL answer the entry's write with an unknown outcome, and SHALL NOT send it to another node.

#### Scenario: The old leader took the write alone
- **WHEN** a leader is cut off, takes a write, and rejoins under a new leader that removes the entry
- **THEN** the write is answered `503` with `HEARTH_CLUSTER_WRITE_OUTCOME_UNKNOWN`

### Requirement: A lost audit event is visible to the operator
When a change was made and its audit event can neither be written nor be kept for later, the server SHALL log a line at `error` with the action and the ID of the target.

#### Scenario: The cluster is lost between a change and its event
- **WHEN** a user is updated and the audit event can neither be written nor be kept for later
- **THEN** the log has a line at `error` with the action `user_updated` and the user's ID

