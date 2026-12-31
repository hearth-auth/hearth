# cluster-membership Specification

## Purpose
How the voters and learners of a running Hearth cluster change online: the admin API calls and CLI, learner joins and promotion, joint-consensus voter changes, node replacement and removal, and the identity checks between peers. Cluster mode is experimental; `docs/guides/clustering.md` has the operator procedures and `docs/dev/CONSISTENCY.md` §6 the consistency model.
## Requirements
### Requirement: Membership changes are admin API calls
Hearth SHALL change a running cluster's membership only through the endpoints under `/admin/cluster/members`. A caller SHALL need a system-realm token that holds `hearth.admin`. Any other token SHALL get `403`. Any member SHALL accept a call and forward it to the leader. A node in single-node mode SHALL answer `503`. The leader SHALL record an audit event in the system realm for every committed change.

#### Scenario: A tenant-realm admin tries to add a node
- **WHEN** a token from a tenant realm calls `POST /admin/cluster/members`
- **THEN** Hearth answers `403`
- **AND** the membership does not change

#### Scenario: A call reaches a follower
- **WHEN** a valid system-realm admin calls `POST /admin/cluster/members` on a follower
- **THEN** the follower forwards the call to the leader
- **AND** the answer is the same as on the leader

#### Scenario: A committed change is audited
- **WHEN** a learner is promoted to voter
- **THEN** the system realm's audit trail holds one `ClusterMemberPromoted` event naming the node ID and the caller

### Requirement: A membership call with an unknown outcome says so
When the commit of a membership change is not confirmed within `cluster.write_timeout_ms`, Hearth SHALL answer `503` with `HEARTH_CLUSTER_MEMBERSHIP_OUTCOME_UNKNOWN`. Each membership call SHALL be idempotent on its target state. A repeated call whose target state already holds SHALL answer success and change nothing.

#### Scenario: The leader dies during a promote
- **WHEN** the leader dies after it accepted a promote and before it answered
- **THEN** the caller gets `503` with `HEARTH_CLUSTER_MEMBERSHIP_OUTCOME_UNKNOWN`
- **AND** `GET /admin/cluster/members` later shows the node as a learner or as a voter, never as anything else

#### Scenario: A promote is repeated
- **WHEN** the operator promotes a node that is already a voter
- **THEN** Hearth answers `200`
- **AND** no membership entry is proposed

### Requirement: A new node joins as a learner
A node with `cluster.join_existing: true` SHALL NOT initialise a cluster. It SHALL NOT read `cluster.peers`. It SHALL wait to be added with no start-up deadline. While a node is a learner, its `/readyz` SHALL answer `503` with `"cluster": "learner"`. A learner SHALL NOT count towards any quorum.

#### Scenario: A joining node has the lowest ID in its peers
- **WHEN** a node with `cluster.join_existing: true` starts on an empty data directory
- **AND** its `cluster.peers` names only nodes with higher IDs
- **THEN** it does not initialise a cluster
- **AND** it waits until a leader adds it

#### Scenario: A learner is behind a load balancer
- **WHEN** a node has been added as a learner and has caught up
- **THEN** its `/readyz` answers `503` with `"cluster": "learner"` until it is promoted

### Requirement: A new learner receives every row of the store
Before it adds a learner, a leader whose Raft log was never purged SHALL take a snapshot and purge its log up to it, so the learner receives every row of the store, including rows written before the log began. A leader whose log was purged already SHALL NOT take a snapshot for an add. When the snapshot and the purge are not done within `cluster.write_timeout_ms`, the leader SHALL NOT add the learner and SHALL answer `503` with `HEARTH_CLUSTER_UNAVAILABLE`.

#### Scenario: A learner joins a cluster formed from copies of a seeded store
- **WHEN** a cluster formed from copies of a seeded or restored store holds rows written before its Raft log began
- **AND** the leader's Raft log was never purged
- **AND** the operator adds a node with an empty data directory
- **THEN** the leader takes a snapshot and purges its log up to it before it adds the learner
- **AND** the learner installs that snapshot and holds every seeded row
- **AND** a later add takes no new snapshot, and its learner holds every seeded row too

### Requirement: A learner is promoted only when it is ready
Hearth SHALL promote a learner to voter only when the learner is caught up with the leader's log. Hearth SHALL also require that the learner reports the cluster's ID, the node ID it was added under, the leader's build version, and that it can unwrap the cluster's stored signing key with its own keys. Otherwise the promote SHALL answer `409` with `HEARTH_CLUSTER_LEARNER_NOT_READY` and the failed check.

#### Scenario: A learner still receiving a snapshot
- **WHEN** the operator promotes a learner that is still receiving its first snapshot
- **THEN** Hearth answers `409` with `HEARTH_CLUSTER_LEARNER_NOT_READY` and reason `not_caught_up`

#### Scenario: A learner with a different key-encryption key
- **WHEN** the operator promotes a caught-up learner whose `security.key_encryption_key` differs from the cluster's
- **THEN** Hearth answers `409` with `HEARTH_CLUSTER_LEARNER_NOT_READY` and reason `kek_mismatch`
- **AND** the learner stays a learner

### Requirement: Voter changes use joint consensus, one at a time
Every change to the set of voters SHALL pass through a joint configuration that needs a majority of the old voters and a majority of the new voters. Hearth SHALL refuse a membership call while a membership entry is uncommitted or the configuration is joint. It SHALL answer `409` with `HEARTH_CLUSTER_MEMBERSHIP_IN_PROGRESS`.

#### Scenario: Two changes at once
- **WHEN** a promote is in its joint phase
- **AND** a second call asks to remove another voter
- **THEN** the second call gets `409` with `HEARTH_CLUSTER_MEMBERSHIP_IN_PROGRESS`

### Requirement: A change never leaves the cluster without a quorum
Hearth SHALL refuse a change whose new voter set has fewer voters than the current one and fewer than `3`. It SHALL answer `409` with `HEARTH_CLUSTER_TOO_FEW_VOTERS`. Hearth SHALL refuse a change when the new voter set, or the joint configuration, has no majority among the voters that recently acknowledged the leader. It SHALL answer `409` with `HEARTH_CLUSTER_NO_QUORUM_AFTER_CHANGE`.

#### Scenario: Shrinking a 3-voter cluster
- **WHEN** the operator removes a voter from a cluster of `3` voters
- **THEN** Hearth answers `409` with `HEARTH_CLUSTER_TOO_FEW_VOTERS`

#### Scenario: Growing a 1-voter cluster
- **WHEN** a cluster has `1` voter and node `2` is a ready learner
- **AND** the operator promotes node `2`
- **THEN** the voters become `1` and `2`

#### Scenario: Removing a live voter while another is dead
- **WHEN** a cluster has `5` voters and `2` of them are dead
- **AND** the operator removes one of the `3` live voters
- **THEN** Hearth answers `409` with `HEARTH_CLUSTER_NO_QUORUM_AFTER_CHANGE`

### Requirement: Node IDs and addresses are never shared
Hearth SHALL refuse to add a node ID that is a member at another address or that was ever removed. It SHALL answer `409` with `HEARTH_CLUSTER_NODE_ID_USED`. An add of a node ID that is a member, learner or voter, at the same address and is not retired SHALL answer success and change nothing. A removed node ID SHALL stay retired for the life of the cluster. Hearth SHALL refuse to add a node at an address another member has. It SHALL answer `409` with `HEARTH_CLUSTER_ADDRESS_IN_USE`.

#### Scenario: A replacement reuses the dead node's ID
- **WHEN** voter `3` was replaced by node `4`
- **AND** the operator adds a node with ID `3`
- **THEN** Hearth answers `409` with `HEARTH_CLUSTER_NODE_ID_USED`

#### Scenario: An add is repeated
- **WHEN** node `4` was added at `10.0.0.4:8421`
- **AND** the operator adds node `4` at `10.0.0.4:8421` again
- **THEN** Hearth answers success
- **AND** no membership entry is proposed

#### Scenario: A new node at a member's address
- **WHEN** voter `2` has address `10.0.0.2:8421`
- **AND** the operator adds node `6` at `10.0.0.2:8421`
- **THEN** Hearth answers `409` with `HEARTH_CLUSTER_ADDRESS_IN_USE`

### Requirement: The leader is not removed
Hearth SHALL refuse to remove or replace the current leader. It SHALL answer `409` with `HEARTH_CLUSTER_TARGET_IS_LEADER`.

#### Scenario: The operator removes the leader
- **WHEN** the operator removes the node that is the leader
- **THEN** Hearth answers `409` with `HEARTH_CLUSTER_TARGET_IS_LEADER`
- **AND** the membership does not change

### Requirement: A dead voter is replaced in one joint change
`POST /admin/cluster/members/{node_id}/replace` SHALL move the voter set from the current voters to the current voters without `node_id` and with the new node, in one joint change. The new node SHALL already be a ready learner. The replaced node ID SHALL be retired.

#### Scenario: Replacing a dead voter
- **WHEN** a cluster has voters `1`, `2` and `3`, and `3` is dead
- **AND** node `4` is a ready learner
- **AND** the operator replaces `3` with `4`
- **THEN** the voters become `1`, `2` and `4`
- **AND** node ID `3` is retired

### Requirement: An interrupted change is finished
A node that becomes leader while the configuration is joint SHALL propose the newest voter set of that joint configuration. It SHALL NOT propose the older one. Once that entry commits, it SHALL record the change's audit event in the system realm, with the system as the actor.

#### Scenario: The leader dies between the two entries
- **WHEN** the joint entry of a replace has committed
- **AND** the leader dies before the final entry commits
- **THEN** the next leader commits the replace's new voter set
- **AND** the system realm's audit trail holds one `ClusterMemberReplaced` event for it, with the system as the actor and the new voter set

### Requirement: A removed node stops serving
A node that learns it is no longer a member SHALL stop voting and stop campaigning. Its `/readyz` SHALL answer `503` with `"cluster": "removed"`. It SHALL stay removed after a restart. A node SHALL take the answer of peers that it was removed as true only when a majority of the other voters it knows give that answer.

#### Scenario: A removed node is still running
- **WHEN** a running node is removed from the cluster
- **THEN** its `/readyz` answers `503` with `"cluster": "removed"`
- **AND** it starts no election, also after a restart

#### Scenario: One voter says that a member was removed
- **WHEN** a cluster has voters `1`, `2` and `3`
- **AND** only node `3` answers node `1` that it was removed
- **THEN** node `1` stays a member, and logs which node said so

### Requirement: Peers check each other's identity
Each peer RPC SHALL carry the cluster's ID, the sender's node ID and the intended receiver's node ID. A node SHALL refuse an RPC meant for another node ID. A node SHALL refuse an RPC from another cluster. A node SHALL refuse every RPC from a retired node, and SHALL tell it that it was removed. Each peer certificate SHALL name its node ID. A node SHALL refuse a peer whose certificate names a node ID other than the one it claims.

#### Scenario: A new node at a dead node's address
- **WHEN** voter `3` is dead and node `4` now listens at `3`'s address
- **AND** the leader sends an RPC meant for node `3`
- **THEN** node `4` refuses it
- **AND** node `4` writes nothing to its log

#### Scenario: A node from another cluster
- **WHEN** a node initialised its own cluster from a wiped data directory
- **AND** it sends a vote request to a member of the original cluster
- **THEN** the member refuses it
- **AND** the original cluster's term does not change

#### Scenario: A certificate for another node
- **WHEN** a peer presents a certificate that names node `2`
- **AND** its RPC claims to come from node `5`
- **THEN** the receiver refuses the RPC

#### Scenario: A refused RPC is no contact
- **WHEN** a follower refuses an `AppendEntries` because of its identity checks
- **THEN** the follower does not count that request as contact with a leader (`cluster-consistency` R2)

### Requirement: A node checks a sender's membership only for non-Raft RPCs
A node SHALL NOT refuse a Raft RPC (`AppendEntries`, `InstallSnapshot` or `Vote`) only because the membership it holds lacks the sender: a node that is behind holds an older membership, which may lack the current leader. A node SHALL refuse any other peer RPC (a forwarded write, a forwarded membership call, the promotion preflight) from a node that is neither a voter nor a learner in the membership it holds.

#### Scenario: A learner's snapshot is older than its leader
- **WHEN** node `4` replaced voter `3` and caught up from a snapshot whose membership is voters `1`, `2` and `3`
- **AND** node `4` leads and adds learner `5`, and sends it that snapshot
- **THEN** node `5` accepts node `4`'s `AppendEntries` although its membership lacks node `4`
- **AND** node `5` catches up, and the promote of node `5` commits

#### Scenario: A forwarded write from a node that is not a member
- **WHEN** a node that is neither a voter nor a learner in the leader's membership forwards a write to the leader
- **THEN** the leader refuses it with `NOT_A_MEMBER`
- **AND** proposes nothing

### Requirement: A node adopts its leader's cluster ID
A node that holds no cluster ID, whether or not it holds a membership, SHALL adopt the cluster ID of the first leader RPC that its Raft accepts, and SHALL have it in `raft.db` before it answers that RPC. A node SHALL adopt no cluster ID from an RPC its Raft rejects, and SHALL never change a cluster ID it holds.

#### Scenario: A new node's first cluster ID adoption is cut off
- **WHEN** a new node's Raft accepted the leader's first `AppendEntries`, so it holds a membership
- **AND** its write of the cluster ID failed, or the leader dropped that RPC on its timeout before the node held the ID
- **THEN** the node adopts the cluster ID from the next leader RPC its Raft accepts
- **AND** it has the ID in `raft.db` before it answers that RPC

#### Scenario: A leader RPC that Raft rejects
- **WHEN** a node that holds no cluster ID receives a leader RPC that carries one
- **AND** its Raft rejects that RPC
- **THEN** the node adopts no cluster ID

### Requirement: `cluster.peers` seeds the first membership only
After a cluster is initialised, a node SHALL take the membership and every peer address from its Raft state, never from `cluster.peers`. A node whose `cluster.peers` differs from the Raft membership SHALL log a warning naming both sets. `/admin/cluster/status` and `GET /admin/cluster/members` SHALL report `peers_drift: true` on that node. A node SHALL start whether or not its `cluster.peers` is current.

#### Scenario: A node restarts after a replace
- **WHEN** voter `3` was replaced by node `4`
- **AND** node `1` restarts with a `cluster.peers` that still names `3`
- **THEN** node `1` starts and rejoins with voters `1`, `2` and `4`
- **AND** node `1` reports `peers_drift: true`

### Requirement: A node whose Raft core stopped ends
When the Raft core of a running node stops because of an error, the process SHALL finish the requests under way within the shutdown time limit, SHALL say why the core stopped, and SHALL end with a failure status.

#### Scenario: The Raft log cannot be written
- **WHEN** a node of a three-node cluster can no longer write its Raft log
- **THEN** its process ends with a failure status and names the reason
- **AND** the other two nodes stay ready

### Requirement: A node forms a cluster only with equal peers
A node, also one whose store is empty, SHALL initialise a cluster only after every other member answered that it belongs to no cluster and holds the same rows in every realm, node-local rows (rate limits, and audit events that wait to be written) excepted. Until then it SHALL name a member that differs or did not answer in its log and in the answer of `POST /admin/cluster/bootstrap`, and SHALL ask again.

#### Scenario: One node was restored and the others are empty
- **WHEN** the lowest node ID starts on a restored store and its peers start empty
- **THEN** no cluster forms, and the log names a peer that holds other data

#### Scenario: Every node holds the same copy
- **WHEN** every member starts on a copy of one stopped store
- **THEN** the lowest node ID initialises the cluster

#### Scenario: One node holds an older copy
- **WHEN** two nodes hold the same realms, and one user differs between them
- **THEN** no cluster forms, and the log of the lowest node names the peer and says how to go on

#### Scenario: Only the lowest node is empty
- **WHEN** the lowest node ID starts empty and its peers start on a store with data
- **THEN** no cluster forms, and the log of the lowest node names a peer that holds data

#### Scenario: Empty nodes start one after the other
- **WHEN** the nodes of a new cluster start empty and one of them is not up yet
- **THEN** no cluster forms, and the log of the lowest node names the node that did not answer
- **AND** the cluster forms when that node is up

### Requirement: A node with data refuses a cluster of other data
A cluster SHALL keep the digest of the data it was formed from beside its cluster ID, and each node SHALL send it with every peer RPC. A node whose store held data when it started, and that has no cluster ID and no Raft log, SHALL refuse every Raft RPC that carries no such digest or another one than its own, before it stores a vote, a log entry, a snapshot or a cluster ID. It SHALL log what the operator can do.

#### Scenario: A single server becomes node 2 of a new cluster
- **WHEN** node 2 holds data, and nodes 1 and 3 start empty
- **THEN** no cluster forms, and node 2 keeps its data
- **AND** when nodes 1 and 3 start again on a copy of the data directory of node 2 without `raft.db`, the cluster forms and every node serves that data

#### Scenario: An added node holds other data
- **WHEN** a node with `cluster.join_existing` that holds other data is added to a running cluster
- **THEN** it does not join, its data is unchanged, and its log names `OTHER_DATA` and how to go on
- **AND** the members stay ready

### Requirement: A new node takes no part in Raft until every peer has answered
A node that has no cluster ID, no Raft log and no vote, and whose `cluster.join_existing` is not set, SHALL refuse every Raft RPC until each of its `cluster.peers` has answered that it belongs to no cluster. It SHALL ask again until then and name in its log the peers that did not answer. It SHALL then record the answers in `raft.db`, and SHALL NOT ask again on a later start.

#### Scenario: A node restarts while its new cluster forms
- **WHEN** the nodes of a new cluster start in any order, and one of them stops while the cluster forms and starts again
- **THEN** the cluster forms, and no node is refused

### Requirement: A node says whether it belongs to a cluster
A node SHALL answer that it belongs to a cluster when it has a cluster ID, a Raft log or a vote. A node that asks its peers SHALL treat an answer that does not say so as no answer.

#### Scenario: The cluster has no cluster ID
- **WHEN** a member of a cluster that a release before 4.16.0 formed loses its data directory and starts before its peers
- **THEN** its process ends when a peer has answered, and no acknowledged write is lost

### Requirement: A new node ends beside a running cluster
A node that asks its peers SHALL end its process with a failure status when one answers that it belongs to a cluster. The error SHALL name the peer, the replacement of a lost member by a new node ID, and `cluster.join_existing`.

#### Scenario: A member lost its store and starts before its peers
- **WHEN** two of three nodes acknowledged writes while the third was down, all stop, and one of the two loses its data directory and starts first, then the third, then the other
- **THEN** the node without its data takes no part in an election, and its process ends when a peer has answered
- **AND** the other two nodes serve every acknowledged write

#### Scenario: A member lost its store
- **WHEN** a member loses its data directory and starts again while its cluster runs
- **THEN** its process ends with a failure status and names a peer that belongs to a cluster
- **AND** the other two nodes stay ready

### Requirement: A voter without its data does not join again
Each node SHALL say in every peer RPC whether it counts the receiver as a voter. A node whose `cluster.join_existing` is set and that has no cluster ID, no Raft log and no vote SHALL refuse every vote request, and SHALL end its process with a failure status when the sender of a Raft RPC counts it as a voter, before it stores anything of that RPC. After it has accepted entries or a snapshot of a leader as a learner, it is a member like any other, also in a cluster without a cluster ID.

#### Scenario: A member lost its store and has join_existing set
- **WHEN** a voter loses its data directory and starts again with `cluster.join_existing`
- **THEN** its process ends with a failure status and names the replacement by a new node ID
- **AND** the other two nodes stay ready

### Requirement: A node without its Raft log does not start
A node whose store holds the state of a cluster SHALL NOT start when its Raft log and vote are missing. It SHALL name the file and the way to replace the node.

#### Scenario: The Raft log file is gone
- **WHEN** a stopped member's `raft.db` is deleted and the member is started
- **THEN** it does not start, and the cluster keeps its other members

