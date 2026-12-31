## ADDED Requirements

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

## MODIFIED Requirements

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
