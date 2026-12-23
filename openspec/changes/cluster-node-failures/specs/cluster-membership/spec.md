## ADDED Requirements

### Requirement: A node whose Raft core stopped ends
When the Raft core of a running node stops because of an error, the process SHALL finish the requests under way within the shutdown time limit, SHALL say why the core stopped, and SHALL end with a failure status.

#### Scenario: The Raft log cannot be written
- **WHEN** a node of a three-node cluster can no longer write its Raft log
- **THEN** its process ends with a failure status and names the reason
- **AND** the other two nodes stay ready

### Requirement: A node forms a cluster only with equal peers
A node, also one whose store is empty, SHALL initialise a cluster only after every other member answered that it belongs to no cluster and holds the same realm IDs and the same system-realm rows, node-local rate limits excepted. Until then it SHALL name a member that differs or did not answer in its log and in the answer of `POST /admin/cluster/bootstrap`, and SHALL ask again.

#### Scenario: One node was restored and the others are empty
- **WHEN** the lowest node ID starts on a restored store and its peers start empty
- **THEN** no cluster forms, and the log names a peer that holds other data

#### Scenario: Every node holds the same copy
- **WHEN** every member starts on a copy of one stopped store
- **THEN** the lowest node ID initialises the cluster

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

#### Scenario: A node with data meets a cluster that formed without it
- **WHEN** a member of a cluster that formed empty is started on a store with data and without `raft.db`
- **THEN** it does not join, its data is unchanged, and its log names `OTHER_DATA` and how to go on
- **AND** the other two nodes stay ready

### Requirement: An empty node does not start beside a running cluster
A node whose store is empty, that has no cluster ID, no Raft log and no vote, and whose `cluster.join_existing` is not set, SHALL ask each of its `cluster.peers` once, before it answers any peer, and SHALL NOT start when one answers that it belongs to a cluster. It SHALL name the peer and how to join or replace the node. Otherwise it SHALL record in `raft.db` that it asked, before it answers any peer, and SHALL NOT ask again on a later start.

#### Scenario: A node stops while its new cluster forms
- **WHEN** an empty node stops after it answered its peers and before its first vote, and the cluster forms without it
- **THEN** it starts again and joins under its node ID

#### Scenario: A member lost its store
- **WHEN** a member loses its data directory and starts again while its cluster runs
- **THEN** its process ends with a failure status and names a peer that belongs to a cluster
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
