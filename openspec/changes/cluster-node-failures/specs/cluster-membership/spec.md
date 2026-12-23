## ADDED Requirements

### Requirement: A node whose Raft core stopped ends
When the Raft core of a running node stops because of an error, the process SHALL finish the requests under way within the shutdown time limit, SHALL say why the core stopped, and SHALL end with a failure status.

#### Scenario: The Raft log cannot be written
- **WHEN** a node of a three-node cluster can no longer write its Raft log
- **THEN** its process ends with a failure status and names the reason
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
