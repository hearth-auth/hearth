## ADDED Requirements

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
