## ADDED Requirements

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
