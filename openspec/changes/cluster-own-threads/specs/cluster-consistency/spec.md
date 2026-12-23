## ADDED Requirements

### Requirement: Requests cannot stop a cluster node
A cluster node SHALL go on taking part in Raft, and SHALL go on answering `/readyz`, however many requests wait for a write at the same moment. A request that finds the queue full SHALL be answered `503` with `Retry-After`.

#### Scenario: A burst of writes on one node
- **WHEN** more write requests than the node has threads reach one node of a healthy cluster at the same moment
- **THEN** `/readyz` answers during the burst
- **AND** the node serves writes again after the burst without a restart
- **AND** every node holds every write that was acknowledged

#### Scenario: A request body that arrives slowly
- **WHEN** a client sends a write request and then its body slowly
- **THEN** the request takes no place among the running ones until its body, or the first 1 MiB of it, has arrived
