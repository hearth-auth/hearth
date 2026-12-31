## ADDED Requirements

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
