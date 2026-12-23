## MODIFIED Requirements

### Requirement: W3 Unknown and unavailable write answers
A write answered with **unknown outcome** MAY have committed or MAY NOT. It SHALL have its place in the log before every write that is sent after that answer, or it SHALL never be written. A client MUST treat it as unknown and re-read before it retries. A write answered **unavailable** SHALL NOT have committed. Both answers SHALL carry `Retry-After: 2`.

#### Scenario: The leader dies during a forwarded write
- **WHEN** a follower forwards a write and the leader dies before the follower learns the outcome
- **THEN** the follower answers `503` with `HEARTH_CLUSTER_WRITE_OUTCOME_UNKNOWN` and `Retry-After: 2`
- **AND** the write may or may not be visible after the cluster heals

#### Scenario: An unavailable write never appears
- **WHEN** a write is answered `503` with `HEARTH_CLUSTER_UNAVAILABLE`
- **THEN** no node ever shows that write

## ADDED Requirements

### Requirement: The leader refuses a forwarded call that comes too late
The leader SHALL refuse a forwarded write or membership change, without proposing it, when the call reaches it after the forwarding node stopped waiting. It SHALL decide this by its own monotonic clock, from a stamp of its own that the forwarding node sends back, and SHALL refuse a call that carries no stamp or the stamp of another process.

#### Scenario: A forwarded write arrives after a partition heals
- **WHEN** a partition holds a forwarded write until its caller got the answer "unknown outcome"
- **AND** a newer write to the same record is acknowledged
- **AND** the partition heals and the old write reaches the leader
- **THEN** the leader refuses the old write and every node shows the newer one

#### Scenario: The first write after an election
- **WHEN** a new leader was just elected and a follower receives a write
- **THEN** the follower forwards it once it has heard from the new leader, and the write succeeds within its bound
