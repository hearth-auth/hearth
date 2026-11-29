## MODIFIED Requirements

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
