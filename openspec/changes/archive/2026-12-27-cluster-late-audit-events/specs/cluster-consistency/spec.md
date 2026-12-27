## ADDED Requirements

### Requirement: A change that was made gets its audit event
When a change was made and the cluster cannot take its audit event, the node SHALL keep the event on its own disk and SHALL write it when a leader answers again, also after a restart of the node. The event SHALL be in the audit chain exactly once, also when the first attempt had an unknown outcome: the node SHALL NOT send the event again while the first attempt can still land. A change that records several events SHALL be done in full, with every event recorded or kept, also when one of them fails. A late event SHALL hold the time of the change in its metadata, and its timestamp SHALL be the time of the leader. Webhooks SHALL get it when it is written. A node SHALL limit the number of events that it keeps, and SHALL log at `error` an event that it cannot keep.

This does not cover a node that stops between the change and the event, or that never comes back, a change whose own write has an unknown outcome, or nodes whose clocks differ by more than an hour.

#### Scenario: The leader is lost between a change and its event
- **WHEN** a node makes a change and loses the leader before the audit event is written
- **AND** a new leader is elected
- **THEN** every node holds one event for the change

#### Scenario: The answer of the leader is lost
- **WHEN** the leader writes an audit event and its answer does not reach the node that made the change
- **THEN** every node holds one event for the change

#### Scenario: The first attempt is still under way
- **WHEN** the leader is still about to write an audit event that the node counts as failed
- **THEN** every node holds one event for the change

#### Scenario: A change with several events
- **WHEN** three members leave an organization in one request and the leader is lost before their events are written
- **THEN** there is one event for each member

#### Scenario: The node starts again
- **WHEN** a node that keeps an audit event restarts and catches up from a snapshot
- **THEN** the event is written once

#### Scenario: The realm is deleted meanwhile
- **WHEN** a node keeps an audit event of a realm that is then deleted
- **THEN** the event is dropped and the realm's storage stays empty

### Requirement: A refused change leaves no late event
A request that writes its audit event before the change, or takes the change back when the event fails, SHALL NOT keep the event for later.

#### Scenario: An operator token without its event
- **WHEN** an operator token is requested and its audit event cannot be written
- **THEN** the request is refused
- **AND** no event for the token is written later

### Requirement: A write that a stopping node held has an unknown outcome
When the Raft core of a node stops while a write waits for it, the write SHALL answer `503` with `HEARTH_CLUSTER_WRITE_OUTCOME_UNKNOWN`.

#### Scenario: The leader stops with writes waiting
- **WHEN** a leader stops while followers wait for writes that they forwarded
- **THEN** none of these writes answers `500`
