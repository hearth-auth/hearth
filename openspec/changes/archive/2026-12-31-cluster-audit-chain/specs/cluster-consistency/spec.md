## ADDED Requirements

### Requirement: W7 The audit chain stays one linear chain
Each realm's audit chain SHALL stay one linear chain when any number of nodes record audit events at the same time, also while the leader changes. Every node that has applied the same log SHALL hold the same chain. An event that cannot join the chain SHALL leave none of its rows in the chain. A request that writes its event before or together with its change SHALL then be refused with `503`. An event of a change that was already made is kept and written later, as far as "A change that was made gets its audit event" says. An event with an unknown outcome SHALL be in the chain at most once.

#### Scenario: Concurrent audited changes on different nodes
- **WHEN** users sign in to one realm on every node at the same time
- **AND** every node has applied the last of those sign-ins
- **THEN** no sign-in was refused because of the audit chain
- **AND** `POST /admin/audit/verify` answers `"ok": true` on every node
- **AND** every node holds one event for each sign-in

#### Scenario: The leader dies with events waiting
- **WHEN** the leader dies while followers record audit events
- **AND** a new leader is elected
- **THEN** each event that was acknowledged is in the chain once
- **AND** each event with an unknown outcome is in the chain once or not at all
- **AND** the chain verifies on every node that is left

#### Scenario: The leader cannot continue the chain
- **WHEN** a follower serves a request that writes its audit event before or together with its change, and its leader cannot continue the chain
- **THEN** the request answers `503` with `HEARTH_CLUSTER_UNAVAILABLE`
- **AND** no node holds the event

#### Scenario: Retention and import on any node under load
- **WHEN** a node prunes or imports audit events while every node records events in the same realm
- **THEN** the prune and the import succeed on every node
- **AND** the chain verifies on every node
