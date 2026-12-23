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
