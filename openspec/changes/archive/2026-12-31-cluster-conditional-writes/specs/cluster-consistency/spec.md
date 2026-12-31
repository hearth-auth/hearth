## ADDED Requirements

### Requirement: W9 A conditional write is decided at its place in the log
A conditional write SHALL take effect only if each row it names has the stated value, or is absent where that is the condition, at the write's own place in the log. The check and the write SHALL be one step on every node. A conditional write that is refused SHALL change nothing.

#### Scenario: Two nodes update the same row
- **WHEN** two nodes read the same row and each sends a conditional write that depends on the value it read
- **THEN** one write takes effect
- **AND** the other is refused and changes nothing

### Requirement: V4 A refresh never undoes a revocation
After a session is revoked, or ended by a realm suspension or a user deletion, a refresh that was already under way on any node SHALL NOT make the session live again and SHALL NOT return tokens. A refresh SHALL spend the presented token and store its successor in one log entry.

#### Scenario: A revoke during a refresh on another node
- **WHEN** a refresh on a follower has read a live session
- **AND** a revocation of that session is acknowledged on the leader before the refresh writes
- **THEN** the refresh is refused and the session stays revoked on every node

#### Scenario: A refresh is refused as unavailable
- **WHEN** a refresh is answered `503` with `HEARTH_CLUSTER_UNAVAILABLE`
- **THEN** the same refresh token still works when the cluster is available again
