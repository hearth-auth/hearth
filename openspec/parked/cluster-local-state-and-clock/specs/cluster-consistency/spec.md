## ADDED Requirements

### Requirement: Node-local state stays on its node
A node's attempt-tracker state SHALL NOT leave the node. A snapshot SHALL NOT carry it. When a node installs a snapshot, it SHALL keep its own attempt-tracker state for every realm that the snapshot contains. It SHALL NOT take another node's attempt-tracker state. When a realm is absent from the snapshot, the node SHALL remove all of that realm's data, attempt-tracker state included.

#### Scenario: A follower installs a snapshot
- **WHEN** a client fails a login three times on a follower and five times on the leader
- **AND** the follower falls behind and installs a snapshot from the leader
- **THEN** the follower still counts three failures for that user
- **AND** the follower does not count the leader's five failures

#### Scenario: A follower restarts after a snapshot install
- **WHEN** a follower that counted failed logins installs a snapshot
- **AND** the follower restarts
- **THEN** the follower restores its own failure count, not the leader's

#### Scenario: A realm deleted while a follower was behind
- **WHEN** a follower holds attempt-tracker state for a realm
- **AND** the realm is deleted while the follower is cut off
- **AND** the follower installs a snapshot that does not contain the realm
- **THEN** the follower holds no data for that realm

### Requirement: C3 Every node stores the same timestamp for a record
A timestamp stored in a replicated record SHALL be identical on every node. It SHALL come from the clock of the node that handled the request. Timestamps of records that different nodes handled MAY be out of order by up to the clock offset between those nodes.

#### Scenario: A user created on a follower with a fast clock
- **WHEN** a follower whose clock is `10` seconds ahead of the leader's creates a user
- **THEN** every node stores the same creation time for that user
- **AND** that creation time is the follower's clock reading

#### Scenario: Records created on two nodes with skewed clocks
- **WHEN** node A, whose clock is `2` seconds behind node B's, creates a user one second after node B creates another
- **THEN** every node stores node A's user with the earlier creation time
