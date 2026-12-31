## ADDED Requirements

### Requirement: Node-local state stays on its node
A node's attempt-tracker state SHALL NOT leave the node; the count of wrong second-factor codes is not part of it (see "Node-local state is per node"). A snapshot SHALL NOT carry it. When a node installs a snapshot, it SHALL keep its own attempt-tracker state for every realm that the snapshot contains. It SHALL NOT take another node's attempt-tracker state. When a realm is absent from the snapshot, the node SHALL remove all of that realm's data, attempt-tracker state included.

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

### Requirement: W8 A repeated request changes nothing twice
When a `POST` or `PATCH` request to the admin API or SCIM with an `Idempotency-Key` header has made a change, every later request with the same key, method, path and `X-Realm-ID` SHALL change nothing, on every node, for at least 24 hours, also when the outcome of the first one is unknown. Such a repeat SHALL answer `409` with `HEARTH_REQUEST_REPEATED`, or with the refusal that the changed state causes, or with a success when nothing is left to change. A request that provably changed nothing SHALL NOT block its repeat. A bulk import, a move of users to another realm, a restore of a backup and a change of the cluster itself do not have this promise: they SHALL refuse the header with `400`.

#### Scenario: The answer was lost
- **WHEN** a client creates a webhook with an `Idempotency-Key`, gets no answer, and sends the same request to another node
- **THEN** the webhook exists once
- **AND** the second request answers `409` with `HEARTH_REQUEST_REPEATED`

#### Scenario: The first request changed nothing
- **WHEN** a request with an `Idempotency-Key` answers `503` with `HEARTH_CLUSTER_UNAVAILABLE`
- **AND** the client sends it again when the cluster has a leader
- **THEN** the second request makes the change

#### Scenario: A request without this promise
- **WHEN** a client sends an `Idempotency-Key` with `POST /admin/users/import`
- **THEN** the server answers `400` and changes nothing

#### Scenario: A key that cannot be used
- **WHEN** a client sends a key that is not one value of 1 to 255 visible ASCII characters with a change
- **THEN** the server answers `400` and changes nothing

### Requirement: A large entry crosses a slow link
A leader SHALL copy a log entry of the largest allowed size to a follower over a link that cannot carry it within one heartbeat. While it does so, the follower SHALL keep its contact with the leader, and the leader SHALL stay the leader. A follower SHALL append an entry only when it holds all of its bytes from one leader and term.

#### Scenario: A write of almost 4 MiB on a slow link
- **WHEN** a client writes almost 4 MiB and the links to the followers carry a fraction of it per heartbeat
- **THEN** every node has the write
- **AND** the term does not change

### Requirement: Pages of users from different nodes
A client that reads the user list by position SHALL get every user when no user is removed during the read, also when different nodes answer the pages. A user MAY come twice when users were removed before.

#### Scenario: The pages come from two nodes
- **WHEN** node B served a page of users, node A then created users, and a client reads the first page from node A and the next one from node B
- **THEN** no user is missing and none is listed twice

## MODIFIED Requirements

### Requirement: V1 Revocations reach every node in contact
After a revocation of a session, a token (JTI) or a permission is acknowledged, every node in contact SHALL reject the revoked item. It SHALL do so within the replication delay plus `400 ms` (the `200 ms` reload spacing plus the `200 ms` epoch sync interval) plus the time that the node needs to read its control rows again. When the epoch bump of the revocation is lost, the limit of V3 applies instead. Access tokens issued before the revocation stay valid until they expire, as the `rbac-token-claims` capability states.

#### Scenario: A session revoked on the leader
- **WHEN** an operator revokes a session on the leader and the revocation is acknowledged
- **THEN** each follower in contact rejects the session within the replication delay plus `400 ms` plus the time of one reload

### Requirement: V3 An owed revocation epoch bump is never forgotten
A revocation that cannot bump the control epoch at once SHALL be retried until the bump succeeds, also when the node is told that it is not the leader. A node that applies the end of a session, a change of a realm record or a change of a blocked DPoP key, and sees no bump after it, SHALL start to reload its control caches by itself within `2 s`.

#### Scenario: The bump fails during a leader change
- **WHEN** a session revocation commits but the epoch bump that follows it fails
- **THEN** the node retries the bump with backoff
- **AND** if a new leader is elected first, its election bump makes every node drop its session caches

#### Scenario: The node stops between the revocation and the bump
- **WHEN** a session revocation commits and the node that made it stops before the epoch bump
- **THEN** every other node in contact rejects the session within `2 s` plus the time of one reload after it applied the revocation
