## ADDED Requirements

### Requirement: Nodes compare the settings that they must share
A cluster node SHALL compare its settings with the other nodes when it starts, when the leader changes, and at least once a minute. It SHALL send only digests that are keyed with the cluster ID, and only over the peer connection. It SHALL never send, log or show a value.

A node SHALL answer `503` on `/readyz` with the reason `config_differs` and the name of the setting when its issuer differs, or when it and the other side cannot both check the passwords that the other one stores. The value of the majority of the voters is the right one. Without a majority it is the value of the leader. A voter that does not answer keeps the values that it had when it answered last. A node SHALL NOT be ready before it compared its values, and a node that has not sent its values yet does not count as one that answered. The process SHALL keep running. When all nodes have the same values, every node SHALL be ready.

Every other setting SHALL be named in the log and in `/admin/cluster/status` when it differs from the leader's file, except the settings that belong to a node, the key-encryption key, and `realms`, `auth` and `email.branding` (see "Only the leader applies hearth.yaml"). `realms.<name>.web` SHALL be compared here. The node SHALL stay ready.

#### Scenario: The issuer changes on one node after the other
- **WHEN** the first of three nodes restarts with a new issuer
- **THEN** only that node is not ready
- **WHEN** the second node restarts with it
- **THEN** only the third node is not ready, until it restarts with it too

#### Scenario: The cluster has no cluster ID
- **WHEN** the nodes of a cluster that a release before 4.16.0 formed start with the same settings
- **THEN** they compare digests that are keyed with the all-zero ID, and every node is ready

#### Scenario: All nodes start together, one with another pepper
- **WHEN** three nodes start at the same time and one of them has another pepper
- **THEN** that node is never ready, whether it leads or not

#### Scenario: A node with another pepper leads while a correct node restarts
- **WHEN** the node with another pepper becomes the leader and one of the two other nodes is down
- **THEN** the leader stays not ready, and the third node stays ready

#### Scenario: The pepper is rotated in three steps
- **WHEN** every node first learns to check the new pepper, then stores with it, then forgets the old one
- **THEN** every node stays ready in every step

#### Scenario: A token lifetime differs
- **WHEN** a follower has another `token.access_token_ttl` than the leader
- **THEN** its log and the cluster status name the setting, and it stays ready
