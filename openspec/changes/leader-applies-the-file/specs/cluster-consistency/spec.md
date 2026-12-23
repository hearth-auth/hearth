## ADDED Requirements

### Requirement: Only the leader applies hearth.yaml
In a cluster only the leader SHALL apply `realms`, `auth` and `email.branding` of `hearth.yaml` to the store. The cluster SHALL remember the files that it applied. Without a reload on the leader it SHALL NOT apply a file again that a later file replaced. A node whose file differs from the last applied one SHALL answer `503` on `/readyz` with the reason `config_differs`, and SHALL name the difference in its log. `realms.<name>.web` and all other settings belong to the node and SHALL NOT be compared.

#### Scenario: Nodes start together with a new realm
- **WHEN** three nodes start or reload at the same time with a realm that the store does not have
- **THEN** the realm is created once, and every node becomes ready

#### Scenario: A node restarts with an older file
- **WHEN** a node restarts with a file that lacks a realm of the applied file
- **THEN** the realm stays active, and the node reports `config_differs` until it has the applied file

#### Scenario: The leader changes during a rollout
- **WHEN** a node with a file that the cluster never applied becomes the leader
- **THEN** it applies that file, and a node that still has the earlier file changes nothing
