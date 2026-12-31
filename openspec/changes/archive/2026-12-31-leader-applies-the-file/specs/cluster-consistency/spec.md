## ADDED Requirements

### Requirement: Only the leader applies hearth.yaml
In a cluster only the leader SHALL apply `realms`, `auth` and `email.branding` of `hearth.yaml` to the store. The cluster SHALL remember the last 100 files that it applied. Without a reload on the leader it SHALL NOT apply one of these files again when a later file replaced it. A node whose file differs from the last applied one SHALL answer `503` on `/readyz` with the reason `config_differs`, and SHALL say so in its log, with the way out. `realms.<name>.web` and all other settings are not stored in the cluster and SHALL NOT be a part of this comparison.

#### Scenario: Nodes start together with a new realm
- **WHEN** three nodes start or reload at the same time with a realm that the store does not have
- **THEN** the realm is created once, and every node becomes ready

#### Scenario: A node restarts with an older file
- **WHEN** a node restarts with a file that lacks a realm of the applied file
- **THEN** the realm stays active, and the node reports `config_differs` until it has the applied file

#### Scenario: The leader stops while it applies a file
- **WHEN** the leader dies after it has stored a part of a new file
- **THEN** the file does not count as applied, and the next leader that has it applies it completely

#### Scenario: The leader changes during a rollout
- **WHEN** a node with a file that the cluster never applied becomes the leader
- **THEN** it applies that file, and a node that still has the earlier file changes nothing

### Requirement: A part that could not be applied is never silent
A start and a reload SHALL apply every part of `hearth.yaml` that they can. When a part cannot be applied, the server SHALL keep running with what is stored for that part, and the file SHALL NOT count as applied. This SHALL hold for a single server, for the leader of a cluster, for a start and for a reload. Only a file that the check refuses, a store that cannot be read, or a `server.default_realm` that neither the file nor the store has, SHALL stop the start of a single server.

Until every part is applied, Hearth SHALL answer `/readyz` with `200` and `"config": "not_applied"`, SHALL set the metric `hearth_config_not_applied` to `1`, and SHALL name each realm and part in its log and in `/admin/cluster/status`. `/readyz` SHALL NOT name them. In a cluster the leader SHALL try again by itself. `hearth config reload` SHALL wait for the result, print it, and fail when the file was not loaded or a part was not applied. On a node that does not lead, it SHALL say whether the cluster has applied the file. It SHALL NOT fail because the cluster has not taken this file. It SHALL fail when the cluster took this file and a part is not applied, or the leader is not done with it.

#### Scenario: A role of the file meets a role made by hand
- **WHEN** the file declares a role that Hearth does not take over, and no longer names the realm `old`
- **THEN** `old` is switched off, every node answers `"config": "not_applied"`, and `hearth config reload` fails and names the role

#### Scenario: The cause is gone
- **WHEN** the role made by hand is deleted
- **THEN** the leader applies the rest of the file without a command
