## Why

Settings such as the issuer and the password pepper take effect on each node on its own. When they differed between the nodes of a cluster, nothing said so: one node refused the tokens or passwords that another one had made.

## What Changes

- **BREAKING:** a cluster node whose issuer or password pepper does not fit the other nodes is not ready. `/readyz` names the setting.
- Every other setting that the nodes should share is named in the log and in the cluster status when it differs from the leader's file. The node stays ready.
- A cluster can change its pepper in three steps in which every node stays ready.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `cluster-consistency`: one added requirement.

## Impact

- **Code:** `src/cluster/settings.rs`, `src/config/restart.rs`, `src/protocol/http/health.rs`, `src/protocol/cluster_admin.rs`, one message in `raft.proto`.
- **Docs:** clustering guide, configuration reference.
- A single server does not change. A node of an earlier version is not compared.
- A key-encryption key that differs already stops the start of the node.
