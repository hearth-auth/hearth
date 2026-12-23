## Why

Each node of a cluster applied its own `hearth.yaml` to the shared store. Nodes that started or reloaded together each created a new realm, so the realm existed several times and a full backup could not be restored. A node with an older file archived realms and put old settings back for the whole cluster.

## What Changes

- **BREAKING:** in a cluster only the leader applies `hearth.yaml`. The store remembers which files were applied. A leader applies a file at its start, or when it becomes the leader, only when the cluster never applied that file. `hearth config reload` on the leader applies any file, also an earlier one.
- **BREAKING:** a node whose file differs from the applied one answers `503` on `/readyz` with `"cluster": "config_differs"`, and logs it. It takes the applied file by itself as soon as that file is on its disk.
- Only `realms` (without `web`), `auth` and `email.branding` are compared. Addresses, certificates and other settings of a node may differ.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `cluster-consistency`: one added requirement.

## Impact

- **Code:** `src/cli/serve/cluster_file.rs`, `src/cli/serve/reconcile.rs`, `src/cli/config_cmd.rs`, `src/config/restart.rs`, `src/cluster/engine.rs`.
- **Docs:** clustering guide.
- A single server does not change.
