## Why

A scheduled backup of a running server needs a token of an administrator. Such a token ends after minutes, and it can do everything the administrator can do. So a scheduled job had to keep a password or a very strong secret.

## What Changes

- An operator can create a token that only makes backups, with `hearth backup token`.
- Hearth stores nothing of it. `hearth.yaml` names the token and holds its SHA-256, under `security.backup.tokens`.
- The token has no end date. Taking its line out of the file and reloading ends it.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `abuse-prevention`: who may make a backup.

## Impact

- **Code:** `src/backup/token.rs`, `src/protocol/http/admin/backup.rs`, `src/config/types/security.rs`, `src/cli/backup.rs`.
- **Cluster:** the tokens are part of the shared settings of `hearth.yaml`, so every node must have the same ones.
