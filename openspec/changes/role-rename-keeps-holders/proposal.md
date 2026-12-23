## Why

An extra organization role is stored under the role's name. After a rename its holders lost the role without notice, although deleting the same role is refused while someone holds it. The old name stayed in their list, and belonged to whichever role took that name next.

## What Changes

- Renaming a role keeps every holder. Extra organization roles move to the new name in the same write.
- A role that takes a free name, by creation, rename, `hearth.yaml` or a restore, starts without holders. Rows that earlier renames left behind under that name are removed.
- One node applies its role writes one at a time: creating, renaming, deleting, assigning and restoring a role never overlap. Two cluster nodes that write the same role name at the same moment are not covered yet.
- A restore that gives a role another name takes its holders along and frees the old name.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `rbac-admin-api`: what a rename does to the holders of a role.

## Impact

- **Code:** `src/rbac/engine/` (`roles.rs`, `staging.rs`, `records.rs`, `lifecycle.rs`, `user_grants.rs`). No change to the stored format or the API.
- **Operators:** a member who lost an extra organization role through an earlier rename does not get it back. Add the role again.
