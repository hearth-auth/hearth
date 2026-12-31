## Why

An identity provider, role or permission that left `hearth.yaml` stayed active when its whole block was removed. A role that could not be applied was left out with a line in the log. An operator could not trust that the running server matches the file.

## What Changes

- **BREAKING:** connectors, roles and permissions that the file no longer names are switched off, also when their whole block is gone. Nothing is deleted: they return with the entry, and a connector keeps the links of its users.
- **BREAKING:** the check refuses a role with an unknown parent, a repeated role, a role with a `hearth.*` permission and an unknown `scope_kind`.
- A role may stand before its parent in the file, and a parent may be a built-in role.
- A `permissions` list no longer switches off the built-in permissions.
- Roles, permissions, scopes or groups that cannot be applied fail the start or the reload.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `rbac-admin-api`: two added requirements.

## Impact

- **Code:** `src/config/reconcile/`, `src/config/types/realm_conversion.rs`, `src/rbac/engine/lifecycle.rs`, `src/identity/engine/federation.rs`.
- **Docs:** configuration reference, concepts, upgrade guide.
