## Why

A write could make a chain of parent roles or nested groups that is deeper than resolution allows. Every holder at the lower end then got no tokens. An admin with fewer rights could also reach the limits of a stronger admin's token by adding them to groups.

## What Changes

- A write that would make a chain of roles or groups too deep is refused, through the API and from `hearth.yaml`. A chain that is already too deep can still be changed, as long as it does not grow.
- An admin cannot add to a group somebody who holds an admin permission the admin lacks, directly or through a nested group. The response is `403`.
- Lists of roles, role holders and group members return every entry once when they are read page by page.
- The console offers every role of a realm, and says how many members of a large group it does not show.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `rbac-model`: when a parent or a nested group is refused.
- `rbac-admin-api`: who may be added to a group.

## Impact

- **Code:** `src/rbac/engine/`, `src/config/reconcile/rbac.rs`, `src/protocol/http/admin/groups.rs`, `src/protocol/web/admin/`. No change to the stored format.
- **Integrators:** `PATCH /admin/roles/{id}` and `POST /admin/groups/{id}/members` can answer `413`; the second also `403`.
