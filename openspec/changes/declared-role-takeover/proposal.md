## Why

A role in `hearth.yaml` took over a role with the same name that somebody had made by hand. Everybody who held that role then had the rights of the file.

## What Changes

- **BREAKING** A declared role takes over a role made by hand only when both grant the same permissions and have the same scope kind. Otherwise Hearth does not apply the role and names it as a failure. The server runs with the role that is stored.
- A declared role whose parent, and a seed user whose role, is declared in the same file waits until that role is applied. Otherwise it is a named failure too.
- A role that left the file and was then changed by hand counts as made by hand.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `rbac-model`: when a declared role takes over an existing one.

## Impact

- **Code:** `src/rbac/engine/`, `src/config/reconcile/rbac.rs`. No change to the stored format.
- **Operators:** after a start or a reload the file can count as not applied because of a role that was made by hand before the file declared it. Roles that the file already manages are not affected, also after an upgrade.
