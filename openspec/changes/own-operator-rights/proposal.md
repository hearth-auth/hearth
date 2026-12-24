## Why

The last administrator of a server could delete or disable their own account, or take their own admin rights away. After that nobody could sign in to the admin console. The button "Revoke" in the console removed one role and looked successful when the user kept the rights through a group, another role or a direct permission, and the table of administrators did not show such users.

## What Changes

- An operator, an administrator in the system realm, cannot delete or disable their own account or take away their own `hearth.admin`. Another operator has to do it. The admin API and SCIM answer `409`, the console shows the reason.
- When two operators remove each other at the same moment, also over two nodes of a cluster, one of them stays. The other request is refused.
- The limits on the size of a token no longer decide who may use the console. An operator in more than 50 groups, for example, got `403` on every page and could not undo it.
- The console lists everybody who holds `hearth.admin` in the realm, however they got it.
- "Revoke" and the check box "Admin role" change nothing while the user also gets the rights from somewhere else. The console names each group, role or direct permission to take away first.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `rbac-admin-api`: an operator keeps their own rights, and the console shows who holds `hearth.admin`.

## Impact

- **Code:** `src/rbac/engine/`, `src/protocol/admin_auth.rs`, `src/protocol/http/admin/users.rs`, `src/protocol/web/admin/`. One new row in the system realm, which every removal there changes. A node of an older version does not use it: the promise about the same moment starts when every node runs the new version.
- **Operators:** to remove your own operator account, let another operator do it.
