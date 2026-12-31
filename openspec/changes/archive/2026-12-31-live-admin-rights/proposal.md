## Why

The admin API took the caller's rights from the access token alone. An administrator who lost the admin role kept access until the token ended: 15 minutes by default, 60 minutes at most.

## What Changes

- Each admin call also reads what the caller holds at that moment. A right counts only when the token carries it and the caller still holds it in the whole realm. So admin access ends with the next call after the role is gone, however it was lost: taken from the user or from a group, the user left the group, a direct permission was revoked, or a role was changed or deleted.
- A token never gains a right this way. A right the caller got after the token was issued counts from the next token on.
- When Hearth cannot read the caller's rights, it refuses the call with `503`.
- The user stays signed in, also in other apps. The web console already read the rights live.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `rbac-admin-api`: admin calls count only rights the caller still holds.
- `rbac-model`: the rule that a permission change waits for the next token does not hold for Hearth's own admin access.

## Impact

- **Code:** `src/protocol/admin_auth.rs` (`realm_wide_permissions`) and its three callers in `src/protocol/http/`. One lookup in the RBAC cache for each admin call. The hot path does not change.
- **API:** the admin API, SCIM with an admin token, client registration with an admin token, and the decisions of an agent administrator answer `403` (approvals: as for any other user) after the role is gone, and `503` when the rights cannot be read.
- **Cluster:** a node refuses the old token as soon as it has applied the change.
