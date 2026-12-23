## Why

An admin with fewer rights could give roles, permissions and group memberships to an admin who outranks them. Enough of them took the stronger admin over a token limit, and they got no more tokens. The same admin was already refused when they took something away.

## What Changes

- An admin does not change what somebody who outranks them holds: giving a role, a direct permission, an extra organization role or a group role follows the rule that taking one away already follows. The response is `403` and says that an administrator with `hearth.admin` has to make the change.
- An edit that only adds to a role is refused when it would take a holder who outranks the caller over a token limit.
- Adding a member to an organization through SCIM and giving a group a new slug follow the same rule.
- A role or permission that was taken out of `hearth.yaml` counts in full when a sub-admin gives it or builds on it, because it works again when it returns to the file.
- The sessions and OAuth consents of a user who outranks the caller are not listed for them.
- A reload of `hearth.yaml` that takes holders over a token limit logs how many, and which limit.
- The parent chain of a role in `hearth.yaml` is measured as the engine measures it, in every order of the file.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `rbac-admin-api`: the rule covers giving as well as taking, and reading sessions.
- `rbac-model`: the log line of a reload.

## Impact

- **Code:** `src/protocol/http/admin/`, `src/protocol/admin_auth.rs`, `src/rbac/`, `src/config/reconcile/rbac.rs`. No change to the stored format.
- **Integrators:** the routes that give roles, permissions and group memberships, `PATCH /admin/groups/{id}` with a new slug, the SCIM group writes, `GET /admin/users/{id}/sessions` and `GET /admin/users/{id}/consents`, can answer `403` for a caller without `hearth.admin`.
