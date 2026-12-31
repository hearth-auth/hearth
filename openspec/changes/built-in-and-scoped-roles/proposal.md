## Why

A role carries a `scope_kind` (`realm`, `organization` or `any`) and the configuration reference says that it limits where the role may be assigned. The server stored it and did not apply it. The built-in roles could be emptied or renamed like any other role, and a realm whose `realm.admin` role is empty has no administrator left. Members and invitations of an organization could be managed in the console only.

## What Changes

- **BREAKING:** an assignment that does not fit the role's `scope_kind` is refused, in the REST API, the console, imports of users and `hearth.yaml`. Assignments that exist already stay as they are.
- **BREAKING:** a built-in role keeps its name, its scope, the permissions and the parents it was made with. Adding to it stays possible.
- Creating and updating a role over HTTP takes `scope_kind`.
- A role is assigned only to a user who exists, and only an existing user or group joins a group.
- REST routes for the members and the invitations of an organization.
- Every error of the admin API is JSON.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `rbac-model`: where a role may be assigned.
- `rbac-admin-api`: built-in roles, subjects that must exist, organization members and invitations, the form of errors.

## Impact

- **Code:** `src/rbac/engine/`, `src/protocol/http/admin/`, `src/protocol/web/admin/`. No change to the stored format.
- **Operators:** a script that assigns a realm role for one organization gets `400`. Give the role `scope_kind: any`, or use a role that is made for organizations.
