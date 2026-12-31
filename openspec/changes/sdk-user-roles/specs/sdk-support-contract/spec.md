## ADDED Requirements

### Requirement: Admin roles of a user
The `AdminClient` of the TypeScript, Python and Go SDKs SHALL list the roles of a user, give a role and take it away, under these names:

| HTTP | TypeScript | Go | Python |
|---|---|---|---|
| `GET /admin/users/{id}/roles` | `listUserRoles` | `ListUserRoles` | `list_user_roles` |
| `POST /admin/users/{id}/roles` | `assignUserRole` | `AssignUserRole` | `assign_user_role` |
| `DELETE /admin/assignments/{id}` | `unassignRole` | `UnassignRole` | `unassign_role` |

The assign call takes the role's id, and an organization's id when the role holds only inside that organization. It returns the assignment, whose `id` the unassign call takes. A role with permissions that the caller does not hold is a `403`, which the SDK surfaces as its typed HTTP error.

A role can be assigned only where its scope kind allows. So the calls that create and change a role SHALL take the scope kind (`realm`, `organization` or `any`), and a role SHALL show it.

#### Scenario: Give a role and take it away
- **WHEN** an application assigns a role to a user, lists the user's roles, and unassigns the assignment that the first call returned
- **THEN** the list holds that role, and a second list does not

#### Scenario: Role inside one organization
- **WHEN** an application creates a role with the scope kind `organization`, and assigns it with an organization's id
- **THEN** the returned assignment has the scope `org` and names that organization
