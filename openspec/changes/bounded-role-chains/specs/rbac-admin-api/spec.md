## MODIFIED Requirements

### Requirement: Sub-admins cannot demote a user who outranks them
A sub-admin MUST NOT demote, modify or sign out a user who holds an admin-grade permission (`hearth.admin`, `hearth.users.admin`, `hearth.clients.admin`, `hearth.realm.admin`, `hearth.agents.admin`) that the sub-admin lacks. The user's permissions SHALL count at realm level and in each of the user's organizations. Organization-scoped permissions SHALL count for every organization the user belongs to and for every organization named by one of the user's organization-scoped role assignments (direct or through a group) or direct grants. Operations that affect several users SHALL apply the check to each of them. The check SHALL cover:

- role unassignment, permission revocation, extra-role removal, group-member removal and group deletion;
- adding a member to a group, for the user, or for every user the added group holds at any depth;
- organization member removal (SCIM `PUT`/`PATCH /Groups`) and organization deletion (`DELETE /admin/organizations/{id}`, SCIM `DELETE /Groups`), for every affected member;
- a role update or deletion (`PATCH`/`DELETE /admin/roles/{id}`) that removes an admin permission from the role's transitive set, including a rename, for every holder of the role or of a role inheriting from it: directly, through a group, or as an extra organization role.

A caller holding `hearth.admin` SHALL bypass the check. The web console SHALL admit only `hearth.admin`. `hearth.yaml` reconciliation is operator-authoritative and SHALL be exempt.

#### Scenario: A user-admin removes a realm-admin's role
- **WHEN** a caller holding only `hearth.users.admin` unassigns a role from a user who holds `hearth.realm.admin`
- **THEN** the response is `403` and the assignment remains

#### Scenario: An organization-scoped admin permission counts
- **WHEN** a user holds `hearth.clients.admin` through an organization-scoped assignment and a sub-admin without it deletes that organization
- **THEN** the deletion is refused

#### Scenario: A sub-admin adds somebody who outranks them to a group
- **WHEN** a caller holding only `hearth.realm.admin` adds to a group a user who holds `hearth.admin`, or a group that holds such a user at any depth
- **THEN** the response is `403` and the group's members stay as they were
