## MODIFIED Requirements

### Requirement: Sub-admin grants never exceed the caller
A sub-admin, a caller that holds realm-scoped admin permissions but not `hearth.admin`, SHALL grant only permissions held in its own token's `permissions` claim. A sub-admin SHALL create or update only roles whose permission sets are subsets of its own permissions. A grant or a role definition that carries a permission the caller does not hold SHALL be refused with `403 Forbidden`. A role SHALL count with every permission on its record and on the records of its parents, archived ones included, because they work again when they return to `hearth.yaml`. A caller that holds `hearth.admin` SHALL bypass this check. The ceiling SHALL apply to:

- `POST /admin/roles` and `PATCH /admin/roles/{id}`: the role's permission set MUST be a subset of the caller's permissions;
- `POST /admin/users/{id}/permissions`: the granted permission MUST be held by the caller;
- `POST /admin/organizations/{id}/members/{user_id}/roles` (an extra organization role): the role's permissions MUST be a subset of the caller's permissions, and the user MUST be a member of the organization (otherwise `409` with `not_a_member`).

#### Scenario: Indirect self-escalation
- **WHEN** a sub-admin holding `docs.edit` creates a role that contains `billing.admin`
- **THEN** the response is `403` and no role is created

#### Scenario: A superuser defines any role
- **WHEN** a caller holding `hearth.admin` creates a role that contains `billing.admin`
- **THEN** the role is created

#### Scenario: An extra organization role for a non-member
- **WHEN** an admin posts an extra organization role for a user who is not a member of that organization
- **THEN** the response is `409` with `not_a_member`, and no role is added

#### Scenario: A role taken out of `hearth.yaml`
- **WHEN** a role that holds `payments.refund`, or that permission, is taken out of `hearth.yaml`, and a sub-admin without `payments.refund` makes the role the parent of another role or gives it to a member as an extra organization role
- **THEN** the response is `403`, and when the role returns to `hearth.yaml` the sub-admin holds nothing new

### Requirement: Sub-admins cannot demote a user who outranks them
A sub-admin MUST NOT change what a user holds in the ways listed below, modify the user, or read or end the user's sessions or OAuth consents, when the user holds an admin-grade permission (`hearth.admin`, `hearth.users.admin`, `hearth.clients.admin`, `hearth.realm.admin`, `hearth.agents.admin`) that the sub-admin lacks. The user's permissions SHALL count at realm level and in each of the user's organizations. Organization-scoped permissions SHALL count for every organization the user belongs to and for every organization named by one of the user's organization-scoped role assignments (direct or through a group) or direct grants. Operations that affect several users SHALL apply the check to each of them. The check SHALL cover:

- role unassignment, permission revocation, extra-role removal, group-member removal and group deletion;
- giving a role, a direct permission or an extra organization role to the user, giving a role to a group, for every user the group holds at any depth, and adding a member to a group, for the user, or for every user the added group holds at any depth;
- listing and revoking the user's sessions and OAuth consents;
- adding, changing or removing a member of an organization (`/admin/organizations/{id}/members`, SCIM `POST`/`PUT`/`PATCH /Groups`) and organization deletion (`DELETE /admin/organizations/{id}`, SCIM `DELETE /Groups`), for every affected member;
- a new slug for a group (`PATCH /admin/groups/{id}`), for every user the group holds at any depth;
- a role update or deletion (`PATCH`/`DELETE /admin/roles/{id}`) that removes an admin permission from the role's transitive set, including a rename, for every holder of the role or of a role inheriting from it: directly, through a group, or as an extra organization role;
- a role update that adds permissions or parent roles and removes no admin permission, for every such holder whom the added ones would take over a token limit (100 permissions, 50 roles). An update that keeps every such holder within the limits SHALL be accepted.

A role that holds no admin permission is shared property: a sub-admin that manages roles MAY take permissions from it or delete it while a user who outranks them holds it.

The check and the write that begins the change SHALL be one step, on every node of a cluster: when, before that write, an affected user gains an admin permission or a user who outranks the caller comes to be affected, Hearth SHALL check again and answer as if that had happened before the request. A change that affects several users in turn (`POST /admin/users/bulk`) SHALL be one step per user, and the result of a user who came to outrank the caller SHALL say that the user was not changed. When the rights in the realm change during each of 16 attempts, the response SHALL be `503` and nothing is changed.

A refusal of a change that gives something SHALL say that an administrator with `hearth.admin` has to make it, and SHALL NOT name what the user holds.

A caller holding `hearth.admin` SHALL bypass the check. The web console SHALL admit only `hearth.admin`. `hearth.yaml` reconciliation is operator-authoritative and SHALL be exempt.

#### Scenario: A user-admin removes a realm-admin's role
- **WHEN** a caller holding only `hearth.users.admin` unassigns a role from a user who holds `hearth.realm.admin`
- **THEN** the response is `403` and the assignment remains

#### Scenario: Somebody becomes a full admin during the request
- **WHEN** a sub-admin's change to a user has passed the check, and the user is given `hearth.admin`, on any node, before the change is written
- **THEN** the response is `403` and nothing is changed

#### Scenario: A full admin joins a group that is being deleted
- **WHEN** a sub-admin deletes a group, and a user who holds `hearth.admin` is added to it after the check and before the deletion begins
- **THEN** the response is `403` and the group and its members stay

#### Scenario: Somebody else becomes a full admin during the request
- **WHEN** a sub-admin changes a user, and a user whom the change does not affect is given `hearth.admin` meanwhile
- **THEN** the change is made

#### Scenario: An organization-scoped admin permission counts
- **WHEN** a user holds `hearth.clients.admin` through an organization-scoped assignment and a sub-admin without it deletes that organization
- **THEN** the deletion is refused

#### Scenario: A sub-admin adds somebody who outranks them to a group
- **WHEN** a caller holding only `hearth.realm.admin` adds to a group a user who holds `hearth.admin`, or a group that holds such a user at any depth
- **THEN** the response is `403` and the group's members stay as they were

#### Scenario: A sub-admin gives an ordinary role to somebody who outranks them
- **WHEN** a caller holding only `hearth.realm.admin` gives a role without permissions to a user who holds `hearth.admin`, directly, for an organization, or through a group the user is in at any depth
- **THEN** the response is `403`, it says that an administrator with `hearth.admin` has to make the change, and nothing is assigned

#### Scenario: A role edit would take a stronger holder over a token limit
- **WHEN** a caller holding only `hearth.realm.admin` gives 50 parents to a role that a user with `hearth.admin` holds, directly, through a group or as an extra organization role
- **THEN** the response is `403`, and the user still gets tokens

#### Scenario: A role edit that stays within the limits
- **WHEN** the same caller gives five parents to that role
- **THEN** the edit is accepted

#### Scenario: A sub-admin empties a shared role
- **WHEN** a caller holding only `hearth.realm.admin` removes the permissions of a role without admin permissions that a user with `hearth.admin` holds
- **THEN** the edit is accepted

#### Scenario: SCIM adds somebody who outranks the caller
- **WHEN** a caller holding only `hearth.realm.admin`, or the SCIM provisioning token, creates or changes a SCIM group so that a user who holds `hearth.admin` becomes a member
- **THEN** the response is `403` and nothing is written

#### Scenario: A new slug for a group with a stronger member
- **WHEN** a caller holding only `hearth.realm.admin` changes the slug of a group that holds a user with `hearth.admin` at any depth
- **THEN** the response is `403`; a new name with the same slug is accepted
