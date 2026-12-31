# rbac-admin-api Specification

## Purpose
The admin HTTP API for permissions, roles, groups and assignments, its authorization, and the bootstrap seed data of a realm.
## Requirements
### Requirement: RBAC admin endpoints require an admin permission
Every RBAC admin endpoint SHALL require, in the caller's access token, either the endpoint's sub-admin permission or `hearth.admin`. The role, group, membership, assignment, role-member and direct-permission endpoints SHALL require `hearth.realm.admin`. `GET /admin/groups/{id}` and `GET /admin/groups/{id}/members` SHALL also accept `hearth.users.admin`. `GET /admin/users/{user_id}/effective-permissions` SHALL require `hearth.users.admin`. A caller without the required permission SHALL receive `403` with `{"error": "forbidden", "error_description": "<permission> or hearth.admin permission required"}` and no data.

#### Scenario: A non-admin calls an admin endpoint
- **WHEN** a user whose token lacks the required admin permission calls `GET /admin/roles`
- **THEN** the response is `403`
- **AND** the body discloses no role data

#### Scenario: A realm sub-admin manages roles
- **WHEN** a caller whose token holds `hearth.realm.admin` but not `hearth.admin` calls `GET /admin/roles`
- **THEN** the realm's roles are returned

#### Scenario: A user sub-admin reads a group
- **WHEN** a caller holding only `hearth.users.admin` calls `GET /admin/groups/{id}/members`
- **THEN** the members are returned
- **AND** the same caller gets `403` from `POST /admin/groups`

### Requirement: Every RBAC endpoint has a realm context
Every RBAC endpoint SHALL take its realm from the `X-Realm-ID` header. A request to an `/admin/*` route without `X-Realm-ID` SHALL be answered `400` with `{"error": "missing X-Realm-ID header"}`, before any authentication result. The one exception is `POST /admin/backup` with a backup token (`abuse-prevention`, "Backup-only token"); a build with the feature `dev-endpoints` also serves `POST /admin/bootstrap` without the header. An unknown path answers `404` and an unknown method `405`, with or without the header. The bearer token SHALL belong to the realm the header names.

#### Scenario: An admin call without the header
- **WHEN** an admin calls `GET /admin/roles` with a valid token and no `X-Realm-ID`
- **THEN** the response is `400` with `missing X-Realm-ID header`

#### Scenario: An admin targets another realm
- **WHEN** an admin manages a realm other than the one its token was issued in
- **THEN** the request names the target realm in `X-Realm-ID`, and Hearth acts only on that realm

### Requirement: Role endpoints
Hearth SHALL serve role administration over HTTP:

| Method and path | Effect |
|-----------------|--------|
| `GET /admin/roles?cursor=...&limit=...` | List the realm's roles, cursor-paginated. |
| `POST /admin/roles` | Create a role from `name`, `description`, `permissions`, `parent_roles` and `scope_kind`. |
| `GET /admin/roles/{id}` | Fetch a role. |
| `PATCH /admin/roles/{id}` | Update the name, description, permissions, parents or `scope_kind`. |
| `DELETE /admin/roles/{id}` | Delete a role. |

#### Scenario: Create a role
- **WHEN** an admin posts `{ "name": "docs.editor", "description": "Edit docs.", "permissions": ["docs.view", "docs.edit"], "parent_roles": ["role_<uuid of docs.viewer>"] }` to `POST /admin/roles`
- **THEN** the role is created in the caller's realm

#### Scenario: Paginate roles
- **WHEN** an admin lists roles with a `limit` smaller than the number of roles
- **THEN** the response holds one page and a cursor for the next

### Requirement: A role in use is not deleted without cascade
`DELETE /admin/roles/{id}` SHALL fail with `409` `role_in_use` while the role has assignments (user or group, realm- or organization-scoped), is a parent of another role, or is held as an extra organization role. With `?cascade=true`, Hearth SHALL remove the assignments, the parent links and the extra organization-role rows in the same atomic batch as the role. The web console SHALL always cascade. The demotion ceiling SHALL cover everything a cascade removes.

#### Scenario: Delete an assigned role
- **WHEN** an admin deletes a role that is assigned to a user, without `cascade`
- **THEN** the response is `409` with `role_in_use`, and the role still exists

#### Scenario: Cascade delete
- **WHEN** an admin deletes the same role with `?cascade=true`
- **THEN** the role, its assignments and its parent links are removed together

### Requirement: Group endpoints
Hearth SHALL serve group administration over HTTP:

| Method and path | Effect |
|-----------------|--------|
| `GET /admin/groups?cursor=...&limit=...` | List the realm's groups, cursor-paginated. |
| `POST /admin/groups` | Create a group from `name`, `slug` and `description`. |
| `GET /admin/groups/{id}` | Fetch a group. |
| `PATCH /admin/groups/{id}` | Update the group's fields. |
| `DELETE /admin/groups/{id}` | Delete the group, cascading its memberships and its role assignments. |

A role name SHALL be unique in its realm. A group slug SHALL be URL-safe and unique in its realm.

#### Scenario: Create a group
- **WHEN** an admin posts `{ "name": "Engineering Leads", "slug": "leads", "description": "..." }` to `POST /admin/groups`
- **THEN** the group is created in the caller's realm

#### Scenario: A duplicate slug
- **WHEN** an admin creates a second group with slug `leads` in the same realm
- **THEN** the request is refused as a conflict

#### Scenario: Delete a group
- **WHEN** an admin deletes a group that has members and role assignments
- **THEN** its memberships and its assignments are removed with it

### Requirement: Group membership endpoints
Hearth SHALL serve group membership over HTTP:

| Method and path | Effect |
|-----------------|--------|
| `GET /admin/groups/{id}/members?cursor=...&limit=...` | List members: users and nested groups. |
| `POST /admin/groups/{id}/members` | Add a member. The body is `{"type": "user", "id": "<user uuid>"}` or `{"type": "group", "id": "<group uuid>"}`. The endpoint SHALL also accept the `user_` and `group_` prefixed forms that earlier releases returned. |
| `DELETE /admin/groups/{id}/members/{member_id}?type=user` or `?type=group` | Remove a member. Without `type`, the member is a user. |

#### Scenario: Nest a group
- **WHEN** an admin posts `{"type": "group", "id": "group_..."}` to another group's members
- **THEN** the listed members of the outer group include the nested group

#### Scenario: Remove a nested group
- **WHEN** an admin sends `DELETE /admin/groups/{id}/members/{member_id}?type=group` for a nested group
- **THEN** the nested group is no longer a member

#### Scenario: Remove a user without a type
- **WHEN** an admin sends `DELETE /admin/groups/{id}/members/{member_id}` with no `type`
- **THEN** `member_id` is read as a user, and that user is removed

### Requirement: Role assignment endpoints
Hearth SHALL serve role assignment over HTTP:

| Method and path | Effect |
|-----------------|--------|
| `POST /admin/users/{user_id}/roles` | Assign a role to a user. |
| `GET /admin/users/{user_id}/roles` | List the user's assignments. |
| `POST /admin/groups/{group_id}/roles` | Assign a role to a group, with the same body as the user variant. |
| `DELETE /admin/assignments/{assignment_id}` | Remove an assignment, whether its subject is a user or a group. |
| `GET /admin/roles/{role_id}/members?cursor=...&limit=...` | List the subjects (users and groups) assigned the role. |

The assignment body SHALL be `{ "role_id": "role_..." }` for a realm-scoped assignment, or `{ "role_id": "role_...", "org_id": "<org_uuid>" }` for an organization-scoped one. A successful assignment SHALL answer `201`. An assignment that does not fit the role's `scope_kind` SHALL be refused with `400`. A body with any other field SHALL be refused with `422`, and no assignment SHALL be created.

#### Scenario: An organization-scoped assignment
- **WHEN** an admin posts `{ "role_id": "role_...", "org_id": "<org_uuid>" }` to `POST /admin/users/{user_id}/roles`, for a role of kind `organization` or `any`
- **THEN** the response is `201`
- **AND** the assignment applies only to tokens issued with that organization as `oid`

#### Scenario: Remove a group's assignment
- **WHEN** an admin sends `DELETE /admin/assignments/{assignment_id}` for an assignment whose subject is a group
- **THEN** the assignment is removed

#### Scenario: Who holds a role
- **WHEN** an admin calls `GET /admin/roles/{role_id}/members` for a role assigned to one user and one group
- **THEN** both subjects are listed

#### Scenario: An unknown body field is refused
- **WHEN** an admin posts `{ "role_id": "role_...", "scope": { "type": "org", "org_id": "org_..." } }` to `POST /admin/users/{user_id}/roles` or `POST /admin/groups/{group_id}/roles`
- **THEN** the response is `422`
- **AND** no assignment is created, realm-scoped or otherwise

### Requirement: Effective-permissions debug endpoint
`GET /admin/users/{user_id}/effective-permissions?org_id=...&scope=...` SHALL resolve and return what the user would receive in a token issued with those parameters to a first-party application. An empty `scope` SHALL narrow nothing. Scopes that the token endpoint would refuse for a first-party application SHALL get `400` with `invalid_scope`. It is a support and debug aid.

#### Scenario: Preview an organization token
- **WHEN** an admin calls the endpoint with `org_id` naming an organization where the user holds an organization-scoped role
- **THEN** the response includes that role's permissions

#### Scenario: Regression — the preview matches the issued token
- **WHEN** the realm registers the scope `docs:read` with `docs.view`, the user holds `docs.view` and `docs.delete`, and an admin calls the endpoint with `scope=openid docs:read`
- **THEN** the returned `permissions` are `["docs.view"]`, the same set a token granted `openid docs:read` carries

#### Scenario: A scope nobody registered
- **WHEN** an admin calls the endpoint with `scope=nobody:knows`
- **THEN** the response is `400` with `invalid_scope`

### Requirement: Live permissions of the bearer token
`GET /v1/me/permissions` SHALL return the freshly resolved roles, groups and permissions of the bearer token: the token's live authority, not the user's. A third-party client's token SHALL read only what the claim profile releases to that client (by default no roles and no groups, and no permissions other than the tool permissions that the user agreed to). A scoped or delegated token SHALL read no more than it carries. An optional `scope` query parameter SHALL narrow the result further. The organization context SHALL be the token's `oid`; a token without `oid` resolves realm-scoped assignments only. An `org_id` query parameter that names an organization the user is not a member of SHALL be refused with `403`. A suspended or archived organization SHALL grant nothing. The request SHALL carry `Authorization: Bearer <access_token>` (for a DPoP-bound token `Authorization: DPoP <access_token>` and a proof) and `X-Realm-ID: <realm_uuid>`. The `200` response SHALL hold `roles`, `groups`, `permissions` and `scope`. A missing, invalid or expired token, a token that is not a user's token, and a token whose realm does not match `X-Realm-ID` SHALL get `401`. A missing `X-Realm-ID` SHALL get `400`.

#### Scenario: The endpoint matches the latest token
- **WHEN** a first-party user token issued without an organization context is used on `GET /v1/me/permissions` with no role change since issuance
- **THEN** the returned `permissions` equal the token's `permissions` claim

#### Scenario: No token
- **WHEN** the request has no `Authorization` header
- **THEN** the response is `401`

#### Scenario: A token from another realm
- **WHEN** a token issued in realm A is sent with `X-Realm-ID` naming realm B
- **THEN** the response is `401`

#### Scenario: The organization comes from the token
- **WHEN** a user holds a role scoped to organization O and calls the endpoint with a token whose `oid` is O
- **THEN** the response includes that role's permissions
- **AND** the same call with a token that has no `oid` does not include them

#### Scenario: A caller-chosen organization is refused
- **WHEN** a user who is not a member of organization O, but holds a role assignment scoped to O, calls `GET /v1/me/permissions?org_id=<O>`
- **THEN** the response is `403`
- **AND** no permission of that role is returned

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

### Requirement: Multi-user ceiling checks are bounded and fail closed
A ceiling check that affects several users SHALL resolve only the affected users who are among the realm's admin holders. An admin holder is every user reachable from a role whose transitive permissions include an admin-grade permission (by direct or group assignment at any scope, or as an extra organization role), plus every direct grantee of an admin-grade permission. Other affected users hold no admin permission and SHALL pass without resolution. The check SHALL fail closed with `503` past 100 000 affected users, 10 000 admin holders, or 50 000 permission resolutions.

#### Scenario: A group too large to check
- **WHEN** a sub-admin deletes a group whose transitive membership exceeds 100 000 users
- **THEN** the response is `503` and the group remains

### Requirement: RBAC errors use the shared envelope
Every RBAC endpoint SHALL return errors as a JSON object with `error`, and with `error_description` where `error` alone does not say what is wrong. Extra fields MAY include `limit`, `limit_value`, `actual_value` and `remediation` for size errors, and `entity` and `path` for cycle errors.

#### Scenario: A cycle error
- **WHEN** an admin's role update would create a parent cycle
- **THEN** the response body carries `error` and `error_description`

### Requirement: Seed permissions
Every fresh realm SHALL have these permissions registered:

| Permission | Meaning |
|------------|---------|
| `hearth.admin` | Realm-level admin authority. Reserved; granted only through seed roles. |
| `hearth.users.admin` | Manage users, credentials, sessions and consents; sub-admin delegation for user management. |
| `hearth.clients.admin` | Manage OAuth clients and application registrations; sub-admin delegation for application management. |
| `hearth.realm.admin` | Manage realm settings, roles, groups, webhooks and audit logs; sub-admin delegation for realm configuration. |
| `hearth.agents.admin` | Manage agents, their logins and their lifecycle. |
| `hearth.export` | Export and restore realm data; required in addition to an admin permission on every data-export and backup-restore endpoint. |
| `realm.read`, `realm.write`, `realm.admin` | Realm configuration read and write. |
| `org.read`, `org.write`, `org.admin`, `org.billing` | Organization-scoped administration. |
| `user.read`, `user.write`, `user.impersonate` | User administration. |

Operators extend this set through config or the admin API.

#### Scenario: A new realm's permission registry
- **WHEN** a realm is created
- **THEN** each permission in the table is registered in it

### Requirement: Seed roles
On realm creation Hearth SHALL write these roles:

| Role | Own permissions | Parent | Effective permissions | Notes |
|------|-----------------|--------|-----------------------|-------|
| `realm.admin` | every seed permission: `hearth.admin`, `hearth.users.admin`, `hearth.clients.admin`, `hearth.realm.admin`, `hearth.agents.admin`, `hearth.export`, `realm.read`, `realm.write`, `realm.admin`, `org.read`, `org.write`, `org.admin`, `org.billing`, `user.read`, `user.write`, `user.impersonate` | — | the same | Full realm admin. Realm-scoped. |
| `realm.member` | none | — | none | Application-customizable. Hearth never assigns it automatically. Realm-scoped. |
| `hearth.users.admin` | `hearth.users.admin` | — | the same | Sub-admin for users, credentials, sessions and consents. Realm-scoped. |
| `hearth.clients.admin` | `hearth.clients.admin` | — | the same | Sub-admin for OAuth clients and application registrations. Realm-scoped. |
| `hearth.realm.admin` | `hearth.realm.admin` | — | the same | Sub-admin for realm settings, roles, groups, webhooks and audit logs. Realm-scoped. |
| `hearth.agents.admin` | `hearth.agents.admin` | — | the same | Sub-admin for agent identities and credentials. Realm-scoped. |
| `org.member` | `org.read` | — | `org.read` | Organization-scoped: one organization per assignment. |
| `org.admin` | `org.write`, `org.admin` | `org.member` | `org.read`, `org.write`, `org.admin` | Organization-scoped: one organization per assignment. |
| `org.owner` | `org.billing` | `org.admin` | `org.read`, `org.write`, `org.admin`, `org.billing` | Organization-scoped: one organization per assignment. |

The parent links SHALL be explicit in the seed data, so operators can see the full chain. Seeding SHALL be idempotent: re-running it on a realm that already holds seed state adds nothing and changes nothing, except that it restores a seed role's assignment scope (realm or organization) when that has drifted, and gives a seed role that an earlier `hearth.yaml` had taken over its built-in permissions, parents and active state back. Operators assign one of the `hearth.*.admin` roles instead of `realm.admin` to limit a service account or an operator to the endpoints it needs.

#### Scenario: Seeding twice
- **WHEN** the seed runs again on a realm that already has its seed roles
- **THEN** no role, permission or scope is duplicated or changed

#### Scenario: The organization role chain
- **WHEN** a user is assigned `org.owner` in an organization
- **THEN** the user resolves `org.read`, `org.write`, `org.admin` and `org.billing` in that organization

### Requirement: Default scope-to-permission mapping
Every fresh realm SHALL map OAuth scopes to permissions as follows:

| OAuth scope | Permissions admitted |
|-------------|----------------------|
| `openid` | no permission filter; identifier only |
| `profile` | no permission filter |
| `email` | no permission filter |
| `admin` | exactly `hearth.admin`, `realm.read`, `realm.write`, `realm.admin`, `user.read`, `user.write`, `user.impersonate` |
| `org` | exactly `org.read`, `org.write`, `org.admin`, `org.billing` |
| any other value | operator-defined in realm config |

A mapping SHALL be an exact list of permissions. `admin` does not admit the other `hearth.*` sub-admin permissions.

#### Scenario: The `admin` scope excludes sub-admin permissions
- **WHEN** a user holding `hearth.admin` and `hearth.users.admin` requests a token with `scope=admin`
- **THEN** the token's permissions include `hearth.admin` and not `hearth.users.admin`

#### Scenario: The `org` scope
- **WHEN** a user holding `org.read` and `docs.view` requests a token with `scope=org`
- **THEN** the token's permissions are `["org.read"]`

### Requirement: The first user of a realm becomes its admin
When the first user is created in a fresh realm, through onboarding, admin bootstrap or the migration importer, Hearth SHALL create a realm-scoped `realm.admin` assignment for that user. Later users SHALL get no default assignment; application flows such as invitation acceptance and self-registration decide their roles.

#### Scenario: First and second users
- **WHEN** two users are created in a fresh realm
- **THEN** the first holds `realm.admin` and the second holds no role assignment

### Requirement: Declarative RBAC configuration
Operators MAY declare roles, permissions, groups and scope mappings in realm YAML. Hearth SHALL reconcile the declaration at startup: a declared role or group is created when missing and updated when it has drifted, idempotently. A YAML-managed entity MUST NOT be edited through the admin API; the admin API SHALL refuse a mutation of one with a clear error that names the YAML source of truth.

#### Scenario: A declared role drifted
- **WHEN** a role in `hearth.yaml` differs from the stored role at startup
- **THEN** the stored role is updated to match the YAML

#### Scenario: An admin edits a YAML-managed role
- **WHEN** an admin sends `PATCH /admin/roles/{id}` for a role declared in `hearth.yaml`
- **THEN** the request is refused with an error that points to `hearth.yaml`

#### Scenario: A YAML-managed role cannot be deleted at runtime
- **WHEN** an admin sends `DELETE /admin/roles/{id}?cascade=true` for a role declared in `hearth.yaml`
- **THEN** the request is refused with an error that points to `hearth.yaml`
- **AND** the role and its assignments remain

#### Scenario: A YAML-managed group cannot be changed at runtime
- **WHEN** an admin updates or deletes, through the admin API or the console, a group declared in `hearth.yaml`
- **THEN** the request is refused with an error that points to `hearth.yaml`
- **AND** the group and its members remain

### Requirement: First-party apps need a full admin
Only a caller with `hearth.admin` SHALL create an OAuth client with `trust_level` `first_party`, change a client's `trust_level` to `first_party`, or change, delete or regenerate the secret of a client that is `first_party`. Any other caller SHALL get `403`, and nothing SHALL change. `hearth.clients.admin` SHALL be enough for the same operations on `third_party` clients, and to list and read every client.

#### Scenario: Registering a first-party app as a clients admin
- **WHEN** a caller with `hearth.clients.admin` only posts a client with `trust_level` `first_party` to `POST /admin/applications` or `POST /clients`
- **THEN** the response is `403` and no client is created

#### Scenario: Making an app first-party as a clients admin
- **WHEN** that caller sends `PATCH /admin/applications/{id}` with `trust_level` `first_party` for a third-party client
- **THEN** the response is `403` and the client stays third-party

#### Scenario: Changing a first-party app as a clients admin
- **WHEN** that caller changes the redirect URIs of a first-party client, regenerates its secret or deletes it
- **THEN** the response is `403`, no secret is returned, and the client is unchanged

#### Scenario: Third-party apps
- **WHEN** that caller creates, changes or deletes a third-party client, or regenerates its secret
- **THEN** the operation succeeds

### Requirement: Admin permissions work in the whole realm
A permission in the `hearth.*` namespace SHALL authorize a request only when the caller holds it in the whole realm. Hearth SHALL ignore a `hearth.*` permission that the caller holds only in one organization, even when the token was issued for that organization. The same SHALL hold for every other permission the caller holds only in one organization: it does not count on these routes, for example when the caller hands out a role. The limit on how many permissions a token carries SHALL NOT refuse an admin request. This SHALL apply to the admin API, to SCIM requests with an admin token, and to dynamic client registration with an admin token.

Hearth SHALL refuse to assign a role whose transitive permissions include a `hearth.*` permission for one organization: to a user, to a group, or as an extra organization role. The REST API SHALL answer `400` with `invalid_request`, and no assignment SHALL be stored.

#### Scenario: An admin role held in one organization
- **WHEN** a user holds `hearth.users.admin` only in organization O and calls `GET /admin/users` with a token issued for O
- **THEN** the response is `403`

#### Scenario: A realm-wide role in an organization's token
- **WHEN** a user holds `hearth.clients.admin` in the whole realm and calls `GET /admin/applications` with a token issued for organization O
- **THEN** the applications are returned

#### Scenario: Assigning an admin role for one organization
- **WHEN** an admin posts `{ "role_id": "<hearth.users.admin>", "org_id": "<O>" }` to `POST /admin/users/{user_id}/roles`
- **THEN** the response is `400` with `invalid_request`
- **AND** no assignment is stored

### Requirement: A role's name decides nothing about who holds it
Renaming a role SHALL keep every holder of the role, including the members who hold it as an extra organization role, and SHALL list the role under its new name. A role that takes a name no other role has, by creation, by rename, from `hearth.yaml` or by a restore, SHALL NOT be conferred on anyone who held an earlier role of that name. The role and its extra organization roles SHALL change in one atomic write. Two roles SHALL NOT get one name, also when two cluster nodes take the role writes at the same moment.

#### Scenario: A renamed role
- **WHEN** a member holds the extra organization role `billing` and an admin renames `billing` to `finance`
- **THEN** the member's next token for that organization carries the same permissions
- **AND** `GET /admin/organizations/{id}/members/{user_id}/roles` lists `finance`

#### Scenario: Another role takes the old name
- **WHEN** an admin then gives another role the name `billing`
- **THEN** the member does not hold that role

### Requirement: An operator keeps their own admin rights
An operator is a user of the system realm who holds `hearth.admin`. A request that would delete the caller's own operator account, give it a status other than active, or take away what gives the caller `hearth.admin` in the system realm SHALL be refused, and nothing SHALL be written. This holds for each way to hold the permission: a role, a parent of a role, a group, a nested group, and a direct permission. A bulk request that names the caller SHALL be refused as a whole. For the account, the admin API SHALL answer `409` with `own_account`, and SCIM SHALL answer `409`. The admin API SHALL answer `403` with `system_realm_protected` to every change to a role, group, membership, assignment or direct permission in the system realm, whoever sends it. The console SHALL show that another administrator has to make the change. A change that leaves the caller `hearth.admin` in another way SHALL be accepted.

#### Scenario: The only operator deletes the own account
- **WHEN** an operator sends `DELETE /admin/users/{id}` with their own id in the system realm
- **THEN** the response is `409` with `own_account`, and the account stays

#### Scenario: SCIM
- **WHEN** an operator sends SCIM `DELETE` for their own account, or `PUT` or `PATCH` with `active` false
- **THEN** the response is `409`, and the account stays active

#### Scenario: The rights come from a group
- **WHEN** an operator who holds `hearth.admin` only through a group deletes that group in the console
- **THEN** the console refuses the change and the group stays

#### Scenario: Another operator
- **WHEN** an operator deletes the account of another operator
- **THEN** the account is deleted

### Requirement: Changes at the same moment leave an operator
The check that an operator stays and the write of a removal in the system realm SHALL be one step, also over two nodes of a cluster. This holds for a deleted or disabled account, a removed assignment, membership or direct permission, a deleted group or role, and a role that loses permissions. When another such change was written after the check, the server SHALL check again before it writes. A caller who is no longer an active operator SHALL NOT remove an operator: the admin API and SCIM SHALL answer `403`, and nothing SHALL be written. When the server cannot finish because other changes keep coming, it SHALL write nothing and the admin API and SCIM SHALL answer `409`. `POST /admin/users/bulk` SHALL answer `200` and name such a refusal in the result of that user.

#### Scenario: Two operators remove each other
- **WHEN** two operators send a request at the same moment that removes the other one, each to another node
- **THEN** one request succeeds and the other is refused
- **AND** one operator stays

#### Scenario: Two sources of the own rights
- **WHEN** an operator who holds `hearth.admin` from a role and from a group gives up both at the same moment in two requests
- **THEN** one request is refused and the operator keeps the rights

#### Scenario: Changes that do not touch each other
- **WHEN** two operators each remove another user at the same moment
- **THEN** both requests succeed

### Requirement: The token limits do not end console access
The console SHALL decide who holds `hearth.admin` without the limits on the number of permissions, roles and groups in a token: a console session carries no token. Access tokens keep these limits.

#### Scenario: An operator in 51 groups
- **WHEN** an operator who holds `hearth.admin` is in 51 groups
- **THEN** the console stays open to them, and they can leave a group there
- **AND** they get no access token until then

### Requirement: The console shows who holds `hearth.admin`
The table of administrators of a realm SHALL list every user who holds `hearth.admin` in the realm, whether through a role, a group or a direct permission. When an administrator revokes the admin role of a user who also gets `hearth.admin` from another role, a group or a direct permission, the console SHALL change nothing, SHALL write no audit event for a revoked role, and SHALL name each of these sources.

#### Scenario: Rights from a group
- **WHEN** an operator revokes the admin role of a user who is also in the group `admins` that holds `realm.admin`
- **THEN** nothing is changed, and the console says that the rights also come from the group `admins`

#### Scenario: The role is the only source
- **WHEN** an operator revokes the admin role of a user who holds `hearth.admin` only through that role
- **THEN** the role is removed and an audit event records it

### Requirement: An operator can be created on the host
`hearth admin create` SHALL create a new active account in the system realm that holds `hearth.admin`, and SHALL print to stdout one link that sets the password of the account and works once. It SHALL work whether or not other operators exist, and SHALL say when they do. It SHALL NOT change an existing account. The sign-in rules of the system realm, the second factor included, SHALL hold for the new account. The audit trail of the system realm SHALL record the account and its rights with the issuer `host CLI`. The link's token SHALL NOT be written to a log or to the audit trail.

The command SHALL refuse, and create no account, when another process holds the store, when the store is a cluster node's and `--sole-cluster-node` is not given, when the key-encryption key is missing or not the store's, when the role `realm.admin` of the system realm does not give `hearth.admin`, and when the store has no realm and no account in the system realm, because the setup page is the way in there. It SHALL refuse a folder that holds no store and leave that folder as it is.

When the command succeeds, the setup link of the first start SHALL NOT work any more, also after a restart. A server SHALL open the setup page at its start only when it has no realm and no account in the system realm, when `hearth migrate` filled a data directory that had neither, or when an earlier setup was not completed. With `onboarding.enabled: false` the setup page SHALL stay closed, also when the data directory holds a setup token.

#### Scenario: Nobody is left
- **WHEN** no account holds `hearth.admin` in the system realm and `hearth admin create --user ops@example.com` runs on the stopped server
- **THEN** the account exists, holds `hearth.admin`, and its password can be set once with the printed link

#### Scenario: The address is taken
- **WHEN** an account in the system realm already has the address
- **THEN** the command fails, names another address as the way out, and the account is unchanged

#### Scenario: The setup page was never used
- **WHEN** a server still has the setup link of its first start and `hearth admin create` succeeds
- **THEN** that link shows no setup page after the next start

#### Scenario: The folder holds no store
- **WHEN** the data directory is empty
- **THEN** the command fails and the data directory is still empty

#### Scenario: The server is running
- **WHEN** `hearth serve` holds the store
- **THEN** the command fails and says to stop the server

### Requirement: The check refuses what the server cannot run
`hearth config validate`, the start and the reload SHALL use the same check. It SHALL refuse a file in which one key is written twice in one block, a realm has both `applications` and `oauth_clients`, an identity provider has an unknown type or lacks a value that it needs, `server.bind_address` is not an IP address, `server.default_realm` is not a realm of the file, `security.dpop_nonce_secret` is neither `auto` nor a usable 32-byte key, `security.key_encryption_key` is not a usable 32-byte key, or `email.transport` is `mailcatcher` outside the development mode. It SHALL refuse the provider type `microsoft`, and an endpoint of Microsoft that serves every tenant. It SHALL refuse a provider with an empty `client_id` or an endpoint that is no `http` or `https` URL, a group without a name or with the slug of another group, and a seed user whose address, name, password or role Hearth would refuse.

A file that passes the check SHALL be one that an empty store takes completely. What only the stored data can refuse, such as a role of the same name that was made by hand, SHALL be reported as a failure of the start or reload.

#### Scenario: A file that applying would refuse
- **WHEN** a file declares a role with the name `a b` and a new realm
- **THEN** the check, the start and the reload refuse it, and the new realm is not created

#### Scenario: A realm is written twice
- **WHEN** a file holds two `acme` realms
- **THEN** the check fails and names the repeated entry

#### Scenario: Two names for the applications
- **WHEN** a realm has both `applications` and `oauth_clients`
- **THEN** the check fails, and no application is archived

#### Scenario: A provider without a client id
- **WHEN** a realm declares `{ type: google }` without `client_id`
- **THEN** the check fails and names the provider and the key

### Requirement: What leaves hearth.yaml is switched off
On each start and reload Hearth SHALL switch off every connector, role and permission that `hearth.yaml` declared earlier and no longer names, also when the whole block that held it is absent. Hearth SHALL NOT delete it, and SHALL switch the same object on again when its entry returns. A connector that is off SHALL answer as an unknown one, and SHALL keep the links of its users. Built-in roles and permissions SHALL stay active. A group that leaves the file SHALL keep its members and roles, and SHALL become editable in the console.

#### Scenario: The federation block is removed
- **WHEN** a realm no longer has a `federation` block and Hearth reconciles
- **THEN** no user can sign in with a connector of that realm

#### Scenario: A connector returns
- **WHEN** the connector is declared again under the same key
- **THEN** a user who was linked to it before signs in to the same account

#### Scenario: The roles block is removed
- **WHEN** a realm no longer has a `roles` block and Hearth reconciles
- **THEN** the roles that the file declared are archived

#### Scenario: A file declares one permission
- **WHEN** a realm declares a `permissions` list without the built-in names
- **THEN** the built-in permissions stay active

### Requirement: A role that cannot be applied is refused
Hearth SHALL refuse a `hearth.yaml` with a role that names an unknown parent, that is declared twice, that has the name of a built-in role, whose name Hearth would not store, that holds a `hearth.*` permission, or whose `scope_kind` is not `realm`, `organization` or `any`. The order of the roles in the file SHALL NOT matter. A parent MAY be a built-in role. When roles, permissions, scopes or groups cannot be stored, the file SHALL NOT count as applied: a server that starts SHALL keep running with what is stored and name the part, and a reload SHALL fail.

#### Scenario: A parent that does not exist
- **WHEN** the operator runs `hearth config validate` on a file with a role whose parent is neither declared nor built in
- **THEN** the check fails and names the role and the parent

#### Scenario: A built-in role in the file
- **WHEN** the file declares `realm.admin`
- **THEN** the check fails and names the role, and its holders keep their permissions

#### Scenario: A built-in role that an earlier file changed
- **WHEN** Hearth starts with a store in which an earlier file took permissions from `realm.admin`
- **THEN** the role has its built-in permissions again

#### Scenario: A role before its parent
- **WHEN** a role stands before its parent in the file
- **THEN** both roles are applied

### Requirement: Only a list of realms switches realms off
Hearth SHALL leave every stored realm as it is when `hearth.yaml` has no `realms` key, or a `realms:` key with nothing behind it. An empty list, `realms: {}`, SHALL switch every realm off.

#### Scenario: A template leaves the key empty
- **WHEN** a reload meets `realms:` with nothing behind it
- **THEN** every realm stays active

### Requirement: An application that is switched off is unknown
The authorization endpoints SHALL answer a request for an application that is switched off as they answer a request for an unknown application.

#### Scenario: An application left the file
- **WHEN** a signed-in user follows a link of an application that is no longer in the file
- **THEN** Hearth answers `400` with the page for an unknown application

### Requirement: Admin access ends with the right that gave it
For each admin request Hearth SHALL read the permissions the caller holds in the whole realm at that moment. A permission SHALL count only when the access token carries it and the caller still holds it. After a change that takes an admin permission away, the next admin request with a token issued before SHALL be refused, on every node of a cluster that has applied the change. This SHALL hold for every way to lose the permission: a role assignment of the user or of a group removed, a group membership removed, a group deleted, a direct permission revoked, a role or one of its parent roles changed, or a role deleted.

A token SHALL NOT gain a permission that the caller received after the token was issued. When Hearth cannot read the caller's permissions, it SHALL refuse the request with `503` and SHALL NOT fall back to the token.

This SHALL apply to the admin API, to SCIM requests with an admin token, to dynamic client registration with an admin token, to the decisions of an agent administrator, and to operator tokens of the system realm. Hearth SHALL NOT end the user's sessions because of such a change.

#### Scenario: The admin role is taken away
- **WHEN** an administrator with an unexpired access token loses the role that gives `hearth.users.admin`, and calls `GET /admin/users` with that token
- **THEN** the response is `403`

#### Scenario: One of two admin roles is taken away
- **WHEN** a caller whose token carries `hearth.users.admin` and `hearth.clients.admin` loses only the first
- **THEN** `GET /admin/users` answers `403`
- **AND** `GET /admin/applications` with the same token returns the applications

#### Scenario: A role is added after the token was issued
- **WHEN** a user receives an admin role and calls the admin API with a token issued before
- **THEN** the response is `403`, and a new token opens the admin API

#### Scenario: The rights cannot be read
- **WHEN** the caller's permissions cannot be read from storage
- **THEN** the response is `503`

### Requirement: Built-in roles keep what they were made with
Hearth SHALL refuse to delete a seed role, to rename it, to change its `scope_kind`, and to take away a permission or a parent that the seed gave it, with `409` and the code `built_in_role`. The role SHALL stay unchanged. Adding permissions or parents and changing the description SHALL be allowed.

#### Scenario: Emptying the administrator role
- **WHEN** an admin sends `PATCH /admin/roles/{id}` for `realm.admin` with `"permissions": []`
- **THEN** the response is `409` with `built_in_role`
- **AND** the administrators of the realm keep their permissions

#### Scenario: Adding to a built-in role
- **WHEN** an admin adds a permission of the application to `realm.member`
- **THEN** the role holds it

### Requirement: The kind of a role over HTTP
`POST /admin/roles` and `PATCH /admin/roles/{id}` SHALL take an optional `scope_kind`: `realm`, `organization` or `any`. A role made without it SHALL be of kind `realm`.

#### Scenario: A role for organizations
- **WHEN** an admin creates a role with `"scope_kind": "organization"`
- **THEN** the role can be assigned with an `org_id`, and not without one

### Requirement: Roles and groups hold only subjects that exist
Assigning a role to a user, and adding a user or a group to a group, SHALL answer `404` when that user or group is not in the realm. Nothing SHALL be stored.

#### Scenario: A mistyped user ID
- **WHEN** an admin assigns a role to a user ID that is not in the realm
- **THEN** the response is `404` and no assignment is made

### Requirement: Organization members and invitations over HTTP
Hearth SHALL serve the members and the invitations of an organization over HTTP, for a caller with `hearth.realm.admin` or `hearth.admin`:

| Method and path | Effect |
|-----------------|--------|
| `GET /admin/organizations/{id}/members` | List the members with their organization role, cursor-paginated. |
| `POST /admin/organizations/{id}/members` | Add an existing user. The body is `user_id` and `role`. |
| `PATCH /admin/organizations/{id}/members/{user_id}` | Change the organization role. |
| `DELETE /admin/organizations/{id}/members/{user_id}` | Remove the member. |
| `GET /admin/organizations/{id}/invitations` | List the invitations, cursor-paginated. |
| `POST /admin/organizations/{id}/invitations` | Invite an address. The body is `email` and `role`. The answer says with `email_sent` whether the mail went out. |
| `DELETE /admin/organizations/{id}/invitations/{invitation_id}` | Revoke a pending invitation. |

A caller SHALL NOT change the membership of a user who holds an admin permission that the caller lacks. No answer SHALL hold the token of an invitation. An invitation past its time SHALL be listed as `expired`. An invitation mail, from this route or from the console, SHALL count against the outbound mail limits of the realm; over a hard limit, Hearth SHALL make no invitation; the route SHALL answer `429`, and the console SHALL say that the limit is reached.

#### Scenario: Add a member and give a role
- **WHEN** an admin adds a user to an organization and then assigns a role with that `org_id`
- **THEN** both requests answer `201`

#### Scenario: The last owner
- **WHEN** an admin removes the only owner of an organization
- **THEN** the request is refused and the owner stays

#### Scenario: An invitation of another organization
- **WHEN** an admin revokes an invitation under the path of an organization that it does not belong to
- **THEN** the response is `404` and the invitation stays pending

#### Scenario: Too many invitations
- **WHEN** an admin invites an address after the realm has reached its hard limit for outbound mail
- **THEN** the response is `429`, no invitation is made and no mail goes out

### Requirement: Errors of the admin API are JSON
Every refusal below `/admin` SHALL have a JSON body with `error`: also for an unknown path, a method that a path does not have, and a body or a query that cannot be read. For an invalid value, the body SHALL say what is wrong: in `error_description`, or in `error` itself for an ID, a filter or an operation that cannot be read.

#### Scenario: An unknown field
- **WHEN** an admin sends a field that the route does not know
- **THEN** the response is `422` with a JSON body that names the field

#### Scenario: An unknown path
- **WHEN** a caller asks for a path below `/admin` that does not exist
- **THEN** the response is `404` with a JSON body

### Requirement: Realm settings are written in hearth.yaml only
Hearth SHALL refuse `PATCH /admin/realms/{id}/config`, `PATCH /admin/realms/{id}/branding`, `PUT /admin/realms/{id}/email-templates/{kind}` and `DELETE /admin/realms/{id}/email-templates/{kind}` with `405` and `{"error": "method_not_allowed"}`, whose `message` SHALL name `hearth.yaml`. The console SHALL refuse its realm settings write in the same way. A refused write SHALL change nothing. The authentication, permission and realm checks SHALL run before the refusal. The reads of branding and email templates SHALL stay available.

#### Scenario: An admin writes a realm setting through the API
- **WHEN** a caller with `hearth.realm.admin` sends `PATCH /admin/realms/{id}/config` for its own realm
- **THEN** the answer is `405`, its message names `hearth.yaml`, and the stored realm is unchanged

#### Scenario: An admin aims the write at another realm
- **WHEN** a realm-scoped admin sends the same request for a realm that is not its own
- **THEN** the answer is `403`

### Requirement: Organizations are not in hearth.yaml
Hearth SHALL refuse a `hearth.yaml` that holds `realms.<name>.organizations`, and the error SHALL name the key and `/admin/organizations`. An upgrade SHALL NOT archive or change an organization that an earlier version created from the file.

#### Scenario: A file from an earlier version
- **WHEN** Hearth starts with a file that holds `realms.acme.organizations`
- **THEN** it does not start, and the error says that organizations are managed through the console and `/admin/organizations`

### Requirement: A declared application changes in hearth.yaml only
Hearth SHALL refuse a change or a deletion of an application that `hearth.yaml` declares, and SHALL change nothing: the admin API with `409`, the console with a message that names `hearth.yaml`. An admin API request that names only values which the application already has SHALL NOT be refused. Every reconcile SHALL apply each declared field, and SHALL apply the default of a field that the file no longer holds. This includes `client_secret` and `confidential`: Hearth SHALL refuse to generate a secret for a declared application. When the file leaves a confidential application without a secret and without `jwks`, and does not say `confidential: false`, Hearth SHALL change nothing of that application, its old secret included, and the file SHALL NOT count as applied until it names a secret, `jwks` or `confidential: false`. An application is declared when the reconcile stored it as declared, not because of the form of its identifier.

#### Scenario: An admin changes a declared application
- **WHEN** an admin sends `PATCH /admin/applications/{id}` for a declared application
- **THEN** the answer is `409` and the application is unchanged

#### Scenario: The operator removes a key
- **WHEN** the operator removes `cors_origins` from a declared application and Hearth reconciles again
- **THEN** the application has no allowed origins

#### Scenario: The operator changes the secret
- **WHEN** the operator changes `client_secret` of a declared application and Hearth reconciles again
- **THEN** the new secret authenticates the application and the old secret does not

#### Scenario: The operator removes an application or the whole block
- **WHEN** `hearth.yaml` no longer names an application that it declared
- **THEN** the application is archived, and an authorization code issued before is refused, also after the application returns to the file

#### Scenario: A suspended realm
- **WHEN** a realm that declares applications is suspended and Hearth reconciles
- **THEN** the settings of the file are stored and the reconcile continues with the other realms

#### Scenario: A declared application whose change is refused
- **WHEN** Hearth refuses a change because it would remove the last credential of a declared application
- **THEN** the application still counts as declared, and a change or deletion through the admin API answers `409`

### Requirement: Consent of a declared application
An application without `trust_level` SHALL be third party, unless it says `require_consent: false`, which makes it first party. Hearth SHALL refuse a file in which `trust_level` and `require_consent` contradict each other.

#### Scenario: No trust level
- **WHEN** `hearth.yaml` declares an application without `trust_level` and without `require_consent`
- **THEN** the user approves the application on the consent screen

### Requirement: The state of one realm does not stop the server
Hearth SHALL refuse everything that the file alone shows to be wrong before the first write. It SHALL then apply the file to every realm, also after one realm failed, and SHALL report every realm and part that failed in one message. A suspended realm SHALL take the whole file and stay suspended. A realm whose deletion did not finish, and a declared realm whose name is in the cooldown after its deletion, SHALL be skipped with a log entry and SHALL NOT stop the start.

#### Scenario: A suspended realm
- **WHEN** a realm is suspended and the file changes its applications, providers and protected resources
- **THEN** the server starts, the realm has the new settings, and it is still suspended

#### Scenario: A deleted realm that the file still declares
- **WHEN** an admin deletes a realm that `hearth.yaml` declares, and the server starts within the cooldown
- **THEN** the server starts, the realm does not exist, and the other realms have the settings of the file

#### Scenario: Two realms fail
- **WHEN** the file cannot be applied to two realms because of damaged records
- **THEN** the server starts, one log message names both realms and the parts that failed, `/readyz` answers `200` with `"config": "not_applied"`, and the other realms have the settings of the file

### Requirement: Only a full administrator rotates a signing key
`POST /admin/realms/{id}/rotate-signing-key` SHALL require `hearth.admin`, because a rotation can sign out everyone in the realm. A sub-admin SHALL get `403`, with or without a grace period, and the keys SHALL stay as they are.

#### Scenario: A sub-admin for realm settings
- **WHEN** a caller holding only `hearth.realm.admin` rotates the signing key of the own realm
- **THEN** the response is `403`, and every token of the realm stays valid

