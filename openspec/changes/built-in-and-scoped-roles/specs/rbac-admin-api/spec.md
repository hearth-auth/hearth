## ADDED Requirements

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

## MODIFIED Requirements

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

### Requirement: RBAC errors use the shared envelope
Every RBAC endpoint SHALL return errors as a JSON object with `error`, and with `error_description` where `error` alone does not say what is wrong. Extra fields MAY include `limit`, `limit_value`, `actual_value` and `remediation` for size errors, and `entity` and `path` for cycle errors.

#### Scenario: A cycle error
- **WHEN** an admin's role update would create a parent cycle
- **THEN** the response body carries `error` and `error_description`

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
