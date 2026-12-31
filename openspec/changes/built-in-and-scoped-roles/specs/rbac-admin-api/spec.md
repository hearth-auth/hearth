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

A caller SHALL NOT change the membership of a user who holds an admin permission that the caller lacks. No answer SHALL hold the token of an invitation. An invitation past its time SHALL be listed as `expired`. An invitation mail, from this route or from the console, SHALL count against the outbound mail limits of the realm; over a hard limit, Hearth SHALL make no invitation and answer `429`.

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
Every refusal below `/admin` SHALL have a JSON body with `error`: also for an unknown path, a method that a path does not have, and a body or a query that cannot be read. For an invalid value, `error_description` SHALL say what is wrong.

#### Scenario: An unknown field
- **WHEN** an admin sends a field that the route does not know
- **THEN** the response is `422` with a JSON body that names the field

#### Scenario: An unknown path
- **WHEN** a caller asks for a path below `/admin` that does not exist
- **THEN** the response is `404` with a JSON body
