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

## MODIFIED Requirements

### Requirement: Admin pagination and errors
Every `AdminClient` list method of a paginated route SHALL accept an optional `limit` (integer; server-defined default) and an optional `cursor` (opaque continuation string). Its response SHALL be a `PageResponse` envelope with the items and an optional `next_cursor`. An absent or null `next_cursor` means there are no more pages. The lists of a user's roles and of a member's extra organization roles are not paginated: these methods take no `limit` or `cursor` and return a plain list. `AdminClient` errors SHALL use the error taxonomy where it applies. An HTTP 4xx or 5xx answer that the taxonomy does not cover (for example `403 Forbidden` on a missing admin role) SHALL NOT be swallowed. TypeScript raises `HearthError` with `status`, Go returns `*APIError` with `StatusCode`, and Python raises `HearthError` with `status_code`. PHP raises a `RuntimeException` whose message names the HTTP status.

#### Scenario: Last page
- **WHEN** an application lists users with `limit=2`, and follows `next_cursor` until it is absent
- **THEN** it has read every user once, and the last page has no `next_cursor`

#### Scenario: Status on an uncovered error
- **WHEN** an admin call answers `409`
- **THEN** the TypeScript, Go and Python SDKs raise a typed error whose status is `409`, and the PHP SDK raises a `RuntimeException` whose message names HTTP `409`

### Requirement: Admin organization operations
Every SDK's `AdminClient` SHALL expose organization CRUD, the members, the invitations and a member's extra organization roles under these names:

| HTTP | TypeScript | Go | Python | PHP |
|---|---|---|---|---|
| `GET /admin/organizations` | `listOrganizations` | `ListOrganizations` | `list_organizations` | `listOrganizations` |
| `POST /admin/organizations` | `createOrganization` | `CreateOrganization` | `create_organization` | `createOrganization` |
| `GET /admin/organizations/{id}` | `getOrganization` | `GetOrganization` | `get_organization` | `getOrganization` |
| `PATCH /admin/organizations/{id}` | `updateOrganization` | `UpdateOrganization` | `update_organization` | `updateOrganization` |
| `DELETE /admin/organizations/{id}` | `deleteOrganization` | `DeleteOrganization` | `delete_organization` | `deleteOrganization` |
| `GET /admin/organizations/{id}/members` | `listMembers` | `ListMembers` | `list_members` | none |
| `POST /admin/organizations/{id}/members` | `addMember` | `AddMember` | `add_member` | none |
| `PATCH /admin/organizations/{id}/members/{user_id}` | `updateMember` | `UpdateMember` | `update_member` | none |
| `DELETE /admin/organizations/{id}/members/{user_id}` | `removeMember` | `RemoveMember` | `remove_member` | none |
| `GET /admin/organizations/{id}/invitations` | `listInvitations` | `ListInvitations` | `list_invitations` | none |
| `POST /admin/organizations/{id}/invitations` | `createInvitation` | `CreateInvitation` | `create_invitation` | none |
| `DELETE /admin/organizations/{id}/invitations/{invitation_id}` | `revokeInvitation` | `RevokeInvitation` | `revoke_invitation` | none |
| `GET /admin/organizations/{id}/members/{user_id}/roles` | `listMemberRoles` | `ListMemberRoles` | `list_member_roles` | `listOrganizationMemberRoles` |
| `POST /admin/organizations/{id}/members/{user_id}/roles` | `addMemberRole` | `AddMemberRole` | `add_member_role` | `addOrganizationMemberRole` |
| `DELETE /admin/organizations/{id}/members/{user_id}/roles/{role_name}` | `removeMemberRole` | `RemoveMemberRole` | `remove_member_role` | `removeOrganizationMemberRole` |

The body fields are snake_case. Create takes `slug`, `display_name`, `member_limit`, `mfa_required` and `attributes`. Update takes the same fields without `slug` (immutable; sending it is a `400`), plus `status` (`active` or `suspended`). Adding a role takes `role_name`. Adding a member takes `user_id` and `role` (`owner`, `admin` or `member`), changing one takes `role`, and an invitation takes `email` and `role`. The server sends the link of an invitation by email and never returns it. The PHP SDK is not supported and has no methods for members and invitations.

#### Scenario: Slug is immutable
- **WHEN** an application updates an organization and sends a new `slug`
- **THEN** the server answers `400`

#### Scenario: No membership methods
- **WHEN** a developer looks for an add-member method on the `AdminClient` of the PHP SDK
- **THEN** no such method exists

#### Scenario: Add and remove a member
- **WHEN** an application adds a user as a member, changes the member's role to `admin`, and removes the member
- **THEN** each call succeeds, and the list of members shows each change

#### Scenario: Last owner
- **WHEN** an application removes the last owner of an organization
- **THEN** the SDK raises its typed HTTP error with the status `409`

#### Scenario: Invite a person
- **WHEN** an application creates an invitation, and revokes it
- **THEN** the answer of the first call holds the invitation's id and `email_sent`, but no link, and the list shows the invitation as `revoked`
