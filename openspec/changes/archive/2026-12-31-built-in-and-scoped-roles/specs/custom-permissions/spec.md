## MODIFIED Requirements

### Requirement: Additional organization roles are validated when added
An organization membership MAY carry additional roles, served over REST as `GET` and `POST /admin/organizations/{id}/members/{user_id}/roles` and `DELETE /admin/organizations/{id}/members/{user_id}/roles/{role_name}`. When an additional role is added, the server SHALL check, at call time and not at config load, that the name resolves to a role in the realm, and SHALL answer `404` otherwise, and that the role's `scope_kind` is `organization` or `any`, and SHALL answer `400` otherwise. Adding one SHALL emit `OrgMemberAdditionalRoleAdded`, and removing one SHALL emit `OrgMemberAdditionalRoleRemoved`, each with the actor, organization, user and role name. An additional role SHALL contribute its permissions only when the token's `oid` names that organization.

#### Scenario: An unknown role name
- **WHEN** an admin adds `no_such_role` as an additional role of a membership
- **THEN** the request is refused with `404`

#### Scenario: An additional role outside its organization
- **WHEN** a member of organization X holds the additional role `auditor`, and a token is issued with `oid=Y`
- **THEN** the token carries none of `auditor`'s permissions
