## MODIFIED Requirements

### Requirement: Permission changes take effect on the next token issue
A change to roles, groups or assignments SHALL reach a token at the next access-token issue or refresh. Hearth SHALL NOT push permission changes to connected clients in real time. Hearth's own admin access is stricter: it SHALL end at the next request after the permission is gone (`rbac-admin-api`). Session revocation is the emergency mechanism for everything else: Hearth's own token validation SHALL refuse every token of a revoked session at once. A resource server that verifies an `embedded` token locally keeps accepting it until it expires. Operators choose the access-token TTL per security posture.

#### Scenario: A role is revoked
- **WHEN** an admin removes a role from a user who holds an unexpired access token
- **THEN** the existing token still carries the old permissions
- **AND** the next token issued for that user does not carry them

#### Scenario: An admin role is revoked
- **WHEN** an admin removes an admin role from a user who holds an unexpired access token
- **THEN** Hearth's admin API refuses that token from the next request on

#### Scenario: A session is revoked
- **WHEN** an admin revokes a session while one of its access tokens is unexpired
- **THEN** Hearth refuses that token at its own endpoints from then on
