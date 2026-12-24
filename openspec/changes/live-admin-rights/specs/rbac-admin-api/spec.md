## ADDED Requirements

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
