## ADDED Requirements

### Requirement: Admin permissions work in the whole realm
A permission in the `hearth.*` namespace SHALL authorize a request only when the caller holds it in the whole realm. Hearth SHALL ignore a `hearth.*` permission that the caller holds only in one organization, even when the token was issued for that organization. The same SHALL hold for every other permission the caller holds only in one organization: it does not count on these routes, for example when the caller hands out a role. The limit on how many permissions a token carries SHALL NOT refuse an admin request. This SHALL apply to the admin API, to SCIM requests with an admin token, to dynamic client registration with an admin token, and to the session-version feed.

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
