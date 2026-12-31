## MODIFIED Requirements

### Requirement: Live resolution answers for the token
Introspection, decision and `GET /v1/me/permissions` SHALL resolve RBAC live, and SHALL answer for the token, never for the user behind it. The live authority SHALL be what an `embedded` token issued to the same client for the same grant would carry, resolved at the time of the call:

1. The claim profile of the client the token was issued to applies. That client is named by the RFC 9068 `client_id` claim; a token without one is a Hearth first-party session token. Under the default claim profile, a third-party client's token SHALL resolve to no roles and no groups unless the realm releases them to that client, and to no permissions other than the tool permissions that the user agreed to (see `custom-permissions`). A `client_id` that names an unknown client SHALL resolve to nothing.
2. Every permission-bearing scope of the token SHALL narrow, by the same rule that issuance applies.
3. A token that carries `act` (RFC 8693) SHALL be capped at the `permissions` it carries, and SHALL carry no roles or groups.

A client-credentials token has no user and SHALL resolve to nothing. Introspection, decision and `GET /v1/me/permissions` SHALL use the token's own `oid` as the organization context, while the organization is active and the user is a member of it. Removing a member SHALL delete the roles and permissions that the user holds in that organization. Assigning a role or granting a permission in an organization to a user who is not a member of it SHALL be refused with `400` (an extra organization role: `409` with `not_a_member`).

#### Scenario: A third-party client's token is introspected
- **WHEN** a token issued to a third-party client under the default claim profile, with no scope that names a tool, is introspected by an `introspection`-mode client
- **THEN** `roles`, `groups` and `permissions` are empty
- **AND** `POST /oauth/authorize` with that token answers `{ "allowed": false }`

#### Scenario: A delegated token is checked live
- **WHEN** a delegated token carrying `permissions: ["docs.view"]` asks the decision endpoint for `docs.edit`, which the subject user holds
- **THEN** the answer is `{ "allowed": false }`

#### Scenario: A member is removed from the organization
- **WHEN** a user is removed from an organization and presents a token that names it
- **THEN** introspection, decision and `GET /v1/me/permissions` answer without the authority held in the organization

#### Scenario: A removed member comes back
- **WHEN** a user who held a role in an organization is removed and added again
- **THEN** the user holds only what the new membership gives

#### Scenario: A role or permission in an organization for a user who is not a member
- **WHEN** an administrator assigns a role, or grants a permission, in an organization to a user who is not a member of it
- **THEN** the answer is `400` and nothing is stored
