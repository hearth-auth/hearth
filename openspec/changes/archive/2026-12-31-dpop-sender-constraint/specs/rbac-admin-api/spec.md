## MODIFIED Requirements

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
