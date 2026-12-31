## MODIFIED Requirements

### Requirement: The decision endpoint answers one permission per call
In `decision` mode, resource servers MUST call `POST /oauth/authorize` once per protected request. The request SHALL carry `Authorization: Bearer <access_token>` (for a DPoP-bound token `Authorization: DPoP <access_token>` and a proof), `X-Realm-ID: <realm_uuid>`, `Content-Type: application/json`, and a JSON body with `permission` (required), `organization_id` (optional) and `resource` (optional, an RFC 8707 resource URI). The organization context SHALL be the token's own `oid`; without `oid`, only realm scope applies. `organization_id` MAY restate the token's `oid`; naming any other organization, or naming any organization for a token minted without `oid`, SHALL answer `{"allowed": false}`. When `resource` is present it MUST be named by the token's `aud`, compared in canonical form; otherwise the answer SHALL be `{"allowed": false}`. The token MUST pass every check that token validation applies, and the decision SHALL be taken against the token's live authority. For a `tool.<name>.invoke` permission, the answer SHALL follow the same rule as `/v1/tools/invoke`: a permission through a tool group counts, and a deny of the tool or of its group wins. Client-credential tokens have no user and SHALL always be denied. Every valid request SHALL get HTTP `200` with `{ "allowed": true }` or `{ "allowed": false }`. A request with no `permission` field SHALL get HTTP `400`.

#### Scenario: A held permission
- **WHEN** a valid user token whose live authority includes `docs.edit` asks for `docs.edit`
- **THEN** the response is `200` with `{ "allowed": true }`

#### Scenario: Another organization
- **WHEN** a token minted in organization A asks with `organization_id` naming organization B
- **THEN** the response is `200` with `{ "allowed": false }`

#### Scenario: A resource outside the audience
- **WHEN** a token minted for resource server A asks with a `resource` that its `aud` does not name
- **THEN** the response is `200` with `{ "allowed": false }`

#### Scenario: The permission field is missing
- **WHEN** the body has no `permission`
- **THEN** the response is `400`

#### Scenario: A tool held through a group
- **WHEN** the user holds `toolgroup.mail.invoke`, the group `mail` contains `read_mail`, and the token asks for `tool.read_mail.invoke`
- **THEN** the response is `200` with `{ "allowed": true }`

#### Scenario: A denied tool
- **WHEN** the user holds `tool.read_mail.invoke` and `tool.read_mail.deny`, and the token asks for `tool.read_mail.invoke`
- **THEN** the response is `200` with `{ "allowed": false }`
