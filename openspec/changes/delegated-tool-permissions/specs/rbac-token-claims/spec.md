## MODIFIED Requirements

### Requirement: The decision endpoint answers one permission per call
In `decision` mode, resource servers MUST call `POST /oauth/authorize` once per protected request. The request SHALL carry `Authorization: Bearer <access_token>`, `X-Realm-ID: <realm_uuid>`, `Content-Type: application/json`, and a JSON body with `permission` (required), `organization_id` (optional) and `resource` (optional, an RFC 8707 resource URI). The organization context SHALL be the token's own `oid`; without `oid`, only realm scope applies. `organization_id` MAY restate the token's `oid`; naming any other organization, or naming any organization for a token minted without `oid`, SHALL answer `{"allowed": false}`. When `resource` is present it MUST be named by the token's `aud`, compared in canonical form; otherwise the answer SHALL be `{"allowed": false}`. The token MUST pass every check that token validation applies, and the decision SHALL be taken against the token's live authority. For a `tool.<name>.invoke` permission, the answer SHALL follow the same rule as `/v1/tools/invoke`: a permission through a tool group counts, and a deny of the tool or of its group wins. Client-credential tokens have no user and SHALL always be denied. Every valid request SHALL get HTTP `200` with `{ "allowed": true }` or `{ "allowed": false }`. A request with no `permission` field SHALL get HTTP `400`.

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

## ADDED Requirements

### Requirement: A delegated token carries only the user's tool permissions
When Hearth issues a delegated token by RFC 8693 token exchange (`urn:ietf:params:oauth:grant-type:token-exchange`), the token's `permissions` SHALL be the `tool.*` and `toolgroup.*` permissions that all of these allow: the subject token, the user's permissions at that moment, and the scopes of the delegated token, resolved at its target. A scope that names no permission SHALL give none. Every other permission, `hearth.*` included, SHALL be left out. A tool deny of the user SHALL stay in the token, and SHALL remove the permission that it denies. The actor's own permissions SHALL add nothing. The delegated token's `roles` and `groups` SHALL be empty.

#### Scenario: An agent exchanges an admin's token
- **WHEN** user Alice holds `{hearth.admin, docs.delete, tool.mail.invoke}`, and agent Foo exchanges Alice's access token with a scope that names all three
- **THEN** the delegated token carries `sub: alice` and `act: {sub: foo}`
- **AND** its `permissions` are `tool.mail.invoke`

#### Scenario: The scope names no permission
- **WHEN** a client exchanges Alice's access token, and the scope of the delegated token is `openid`
- **THEN** its `permissions` are empty

#### Scenario: The user lost a permission
- **WHEN** Alice loses `tool.mail.invoke` after her token was issued, and a client then exchanges the token
- **THEN** the delegated token does not hold `tool.mail.invoke`

#### Scenario: The user has a deny
- **WHEN** Alice holds `tool.mail.deny`
- **THEN** the delegated token holds `tool.mail.deny` and not `tool.mail.invoke`

#### Scenario: An exchange without an actor token
- **WHEN** a client exchanges Alice's access token and sends no `actor_token`
- **THEN** the delegated token carries `act` naming that client
- **AND** its `permissions` follow the same rule as with an `actor_token`

## REMOVED Requirements

### Requirement: A delegated token carries the intersection of subject and actor permissions
**Reason**: The permissions of the actor no longer limit a delegated token, so an agent can use a tool of the user that it does not hold itself. "A delegated token carries only the user's tool permissions" replaces the requirement. The scenario "Permissions outside the actor's set" is gone with it, and an exchange without an actor token is no longer limited by the permissions of the client.
**Migration**: List the client in `token_exchange_clients` of the application, and name the tool scopes in the exchange. The actor needs no permission of its own.
