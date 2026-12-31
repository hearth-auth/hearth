## ADDED Requirements

### Requirement: A deny holds wherever Hearth answers from permissions
When a principal holds `tool.{name}.deny`, the resolved permissions MUST NOT contain `tool.{name}.invoke` or `tool.{name}.invoke_with_approval`. When a principal holds `toolgroup.{group}.deny`, they MUST NOT contain another `toolgroup.{group}.*` permission, or an invoke permission of a tool in that group. The deny itself SHALL stay in the list. This SHALL hold for the `permissions` claim of a token, the decision endpoint, introspection, `/v1/me/permissions` and the admin view of a user's effective permissions, whichever way the principal got the deny: a role, a parent role, a group, a nested group, an extra permission or an organization.

A `toolgroup.{other}.invoke` permission stays when only some of its tools are denied. A reader of the list SHALL therefore look at the denies first, as the tool check does.

A token exchange SHALL carry the denies of the subject token. The permissions of the actor SHALL NOT enter the new token, so its denies do not either. A deny SHALL count while a role or a grant holds it, also when the realm no longer declares the permission. A deny that a user holds in an organization SHALL count while that organization is the active one of the token, as the roles in it do. It SHALL stay in force for such a token while the organization is suspended. When the user leaves the organization, the roles in it end, and with them the denies that they gave: a token that already carries such a deny keeps it, and a later token has it no more, the same as after a new sign-in without that organization.

The token of a third-party application carries only tool permissions that the application may use. Hearth MAY leave out a deny that touches none of them.

#### Scenario: The decision endpoint
- **WHEN** a user holds `tool.send_email.invoke` and `toolgroup.email_suite.deny`, and `email_suite` contains `send_email`
- **THEN** the decision endpoint answers `allowed: false` for `tool.send_email.invoke`

#### Scenario: An exchanged token
- **WHEN** a token that carries `tool.send_email.deny` is exchanged for an actor without that deny
- **THEN** the new token carries `tool.send_email.deny`

#### Scenario: The organization is suspended
- **WHEN** a user holds `tool.send_email.invoke` in the realm and `tool.send_email.deny` in an organization, and the organization of the user's token is suspended
- **THEN** the decision endpoint still answers `allowed: false` for `tool.send_email.invoke`

#### Scenario: The user leaves the organization
- **WHEN** a user holds `tool.send_email.invoke` in the realm and `tool.send_email.deny` through a role in an organization, and leaves the organization
- **THEN** an access token that carries the deny is still refused for `send_email`
- **AND** the user's next token carries no deny from that organization

### Requirement: Denies do not use up a token's permissions
The limit on the number of permissions in a token SHALL count the permissions that grant something, not the tool denies. The limit on the size of a token SHALL still apply.

#### Scenario: Many denies
- **WHEN** a user holds two permissions and 120 tool denies
- **THEN** the user can sign in, and the token carries all 122

## MODIFIED Requirements

### Requirement: Tool checks read the access token's permissions claim
A tool permission check of an API MUST use the `permissions` claim of the presented access token, not a separate API call. Permission resolution SHALL run at token issuance, so such a check needs no network round trip for authorization, and it sees a changed grant only in the next token.

`POST /v1/tools/invoke`, where Hearth itself answers, SHALL allow a call only when both the `permissions` claim and the current permissions of the token's user allow it. A new deny and a removed role SHALL count at the next call.

#### Scenario: A grant changes after issuance
- **WHEN** an admin removes `tool.send_email.invoke` from a principal's role after its token was issued
- **THEN** an API that checks the token itself still reads the `permissions` claim the token carries
- **AND** the principal's next token no longer carries the permission
- **AND** the next `POST /v1/tools/invoke` for `send_email` with the old token is refused

#### Scenario: A permission that the token does not carry
- **WHEN** a principal gets `tool.send_email.invoke` after its token was issued
- **THEN** `POST /v1/tools/invoke` with that token is refused for `send_email`
