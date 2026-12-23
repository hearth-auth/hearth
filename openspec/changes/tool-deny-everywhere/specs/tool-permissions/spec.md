## ADDED Requirements

### Requirement: A deny holds wherever Hearth answers from permissions
When a principal holds `tool.{name}.deny`, the resolved permissions MUST NOT contain `tool.{name}.invoke` or `tool.{name}.invoke_with_approval`. When a principal holds `toolgroup.{group}.deny`, they MUST NOT contain another `toolgroup.{group}.*` permission, or an invoke permission of a tool in that group. The deny itself SHALL stay in the list. This SHALL hold for the `permissions` claim of a token, the decision endpoint, introspection, `/v1/me/permissions` and the admin view of a user's effective permissions, whichever way the principal got the deny: a role, a parent role, a group, a nested group, an extra permission or an organization.

A `toolgroup.{other}.invoke` permission stays when only some of its tools are denied. A reader of the list SHALL therefore look at the denies first, as the tool check does.

A token exchange SHALL carry the denies of the subject and of the actor. A deny SHALL count while a role or a grant holds it, also when the realm no longer declares the permission. A deny that a token's organization brought SHALL stay in force for that token while the organization is not active.

#### Scenario: The decision endpoint
- **WHEN** a user holds `tool.send_email.invoke` and `toolgroup.email_suite.deny`, and `email_suite` contains `send_email`
- **THEN** the decision endpoint answers `allowed: false` for `tool.send_email.invoke`

#### Scenario: An exchanged token
- **WHEN** a token that carries `tool.send_email.deny` is exchanged for an actor without that deny
- **THEN** the new token carries `tool.send_email.deny`

#### Scenario: The organization is suspended
- **WHEN** a user holds `tool.send_email.invoke` in the realm and `tool.send_email.deny` in an organization, and the organization of the user's token is suspended
- **THEN** the decision endpoint still answers `allowed: false` for `tool.send_email.invoke`

### Requirement: Denies do not use up a token's permissions
The limit on the number of permissions in a token SHALL count the permissions that grant something, not the tool denies. The limit on the size of a token SHALL still apply.

#### Scenario: Many denies
- **WHEN** a user holds two permissions and 120 tool denies
- **THEN** the user can sign in, and the token carries all 122
