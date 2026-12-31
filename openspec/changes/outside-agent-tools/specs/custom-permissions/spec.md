## MODIFIED Requirements

### Requirement: A built-in default claim profile applies to every realm
Every realm SHALL start from this built-in profile. A realm's YAML mappings are layered over it.

| Claim | Source | Access token | ID token | UserInfo | Gate |
|---|---|:-:|:-:|:-:|---|
| `roles` | `roles_from_assignments` | yes | yes | no | `first_party_only: true` |
| `groups` | `groups_from_memberships` | yes | yes | no | `first_party_only: true` |
| `permissions` | `effective_permissions` | yes | no | no | `first_party_only: true` |
| `email` | `canonical_user_field` `email` | no | yes | yes | `required_scopes: [email]` |
| `name` | `canonical_user_field` `display_name` | no | yes | yes | `required_scopes: [profile]` |
| `given_name` | `canonical_user_field` `first_name` | no | yes | yes | `required_scopes: [profile]` |
| `family_name` | `canonical_user_field` `last_name` | no | yes | yes | `required_scopes: [profile]` |
| `picture`, `locale`, `zoneinfo` | `canonical_user_field`, same name | no | yes | yes | `required_scopes: [profile]` |
| `phone_number` | `canonical_user_field` `phone_number` | no | yes | yes | `required_scopes: [phone]` |
| `address` | `canonical_user_field` `address` | no | yes | yes | `required_scopes: [address]` |

So `roles` and `groups` SHALL be withheld from third-party clients by default, and `roles`, `groups` and `permissions` SHALL NOT appear in `/userinfo` for any client. Because `permissions` is a Tier 1 name, no realm can release it to third-party clients. The access token of a third-party client SHALL carry only the `tool.*` and `toolgroup.*` permissions that a granted scope names and the user holds, and the tool denies that touch one of them. Introspection, the decision endpoint and `/v1/tools/invoke` SHALL follow the same rule, and SHALL give only permissions that the stored consent holds, and none without a stored consent. `/v1/tools/invoke` also needs the permission in the token (see `tool-permissions`). `oid` is emitted by core issuance, not by a mapping, and no mapping can override it. `email_verified` and `phone_number_verified` are emitted by core issuance from canonical user state. A realm that wants to release `roles` or `groups` to third-party clients overrides the mapping with explicit release gates.

#### Scenario: A third-party client under the default profile
- **WHEN** a third-party client is issued tokens in a realm with no `claims:` block
- **THEN** neither token carries `roles` or `groups`, and `permissions` holds at most tool permissions

#### Scenario: A third-party client with a scope that names a tool
- **WHEN** the user agreed to `mail:read`, which names `tool.read_mail.invoke`, `docs.view` and `hearth.agents.admin`, and holds all three
- **THEN** the access token carries `tool.read_mail.invoke` and neither of the others

#### Scenario: The user withdraws the consent
- **WHEN** the user withdraws the consent to that client
- **THEN** the decision endpoint and `/v1/tools/invoke` refuse the tool for the tokens it still holds

#### Scenario: A first-party client under the default profile
- **WHEN** a first-party client is issued tokens in a realm with no `claims:` block
- **THEN** the access token carries `roles`, `groups` and `permissions`, and the ID token carries `roles` and `groups`

#### Scenario: A scope gets one more tool
- **WHEN** the user agreed to a scope with `tool.read_mail.invoke`, and the operator adds `tool.send_mail.invoke` to it
- **THEN** the decision endpoint still allows `tool.read_mail.invoke` for the app, and refuses `tool.send_mail.invoke` until the user agrees again

#### Scenario: A scope names a tool group
- **WHEN** the user agreed to a scope that names `toolgroup.mail.invoke`, and the operator adds a tool to that group
- **THEN** the app may use the new tool without a new consent
- **AND** the consent page said that the scope covers every tool in the group, also tools added later

#### Scenario: A scope is taken from the app
- **WHEN** an administrator removes the scope from the `declared_scopes` of the app
- **THEN** the decision endpoint and `/v1/tools/invoke` refuse its tools, and the next renewed token does not carry them
