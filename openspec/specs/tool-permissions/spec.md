# tool-permissions Specification

## Purpose
The tool-permission grammar (`tool.*`, `toolgroup.*`) and how tool permissions are enforced.
## Requirements
### Requirement: Tool permissions are RBAC permissions
Tool invocation permissions SHALL be RBAC permission strings granted through role assignments. They SHALL reuse Hearth's RBAC engine, with no tool-specific authorization machinery. An admin creates a role that includes the relevant `tool.*` permissions and assigns it to a principal, or to a group the principal belongs to. The permissions SHALL then appear in the principal's resolved claim set at token issuance.

#### Scenario: A role grants tool access
- **WHEN** an admin defines the role below and assigns `email.editor` to a principal
- **THEN** the principal's next access token carries `tool.send_email.invoke`, `tool.search_emails.invoke` and `tool.delete_email.invoke_with_approval`
- **AND** a tool check for that token allows sending and searching without approval, and deleting only with approval

```yaml
roles:
  - name: email.editor
    permissions:
      - tool.send_email.invoke
      - tool.search_emails.invoke
      - tool.delete_email.invoke_with_approval
```

### Requirement: The tool permission grammar
A tool permission SHALL follow this naming convention in the realm's permission namespace.

| Permission | Meaning |
|---|---|
| `tool.{name}.invoke` | The holder may invoke the tool without human approval. |
| `tool.{name}.invoke_with_approval` | The holder may invoke the tool only with human approval. |
| `tool.{name}.deny` | The holder is explicitly denied the tool. It takes precedence over every other grant. |

Tool groups SHALL use the same three actions with a `toolgroup.{name}.*` prefix. A role that grants `toolgroup.email_suite.invoke` gives access to every tool in the `email_suite` group. There SHALL be no other tool action. In particular there is no `tool.{name}.delegate` permission: delegation goes through token exchange.

#### Scenario: A group grant
- **WHEN** a token carries `toolgroup.email_suite.invoke` and `email_suite` contains `send_email`
- **THEN** the tool check allows `send_email`

#### Scenario: An unknown action
- **WHEN** a token carries `tool.send_email.delegate` and no other `tool.send_email.*` permission
- **THEN** the tool check denies `send_email`

#### Scenario: No matching permission
- **WHEN** a token carries no `tool.*` or `toolgroup.*` permission that covers a tool
- **THEN** the tool check denies that tool

### Requirement: Tool groups are realm configuration
Tool-to-group membership SHALL be recorded as a realm-config mapping in the tool registry (`tool_registry.groups`), not as RBAC state. Membership is a static deployment concern, not a per-principal grant. Tools SHALL be added to or removed from a group through realm config, without rewriting any RBAC state.

#### Scenario: A tool leaves a group
- **WHEN** an operator removes `send_email` from `email_suite` in `tool_registry.groups` and reloads
- **THEN** a token that holds only `toolgroup.email_suite.invoke` no longer passes the tool check for `send_email`
- **AND** no role or assignment was changed

### Requirement: Deny wins
`tool.{name}.deny` in a resolved claim set MUST make invocation of that tool fail, even when `tool.{name}.invoke` is also present. Evaluation SHALL check deny first. A deny reached through a tool group SHALL win in the same way.

#### Scenario: Invoke and deny together
- **WHEN** a token carries both `tool.send_email.invoke` and `tool.send_email.deny`
- **THEN** the tool check denies `send_email`

#### Scenario: A group deny beats a direct grant
- **WHEN** a token carries `tool.send_email.invoke` and `toolgroup.email_suite.deny`, and `email_suite` contains `send_email`
- **THEN** the tool check denies `send_email`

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

### Requirement: Argument constraints stay out of permission strings
Argument-level constraints MUST NOT be encoded in a permission string. A permission string SHALL answer only "may the holder invoke this tool at all". Argument-level enforcement SHALL be done by AAT validation.

#### Scenario: A constraint is needed
- **WHEN** an operator wants calls to `search_files` limited to 100 results
- **THEN** the role grants `tool.search_files.invoke`
- **AND** the limit is carried as an AAT constraint such as `{"max_results": 100}`, not in the permission string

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

