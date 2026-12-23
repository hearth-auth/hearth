## MODIFIED Requirements

### Requirement: The granted scope narrows embedded permissions
`POST /token` SHALL accept the standard OAuth 2.0 `scope` parameter and pass it to resolution as the requested scope. A missing `scope` parameter SHALL mean no narrowing: the full resolved set is embedded. Every permission-bearing scope of the grant SHALL narrow: the effective set is intersected with the union of what the scopes admit. A raw permission scope (`docs.view`) admits that permission. A scope registered in the realm's scope registry with a permission list admits those permissions. OIDC standard scopes, and scopes the realm registry does not know (such as a protected resource's MCP scope), admit nothing and narrow nothing. A tool deny (`tool.{name}.deny`, `toolgroup.{name}.deny`) that the user holds is a restriction, not a grant: narrowing SHALL keep it. A grant with no permission-bearing scope resolves to the full effective set, so an extra scope never buys more authority: `openid docs:read` resolves exactly as `docs:read`. The authorization-code exchange, every refresh rotation and the device grant SHALL apply this rule to an `embedded` token's `permissions`. The refresh token SHALL carry the grant's `scope`, so a token narrowed to a bundle stays narrowed after refresh.

#### Scenario: A scope narrows the token
- **WHEN** a user holds `docs.view`, `docs.edit` and `hearth.admin`, the realm registers the scope `docs:edit` with `docs.view` and `docs.edit`, and a token is requested with `scope=docs:edit`
- **THEN** the token's `permissions` are `["docs.view", "docs.edit"]`

#### Scenario: An OIDC scope does not widen a narrowed token
- **WHEN** a token is granted `openid docs:read`
- **THEN** its permissions equal those of a token granted `docs:read`

#### Scenario: Refresh keeps the narrowing
- **WHEN** a token narrowed to a bundle is refreshed
- **THEN** the new access token carries the same narrowed permissions

#### Scenario: Narrowing keeps a tool deny
- **WHEN** a user holds `tool.send_email.invoke` and `tool.send_email.deny`, and a token is requested with `scope=tool.send_email.invoke`
- **THEN** the token's `permissions` hold `tool.send_email.deny` and not `tool.send_email.invoke`
- **AND** the tool check denies `send_email`

#### Scenario: A deny granted after sign-in
- **WHEN** an admin gives a user `tool.send_email.deny` after a narrowed grant was made, and the grant is refreshed
- **THEN** the new access token carries the deny
