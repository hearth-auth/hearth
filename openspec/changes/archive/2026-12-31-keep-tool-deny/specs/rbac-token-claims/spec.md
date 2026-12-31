## MODIFIED Requirements

### Requirement: The granted scope narrows embedded permissions
`POST /token` SHALL accept the standard OAuth 2.0 `scope` parameter and pass it to resolution as the requested scope. Every permission-bearing scope of the grant SHALL narrow: the effective set is intersected with the union of what the granted scopes admit. A raw permission scope (`docs.view`) admits that permission. A scope of the token's audience (the realm's scopes, or those of the protected resource when a `resource` is named) admits its permission list, and is granted only when the user holds all of it (see `custom-permissions`). OIDC standard scopes admit nothing and narrow nothing. A scope that the audience does not know SHALL be refused with `invalid_scope`. A tool deny (`tool.{name}.deny`, `toolgroup.{name}.deny`) that the user holds is a restriction, not a grant: narrowing SHALL keep it. For a first-party client, a grant whose request named no permission-bearing scope SHALL NOT be narrowed: the full resolved set is embedded. When the request named one and none was granted, the token SHALL hold no permissions except tool denies, also after the code exchange and after each refresh. A third-party client MUST request a scope, and a grant with no permission-bearing scope SHALL give it no permissions. An extra scope never buys more authority: `openid docs:read` resolves exactly as `docs:read`. The authorization-code exchange, every refresh rotation and the device grant SHALL apply this rule to an `embedded` token's `permissions`. The refresh token SHALL carry the grant's `scope`, so a token narrowed to a bundle stays narrowed after refresh.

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
