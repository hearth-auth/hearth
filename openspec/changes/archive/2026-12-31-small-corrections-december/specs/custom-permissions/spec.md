## MODIFIED Requirements

### Requirement: A scope is granted only when the user satisfies all of it
A scope bundle SHALL be granted only when the user's effective set contains every permission of the bundle. A raw permission scope SHALL be granted only when the user holds that permission. An OIDC standard scope SHALL always be granted. The token's `scope` SHALL list the granted scopes, space-delimited (RFC 6749 §3.3), and permission narrowing SHALL use the granted scopes only. When the request names at least one scope and no scope is grantable, the request SHALL fail with `invalid_scope`, for every trust level. A bundle named in `scope` is therefore always held in full, so `scope` and `permissions` never disagree. When the request names only OIDC standard scopes, a `first_party` client SHALL receive the user's full effective set, and a `third_party` client SHALL receive no permissions, in the token, in introspection and in decision mode. When the request names a bundle or a raw permission and none is granted, `permissions` SHALL be empty, except that a tool deny the user holds (`tool.{name}.deny`, `toolgroup.{name}.deny`) SHALL stay in it.

#### Scenario: A bundle the user holds in part
- **WHEN** the bundle `read:docs` is `[docs.read, docs.list, docs.share]`, the user holds `docs.read` only, and a first-party client requests `read:docs docs.read`
- **THEN** the token's `scope` is `docs.read`, not `read:docs`, and its `permissions` is `[docs.read]`

#### Scenario: Nothing is grantable
- **WHEN** a client requests only bundles and permissions the user cannot satisfy
- **THEN** the request fails with `invalid_scope`

#### Scenario: Only OIDC scopes for a third-party client
- **WHEN** a third-party client asks for `openid profile` only
- **THEN** the token carries no permissions, and introspecting it returns no permissions

#### Scenario: Every requested bundle is dropped
- **WHEN** a first-party client asks for `openid read:docs`, and the user does not fully hold `read:docs`
- **THEN** the token's `scope` is `openid`, and its `permissions` is empty

#### Scenario: A tool deny stays
- **WHEN** the same user also holds `tool.send_email.deny`
- **THEN** the token's `permissions` is `[tool.send_email.deny]`

#### Scenario: A bundle is granted only when fully held
- **WHEN** the bundle `read:docs` is `[docs.read, docs.list, docs.share]`, the user holds `docs.read` only, and a first-party client that declares `read:docs` and `docs.read` completes an authorization-code grant for `read:docs docs.read`
- **THEN** the token's `scope` does not contain `read:docs`
