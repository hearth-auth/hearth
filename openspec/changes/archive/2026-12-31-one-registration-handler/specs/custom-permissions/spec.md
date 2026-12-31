## MODIFIED Requirements

### Requirement: Requested scopes must be declared by the client
When a client's `declared_scopes` is not empty, a requested scope that is not an OIDC standard scope and is not in `declared_scopes` SHALL fail with `invalid_scope`. OIDC standard scopes SHALL NOT need a declaration. A client with an empty `declared_scopes` MAY request any scope. An agent that signs in on its own (`client_credentials`) MAY request only the scopes in its list, OIDC standard scopes included, and with an empty list none. In a token exchange, the scope of the subject token is the limit. The check SHALL run at the authorization endpoint and at the client-credentials, JWT-bearer and device-authorization grants. `declared_scopes` holds permission names, bundle names and OIDC standard scopes. Dynamic Client Registration stores no `declared_scopes`, and gives such a client no grant that works without a user.

#### Scenario: An undeclared bundle
- **WHEN** a client whose `declared_scopes` is `[read:docs, openid]` requests `write:docs`
- **THEN** the request fails with `invalid_scope`

#### Scenario: An undeclared OIDC scope
- **WHEN** a client whose `declared_scopes` is `[read:docs]` requests `openid read:docs`
- **THEN** `openid` is not refused for being undeclared

#### Scenario: A client with no declared scopes
- **WHEN** a client whose `declared_scopes` is empty requests `write:docs`
- **THEN** the scope is not refused for being undeclared
