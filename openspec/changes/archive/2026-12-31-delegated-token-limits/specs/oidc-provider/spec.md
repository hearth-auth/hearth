## ADDED Requirements

### Requirement: A delegated token does not stand in for the user
A token that carries `act` (RFC 8693) lets an actor call an API for a user. It SHALL NOT be the user's own sign-in. The JSON authorize routes SHALL refuse it with `403` and `error_code: "HEARTH_CLIENT_MISMATCH"`, for every client and before any side effect. The consent and passkey endpoints SHALL refuse it with `403`, whatever client the subject token was issued to.

#### Scenario: A delegated token asks for a code
- **WHEN** a client exchanges a user's token and posts the result to `/authorize` or `/realms/{realm}/authorize`
- **THEN** the response is `403` with `error_code: "HEARTH_CLIENT_MISMATCH"`
- **AND** no code is minted

#### Scenario: A delegated token lists consents
- **WHEN** an exchanged token calls `GET /oauth/consents`
- **THEN** the response is `403`

### Requirement: A non-interactive authorize never widens the bearer's scope
The JSON authorize routes SHALL refuse a request whose granted scope holds a value that the Bearer token's `scope` does not, or whose permissions are more than the Bearer token has now, with `400 invalid_scope`. When a permission scope limits the Bearer token, the request SHALL name such a scope too, because a grant without one carries the user's full permissions. A first-party session token without a `scope` is not limited.

#### Scenario: More scope than the token has
- **WHEN** a token with `scope` `openid` asks for a code with `openid profile`
- **THEN** the response is `400 invalid_scope`

#### Scenario: The same scope name at another resource
- **WHEN** a token without a resource and with `scope` `notes:use` asks, with a pushed request, for `notes:use` at a resource where that name carries a permission the token does not have
- **THEN** the response is `400 invalid_scope`

#### Scenario: A limited token asks without its permission scope
- **WHEN** a token with `scope` `openid docs.view` asks for a code with `openid`
- **THEN** the response is `400 invalid_scope`

### Requirement: A token for a protected resource cannot start a non-interactive authorize
The JSON authorize routes SHALL refuse a Bearer token for a protected resource with `401 invalid_token`, whatever `resource` the request names.

#### Scenario: A token for one resource asks for a code
- **WHEN** a token for a protected resource asks for a code for that resource, for another one or without `resource`
- **THEN** the response is `401 invalid_token`
