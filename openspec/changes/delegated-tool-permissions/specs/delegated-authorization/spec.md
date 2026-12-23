## ADDED Requirements

### Requirement: An application decides who exchanges its tokens
A client SHALL be able to exchange an access token that was issued to itself. For a token that was issued to another client, the client MUST be listed in `token_exchange_clients` of that other client, or the exchange MUST be refused with `unauthorized_client`. The list SHALL be empty by default. An agent is listed by its agent ID. A delegated token belongs to its immediate actor (the outermost `act.sub`). A subject token that names no client MUST be refused with `invalid_grant`.

#### Scenario: A client that is not listed
- **WHEN** a client exchanges a token that was issued to an application with an empty `token_exchange_clients`
- **THEN** the exchange is refused with `unauthorized_client`

#### Scenario: A listed client
- **WHEN** the application lists the client and the client exchanges the same token
- **THEN** a delegated token is issued

#### Scenario: A delegated token is exchanged by another client
- **WHEN** client B exchanges a delegated token of client A, and A does not list B
- **THEN** the exchange is refused with `unauthorized_client`

### Requirement: A scope is resolved again for a new target
When the exchange names a target that the subject token is not for, each scope SHALL be resolved again at that target. A scope that the target does not define SHALL be left out. If no scope is left, the exchange MUST be refused with `invalid_scope`. For a third-party application, the user MUST have consented to the scopes at that target, or the exchange MUST be refused with `invalid_grant`.

#### Scenario: The target defines the scope with fewer permissions
- **WHEN** `tools` holds `tool.mail.invoke` and `tool.read.invoke` in the realm, and only `tool.read.invoke` at the target
- **THEN** the token for the target holds `tool.read.invoke` and not `tool.mail.invoke`

#### Scenario: The target does not define the scope
- **WHEN** the only scope of the exchange is not defined at the target
- **THEN** the exchange is refused with `invalid_scope`

### Requirement: A revoked delegation is not made again from the same token
After a user revokes a delegation, an exchange of the same subject token by the same actor MUST be refused with `invalid_grant`.

#### Scenario: The actor tries again
- **WHEN** a user revokes a delegation and the actor exchanges the same subject token again
- **THEN** the exchange is refused with `invalid_grant`

## MODIFIED Requirements

### Requirement: Delegated scope is an intersection
The scope of a token issued by token exchange MUST be the intersection of three sets:

- the subject token's scope (what the user granted);
- the actor's ceiling: the `actor_token`'s `scope` claim, where a missing claim is an empty set; when no `actor_token` is sent, the subject token's scope;
- the requested `scope`, when one is given.

An `actor_token` whose `scope` claim is empty or missing SHALL allow nothing. If the intersection is empty, the request MUST be refused with `invalid_scope`. The check MUST run at token issuance, not at resource access, so a bad request fails fast. Resource servers SHOULD also check scopes at access time, for defense in depth.

#### Scenario: The request narrows the scope
- **WHEN** the subject token holds `mcp:tools:invoke mcp:tools:list`, the actor token holds both, and the request asks for `mcp:tools:invoke`
- **THEN** the issued token's scope is `mcp:tools:invoke`

#### Scenario: The actor's ceiling narrows the scope
- **WHEN** the subject token holds `mcp:tools:invoke email` and the actor token's `scope` is `mcp:tools:invoke`
- **THEN** the issued token's scope is `mcp:tools:invoke`

#### Scenario: An actor token with an empty scope
- **WHEN** the actor token's `scope` claim is the empty string, or the actor token has no `scope` claim
- **THEN** the request is refused with `invalid_scope`

#### Scenario: Nothing is left
- **WHEN** the three sets have no scope in common
- **THEN** the request is refused with `invalid_scope`
