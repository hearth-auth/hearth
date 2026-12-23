## MODIFIED Requirements

### Requirement: Token exchange targets come from an allowlist
Each `audience` and `resource` value in a token exchange MUST either be an audience the subject token already carries, or equal the `resource_uri` of a protected resource in the realm's identity registry. Any other value SHALL be refused with `400 invalid_target` (RFC 8693 §2.2.2). `audience` SHALL replace the minted `aud`. `resource` SHALL replace it too, so the exchanged token does not keep Hearth's audience. A subject token MAY be one that is bound to a protected resource. A value the subject token already carries in `aud` SHALL be kept verbatim. Any other accepted target SHALL be minted into `aud` in canonical form. There SHALL be no admin REST write API for the registry.

#### Scenario: The audience is a registered protected resource
- **WHEN** a client exchanges a token with `audience=https://mcp.acme.example` and the realm's `protected_resources` lists that URI
- **THEN** the exchanged token's `aud` is `https://mcp.acme.example`

#### Scenario: An unregistered audience
- **WHEN** a client exchanges a token with an `audience` that is neither in `protected_resources` nor in the subject token's `aud`
- **THEN** the response is `400 {"error":"invalid_target"}`

#### Scenario: A resource token cannot come back to Hearth
- **WHEN** a client exchanges a token whose `aud` is a protected resource with `audience=hearth`
- **THEN** the response is `400 {"error":"invalid_target"}`

## ADDED Requirements

### Requirement: A token exchange has one target
A token exchange that names two different targets in `resource` and `audience` SHALL be refused with `400 invalid_target`. A client that needs both asks for one token each.

#### Scenario: Two targets
- **WHEN** a client exchanges a token with `resource` and `audience` set to two different protected resources
- **THEN** the response is `400 {"error":"invalid_target"}`
