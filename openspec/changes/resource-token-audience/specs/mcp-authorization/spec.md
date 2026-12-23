## MODIFIED Requirements

### Requirement: A resource-scoped token names the resource in `aud`
An access token issued for a `resource` MUST carry an `aud` claim that is the requested resource URI and nothing else, whatever grant issued it. If no `resource` parameter is given, the token MUST be scoped to Hearth itself, the default audience. Hearth MAY accept several `resource` parameters in one request; each SHALL then produce a separate token.

#### Scenario: A token for an MCP server
- **WHEN** a client completes an authorization code flow with `resource=https://mcp.example.com`
- **THEN** the access token's `aud` is `https://mcp.example.com`

#### Scenario: A device asks for a resource
- **WHEN** a client starts a device flow with `resource=https://mcp.example.com` and the user approves it
- **THEN** the access token's `aud` is `https://mcp.example.com`, also after a refresh

#### Scenario: A JWT-bearer grant for an unregistered resource
- **WHEN** a client sends a `jwt-bearer` grant with a `resource` that is not a registered protected resource
- **THEN** the response is `400 invalid_target`

#### Scenario: No resource requested
- **WHEN** a client completes a flow without a `resource` parameter
- **THEN** the access token's `aud` is Hearth's default audience

#### Scenario: The audience survives refresh
- **WHEN** a client refreshes an access token that was issued for a resource
- **THEN** the new access token's `aud` is still that resource alone

### Requirement: A resource server introspects as its named client
A resource server SHALL introspect as the client its entry names in `introspection_client`. That client MAY introspect any access token whose `aud` names the resource, including a token exchanged with `audience=` only. Any other client SHALL get `active: false` unless the token's own claims name it. An `introspection_client` that is not an application of the realm SHALL be refused at config load. Without an `introspection_client`, an `audience=`-only token can only be verified offline, and it lapses at `exp`.

#### Scenario: The named client introspects an audience-only token
- **WHEN** the resource's `introspection_client` introspects a token exchanged with `audience=` set to the resource
- **THEN** the response is `active: true`

#### Scenario: An unrelated client introspects the same token
- **WHEN** a different client of the realm introspects that token
- **THEN** the response is `active: false`, also when that client's `access_token_authorization` is `introspection` or `decision`

#### Scenario: The named client does not exist
- **WHEN** a `protected_resources` entry names an `introspection_client` that is not an application of the realm
- **THEN** the config load fails

## ADDED Requirements

### Requirement: A resource-scoped token does not open Hearth's own APIs
Hearth's own APIs SHALL refuse a token whose `aud` does not name Hearth with `401`: the admin API, SCIM, UserInfo and the account endpoints. A client that needs both SHALL ask for two tokens. The endpoints that serve resource servers SHALL accept a token that names a registered protected resource: introspection, the decision endpoint, token exchange and the tool check.

#### Scenario: A resource token at Hearth's own API
- **WHEN** a realm administrator's token issued for `https://mcp.example.com` calls `GET /admin/users`
- **THEN** the response is `401`

#### Scenario: The resource server asks for a decision
- **WHEN** the resource server sends that token to `POST /oauth/authorize` with a permission the user holds
- **THEN** the response is `200` with `{ "allowed": true }`
