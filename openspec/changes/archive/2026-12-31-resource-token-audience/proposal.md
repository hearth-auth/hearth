## Why

An access token issued for a `resource` carried two audiences: the resource and Hearth. An audience
says where a token may be used, so a token for one API should work at that API only.

## What Changes

- **BREAKING** An access token issued for a `resource` names that resource alone in `aud`, for every
  grant: authorization code, refresh, client credentials, device code, JWT bearer and token exchange.
- **BREAKING** Hearth's own APIs refuse such a token with `401`. A client that needs both asks for two
  tokens.
- **BREAKING** An application in `introspection` or `decision` mode sees a resource token at the
  introspection endpoint only as the resource's `introspection_client`, or when the token names it.
- **BREAKING** A token exchange that names two different targets in `resource` and `audience` is refused.
- Introspection, the decision endpoint, token exchange and the tool check accept a token that names a
  registered protected resource, so a resource server can still check and exchange it.

## Capabilities

### Modified Capabilities
- `mcp-authorization`: the audience of a resource-scoped token, and who may introspect one.
- `oidc-provider`: the audience of an exchanged token.

## Impact

Clients that send one token both to their API and to Hearth. Tokens issued before the upgrade keep
both audiences until they expire. In a cluster, a node on the old version refuses the new tokens at
the decision endpoint and in token exchange until it is upgraded.
