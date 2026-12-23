## Why

An exchanged token lets a service call an API for a user, with the scope and lifetime of the
exchange. It is not the user's own sign-in. A code from the JSON authorize routes stands on the token
that asked for it, so the new grant holds at most what that token holds.

## What Changes

- **BREAKING** The JSON authorize routes, the consent endpoints and the passkey endpoints refuse a
  token that carries `act`.
- **BREAKING** The JSON authorize routes refuse a scope or a permission that the bearer token does not
  have. A bearer token for one resource gets a code for that resource only.
- **BREAKING** The JSON authorize routes keep the organization of the bearer token. A user changes the
  organization in the browser flow.

## Capabilities

### Modified Capabilities
- `rbac-token-claims`: the organization of a code from the JSON authorize routes.
- `oidc-provider`: two new requirements, for delegated tokens and for the scope of a non-interactive
  authorize.

## Impact

A service that used an exchanged token to start an authorization flow must send the user's own token.
Introspection, the decision endpoint and further exchanges accept delegated tokens as before.
