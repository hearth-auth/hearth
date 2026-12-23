## Why

An exchanged token lets a service call an API for a user, with the scope and lifetime of the
exchange. The JSON authorize routes accepted it as the user's own sign-in, and so did the consent and
passkey endpoints. The authorize routes also did not compare the requested scope with the scope of the
token that asked.

## What Changes

- **BREAKING** The JSON authorize routes, the consent endpoints and the passkey endpoints refuse a
  token that carries `act`.
- **BREAKING** The JSON authorize routes refuse a scope that is wider than the bearer token's.

## Capabilities

### Modified Capabilities
- `oidc-provider`: two new requirements, for delegated tokens and for the scope of a non-interactive
  authorize.

## Impact

A service that used an exchanged token to start an authorization flow must send the user's own token.
Introspection, the decision endpoint and further exchanges accept delegated tokens as before.
