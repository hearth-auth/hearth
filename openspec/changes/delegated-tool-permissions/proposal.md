## Why

An agent that acts for a user calls tools for that user. A delegated token got the intersection of
the user's and the actor's permissions, and an actor has none, so it could call no tool. The exchange
also accepted a token that was issued to any other application, and it kept a scope name for a target
that gives the name another meaning.

## What Changes

- **BREAKING** A client exchanges only its own tokens, and the tokens of an application that lists it
  in `token_exchange_clients`. A token that names no client is refused.
- A delegated token carries the tool permissions of the user that its scopes name, and no others.
- A deny of the user stays in the delegated token.
- **BREAKING** For a new target, a scope is resolved again at that target. A third-party application
  needs the user's consent for the target.
- The decision endpoint answers a question for `tool.{name}.invoke` with the rule of `/v1/tools/invoke`:
  a permission through a tool group counts, and a deny wins.
- **BREAKING** An actor token without a `scope` claim allows nothing.
- After a user revokes a delegation, the same client cannot make it again from the same token.

## Capabilities

### Modified Capabilities
- `delegated-authorization`: who may exchange, the scope at a new target, a revoked delegation.
- `rbac-token-claims`: the permissions of a delegated token.

## Impact

`token_exchange_clients` is empty by default. An operator whose services exchange the tokens of
another application lists each of these services on that application: in `hearth.yaml`, with
`PATCH /admin/applications/{id}`, or in the console.
