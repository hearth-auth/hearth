## Why

Hearth filled a parameter that a signed request object left out from the unsigned request beside it,
in three copies of the merge that disagreed. RFC 9101 says that only the signed parameters count. A
push that carried everything in the request object was refused, and the JSON authorization endpoint
dropped a pushed `prompt` and a pending required action.

## What Changes

- **BREAKING** Parameters beside `request` are ignored, at `/authorize` and at `/as/par`.
- **BREAKING** `request` together with `request_uri` is refused, and `request_uri` cannot be pushed.
- `max_age` is honoured in a request object and in a pushed request, also when a `request_uri` goes to the JSON endpoint.
- A pushed request that needs a new sign-in finishes after it.
- A push may carry its parameters in the request object alone.
- The JSON authorization endpoint refuses a pushed `prompt` that needs a page, and a user with a
  pending required action.

## Capabilities

### Modified Capabilities
- `oidc-provider`: the request-object rules, and four new requirements.

## Impact

A client that signs only some of its parameters must sign all of them.
