## Why

Token exchange ignored `requested_token_type`. A client that asked for a refresh token or an ID token
got `200` with an access token.

## What Changes

- `requested_token_type` may be left out or name the access token. Any other value is refused with
  `invalid_request`.

## Capabilities

### Modified Capabilities
- `delegated-authorization`: which token types an exchange can ask for.

## Impact

A client that sends another `requested_token_type` now gets `400`. Remove the parameter, or send
`urn:ietf:params:oauth:token-type:access_token`.
