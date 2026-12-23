## Why

Clients that follow RFC 9449 send a bound access token as `Authorization: DPoP`, which Hearth refused.
Four other parts of the RFC were missing: token exchange did not honour `dpop_bound_access_tokens`,
a public client could not bind an existing grant at refresh, introspection did not name the key, and an
authorization code could not be tied to a key.

## What Changes

- **BREAKING**: a bound access token is sent as `Authorization: DPoP <token>` with a proof. The same
  token sent as `Bearer` is refused, and an unbound token sent as `DPoP` is refused.
- **BREAKING**: a client with `dpop_bound_access_tokens: true` needs a proof for token exchange too.
- **BREAKING**: introspection answers `token_type` with `Bearer` or `DPoP` (it was `access`), and adds
  `cnf`. `aud` is a string, or a list when the token names several audiences.
- A public client that refreshes an unbound grant with a proof gets a bound grant.
- `dpop_jkt`, or a proof at the pushed-authorization endpoint, ties an authorization code to a key.
  A proof at that endpoint needs the server's nonce, as at `/token`.
- A request with more than one `DPoP` header is refused.

## Capabilities

### Modified Capabilities
- `dpop`: the scheme, token exchange, refresh, introspection and code binding.

## Impact

Clients that send bound tokens to Hearth change `Bearer` to `DPoP`. Tokens without `cnf.jkt` do not
change.
