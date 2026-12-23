## Why

An API that checks tokens locally could tell an access token from a refresh token only by Hearth's
own `token_type` claim. Both carried the header `typ` `JWT`, so a standard RFC 9068 verifier could
not do its token-kind check, and refused every Hearth access token.

## What Changes

- **BREAKING** An access token carries the header `typ` `at+jwt` (RFC 9068 §2.1), whatever grant
  issued it. A refresh token carries `rt+jwt`. A capability token carries `cap+jwt`.
  An ID token keeps `JWT`.
- `client_credentials` and JWT-bearer access tokens carry the `client_id` claim, as the
  `client-authentication` spec already asks.
- **BREAKING** Hearth refuses a token whose header does not match its `token_type` claim. That
  includes access and refresh tokens from before the upgrade: apps get new ones with one new
  authorization. Browser sessions stay.

## Capabilities

### Modified Capabilities
- `rbac-token-claims`: a new requirement for the header `typ`.
- `rp-initiated-logout`: `id_token_hint` takes an ID token only.

## Impact

APIs that verify Hearth tokens locally: one that insists on `typ` `JWT` must accept `at+jwt`. In a
cluster, nodes on the old and the new version refuse each other's access and refresh tokens until
all are upgraded.
