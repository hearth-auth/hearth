## Why

An application that follows the OAuth standards, and a browser page that uses Hearth from its own
origin, met several answers that did not hold: a machine token that outlived the lifetime the realm
sets, a page that could not read `/userinfo`, a magic link redeemed for no application, refused
tokens without a challenge, error bodies in more than one form, and discovery fields that did not
describe the realm.

## What Changes

- **BREAKING** A magic link at the token endpoint is redeemed by an application, which
  authenticates like it does for a code. Its token belongs to that application, carries what the
  application asked for, and is bound to a proved key.
- **BREAKING** The access-token lifetime of a realm also counts for `client_credentials` and
  `jwt-bearer`.
- **BREAKING** A scope that names a permission the realm does not know is `invalid_scope`.
- **BREAKING** Token exchange needs `subject_token_type`, as RFC 8693 says.
- **BREAKING** An application whose grant is not in its `grant_types` gets `unauthorized_client`.
- **BREAKING** The admin API refuses `require_consent: false` for a third-party application, as
  `hearth.yaml` does.
- `/userinfo` and `/v1/me/permissions` answer the registered origins of the token's application, and
  `/userinfo` shows no permission that the token does not carry.
- A refused token comes with a `WWW-Authenticate` challenge, and every refusal of the OAuth
  endpoints has `error` and `error_code`.
- Discovery names `registration_endpoint` only where the realm accepts registrations, says that
  front-channel logout works, and no longer carries `resource_indicators_supported`, which no
  standard defines. The protected-resource document lists only scopes that the realm knows.
- Dynamic registration keeps the logout addresses of RFC 7591 clients.

## Capabilities

### Modified Capabilities
- `oidc-provider`: the magic-link grant, machine-token lifetime, refusals, discovery, cross-origin
  answers.
- `client-authentication`: logout addresses at registration, consent of third-party applications.
- `mcp-authorization`: the discovery field for resource indicators goes.
- `rbac-token-claims`: unknown permissions in `scope`.

## Impact

An application that redeems magic links at `/token` must send its `client_id`, and its secret if it
has one. The SDKs do. A client that sent a misspelled permission in `scope` now gets an error where it
got a token without that permission. A machine client must be ready for shorter tokens in a realm that
sets a shorter lifetime.
