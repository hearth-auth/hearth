## Why

The two registration addresses had separate handlers that gave different clients for the same body.
The one that discovery names made a public client where RFC 7591 asks for `client_secret_basic`, and
the other refused standard metadata.

## What Changes

- **BREAKING** `POST /realms/{name}/register` without `token_endpoint_auth_method` registers a
  client with a secret. A public client asks for `none`.
- **BREAKING** Both addresses refuse `client_credentials`, `jwt-bearer` and `token-exchange` in
  `grant_types`. An administrator registers a client for these.
- Both refuse the settings of an administrator, such as `require_pkce` and `trust_level`.
- `POST /register` ignores metadata it does not know, and refuses a grant type Hearth does not have.
- Clients registered at `/realms/{name}/register` are no longer limited to `openid`, `profile` and
  `email`. They stay third-party clients that need consent and PKCE.
- Both write the audit event.

## Capabilities

### Modified Capabilities
- `client-authentication`: four new requirements.
- `custom-permissions`: what dynamic registration stores for a client.

## Impact

Browser and native apps that register themselves at the realm address must send
`token_endpoint_auth_method: "none"`.
