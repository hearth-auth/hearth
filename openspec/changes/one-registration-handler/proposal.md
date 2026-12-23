## Why

The two registration addresses had separate handlers that gave different clients for the same body.
The one that discovery names made a public client where RFC 7591 asks for `client_secret_basic`, and
the other refused standard metadata.

## What Changes

- **BREAKING** `POST /realms/{name}/register` without `token_endpoint_auth_method` registers a
  client with a secret. A public client asks for `none`.
- `POST /register` ignores metadata it does not know, and refuses a grant type Hearth does not have.
- Clients registered at `/realms/{name}/register` are no longer limited to `openid`, `profile` and
  `email`. They stay third-party clients that need consent and PKCE.
- Both write the audit event.

## Capabilities

### Modified Capabilities
- `client-authentication`: two new requirements.

## Impact

Browser and native apps that register themselves at the realm address must send
`token_endpoint_auth_method: "none"`.
