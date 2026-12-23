## Why

Each OAuth endpoint had two handlers, one for the root address and one for the realm's own address.
They had drifted: a browser app on another origin could sign in through neither, tokens issued under
the realm address were not counted, and some endpoints existed at the root only.

## What Changes

- One handler per endpoint, served at both addresses.
- A browser app on an origin that its client lists can sign in and refresh at both addresses.
- `/clients`, `/v1/me/permissions`, `/oauth/authorize` and `/oauth/consents` answer under
  `/realms/{name}` too.
- A missing grant parameter answers `invalid_request`.

## Capabilities

### Modified Capabilities
- `oidc-provider`: three new requirements.

## Impact

Clients that matched the old text in `error` for a missing parameter. The gauge
`hearth_active_sessions` no longer drops below the real count.
