## Why

`POST /webauthn/auth/complete` checked the passkey, but not whether the account and the realm may sign in. The registration pages offered browsers an algorithm that Hearth cannot check, and left out one that it can.

## What Changes

- `POST /webauthn/auth/complete` refuses a user who is not active, a realm that is not active, and a realm whose `allowed_auth_methods` leaves out `passkey`.
- The registration pages offer ES256 and EdDSA. RS256 is no longer offered.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `mfa-policy`: who can sign in with a passkey through the API, and the algorithms of a new passkey.

## Impact

- **Code:** the passkey engine, the REST handler, the account page and the set-up page.
- **API:** `POST /webauthn/auth/complete` can answer `401` and `403` where it answered `200`.
