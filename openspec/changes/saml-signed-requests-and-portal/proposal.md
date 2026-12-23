## Why

`sign_authn_requests: true` was accepted in `hearth.yaml` and did nothing, so an identity provider that asks for signed requests refused every sign-in. And a user who opened Hearth from the company portal got an error.

## What Changes

- With `sign_authn_requests: true`, Hearth signs the `AuthnRequest` with the realm's SAML key, and the SP metadata says so.
- With the new key `portal_sign_in: true`, a message from the provider's portal starts a normal sign-in at that provider. The message itself is never accepted.
- **Exception to the signing rule:** RSA-SHA256 is allowed for a SAML `AuthnRequest`. Everything else is as before.
- The SP metadata answers with an error when the realm's key cannot be read, not without a certificate.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `saml-sp-profile`: signed requests, and sign-in from the portal.

## Impact

- **Code:** `src/protocol/web/saml.rs`, `src/identity/federation/saml/binding.rs`, the connector settings.
- **Operators:** both switches are off by default. A connector that already has `sign_authn_requests: true` sends signed requests after the upgrade.
