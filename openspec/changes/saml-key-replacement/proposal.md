## Why

A realm's SAML signing key lives for ten years, and nothing could replace it. After a theft, or before the certificate expires, an operator had no way out.

## What Changes

- `POST /admin/realms/{id}/replace-saml-key` replaces the key in two steps, so that a provider knows the new certificate before Hearth signs with it, or in one step for a stolen key.
- Every node of a cluster signs with the stored key, not with a copy in its memory.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `saml-sp-profile`: replacing the signing key.

## Impact

- **Code:** `src/identity/engine/saml.rs`, `src/protocol/http/admin/realms.rs`, the SP metadata.
- **Stored data:** the new key waits in the same encrypted record as the current one, so backups carry both.
