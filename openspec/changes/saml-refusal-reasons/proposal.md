## Why

When a provider refused a sign-in or sent an encrypted assertion, the log and the audit event said that the signature was wrong. An operator looked for the cause in the certificate, where it was not.

## What Changes

- An answer in which the provider refuses the sign-in is reported as `provider_refused`, with the provider's status in the server log.
- An answer without a readable assertion is reported as such, with the reason in the server log.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `saml-sp-profile`: the reported reason of an answer without an assertion.

## Impact

- **Code:** `src/identity/federation/saml/` (`error.rs`, `response.rs`, `sp.rs`).
- **Guides:** `federation.md`, `security-hardening.md`.
- **Users:** the same answers are refused as before, with the same HTTP status and error code.
