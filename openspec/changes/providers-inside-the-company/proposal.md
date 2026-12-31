## Why

A company that runs its own identity provider often gives it a private address and a certificate of its own authority. Hearth refused both, with no way to allow them, and `hearth config validate` said nothing. Besides that, a provider that sends the address only from its userinfo endpoint, or signs ID tokens with another standard algorithm than RS256, could not be used, and an administrator could not see why a sign-in failed.

## What Changes

- New setting `security.login_providers` with `allowed_networks` and `ca_file`. Both are empty by default, so nothing changes for an installation that does not set them. It counts for login providers only: webhooks and logout notices stay limited to public addresses.
- Hearth asks a configured `userinfo_endpoint` for the details that an ID token leaves out.
- ID tokens signed with any standard asymmetric algorithm are accepted.
- The server log and the audit log name the cause of a failed sign-in with a provider.
- `hearth config validate`, the start and a reload warn about provider settings that have no effect or cannot work.
- The refusal of an address no longer tells the caller whether the host exists or which address it has.
- A SAML user without a mapped display name gets the first and the last name.
- The console shows the addresses and settings of a provider, and what to enter at a SAML provider.

## Capabilities

### New Capabilities

- `outbound-calls`: which servers Hearth calls, and with which trust.

### Modified Capabilities

- `provider-sign-in`: userinfo, algorithms, causes, warnings.
- `saml-sp-profile`: the display name.

## Impact

- **Code:** `src/webhook/` (`ssrf.rs`, `outbound_policy.rs`), `src/identity/federation/`, `src/protocol/web/` (`federation.rs`, `saml.rs`, `admin/identity_providers.rs`), `src/config/`.
- **Dependency:** `webpki-root-certs`, the public authorities as certificates, needed to trust them besides a company authority. The same list is already part of the binary through `webpki-roots`.
- **Operators:** the audit reason of a provider's error other than a cancel is now `provider_refused`, before `denied`.
