## Why

Sign-in through an outside provider stopped short in several places. The button of a SAML provider ended in an error, the app that asked for the sign-in was forgotten, a cancelled sign-in showed nothing, and an account without a password could not add a second provider. Some links between accounts were also made or kept when they should not be.

## What Changes

- Every provider button works, keeps the page the user came from, and also appears on an open registration page.
- A cancelled or failed sign-in returns to the realm's login page, with a message.
- A link is confirmed with the password, or with any fresh sign-in to the account.
- A user ID at the provider that is not a usable address gets an account of its own, and so does each spelling of it.
- **BREAKING:** `type: microsoft` is refused when the configuration is read. Use `type: oidc` with your own tenant's endpoints.
- **BREAKING:** an address that `claim_mappings` takes from another claim counts as unverified, unless `email_verified` is mapped too.
- **BREAKING:** one account holds one identity of each provider.
- **BREAKING:** a provider key that points at another issuer loses its links.
- **BREAKING:** `allowed_auth_methods` covers providers, under the name `federation`.
- Sessions end with the link or connector they began through, and no later than the provider's own SAML session.
- An expired certificate of a SAML provider gives a warning.
- An administrator's account is never linked without asking.
- A SAML name that changes at each sign-in is refused, unless `external_sub` is mapped.
- `return_to` refuses every value that a browser could read as another host.

## Capabilities

### New Capabilities

- `provider-sign-in`: sign-in through an outside provider, and the links between accounts.

### Modified Capabilities

- `abuse-prevention`: a refused callback returns to the realm's login page.
- `saml-sp-profile`: names that change are refused.

## Impact

- **Code:** `src/protocol/web/`, `src/identity/federation/`, `src/identity/engine/federation.rs`, the connector settings.
- **Operators:** check `claim_mappings` for `email`, and any `type: microsoft`, before the upgrade.
