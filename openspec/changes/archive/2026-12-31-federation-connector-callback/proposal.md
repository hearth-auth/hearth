## Why

All connectors of a realm shared one callback address. Hearth could tell which provider had answered only when the provider sends `iss`, and many do not. RFC 9700 §4.4.2 asks for `iss` or for one redirect URI per provider.

## What Changes

- **BREAKING:** the callback address is `/ui/realms/{realm}/federation/callback/{provider key}`. The addresses without a provider key are gone. Operators register the new address at each provider.
- The callback refuses an answer that arrives at the address of another connector, before it exchanges the code.
- A callback that arrives as a POST checks `iss` like a GET.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `abuse-prevention`: A-29 gains the address per connector.

## Impact

- **Code:** `src/identity/federation/service.rs`, `src/protocol/web/federation.rs`, `src/protocol/web/routes.rs`, the admin provider page.
- **Operators:** each OIDC, Google, GitHub and Apple connector needs its new address registered. SAML is unchanged.
