## Why

A sign-in through an OIDC provider finishes only in the browser that began it (A-48). A SAML sign-in has to give the same promise.

## What Changes

- `begin` sets the `hearth_fed_bind` cookie of A-48, and the ACS refuses a response from a browser without it.
- The refusal happens before the login state is used up, so the browser that began the sign-in can still finish it.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `abuse-prevention`: A-48 covers SAML.
- `saml-sp-profile`: the ACS requires the cookie.

## Impact

- **Code:** `src/protocol/web/saml.rs`, `src/protocol/web/federation.rs`.
- **Operators:** the cookie is `SameSite=None; Secure`, because the IdP answers with a cross-site POST. SAML sign-in therefore needs HTTPS, or `localhost` in development.
