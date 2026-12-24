## Why

A sign-in with an outside provider can fail before Hearth reads the provider's answer: another browser, an unknown `RelayState`, an answer that cannot be read. An administrator sees none of these in the audit log. On the other side, every begun provider sign-in writes one event, without a limit, although nobody has signed in yet. And a provider sign-in into a suspended realm ends in a server error.

## What Changes

- Every refused return from a provider writes one event: `saml_login_failed` for SAML, `login_failed` with the method `federation` for the others.
- `saml_login_failed` shares the limit of failed sign-ins. Begun provider sign-ins have a limit of the same size of their own, so that a flood of them does not hide failed ones.
- A sign-in into a suspended realm, or into a disabled account, returns to the login page with an error, and writes no completed sign-in.

## Impact

- Affected specs: `abuse-prevention`
- Affected code: `src/identity/engine/failed_sign_ins.rs`, `src/protocol/web/saml.rs`, `src/protocol/web/federation.rs`
