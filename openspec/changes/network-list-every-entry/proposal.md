## Why

A realm's network list was checked when a session was opened, so a page that changes something earlier
in the flow (a password reset, a set-up page, a mailed link) did its work for an address the realm
refuses. An address that could not be read was not checked at all.

## What Changes

- Every sign-in, sign-up and recovery page, every pending second-factor or required-action page, and
  the sign-in API check the list before they do anything.
- **BREAKING** In a realm with a list, a request whose address cannot be read is refused.
- The list checks the browser that signs in. The call that exchanges a code for tokens is not checked.

## Impact

- Specs: `abuse-prevention`
- Code: `src/protocol/web/network_gate.rs`, `src/protocol/web/routes.rs`, `src/protocol/http/mfa.rs`,
  `src/identity/engine/realms.rs`, `src/protocol/client_info.rs`
