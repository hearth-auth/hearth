## Why

A realm's network list was checked when a session was opened, so a page that changes something earlier
in the flow (a password reset, a set-up page, a mailed link) did its work for an address the realm
refuses. An address that could not be read was not checked at all, and neither was a live session, a
sign-in through an outside provider before it linked an account, or the refresh of an app's tokens.

## What Changes

- Every sign-in, sign-up and recovery page, every pending second-factor or required-action page, and
  the sign-in API check the list before they do anything.
- **BREAKING** In a realm with a list, a request whose address cannot be read is refused.
- **BREAKING** Provider sign-in checks the list before it creates or links anything.
- **BREAKING** A web session ends at its first use from a refused address.
- **BREAKING** An app or device session keeps the address of the browser that approved it and ends at
  the first refresh after the list refuses that address. Such sessions from before this change hold no
  address and end once in a realm with a list.
- A refusal leaves an audit event.
- The list checks the browser that signs in. The address of an app's server is never checked.

## Impact

- Specs: `abuse-prevention`
- Code: `src/protocol/web/network_gate.rs`, `src/protocol/web/routes.rs`, `src/protocol/http/mfa.rs`,
  `src/identity/engine/realms.rs`, `src/protocol/client_info.rs`
