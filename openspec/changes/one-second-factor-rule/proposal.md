## Why

Several parts of Hearth each decided on their own whether a user holds a second factor: the sign-in pages, the session gate, the authorization endpoint, device approval and the enrolment steps. They did not agree. A user could be asked for a factor that the next check refused, or be sent in a circle.

## What Changes

- One rule gives the next step of a sign-in, from the first step, the proof so far, the factors the user holds, the methods the realm offers and whether MFA is required. Every part above uses it.
- A passkey is asked for before an e-mail code, and a sign-in that starts from the mailbox is never asked for an e-mail code.
- A factor that the realm no longer offers does not count. A user whose only factor was TOTP can use it once more, only to set up a method that the realm offers.
- Set-up is not offered while the user holds a withdrawn TOTP or passkey that the sign-in has not proved. That factor is asked for once, first.
- A user who has no factor that satisfies MFA is offered set-up when an application or a device approval requires MFA, and keeps the session until then.
- A factor set up during an authorization request counts for that request and for the browser session.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `mfa-policy`: the order of factors, withdrawn methods, set-up on demand.

## Impact

- **Code:** `src/identity/second_factors.rs` (the rule), the session gate, and the sign-in, authorization, device and required-action pages under `src/protocol/web/`.
- **UI:** the authenticator-code page and the passkey page have a second text for a withdrawn method.
- **Config, API:** no new keys or endpoints.
