## Why

A few rules around sign-in methods had gaps. A page of the required-action flow did its step also when the flow did not ask for it. The user got a mail when a sign-in method was added, but not when one was removed. A user could not remove an authenticator app that the realm had withdrawn. The SDKs send the realm ID to the magic-link endpoint, which took only the name.

## What Changes

- A required-action page does its step only while the flow asks for it. Otherwise it leads to the step that is next.
- Wrong e-mail codes at the set-up count as failed second factors. At sign-in and at the set-up an attempt counts before the code is checked.
- The user gets a mail when an authenticator app or a passkey is removed, and after a required password change.
- A user can remove an authenticator app that the realm has withdrawn, with a code from it.
- A recovery code stands in for a lost authenticator app on the account page. Where a second factor is required, the old app works until the new one is confirmed.
- `POST /v1/{realm}/auth/magic-link` takes the name or the ID of the realm.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `mfa-policy`: steps of the required-action flow, failed codes at set-up, mails, a withdrawn authenticator app.
- `sdk-support-contract`: the realm in the magic-link path.

## Impact

- **Code:** the required-action pages, the account page, the console's "disable MFA", the magic-link endpoint, the store of pending passkey challenges.
