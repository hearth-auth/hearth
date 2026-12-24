## Why

A linked provider is a sign-in method. The page that links one to an existing account took the password alone, also from a user who holds an authenticator app or a passkey, while every other change of sign-in methods asks for the strongest proof.

## What Changes

- **BREAKING:** the page takes no password from a user who holds an authenticator app or a passkey. It sends that user to sign in, and links after a sign-in that proved the second factor, or after a code or a passkey on the page.
- A sign-in without the password, for example by a mailed link, no longer replaces the password of an account that has one.
- A wrong code or passkey does not use up the offer.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `mfa-policy`: linking a provider is a change of sign-in methods.
- `provider-sign-in`: the proof on the confirm page.

## Impact

- **Code:** the page that confirms a link. It calls the same check as the account page.
