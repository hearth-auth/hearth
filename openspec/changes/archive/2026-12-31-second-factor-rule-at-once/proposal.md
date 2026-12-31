## Why

A rule that requires a second factor was checked at sign-in only. Apps that were signed in without a second factor kept their tokens, and could renew them until the session ended. The owner decided that the rule holds at once: to sign in again is acceptable (#767).

## What Changes

- **BREAKING:** the token endpoint compares the proof of the user's sign-in with the rule in force, for an authorization code, a refresh token, a device code and a token exchange. If the proof is not enough, it answers `400` with `invalid_grant`. The user signs in again and proves the factor.
- The rule is the one of the realm, an organization or a role of the user, or the application, and `webauthn_required`.
- A refusal does not use up a refresh token or a device code, and does not end the session.
- Users who proved a sufficient factor notice nothing. Tokens of clients and agents without a user are not concerned.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `mfa-policy`: the token endpoint enforces the rule in force.

## Impact

- **Users:** when an operator turns the rule on, users who signed in without a second factor sign in again in each app, at the latest when the access token expires.
- **Apps:** no change; `invalid_grant` already means that a new sign-in is needed.
- **Code:** the session policy check, the code, refresh, device and exchange grants, `tests/entry_point_invariants.rs`.
