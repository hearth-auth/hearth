## Why

The mail with a sign-in code says how long the code is valid, 10 minutes by default. The sign-in that waits for the code ended after 5 minutes, so a correct code was refused.

## What Changes

- A sign-in that waits for a mailed code stays open for as long as the code is valid, counted from the last mail.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `mfa-policy`: how long a mailed sign-in code can be used.

## Impact

- **Code:** the cookies of a pending sign-in and the page for the e-mail code.
