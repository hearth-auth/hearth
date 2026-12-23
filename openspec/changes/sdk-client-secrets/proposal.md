## Why

`sdk-support-contract` describes the device flow and the code exchange without the client secret. Hearth authenticates a confidential client on both, so an SDK that follows the text cannot serve one.

## What Changes

- Every token and device request carries the configured client secret, in the TypeScript, Python and Go SDKs.
- HTTP Basic credentials are form-encoded first (RFC 6749 §2.3.1).
- The Python passkey registration calls send the user's access token.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `sdk-support-contract`: client authentication and passkey registration.

## Impact

- **Code:** the hand-written clients of the three SDKs. Public clients see no change.
