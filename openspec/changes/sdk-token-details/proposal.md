## Why

The SDKs read some details of a token or a request in different ways, and some of the readings are too lenient.

## What Changes

- Every SDK refuses a token without `exp`.
- Claim names match exactly, and scopes come only from the `scope` claim.
- The scheme in the `Authorization` header matches in any case.
- `completeLogin` refuses an empty code verifier.
- The TypeScript `authorize()` sends an empty organization or resource, which Hearth refuses.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `sdk-support-contract`: how the SDKs read a token, and what they refuse before a request.

## Impact

- **Behaviour:** Hearth puts `exp` in every access token, so no access token is refused by mistake.
- The Go `CheckPermissionRequest` cannot tell an empty organization from an unset one; its documentation says so.
