## Why

A DPoP-bound access token is only good together with a proof signed by its key (RFC 9449). The SDKs do not check such proofs, so a resource server that uses one cannot tell whether the caller holds the key. Until the proof check exists, the only safe answer is to refuse the token.

## What Changes

- The TypeScript, Python and Go SDKs refuse an access token with a `cnf` claim, in every authorization mode. The middleware answers `401`, and the answer says that the SDK does not check DPoP proofs.
- The SDK READMEs and the reference for `dpop_bound_access_tokens` say so.

The proof check itself is not part of this change.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `sdk-support-contract`: a new rule for sender-bound tokens.

## Impact

- **Behavior:** an API behind an SDK answers `401` to a bound token. Hearth's own endpoints are unchanged.
