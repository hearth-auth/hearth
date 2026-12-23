## Why

Each token that names an unknown signing key makes an SDK download the realm's keys again. No valid token is needed, so junk tokens turn into requests to Hearth, and can use up the request limit of the API's address.

## What Changes

- The Go, Python and TypeScript SDKs re-fetch the keys for unknown `kid` values at most once per 10 seconds.
- The TypeScript SDK shares one fetch between concurrent callers, as Go and Python do.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `sdk-support-contract`: the JWKS cache rules. This builds on the change `sdk-jwks-key-set`; archive that one first.

## Impact

- **Behaviour:** when Hearth rotates its key while junk tokens arrive, a token with the new key can be refused for up to 10 seconds.
