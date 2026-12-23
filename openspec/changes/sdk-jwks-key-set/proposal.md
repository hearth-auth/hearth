## Why

`docs/guides/disaster-recovery.md` says that a token signed with a rotated-out key stops validating at once. The key caches of the Go and Python SDKs must follow that. During a planned rotation Hearth publishes both keys, so there is no reason to keep a key that is gone.

## What Changes

- In the Go and Python SDKs each JWKS fetch replaces the whole key set, as in the TypeScript SDK.
- The Go, Python and TypeScript SDKs refuse a token whose header names no `kid` when they verify its signature.
- In Go, concurrent callers share one discovery or JWKS fetch, and a caller stops waiting when its context ends.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `sdk-support-contract`: JWKS cache rules.

## Impact

- **Code:** the key caches of the Go and Python SDKs, and the `kid` check of the TypeScript SDK.
- **Merge order:** the active change `fix-spec-drift-defects` modifies the same requirement. The text here holds its scenario too, so either change can be archived first.
