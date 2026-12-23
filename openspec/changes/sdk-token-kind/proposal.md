## Why

Hearth names the kind of a token in its header: `at+jwt` for an access token, `rt+jwt` for a refresh token, `JWT` for an ID token. All three are signed with keys of the same realm, so an API that verifies tokens locally must look at the kind (RFC 9068 §4).

## What Changes

- **BREAKING** `verifyToken()` in the TypeScript, Python and Go SDKs refuses a token whose header `typ` is not `at+jwt`. The middleware in embedded mode answers `401`.
- The READMEs and SDK guides say so.

Introspection and decision mode do not change: there Hearth itself refuses a token that is not an access token.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `sdk-support-contract`: a new requirement for the header `typ`.

## Impact

- **Compatibility:** these SDK versions need a server that sends `at+jwt`. They refuse every access token of an older server, so the server is upgraded first.
