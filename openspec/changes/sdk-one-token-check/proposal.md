## Why

Each SDK has several request adapters (Express, Fastify, Next.js, `net/http`, gin, echo, ASGI, WSGI, FastAPI, Django). They did not all give the same answer for the same token and the same configured authorization mode. An application should be able to change the adapter without changing who gets in.

## What Changes

- Every adapter of an SDK uses one token check, which follows the configured mode.
- A refused request ends in the adapter: no route handler runs after it, whatever other hooks the framework has.
- The configured audience counts in every mode. In introspection and decision mode the claims are used only after Hearth accepted the token, or after a local check.
- **BREAKING** A token that is sent must be valid, also where a token is optional.
- **BREAKING** When the issuer's keys cannot be fetched, the middleware answers `503`, not `401`: the token may be good, and a client should keep it.
- **BREAKING** A guard that the mode cannot check live is refused at setup.
- **BREAKING** An introspection answer without `mode` is refused.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `sdk-support-contract`: one requirement for the token check that all adapters share.

## Impact

- **Code:** the TypeScript, Go and Python SDKs. The server does not change.
- **Docs:** the SDK READMEs and `docs/guides/sdks/`.
