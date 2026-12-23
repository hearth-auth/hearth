Each task starts with a failing test (red), then the fix (green).

## 1. TypeScript

- [x] 1.1 `hearthMiddleware`, `hearthFastifyHook`, `withHearthAuth`, `hearthEdgeMiddleware` and `getHearthClaims` share `authenticateRequest`
- [x] 1.2 `hearthFastifyHook` returns the reply when it refuses a request (test: `tests/fastify-hook.test.ts`, with the real Fastify)
- [x] 1.3 Roles follow the mode; decision mode needs a permission (test: `tests/middleware-core.test.ts`)
- [x] 1.4 `requirePermission` checks the audience in every mode
- [x] 1.5 `503` when the keys cannot be fetched

## 2. Go

- [ ] 2.1 `net/http`, gin and echo share one check
- [ ] 2.2 `503` when the keys cannot be fetched

## 3. Python

- [ ] 3.1 ASGI, WSGI, FastAPI and Django share one check
- [ ] 3.2 `503` when the keys cannot be fetched
