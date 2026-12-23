## MODIFIED Requirements

### Requirement: Framework adapters
Every SDK SHALL ship its framework adapters so that the core client does not import a web framework or a UI library. The adapters live here:

| SDK | Adapters | Dependency |
|---|---|---|
| TypeScript | Express `hearthMiddleware`, Fastify `hearthFastifyHook`, Next.js (`@hearth-auth/sdk/nextjs`, `@hearth-auth/sdk/nextjs/edge`), React hooks (`@hearth-auth/sdk/react`) | `react` and `next` are optional peer dependencies |
| Go | `net/http` `RequirePermission`; gin (package `hearth/gin`); echo (package `hearth/echo`) | Subpackages of the one module; its `go.mod` requires gin and echo |
| Python | ASGI and WSGI middleware in the core; FastAPI (`hearth.fastapi`); Django (`hearth.django`) | The `fastapi` and `django` extras |
| PHP | PSR-15 `HearthMiddleware`; Laravel (`Hearth\Laravel`) | `illuminate/support` is suggested, not required |

#### Scenario: TypeScript core without a framework
- **WHEN** an application installs `@hearth-auth/sdk` without React or Next.js
- **THEN** the SDK installs and verifies tokens

#### Scenario: Main entry point in Next.js server code
- **WHEN** a Next.js Route Handler imports `HearthClient` from `@hearth-auth/sdk`
- **THEN** the application builds, and the import does not load React

#### Scenario: Go service without gin
- **WHEN** a Go service imports only package `hearth`
- **THEN** it builds and verifies tokens without importing gin or echo
