## Why

`@hearth-auth/sdk` says that React is optional, but its main entry point loaded React. A Node service without React could not import the SDK, and Next.js server code could not be built with it.

## What Changes

- **BREAKING** The React provider and hooks move from `@hearth-auth/sdk` to `@hearth-auth/sdk/react`.
- The main entry point imports no framework and no UI library.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `sdk-support-contract`: the TypeScript row of the framework adapters names the React path.

## Impact

- **Code:** the TypeScript SDK and the two examples that use the hooks.
- **Docs:** the SDK README and the guides that import a hook.
