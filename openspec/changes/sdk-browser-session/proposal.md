## Why

"Browser login flow" does not say what happens when a refresh fails, or when two tabs hold one session. It also asks for a refresh through a hidden iframe; the SDK uses refresh tokens.

## What Changes

- The silent refresh uses the refresh token. A failed one is tried again; a refused token ends the local session.
- One refresh at a time holds across tabs that share a session. They share its result, and the logout.
- Login and logout use the realm's own endpoints.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `sdk-support-contract`: the browser login flow.

## Impact

- **Code:** `createHearthAuth`, `HearthApiClient` and `AdminClient` of the TypeScript SDK.
- **Browser support:** turns between tabs need the Web Locks API and `BroadcastChannel`. Without them each tab refreshes on its own, as before.
