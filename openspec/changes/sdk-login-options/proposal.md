## Why

The SDKs have `inOrg()`, `organizationId()` and `useInOrg()`, but no login call could ask for an organization. So the token of a member had no `oid`, and these checks were always false. After a page reload the browser SDK was signed out until the app called a refresh by itself, and nothing told the app or the React hooks that the token had changed.

## What Changes

- The login call of every SDK takes the `organization`, `prompt` and `resource` parameters of `/authorize`.
- `createHearthAuth` gets `restoreSession()` and `onTokenChange()`, and a configurable `scope`. The React hooks check again when the token changes.
- The login samples handle a callback that carries an `error`, for example when the user pressed Deny.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `sdk-support-contract`: login options, and the browser session after a reload.

## Impact

- **Code:** the TypeScript, Python and Go SDKs, their READMEs and guides.
- **Compatibility:** additions only. Without the new options the authorization URL stays as it was.
