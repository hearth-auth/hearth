## Why

The SDKs have `inOrg()`, `organizationId()` and `useInOrg()`, but no login call could ask for an organization. So the token of a member had no `oid`, and these checks were always false. After a page reload the browser SDK was signed out until the app called a refresh by itself, and nothing told the app or the React hooks that the token had changed.

## What Changes

- The login call of every SDK takes the `organization`, `prompt` and `resource` parameters of `/authorize`.
- `createHearthAuth` gets `restoreSession()` and `onTokenChange()`, and a configurable `scope`. The React hooks check again when the token changes.
- The login samples handle a callback that carries an `error`, for example when the user pressed Deny.
- A token call that the server refuses with `required_actions_pending` raises `RequiredActionError` with the names of the actions. The names were lost before.
- Each README says which server the SDK is for. A compatibility matrix is not needed: the SDK and the server have the same major version.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `sdk-support-contract`: login options, the browser session after a reload, pending actions, and the README line on the server version.

## Impact

- **Code:** the TypeScript, Python and Go SDKs, their READMEs and guides.
- **Compatibility:** without the new options the authorization URL stays as it was. Code that catches the general server error for `required_actions_pending` now gets `RequiredActionError`.
