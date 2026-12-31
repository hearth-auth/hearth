## Why

The server can give a user a role (`POST /admin/users/{id}/roles`), and the contract names the route, but no SDK had a method for it. An application had to write that request itself.

## What Changes

- The admin client of the TypeScript, Python and Go SDKs lists the roles of a user, gives a role, for the whole realm or in one organization, and takes it away.
- In Python and Go, the calls that create and change a role take its scope kind, as in TypeScript. Without it, no role for an organization can be made with these SDKs.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `sdk-support-contract`: the names of the three methods.

## Impact

- **Code:** the admin clients, their READMEs and guides. The server does not change.
- **Compatibility:** only additions.
