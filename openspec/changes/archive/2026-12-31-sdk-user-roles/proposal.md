## Why

The server can give a user a role (`POST /admin/users/{id}/roles`), and the contract names the route, but no SDK had a method for it. The server now also has routes for the members and the invitations of an organization, and the contract forbade SDK methods for them because there were none. An application had to write these requests itself.

## What Changes

- The admin client of the TypeScript, Python and Go SDKs lists the roles of a user, gives a role, for the whole realm or in one organization, and takes it away.
- In Python and Go, the calls that create and change a role take its scope kind, as in TypeScript. Without it, no role for an organization can be made with these SDKs.
- The same admin clients list, add, change and remove the members of an organization, and list, create and revoke its invitations.

## Capabilities

### New Capabilities
None.

### Modified Capabilities
- `sdk-support-contract`: the names of the methods.

## Impact

- **Code:** the admin clients, their READMEs and guides. The server does not change.
- **Compatibility:** only additions.
