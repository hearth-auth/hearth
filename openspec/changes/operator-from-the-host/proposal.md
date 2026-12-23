## Why

When no administrator could sign in to the console, there was no way back. The setup page is closed once a realm exists, and `hearth admin token` needs an account that holds `hearth.admin`. A server whose realms all come from `hearth.yaml` opens the setup page only with the token of its first start.

## What Changes

- New command `hearth admin create`. On the host of a stopped server it creates a new operator, an account in the system realm with `hearth.admin`, and prints a link that sets the password once.
- The command closes the setup page of the first start. A server with an account in the system realm no longer opens that page again at a start.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `rbac-admin-api`: an operator can be created on the host.

## Impact

- **Code:** `src/cli/`, `src/identity/host_operator.rs`. No change to the stored format.
- **Security:** whoever can run the command can already read and write the store with its keys. The command leaves a record in the audit trail, and the new account needs a second factor.
