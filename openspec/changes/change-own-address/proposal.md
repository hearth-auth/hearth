## Why

A user cannot change their own e-mail address. The rules for it exist (A-19), but no page uses them, and only an administrator can change an address.

## What Changes

- The account page gets a form that changes the address. It asks for the user's strongest sign-in method again. The link goes to the new address, and the change takes effect when it is opened.
- The old address gets a message when the change is asked for and when it is done.
- The page answers the same text when the new address belongs to another account.
- A link that changes the address ends with the access it was asked under: ending all sessions, a new password or a disabled account makes it invalid.
- The link works only in a browser that is signed in to the account. In a realm that allows only some domains, the new address must have one of them.
- The old address stays reserved for the user for 90 days, whoever changes it. A user of the configuration file who changed the address does not come back as a second account at the next start.
- An account that a SCIM directory manages cannot change its address itself.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `abuse-prevention`: A-19, A-20.

## Impact

- `src/identity/engine/account_email.rs`, `src/identity/engine/user_write.rs`, `src/config/reconcile.rs`, `src/protocol/web/account.rs`, two e-mail templates, one account template.
- A directory account is known by its `externalId`. An account that a directory created without one counts as unmanaged.
- A SCIM directory or an operator that gives the old address of one user to another existing user is refused for 90 days. Creating a user with a provisioning token still takes a reserved address.
- A backup holds no reservations. After a restore into an empty data directory, a user of the file who changed the address is created again unless the file has the new address.
