## Why

Cutting off access was done in steps, and each place that accepts a token had its own list of checks. Something that was started before the cut-off, such as an unused authorization code or an approved device, could still become a session after it. An app that was switched off or whose consent was withdrawn lost its refresh tokens, but Hearth went on accepting its access tokens until they expired.

## What Changes

- The change that cuts a user off and the end of the user's sessions are one write. A sign-in or a grant that is under way at that moment does not outlive it.
- What was started before the cut-off ends with it: authorization codes, approved devices, sign-in links and half-finished sign-ins.
- Hearth uses one check for every token it is handed. Archiving or deleting an app, or withdrawing consent, stops the access tokens of that app at Hearth. An API that checks tokens itself goes on accepting them until they expire.
- A refresh is refused while the user is not active or has a required action to finish.
- A user who leaves an organization loses the roles and permissions held in it, for tokens that already name the organization too.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `abuse-prevention`: A-42 names every change that ends a user's sessions, and says what ends with them.
- `oidc-provider`: requirements for the shared token check, for unused codes and for the refresh.
- `rbac-token-claims`: live resolution needs a membership in the token's organization.
