## Why

Revoking a session also ends the refresh tokens that were issued for it. When that second step failed, the caller still got a success. Deleting a user left the records of the user's refresh tokens and delegations behind. In a cluster, a node that did not have the last refresh yet took the newest token for a stolen one and signed the user out.

## What Changes

- Ending the refresh tokens of a session is one conditional write per grant, the same one for every way to revoke.
- If a grant could not be ended, the request answers with the error. The other grants are ended all the same, and the request can be repeated.
- Deleting a user deletes the records of the user's refresh tokens and delegations.
- A grant ends because of a reused token only if the record that shows the reuse is still the newest one.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `oidc-provider`: what a revocation promises, and what a deleted user leaves.

## Impact

A session revocation that used to answer with a success although a grant stayed now answers with an error. No API or storage format changes.
