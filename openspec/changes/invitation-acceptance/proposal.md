## Why

An organization invitation proves that a person reads one mailbox. The link created an account without a password, and it did not ask an existing user to sign in. In a realm with `mode: invite_only` the registration form refused every invitation, and the mailed link led to the default realm.

## What Changes

- **BREAKING**: a person who has an account signs in to it before accepting an invitation.
- **BREAKING**: a person without an account sets a name and a password on the invitation page. The account is active and its address counts as verified, because the link was mailed there.
- The invitation page treats an account that waits and was never verified as new. Sign-in methods set before are removed.
- With `mode: invite_only`, the registration form accepts the invitation token, creates the account and joins the organization in one step.
- The account, the membership and the spent invitation are stored in one write. A refused password or a full organization leaves the invitation open.
- The mailed link opens the page of the realm that the organization belongs to.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `abuse-prevention`: A-28 says who can accept an invitation.

## Impact

- **Code:** `src/identity/engine/joining.rs`, `src/protocol/web/handlers/invitation.rs`, `src/protocol/web/admin/orgs/invitations.rs`.
- **Library users:** `accept_invitation` takes who accepts, and `RegisterUserResponse::verification_token` is an `Option`.
