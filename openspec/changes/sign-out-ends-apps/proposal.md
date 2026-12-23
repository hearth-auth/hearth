## Why

A user who signs out expects to be signed out. Today, signing out at Hearth, ending a session on the account page or having it ended by an administrator ends only the browser session. The apps that the user opened from it stay signed in, and their refresh tokens go on working.

## What Changes

- **BREAKING:** when a sign-in ends, the sessions of all apps that were opened from it end in the same write, and each of those apps gets its logout notice. This holds for a sign-out in the Hearth pages, RP-initiated logout from any of the apps, and a session that the user or an administrator ends.
- Ending the session of one app ends only that app.
- When the same user signs in again in the same browser, the apps stay signed in and belong to the new sign-in. When another user signs in, the apps of the first user end.
- `offline_access` has no special rule.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `rp-initiated-logout`: which sessions a logout ends, and which clients get a notice.
- `abuse-prevention`: A-18, what ends together with a sign-in.

## Impact

- `src/identity/engine/access_cut.rs`, `sessions.rs`, `oauth_endpoints.rs`; the sign-in handlers in `src/protocol/web/`.
- An app that has to work while the user is signed out needs its own credentials (client credentials), not the user's sign-in.
