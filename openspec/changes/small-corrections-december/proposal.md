## Why

A review of today's code found small places where the server did less than its specification, or where the specification did not say what the server does.

## What Changes

- The CAPTCHA challenge of an address ends only with a solved CAPTCHA or after `challenge_ttl_secs`.
- The in-memory counters of attempts hold at most 100 000 entries each.
- A backup request for a realm that the caller may not export spends none of the caller's export quota.
- A back-channel logout notice that did not arrive is sent again, at most three times within 42 seconds.
- An authorization request of an app without the `authorization_code` grant goes back to the app as `unauthorized_client`. A full disk or an unavailable cluster answers with a `503` page.
- The text about `permissions` names the tool denies that always stay in a token. The server already does this.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `abuse-prevention`: the challenge state, the bounded counters, the export quota.
- `rp-initiated-logout`: repeats of a logout notice.
- `oidc-provider`: refusals at code issuance.
- `custom-permissions`: tool denies in `permissions`.

## Impact

- **Code:** `src/abuse/`, `src/identity/engine/rate_limit.rs` and its callers, `src/identity/backchannel_logout.rs`, `src/protocol/web/authorize_gate.rs`, `src/protocol/web/oauth_consent.rs`, `src/protocol/http/admin/backup.rs`.
- **Operators:** nothing to configure. An app can receive the same logout token more than once.
