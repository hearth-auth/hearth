## Why

A review of today's code found small places where the server did less than its specification, or where the specification did not say what the server does.

## What Changes

- The CAPTCHA challenge of an address ends only with a solved CAPTCHA or after `challenge_ttl_secs`.
- The in-memory counters of attempts hold at most 100 000 entries each.
- A backup request for a realm that the caller may not export spends none of the caller's export quota.
- A back-channel logout notice that did not arrive is sent again, at most three times within 42 seconds.
- An authorization request of an app without the `authorization_code` grant goes back to the app as `unauthorized_client`. A full disk or an unavailable cluster answers with a `503` page.
- **BREAKING**: when a provider's settings match people by another claim or attribute than the provider's own user ID, and a sign-in lacks it, Hearth refuses the sign-in. Before, an OIDC provider without a `userinfo_endpoint` and every SAML provider fell back to the provider's own user ID, which can be the mapped ID of another person.
- A request for a password link answers without waiting for the lookup of the account, as a request for a sign-in link already does.
- An action that an administrator gives a user during the last required step comes before the session.
- A SAML or Apple sign-in as another person ends the session that the browser held before, as every other sign-in does.
- The page for a locked account at a provider link leads back to the sign-in page of the realm.
- The text about `permissions` names the tool denies that always stay in a token. The server already does this.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `abuse-prevention`: the challenge state, the bounded counters, the export quota, the password-link request, the replaced session.
- `mfa-policy`: actions added during the flow.
- `rp-initiated-logout`: repeats of a logout notice.
- `oidc-provider`: refusals at code issuance.
- `provider-sign-in`, `saml-sp-profile`: a mapped user ID is never replaced.
- `custom-permissions`: tool denies in `permissions`.

## Impact

- **Code:** `src/abuse/`, `src/identity/engine/rate_limit.rs` and its callers, `src/identity/backchannel_logout.rs`, `src/protocol/web/authorize_gate.rs`, `src/protocol/web/oauth_consent.rs`, `src/protocol/http/admin/backup.rs`, `src/identity/federation/oidc.rs`, `src/identity/federation/saml/sp.rs`, `src/protocol/web/required_action.rs`, `src/protocol/web/federation.rs`, `src/protocol/web/saml.rs`, `src/protocol/web/handlers/password_reset.rs`.
- **Operators:** if `sub` or `external_sub` is mapped, check that the provider sends that claim for every user (see the upgrade guide). An app can receive the same logout token more than once.
