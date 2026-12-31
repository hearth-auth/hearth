## Why

Some refusals at the end of an authorization request showed Hearth's error page, so the app never got
an answer. Two single-use checks ended earlier than the thing that they protect, and a few rules held
at one place but not at another.

## What Changes

- A request that is refused when the code is issued, such as a `nonce` that was used already, goes
  back to the app with `invalid_request`. Approving no scope counts as a refusal by the user.
- A decision on the consent page goes only to a redirect URI that the client still has.
- A signed assertion works once, as client authentication or as a grant.
- A mapping cannot take the claim names `token_type`, `fid` and `org_groups`.
- A redirect URI needs a valid scheme.

## Capabilities

### Modified Capabilities
- `oidc-provider`: refusals at code issuance, and the target of a decision.
- `client-authentication`: one use for each assertion.
- `custom-permissions`: three more reserved claim names.

## Impact

A `hearth.yaml` that maps `token_type`, `fid` or `org_groups` is refused at start. A mapping to
`token_type` or `fid` gave tokens that Hearth itself refused.
