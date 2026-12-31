## Why

Several answers of the browser pages did not say what happened. Opening a sign-in link twice sent the
user to the app with an error. Error pages for a bad request were titled "Not Found". A page said
"Signing out…" for ever. A sign-out that failed looked like one that worked. And some standard request
parameters did nothing.

## What Changes

- A `nonce` is passed through and no longer checked for reuse, so the same sign-in link works again.
  The app checks it, as OpenID Connect asks. Each code still works once.
- A refusal at code issuance names the reason.
- `login_hint` reaches the sign-in page. `prompt=select_account` shows the sign-in page, and
  `prompt=consent` shows the consent page also for a first-party app. Discovery lists the values.
- A wrong or missing `response_type` goes back to the app. The error page for a bad request says so.
- The front-channel logout page with no address to go to says that the user is signed out.
- A sign-out from the Hearth pages that failed shows an error and keeps the browser's cookies.
- The device answer has `verification_uri_complete`. The device page fills in the code from it, and
  ignores case, spaces and punctuation in a code.

## Capabilities

### Modified Capabilities
- `oidc-provider`: repeated links, request parameters, refusals, device sign-in.
- `rp-initiated-logout`: the front-channel page, and a sign-out that failed.

## Impact

An app that relied on Hearth to refuse a second use of a `nonce` has to compare the `nonce` in the ID
token with its own, as every OpenID Connect client must. A first-party app that sends `prompt=consent`
now shows its users the consent page.
