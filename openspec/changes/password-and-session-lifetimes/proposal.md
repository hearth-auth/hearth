## Why

Session limits and password rules did not do what their settings say. A refresh put the default lifetime in place of the realm's. An idle limit ended a browser session however active the user was. Every app that a user opened took a place in the limit of concurrent sessions. A password that reached its maximum age locked the user out instead of asking for a new one.

## What Changes

- A refresh keeps the realm's `session_ttl`.
- Using a page extends the idle limit. A lower limit applies to sessions that exist already, at their next use.
- The absolute limit of an app's session counts from the user's sign-in, not from the moment the app was opened.
- The limit of concurrent sessions counts sign-ins. An app takes no place. When a sign-in is evicted, the apps that were opened from it end with it.
- A sign-in with an expired password leads to the page that sets a new one.
- A required action works for a user who has no password yet, in a browser that still holds an old session, and after a sign-in that came from another site.
- The rule against reused passwords works with a pepper.
- A refused password sign-in is answered at a multiple of 500 ms after the request.
- The registration and forgot-password pages may load the configured CAPTCHA.
- The console creates a user together with the password.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `abuse-prevention`: A-18 (session limits), P-1 (the pages that show the CAPTCHA), and a new requirement for refused sign-ins.
- `credential-hashing`: new requirements for the age of a password, for reused passwords and for the first password.
