## Why

Standard OAuth and OIDC client libraries expect answers that Hearth did not give in several places: the
real token lifetime, the granted scope, a silent-request error when nobody is signed in, native-app
redirect addresses, and a logout notice each time a session ends.

## What Changes

- Every token answer states the real `expires_in` and the granted `scope`. A refresh can ask for less scope,
  measured against the scope of the sign-in. An access token ends no later than its session.
- `/userinfo` returns every configured claim, and a string that looks like a number stays a string.
- A device sign-in gives the same ID token claims as a browser sign-in. Its `verification_uri` names the realm.
- A browser with no session in the realm signs in once, and a silent request gets `login_required`,
  also when `id_token_hint` names another user. `prompt=none` with another value is refused.
- Loopback IP redirect addresses match on any port. `[::1]` and `com.example.app:/path` can be registered.
- `POST /end_session` reads a form body. Each session that ends sends its back-channel logout notices, once,
  signed with the algorithm of the client's ID tokens. A sign-out from the Hearth pages loads the
  front-channel frames too.

## Capabilities

### Modified Capabilities
- `oidc-provider`: token answers, userinfo, device sign-in, signed-out authorization, redirect addresses.
- `rp-initiated-logout`: form body, notices for every ended session, logout token expiry and algorithm.

## Impact

Clients with a `backchannel_logout_uri` receive more notices than before. Token answers have a new
`scope` member. The device page address in `verification_uri` contains the realm name.
