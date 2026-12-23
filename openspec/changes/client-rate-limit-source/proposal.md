## Why

The per-minute limit of the OAuth endpoints counted each request against the `client_id` that it named,
before the client was authenticated. Requests from elsewhere that only named a client used up its limit,
and requests that named made-up clients were not limited per address.

A failure count was never reset when a lockout ended, so one more mistake locked the account again. The
per-IP login count added up failures that were further apart than its window.

## What Changes

- A request that a confidential client completes counts against that client.
- Every other request counts against its source address.
- A password failure count starts again when the lockout ends, a new password is set or an
  administrator reactivates the user. A second-factor count starts again only after a right code or an
  administrator.
- The per-IP login count holds only the failures of its window.

## Capabilities

### Modified Capabilities
- `abuse-prevention`: what the token-endpoint limit counts.

## Impact

`token_per_minute` keeps its name and default. Set `server.trusted_proxies` before you upgrade a
deployment behind a proxy. Without it every request comes from the address of the proxy, and a stranger
who sends 200 junk requests in a minute makes Hearth answer every app of the realm with `429`. Hearth
warns at start-up when the setting is empty, also on a loopback listener.
