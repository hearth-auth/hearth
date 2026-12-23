## Why

The per-minute limit of the OAuth endpoints counted each request against the `client_id` that it named,
before the client was authenticated. Requests from elsewhere that only named a client used up its limit,
and requests that named made-up clients were not limited per address.

A failure count was never reset when a lockout ended, so one more mistake locked the account again. The
per-IP login count added up failures that were further apart than its window.

## What Changes

- A request that a confidential client completes counts against that client.
- Every other request counts against its source address.
- A failure count starts again when the lockout ends, a new password is set or an administrator
  reactivates the user.
- The per-IP login count holds only the failures of its window.

## Capabilities

### Modified Capabilities
- `abuse-prevention`: what the token-endpoint limit counts.

## Impact

`token_per_minute` keeps its name and default. Public clients are limited per source address, so a
deployment behind a proxy needs `server.trusted_proxies`.
