## Why

One client address holds at most `operational.max_connections_per_ip` connections (64). Many people behind one address reach that limit with connections that are idle, and the next person gets no answer at all.

## What Changes

- At the limit, a new connection takes the place of the connection of that address that has been idle longest.
- A connection that is in its TLS handshake, has a request in progress or is sending one is never closed for another. When none is idle, the new connection is closed, as before.
- A refused connection is counted in `hearth_connections_refused_per_ip_total` and logged as a warning, at most once a minute for each address.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `abuse-prevention`: a new requirement for the connections of one address.

## Impact

No new configuration, and the default stays 64. An idle connection can be closed before its 75 seconds are over, but only for a new connection of the same address.
