## Why

A client can hold a connection for as long as it wants in two ways: it sends part of a JSON body to a backup route, or it stops reading the responses. A health probe that shares its address with busy clients gets `429`, and Kubernetes then restarts a healthy server.

## What Changes

- A JSON body must arrive within `operational.request_timeout_secs` on every route, the backup routes included.
- A connection whose client takes no response bytes for `operational.request_timeout_secs` is closed.
- `/healthz` and `/readyz` do not count against the request limit.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `abuse-prevention`: the request shaper leaves out the two probes; a new requirement for slow clients.

## Impact

No new configuration. A client that reads slowly is not affected as long as it takes some bytes within the limit.
