## Why

A client can hold a connection for as long as it wants in three ways: it sends part of a JSON body to a backup route, it stops reading the responses, or it opens an HTTP/2 connection and sends no request. A health probe that shares its address with busy clients gets `429`, and Kubernetes then restarts a healthy server.

## What Changes

- A JSON body must arrive within `operational.request_timeout_secs` on every route, the backup routes included.
- A connection whose client takes no response bytes for `operational.request_timeout_secs` is closed, with a warning in the log. After a successful response above 1 MiB the limit is ten times as long: the kernel of a slow reader can report no progress for several megabytes.
- A connection without a request in progress for 75 seconds is closed, over HTTP/2 with a `GOAWAY` first. Answered `PING`s do not count. The time is above the 60 seconds that load balancers usually keep an idle connection, so the balancer closes first and no request gets lost.
- An HTTP/2 response that its client does not take falls under the same limit as one over HTTP/1.1.
- An idle HTTP/1.1 connection now also gets 75 seconds instead of `operational.header_read_timeout_secs`, which limits only a head that has begun.
- `/healthz` and `/readyz` do not count against the request limit.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `abuse-prevention`: the request shaper leaves out the two probes; a new requirement for slow clients.

## Impact

No new configuration. A client that reads slowly is not affected as long as it takes some bytes within the limit.
