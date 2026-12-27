## Why

W3 in `docs/dev/CONSISTENCY.md` says that a `504` leaves the outcome of a write unknown: the
request timed out in the server, but its writes can still be made. The mapping of the fault tests
counted a `504` as a refusal, so a checker could report a violation that is none.

## What Changes

- A `504` on a write is recorded as `:info`. On a read it stays `:fail`.

## Capabilities

### Modified Capabilities
- `cluster-fault-testing`: one more row in the mapping of answers to outcomes.

## Impact

- `jepsen/src/jepsen/hearth/http.clj` and its unit test. No change to the server.
