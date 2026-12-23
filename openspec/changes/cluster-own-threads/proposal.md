## Why

Raft shared its threads with the requests. Every write that waits for the cluster holds a thread, so many writes at the same moment left no thread for Raft. The writes then waited for ever, and the node had to be restarted.

## What Changes

- Raft and the peer server run on a Tokio runtime of their own.
- A request that waits for the audit chain leaves the worker threads.
- A fixed number of identity calls and of write requests to the admin API and the hosted pages run at once. A further number waits without a thread. Requests above that get `503` with `Retry-After`.
- The leader has fewer writes in flight than close its own read gate.

## Capabilities

### Modified Capabilities
- `cluster-consistency`: requests cannot stop a cluster node.

## Impact

`src/cluster/runtime.rs`, `src/cluster/engine.rs`, `src/identity/facade.rs`, `src/protocol/http/limits.rs`. No configuration change.
