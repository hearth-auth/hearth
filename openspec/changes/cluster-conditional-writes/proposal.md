## Why

Some writes depend on a row that the server read a moment before. The read and the write were separate steps, so another request, or another node, could change the row in between and lose its change. A refresh showed both forms: it wrote back the session it had read, also when the session had just been revoked on another node; and in cluster mode it spent the refresh token in one log entry and stored the new token in a second one, so a failure between them ended the session.

## What Changes

- Storage gains a conditional write: a batch of puts and deletes with the conditions "this row still has these bytes" and "this row does not exist". The conditions and the batch are one step: in the WAL order on a single node, and in the log entry's apply on a cluster.
- A refresh is one conditional write. It holds the token's single use, the new token, the session's new expiry and the audit event, on the condition that the token is unspent and the session is as it was read.
- **BREAKING (cluster mode only):** the Raft log gains a command that older builds do not know. Mixed-version clusters are unsupported: stop every node, then start all of them on the new version.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `cluster-consistency`: W9 (a conditional write is decided at its place in the log) and V4 (a refresh never undoes a revocation).
