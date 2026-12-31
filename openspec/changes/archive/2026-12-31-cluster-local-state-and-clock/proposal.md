## Why

`docs/dev/CONSISTENCY.md` had three open promises (G3, G7, G8) and `docs/guides/clustering.md` one open item (P-1). Work on them showed four more faults of the same kind. All of them stand between cluster mode and a supported cluster.

- **G3.** Attempt-tracker rows are node-local by design, but a snapshot carried them. A node that installed a snapshot lost its own lockout counts and got those of another node.
- **G7.** A client whose write had an unknown outcome could not send it again safely.
- **G8.** C3 promised that stored times come from the leader's clock. They come from the node that handled the request.
- **P-1.** A node synced its disk once for each entry that it applied, so a cluster took about 27 writes per second.
- An entry too large for one heartbeat on a slow link was sent again without end, and nothing after it was copied.
- A leader tried an unreachable follower about 260 times per second.
- A node kept the settings and keys of a realm in memory after another node deleted the realm.

G6 of the first version of this change was built in `cluster-short-outages`.

## What Changes

- Snapshots leave node-local rows out. An install keeps the node's own and drops all rows of a realm that the snapshot does not contain.
- A client can send `Idempotency-Key` with a change to the admin API or SCIM. The repeat of a request that has changed something is refused with `409` `HEARTH_REQUEST_REPEATED`.
- C3 is restated: every node stores the same time for a record, and it is the time of the node that handled the request.
- All entries that a node applies together share one disk sync.
- A large entry crosses a slow link in pieces, each with a heartbeat.
- A leader waits 50 ms, growing to 500 ms, before it tries an unreachable follower again.
- A node forgets a deleted realm when it applies the deletion.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `cluster-consistency`: node-local state (G3), repeated requests (W8), C3 restated (G8), large entries on slow links.

## Impact

- **Code:** `src/cluster/` (state machine, network, adapter, `entry_pieces.rs`), `src/core/keyspace.rs`, `src/storage/write_trace.rs`, `src/protocol/http/limits.rs`, `src/identity/cleanup/`, `proto/hearth/cluster/v1/raft.proto`.
- **API:** one request header, one error code. No new config key and no new dependency.
