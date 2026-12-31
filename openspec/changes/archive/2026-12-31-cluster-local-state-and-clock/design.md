## Context

openraft is pinned at 0.9.25. It gives each `AppendEntries` one heartbeat interval (250 ms) and drops the call after that. It calls `RaftNetwork::backoff()` only after `RPCError::Unreachable`; every other error is tried again at once. A state machine gets committed entries in batches.

## Decisions

### 1. Node-local rows are known by their prefix (G3)

`is_node_local_key` in `src/core/keyspace.rs`: a key under `rl:` is node-local, except the two trackers that are replicated on purpose (`rl:client_metadata:`, `rl:prompt_none:`). The snapshot builder skips these rows, the install keeps the node's own rows, and drops such rows from the payload of an older build.

The first version of this change moved the rows to a new prefix. That would lose the counts of every node at the upgrade, and gains nothing: the prefix `rl:` already holds only trackers, and a test lists each encoder with its kind.

### 2. A mark per request, not per write (G7)

The middleware makes a mark key from method, path, `X-Realm-ID` and `Idempotency-Key`. The first replicated write of the request gets the condition "the mark is absent" and writes the mark in the same Raft entry. So the log decides between two copies of a request, on any node, also when the first one is still on its way.

- Only `POST` and `PATCH` take a key. A repeated `PUT` or `DELETE` has the same result, and it finishes a cascade that stopped half-way.
- Audit events, DPoP proof IDs and secrets made at first use take no mark. Otherwise a refused request would use up its key.
- The mark row is `req:done:<sha-256>`, in the realm of that first write. The cleanup removes it after 24 hours.
- A write that is refused, or that provably did not happen, gives the mark back, and the next write of the request takes it.
- A write with an unknown outcome keeps it. The repeat then finds the mark or it does not: both are right answers.
- The answer of the first request is not stored. It can hold secrets that Hearth shows once, so a repeat gets `409` and the client reads the state.

Alternative: a request ID in `RaftCommand`, remembered by the state machine. Refused: it needs a second store in snapshots with its own expiry, for the same promise.

### 3. C3 restated (G8)

A record replicates as bytes, so all nodes store the same time. To use the leader's clock, each write path would need the leader's time before it builds the record. C2 (60 s tolerance) and C4 (a warning above 1 s) already cover the difference.

### 4. One disk sync per batch (P-1)

`apply` queues every write and waits for the disk once, at the end, or after 512 writes or 8 MiB. The applied index and the observers follow the sync. An entry answers its client after that, so W1 holds. After a crash the applied index is at most the synced state, and the entries after it are applied again, as before.

### 5. Large entries in pieces

When a batch does not fit one heartbeat, the sender halves it, down to 64 KiB. An entry above the limit now goes in pieces of that size in `AppendEntriesRequest.entry_piece`, each beside an empty `AppendEntries`, so the follower's lease and its elections see a living leader. The follower keeps one entry in memory, known by term, leader and index, and appends it only when all its bytes are there. It answers with the number of bytes it holds; a peer that does not answer with it gets the entry whole.

### 6. A pause before the next try

`append_entries` reports every failure as `Unreachable`, and `backoff()` returns 50, 100, 200 and then 500 ms.

## Risks / Trade-offs

- [A request of several changes that stops between two of them is refused when it is repeated] → The client reads the state and sends the rest with a new key. The guide says so.
- [Without the header, a client still has to read before it repeats] → It is the client's choice, and documented.
- [A follower that is back is first contacted up to 500 ms later] → Less than one election timeout.
