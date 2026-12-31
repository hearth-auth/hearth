## 1. Tests first (red)

- [x] 1.1 `tests/cluster_honest_unavailable.rs`: a node is cut off directly after the first write of a call, for four calls. All four answered "unavailable" before the fix.
- [x] 1.2 The same file: a write that a new leader cut out of the old leader's log. It was sent a second time before the fix.
- [x] 1.3 Unit tests: the request layer, the write limit of a single node, a first write of unknown outcome.

## 2. Implementation

- [x] 2.1 `WriteTrace`, set and read by the storage adapter.
- [x] 2.2 The log store counts its cuts; `propose_local` compares.
- [x] 2.3 A lost audit event is logged at `error`.

## 3. Close-out

- [x] 3.1 `docs/dev/CONSISTENCY.md`, the clustering guide, the error codes.
- [x] 3.2 Jepsen `register`, `membership`, `set`, `same-node` and `single-use` with 600 s of faults each, twice.

- [ ] Compare the requirements with the code again before the archive: the check of 2026-12-31 left a point open
