## 1. Tests first (red)

- [x] 1.1 `src/identity/engine/tests/expired_rows.rs`: each kind of row at its end and one second before it.
- [x] 1.2 A second use after the cleanup, for each mark.
- [x] 1.3 `src/identity/keys/families.rs`: each kind of key says who deletes it.

## 2. Implementation

- [x] 2.1 The cleanups, in rounds, with a limit per kind and round.
- [x] 2.2 The system realm: cleanup and audit retention.
- [x] 2.3 The deletion of a user, a webhook and an invitation.
- [x] 2.4 Guides: one table with all times.
- [x] 2.5 The guard against a clock far ahead (`src/identity/clock_guard.rs`), only the leader prunes, a revoked delegation stays.

- [ ] Compare the requirements with the code again before the archive: the check of 2026-12-31 left a point open
